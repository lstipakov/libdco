// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — socket.c's Linux half: the epoll event loop
 *
 * ev_fd is the epoll set ldco_get_fd() returns.  It holds the backend's own
 * fd (the netlink socket, or udco's epoll set), an eventfd that wakes the
 * consumer when a TCP connection dies outside a pass, and every owned
 * socket.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <poll.h>
#include <sys/eventfd.h>

#include "ldco_private.h"
#include "udco_udp.h"

/* epoll user data: the backend, the eventfd, and i + EV_SOCK for socks[i] */
#define EV_BACKEND 0
#define EV_NOTIFY 1
#define EV_SOCK 2

int ldco_events_init(struct ldco_context *dco, int backend_fd)
{
	struct epoll_event ev = { .events = EPOLLIN, .data.u64 = EV_BACKEND };
	int err;

	dco->notify_fd = -1;
	dco->ev_fd = epoll_create1(EPOLL_CLOEXEC);
	if (dco->ev_fd < 0)
		return -errno;
	if (epoll_ctl(dco->ev_fd, EPOLL_CTL_ADD, backend_fd, &ev) < 0)
		goto err;

	dco->notify_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	if (dco->notify_fd < 0)
		goto err;
	ev.data.u64 = EV_NOTIFY;
	if (epoll_ctl(dco->ev_fd, EPOLL_CTL_ADD, dco->notify_fd, &ev) < 0)
		goto err;
	return 0;

err:
	err = -errno;
	if (dco->notify_fd >= 0)
		close(dco->notify_fd);
	close(dco->ev_fd);
	dco->notify_fd = dco->ev_fd = -1;
	return err;
}

void ev_free(struct ldco_context *dco)
{
	if (dco->notify_fd >= 0)
		close(dco->notify_fd);
	if (dco->ev_fd >= 0)
		close(dco->ev_fd);
	if (dco->spare_fd >= 0)
		close(dco->spare_fd);
	dco->notify_fd = dco->ev_fd = dco->spare_fd = -1;
}

int ev_watch(struct ldco_context *dco, struct ldco_socket *s, int fd,
	     uint32_t events)
{
	struct epoll_event ev = {
		.events = events,
		.data.u64 = (uint64_t)(s - dco->socks) + EV_SOCK,
	};

	return epoll_ctl(dco->ev_fd, EPOLL_CTL_ADD, fd, &ev);
}

void ev_unwatch(struct ldco_context *dco, int fd)
{
	epoll_ctl(dco->ev_fd, EPOLL_CTL_DEL, fd, NULL);
}

int ev_set_write(struct ldco_socket *s, bool want)
{
	struct epoll_event ev = {
		.events = EPOLLIN | (want ? EPOLLOUT : 0),
		.data.u64 = (uint64_t)(s - s->dco->socks) + EV_SOCK,
	};

	return epoll_ctl(s->dco->ev_fd, EPOLL_CTL_MOD, s->fd, &ev);
}

void ev_wake(struct ldco_context *dco)
{
	uint64_t one = 1;

	if (write(dco->notify_fd, &one, sizeof(one)) < 0) {
		/* the counter is saturated: a wakeup is pending */
	}
}

void ev_read_more(struct ldco_socket *s)
{
	(void)s; /* level-triggered: epoll reports the rest next pass */
}

int ev_poll(struct ldco_context *dco, struct ldco_ev *out, bool *backend)
{
	struct epoll_event evs[LDCO_MAX_SOCKETS + EV_SOCK];
	int n = epoll_wait(dco->ev_fd, evs, LDCO_MAX_SOCKETS + EV_SOCK, 0);
	int k = 0;

	if (n < 0)
		return errno == EINTR ? 0 : -errno;
	for (int i = 0; i < n; i++) {
		uint64_t id = evs[i].data.u64;

		if (id == EV_BACKEND) {
			*backend = true;
		} else if (id == EV_NOTIFY) {
			uint64_t count;

			if (read(dco->notify_fd, &count, sizeof(count)) < 0) {
				/* nothing pending: another pass took it */
			}
		} else {
			out[k].s = &dco->socks[id - EV_SOCK];
			out[k++].events = evs[i].events;
		}
	}
	return k;
}

int ev_connect_err(struct ldco_socket *s)
{
	int err = 0;
	socklen_t el = sizeof(err);

	if (os_getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0)
		err = errno;
	return err;
}

ldco_wait_handle_t ldco_get_wait_handle(ldco_context_t *dco)
{
	return ldco_get_fd(dco);
}

int ev_wait_handles(struct ldco_context *dco, ldco_wait_handle_t *h, int max)
{
	(void)dco;
	(void)h;
	(void)max;
	return 0; /* the backend is in the epoll set */
}

static void spare_open(struct ldco_context *dco)
{
	if (dco->spare_fd < 0)
		dco->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
}

void sock_listening(struct ldco_context *dco)
{
	spare_open(dco);
}

/*
 * Out of descriptors: accept a pending connection on the spare's number
 * and close it, or the listener stays readable and the loop spins
 */
bool sock_refuse_one(struct ldco_socket *l)
{
	struct ldco_context *dco = l->dco;
	int fd;

	spare_open(dco);
	if (dco->spare_fd < 0)
		return false;
	close(dco->spare_fd);
	fd = accept4(l->fd, NULL, NULL, SOCK_CLOEXEC);
	if (fd >= 0)
		close(fd);
	dco->spare_fd = -1;
	spare_open(dco);
	return fd >= 0;
}

void sock_set_buffers(int fd, int size)
{
	if (size <= 0)
		return;
	/* SO_*BUFFORCE bypasses net.core.*mem_max with CAP_NET_ADMIN */
	if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)) < 0)
		setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &size, sizeof(size)) < 0)
		setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
}

void sock_udp_setup(struct ldco_context *dco, int fd)
{
	if (dco->udco) /* the kernel's ovpn takes one datagram at a time */
		udp_enable_gro(fd);
}

int sock_wait_writable(int fd, int ms)
{
	struct pollfd pfd = { .fd = fd, .events = POLLOUT };

	if (poll(&pfd, 1, ms) < 0 && errno != EINTR)
		return -errno;
	return 0;
}

unsigned int sock_ifindex(const char *ifname)
{
	return if_nametoindex(ifname);
}
