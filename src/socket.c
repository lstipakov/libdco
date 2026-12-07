// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — transport sockets owned by the library, and the event loop
 *
 * The library opens and owns the consumer's UDP sockets (ldco_udp_open)
 * instead of borrowing its file descriptors.  That keeps the transport on
 * the library's side of the API, where a data-plane backend that owns its
 * sockets itself (a driver that sends from kernel mode, as on Windows) can
 * slot in without the consumer noticing.
 *
 * Every owned socket and the backend's own descriptor (the netlink socket,
 * or udco's epoll set) sit in one epoll set, ev_fd, which ldco_get_fd()
 * returns.  ldco_process_events() runs one pass over it: backend events go
 * to the backend, and a readable socket is drained through udco_rx_socket(),
 * which decrypts data packets itself (userspace backend) and hands control
 * packets to the consumer's control_rx callback.
 *
 * A callback may close a socket, including the one being drained.  Its fd
 * stays open until the pass ends, so a stale epoll event or a later socket
 * cannot pick up the number in the meantime.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ldco_private.h"

/* epoll user data: 0 is the backend, i + 1 is socks[i] */
#define EV_BACKEND 0

int ldco_events_init(struct ldco_context *dco, int backend_fd)
{
	struct epoll_event ev = { .events = EPOLLIN, .data.u64 = EV_BACKEND };

	dco->ev_fd = epoll_create1(EPOLL_CLOEXEC);
	if (dco->ev_fd < 0)
		return -errno;
	if (epoll_ctl(dco->ev_fd, EPOLL_CTL_ADD, backend_fd, &ev) < 0) {
		int err = -errno;

		close(dco->ev_fd);
		dco->ev_fd = -1;
		return err;
	}
	return 0;
}

static void sock_release(struct ldco_socket *s)
{
	if (s->fd >= 0)
		close(s->fd);
	memset(s, 0, sizeof(*s));
	s->fd = -1;
}

void ldco_events_free(struct ldco_context *dco)
{
	for (int i = 0; i < LDCO_MAX_SOCKETS; i++)
		if (dco->socks[i].used)
			sock_release(&dco->socks[i]);
	if (dco->ev_fd >= 0)
		close(dco->ev_fd);
	dco->ev_fd = -1;
	free(dco->peer_socks);
	dco->peer_socks = NULL;
	dco->n_peer_socks = dco->cap_peer_socks = 0;
}

/*
 * Peers on owned sockets.  udco sends from the fd number it was given, so a
 * socket closed under a live peer would have that peer's packets leave from
 * whatever socket reuses the number.  ldco_socket_close() therefore refuses
 * while a peer remains, which needs to know each peer's socket: recorded
 * here at ldco_new_peer_sock(), dropped when the peer goes, whichever way
 * (ldco_del_peer(), or the backend's peer_del).
 */
static int peer_sock_add(struct ldco_context *dco, uint32_t peer_id,
			 struct ldco_socket *s)
{
	ldco_sock_peer_gone(dco, peer_id); /* a stale record of the same id */
	if (dco->n_peer_socks == dco->cap_peer_socks) {
		unsigned int cap = dco->cap_peer_socks ?
					   dco->cap_peer_socks * 2 :
					   16;
		struct ldco_peer_sock *p =
			realloc(dco->peer_socks, cap * sizeof(*p));

		if (!p)
			return -ENOMEM;
		dco->peer_socks = p;
		dco->cap_peer_socks = cap;
	}
	dco->peer_socks[dco->n_peer_socks++] =
		(struct ldco_peer_sock){ .peer_id = peer_id, .sock = s };
	s->peers++;
	return 0;
}

void ldco_sock_peer_gone(struct ldco_context *dco, uint32_t peer_id)
{
	for (unsigned int i = 0; i < dco->n_peer_socks; i++) {
		if (dco->peer_socks[i].peer_id != peer_id)
			continue;
		dco->peer_socks[i].sock->peers--;
		dco->peer_socks[i] = dco->peer_socks[--dco->n_peer_socks];
		return;
	}
}

/* udco_rx_socket's control-packet callback: forward to the consumer */
static void sock_control(int socket_fd, const uint8_t *pkt, size_t len,
			 const struct sockaddr *src, socklen_t srclen,
			 void *user_data)
{
	struct ldco_socket *s = user_data;
	struct ldco_context *dco = s->dco;

	(void)socket_fd;
	if (s->closing || !dco->cbs.control_rx)
		return; /* closed by an earlier callback in this batch */
	dco->cbs.control_rx(s, pkt, len, src, srclen, dco->user_data);
}

int ldco_events_run(struct ldco_context *dco,
		    int (*backend_process)(struct ldco_context *dco))
{
	struct epoll_event evs[LDCO_MAX_SOCKETS + 1];
	int ret = 0;
	int n;

	/* From a callback: the outer pass may be part-way through a socket's
	 * batch, and would find its sockets released under it.
	 */
	if (dco->in_events)
		return -EBUSY;

	n = epoll_wait(dco->ev_fd, evs, LDCO_MAX_SOCKETS + 1, 0);
	if (n < 0)
		return errno == EINTR ? 0 : -errno;

	dco->in_events = true;
	for (int i = 0; i < n; i++) {
		if (evs[i].data.u64 == EV_BACKEND) {
			int r = backend_process(dco);

			if (r < 0)
				ret = r;
			continue;
		}

		struct ldco_socket *s = &dco->socks[evs[i].data.u64 - 1];

		if (!s->used || s->closing)
			continue;
		int r = udco_rx_socket(dco, s->fd, sock_control, s);

		if (r < 0)
			ret = r;
	}
	dco->in_events = false;

	for (int i = 0; i < LDCO_MAX_SOCKETS; i++)
		if (dco->socks[i].closing)
			sock_release(&dco->socks[i]);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

static void sock_set_buffers(int fd, int size)
{
	if (size <= 0)
		return;
	/* SO_*BUFFORCE bypasses net.core.*mem_max with CAP_NET_ADMIN */
	if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)) < 0)
		setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &size, sizeof(size)) < 0)
		setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
}

/* Dual-stack IPv6 socket bound to @port, or IPv4 where IPv6 is unavailable */
static int udp_bind(uint16_t port, int *family)
{
	int one = 1;
	int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fd >= 0) {
		int off = 0;
		struct sockaddr_in6 any6 = {
			.sin6_family = AF_INET6,
			.sin6_port = htons(port),
		};

		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (bind(fd, (struct sockaddr *)&any6, sizeof(any6)) == 0) {
			*family = AF_INET6;
			return fd;
		}
		close(fd);
	}

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	struct sockaddr_in any4 = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
	};

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(fd, (struct sockaddr *)&any4, sizeof(any4)) < 0) {
		int err = -errno;

		close(fd);
		return err;
	}
	*family = AF_INET;
	return fd;
}

ldco_socket_t *ldco_udp_open(ldco_context_t *dco, uint16_t port, int bufsize)
{
	struct ldco_socket *s = NULL;
	int family = 0;

	for (int i = 0; i < LDCO_MAX_SOCKETS; i++) {
		if (!dco->socks[i].used) {
			s = &dco->socks[i];
			break;
		}
	}
	if (!s) {
		errno = EMFILE;
		return NULL;
	}

	int fd = udp_bind(port, &family);

	if (fd < 0) {
		errno = -fd;
		return NULL;
	}
	sock_set_buffers(fd, bufsize);

	struct epoll_event ev = {
		.events = EPOLLIN,
		.data.u64 = (uint64_t)(s - dco->socks) + 1,
	};

	if (epoll_ctl(dco->ev_fd, EPOLL_CTL_ADD, fd, &ev) < 0) {
		int err = errno;

		close(fd);
		errno = err;
		return NULL;
	}

	s->dco = dco;
	s->fd = fd;
	s->family = family;
	s->peers = 0;
	s->used = true;
	s->closing = false;
	if (dco->cbs.socket_created)
		dco->cbs.socket_created(fd, dco->user_data);
	return s;
}

/* A handle of @dco that is open: 0, or the error to return */
static int sock_check(const struct ldco_context *dco,
		      const struct ldco_socket *s)
{
	if (!s || !s->used || s->closing)
		return -EBADF;
	return s->dco == dco ? 0 : -EINVAL;
}

int ldco_socket_close(ldco_context_t *dco, ldco_socket_t *s)
{
	int ret = sock_check(dco, s);

	if (ret < 0)
		return ret;
	if (s->peers)
		return -EBUSY;
	epoll_ctl(dco->ev_fd, EPOLL_CTL_DEL, s->fd, NULL);
	if (dco->in_events)
		s->closing = true; /* released when the event pass ends */
	else
		sock_release(s);
	return 0;
}

int ldco_socket_family(const ldco_socket_t *s)
{
	return s ? s->family : AF_UNSPEC;
}

int ldco_socket_local(const ldco_socket_t *s, struct sockaddr *addr,
		      socklen_t *addrlen)
{
	if (!s || !s->used || s->closing)
		return -EBADF;
	if (getsockname(s->fd, addr, addrlen) < 0)
		return -errno;
	return 0;
}

int ldco_socket_send(ldco_context_t *dco, ldco_socket_t *s, const uint8_t *pkt,
		     size_t len, const struct sockaddr *dst, socklen_t dstlen)
{
	int ret = sock_check(dco, s);

	if (ret < 0)
		return ret;
	if (sendto(s->fd, pkt, len, 0, dst, dstlen) < 0)
		return -errno;
	return 0;
}

int ldco_new_peer_sock(ldco_context_t *dco, uint32_t peer_id, uint32_t tx_id,
		       uint32_t rx_id, ldco_socket_t *s,
		       const struct sockaddr *local,
		       const struct sockaddr *remote,
		       const struct in_addr *vpn_ipv4,
		       const struct in6_addr *vpn_ipv6)
{
	int ret = sock_check(dco, s);

	if (ret < 0)
		return ret;
	ret = ldco_new_peer(dco, peer_id, tx_id, rx_id, s->fd, local, remote,
			    vpn_ipv4, vpn_ipv6);
	if (ret < 0)
		return ret;
	ret = peer_sock_add(dco, peer_id, s);
	if (ret < 0)
		ldco_del_peer(dco, peer_id); /* untracked, it would pin s */
	return ret;
}
