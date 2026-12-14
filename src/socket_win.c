// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — socket.c's Windows half: one event for everything
 *
 * Winsock has no epoll.  Every owned socket (WSAEventSelect), the backend
 * and a dead TCP connection set dco->ev, a manual-reset event, which
 * ldco_get_wait_handle() returns.  A pass then asks each socket what
 * happened.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <errno.h>

#include "ldco_private.h"
#include "udco_udp.h"

#include <iphlpapi.h>
#include <mswsock.h>

int ldco_events_init(struct ldco_context *dco, int backend_fd)
{
	WSADATA wsa;

	(void)backend_fd; /* the backend sets dco->ev itself */
	if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		return -EIO;
	dco->ev = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!dco->ev) {
		WSACleanup();
		return -ENOMEM;
	}
	return 0;
}

void ev_free(struct ldco_context *dco)
{
	if (dco->ev) {
		CloseHandle(dco->ev);
		dco->ev = NULL;
		WSACleanup();
	}
}

int ev_watch(struct ldco_context *dco, struct ldco_socket *s, int fd,
	     uint32_t events)
{
	(void)s;
	(void)events;
	/* Every event, always: the pass asks each socket what happened */
	if (WSAEventSelect(os_sock(fd), dco->ev,
			   FD_READ | FD_WRITE | FD_ACCEPT | FD_CONNECT |
				   FD_CLOSE) != 0)
		return os_fail();
	return 0;
}

void ev_unwatch(struct ldco_context *dco, int fd)
{
	(void)dco;
	WSAEventSelect(os_sock(fd), NULL, 0);
}

int ev_set_write(struct ldco_socket *s, bool want)
{
	(void)s;
	(void)want;
	return 0; /* FD_WRITE comes by itself once a refused send can go */
}

void ev_wake(struct ldco_context *dco)
{
	SetEvent(dco->ev);
}

void ev_read_more(struct ldco_socket *s)
{
	/* FD_CLOSE comes once: it may be behind what the budget left */
	s->rx_more = true;
	SetEvent(s->dco->ev);
}

/* @s's events since the last pass, in epoll's bits */
static uint32_t sock_events(struct ldco_socket *s)
{
	WSANETWORKEVENTS ne;
	uint32_t events = 0;

	if (WSAEnumNetworkEvents(os_sock(s->fd), NULL, &ne) != 0)
		return 0;
	if (ne.lNetworkEvents & (FD_READ | FD_ACCEPT | FD_CLOSE) || s->rx_more)
		events |= EPOLLIN;
	s->rx_more = false;
	if (ne.lNetworkEvents & (FD_WRITE | FD_CONNECT))
		events |= EPOLLOUT;
	if (ne.lNetworkEvents & FD_CONNECT) {
		int err = ne.iErrorCode[FD_CONNECT_BIT];

		s->connect_err = err ? os_errno(err) : 0;
		if (err)
			events |= EPOLLERR;
	}
	return events;
}

int ev_poll(struct ldco_context *dco, struct ldco_ev *out, bool *backend)
{
	int k = 0;

	/* Reset first: whatever happens from here on sets it again */
	ResetEvent(dco->ev);
	*backend = true;
	for (int i = 0; i < LDCO_MAX_SOCKETS; i++) {
		struct ldco_socket *s = &dco->socks[i];
		uint32_t events;

		if (!s->used || s->closing || s->dead)
			continue;
		events = sock_events(s);
		if (!events)
			continue;
		out[k].s = s;
		out[k++].events = events;
	}
	return k;
}

int ev_connect_err(struct ldco_socket *s)
{
	return s->connect_err;
}

ldco_wait_handle_t ldco_get_wait_handle(ldco_context_t *dco)
{
	return dco ? dco->ev : NULL;
}

int ev_wait_handles(struct ldco_context *dco, ldco_wait_handle_t *h, int max)
{
	return dco->udco ? udco_wait_handles(dco, h, max) : 0;
}

void sock_listening(struct ldco_context *dco)
{
	(void)dco; /* Winsock has no per-process descriptor limit */
}

bool sock_refuse_one(struct ldco_socket *l)
{
	(void)l;
	return false;
}

void sock_set_buffers(int fd, int size)
{
	if (size <= 0)
		return;
	os_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	os_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
}

void sock_udp_setup(struct ldco_context *dco, int fd)
{
	/* An ICMP unreachable must not fail the next recvfrom() */
	BOOL off = FALSE;
	DWORD n;

	(void)dco;
	WSAIoctl(os_sock(fd), SIO_UDP_CONNRESET, &off, sizeof(off), NULL, 0,
		 &n, NULL, NULL);
	udp_enable_gro(fd);
}

int sock_wait_writable(int fd, int ms)
{
	WSAPOLLFD pfd = { .fd = os_sock(fd), .events = POLLWRNORM };

	if (WSAPoll(&pfd, 1, ms) < 0) {
		os_fail();
		return -errno;
	}
	return 0;
}

unsigned int sock_ifindex(const char *ifname)
{
	/* ifname is the adapter's alias, as Windows shows it */
	WCHAR alias[IFNAMSIZ];
	NET_LUID luid;
	NET_IFINDEX idx;

	if (!MultiByteToWideChar(CP_UTF8, 0, ifname, -1, alias, IFNAMSIZ) ||
	    ConvertInterfaceAliasToLuid(alias, &luid) != NO_ERROR ||
	    ConvertInterfaceLuidToIndex(&luid, &idx) != NO_ERROR)
		return 0;
	return idx;
}
