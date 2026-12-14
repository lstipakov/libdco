// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — transport sockets owned by the library, and the event loop
 *
 * The library opens and owns the consumer's transport sockets: UDP sockets
 * (ldco_udp_open), TCP listeners (ldco_tcp_listen) and TCP connections
 * (ldco_tcp_connect, or accepted by a listener).  That keeps the transport
 * on the library's side of the API, where a data-plane backend that owns
 * its sockets itself (a driver that sends from kernel mode, as on Windows)
 * can slot in without the consumer noticing.
 *
 * Every owned socket, the backend's own descriptor (the netlink socket, or
 * udco's epoll set) and an eventfd sit in one epoll set, ev_fd, which
 * ldco_get_fd() returns.  ldco_process_events() runs one pass over it:
 * backend events go to the backend; a readable UDP socket is drained
 * through udco_rx_socket(), which decrypts data packets itself (userspace
 * backend) and hands control packets to the consumer's control_rx
 * callback; a listener accepts; a TCP connection finishes its connect,
 * flushes its send queue and reads its stream.
 *
 * Over TCP every packet carries the 2-byte length prefix.  The
 * library frames and deframes it and keeps one send queue per
 * connection, shared with udco's data packets.  A dead connection is
 * reported once through socket_closed at the end of a pass; the eventfd
 * wakes the consumer when one dies outside a pass.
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
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#endif

#include "ldco_private.h"

#ifdef _WIN32
#include <iphlpapi.h>
#include <mswsock.h>

#include "win/udco_udp.h"

/* What happened on a socket, in epoll's bits */
#define EPOLLIN 0x001
#define EPOLLOUT 0x004
#define EPOLLERR 0x008
#define EPOLLHUP 0x010
#endif

/* epoll user data: the backend, the eventfd, and i + EV_SOCK for socks[i] */
#define EV_BACKEND 0
#define EV_NOTIFY 1
#define EV_SOCK 2

/* Largest packet a 2-byte length prefix can describe */
#define TCP_MAX_PKT 0xffff
/* Room for two whole frames, so a recv() can batch coalesced packets */
#define TCP_RXBUF_SIZE (2 * (2 + TCP_MAX_PKT))
/* Bytes one connection may read in a pass, so it cannot hold the loop */
#define TCP_RX_BUDGET (256 * 1024)
/* Past this much unsent, data packets are dropped */
#define TCP_TXBUF_DATA_MAX (256u << 10)
/* A peer that leaves this much unsent is declared dead */
#define TCP_TXBUF_MAX (1u << 20)
/* Deferred data packets are sent once this much is queued */
#define TCP_DEFER_MAX (64u << 10)

/* Opcodes of data packets (P_DATA_V1, P_DATA_V2) */
#define OP_DATA_V1 6
#define OP_DATA_V2 9

static bool is_data(const uint8_t *pkt)
{
	uint8_t op = pkt[0] >> 3;

	return op == OP_DATA_V2 || op == OP_DATA_V1;
}

#ifdef _WIN32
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
#else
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
#endif

static void sock_release(struct ldco_socket *s)
{
	if (s->fd >= 0)
		os_close(s->fd);
	free(s->rxbuf);
	free(s->txbuf);
	memset(s, 0, sizeof(*s));
	s->fd = -1;
}

void ldco_events_free(struct ldco_context *dco)
{
	for (int i = 0; i < LDCO_MAX_SOCKETS; i++)
		if (dco->socks[i].used)
			sock_release(&dco->socks[i]);
#ifdef _WIN32
	if (dco->ev) {
		CloseHandle(dco->ev);
		dco->ev = NULL;
		WSACleanup();
	}
#else
	if (dco->notify_fd >= 0)
		close(dco->notify_fd);
	if (dco->ev_fd >= 0)
		close(dco->ev_fd);
	if (dco->spare_fd >= 0)
		close(dco->spare_fd);
	dco->notify_fd = dco->ev_fd = dco->spare_fd = -1;
#endif
	free(dco->peer_socks);
	dco->peer_socks = NULL;
	dco->n_peer_socks = dco->cap_peer_socks = 0;
}

/*
 * Peers on owned sockets.  udco sends from the fd number it was given, so a
 * socket closed under a live peer would have that peer's packets leave from
 * whatever socket reuses the number.  ldco_socket_close() therefore refuses
 * while a peer remains, which needs to know each peer's socket: recorded
 * here at ldco_new_peer(), dropped when the peer goes, whichever way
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

/* A free slot of the socket table, or NULL with errno EMFILE */
static struct ldco_socket *sock_alloc(struct ldco_context *dco)
{
	for (int i = 0; i < LDCO_MAX_SOCKETS; i++)
		if (!dco->socks[i].used)
			return &dco->socks[i];
	errno = EMFILE;
	return NULL;
}

/* Watch @fd, the socket of @s, for @events: 0, or -1 with errno set */
static int ev_watch(struct ldco_context *dco, struct ldco_socket *s, int fd,
		    uint32_t events)
{
#ifdef _WIN32
	(void)s;
	(void)events;
	/* Every event, always: the pass asks each socket what happened */
	if (WSAEventSelect(os_sock(fd), dco->ev,
			   FD_READ | FD_WRITE | FD_ACCEPT | FD_CONNECT |
				   FD_CLOSE) != 0)
		return os_fail();
	return 0;
#else
	struct epoll_event ev = {
		.events = events,
		.data.u64 = (uint64_t)(s - dco->socks) + EV_SOCK,
	};

	return epoll_ctl(dco->ev_fd, EPOLL_CTL_ADD, fd, &ev);
#endif
}

static void ev_unwatch(struct ldco_context *dco, int fd)
{
#ifdef _WIN32
	(void)dco;
	WSAEventSelect(os_sock(fd), NULL, 0);
#else
	epoll_ctl(dco->ev_fd, EPOLL_CTL_DEL, fd, NULL);
#endif
}

/*
 * Make @s the owned socket for @fd and watch it for @events; on failure
 * close @fd, leave @s free and return -1 with errno set.  socket_created
 * fires on success.
 */
static int sock_setup(struct ldco_context *dco, struct ldco_socket *s, int fd,
		      enum ldco_sock_kind kind, int family, uint32_t events)
{
	memset(s, 0, sizeof(*s));
	s->fd = -1;
	if (ev_watch(dco, s, fd, events) < 0) {
		int err = errno;

		os_close(fd);
		errno = err;
		return -1;
	}

	s->dco = dco;
	s->fd = fd;
	s->family = family;
	s->kind = kind;
	s->used = true;
	s->want_write = (events & EPOLLOUT) != 0;
	if (dco->cbs.socket_created)
		dco->cbs.socket_created(fd, dco->user_data);
	return 0;
}

/* ------------------------------------------------------------------ */
/* TCP connections                                                      */
/* ------------------------------------------------------------------ */

/* Every packet is a whole frame already, so Nagle only adds latency */
static void tcp_set_nodelay(int fd)
{
	int one = 1;

	os_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

/* The connection is gone: stop watching it; socket_closed reports it */
static void tcp_kill(struct ldco_socket *s, int err)
{
	struct ldco_context *dco = s->dco;

	if (s->dead)
		return;
	s->dead = true;
	s->dead_err = err;
	s->connecting = false;
	ev_unwatch(dco, s->fd);
	free(s->txbuf);
	s->txbuf = NULL;
	s->txcap = s->txoff = s->txlen = 0;
	if (!dco->in_events) {
		/* wake the consumer: the report goes out on the next pass */
#ifdef _WIN32
		SetEvent(dco->ev);
#else
		uint64_t one = 1;

		if (write(dco->notify_fd, &one, sizeof(one)) < 0) {
			/* the counter is saturated: a wakeup is pending */
		}
#endif
	}
}

/* Watch for writability while connecting or while bytes are queued */
static void tcp_update_events(struct ldco_socket *s)
{
	bool want = s->connecting || s->txoff < s->txlen;

	if (s->dead || want == s->want_write)
		return;
#ifdef _WIN32
	/* FD_WRITE comes by itself once a refused send can go */
	s->want_write = want;
#else
	struct epoll_event ev = {
		.events = EPOLLIN | (want ? EPOLLOUT : 0),
		.data.u64 = (uint64_t)(s - s->dco->socks) + EV_SOCK,
	};

	if (epoll_ctl(s->dco->ev_fd, EPOLL_CTL_MOD, s->fd, &ev) == 0)
		s->want_write = want;
#endif
}

/* Send what is queued, as far as the socket takes it */
static int tcp_flush(struct ldco_socket *s)
{
	if (s->dead)
		return -ENOTCONN;
	if (s->connecting)
		return 0;

	while (s->txoff < s->txlen) {
		ssize_t n = os_send(s->fd, s->txbuf + s->txoff,
				    s->txlen - s->txoff);

		if (n > 0) {
			s->txoff += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			break;

		int err = n < 0 ? -errno : -EPIPE;

		tcp_kill(s, err);
		return err;
	}
	if (s->txoff == s->txlen)
		s->txoff = s->txlen = 0;
	tcp_update_events(s);
	return 0;
}

static int tcp_enqueue(struct ldco_socket *s, const uint8_t *pkt, size_t len)
{
	if (s->dead)
		return -ENOTCONN;
	if (len == 0 || len > TCP_MAX_PKT)
		return -EMSGSIZE;

	size_t unsent = s->txlen - s->txoff;
	size_t need = unsent + 2 + len;

	/* congested: lose data packets, not the connection */
	if (need > TCP_TXBUF_DATA_MAX && is_data(pkt))
		return -ENOBUFS;
	if (need > TCP_TXBUF_MAX) {
		tcp_kill(s, -ENOBUFS);
		return -ENOBUFS;
	}
	/* No room after the tail: move what is unsent to the front */
	if (s->txoff && s->txlen + 2 + len > s->txcap) {
		memmove(s->txbuf, s->txbuf + s->txoff, unsent);
		s->txlen = unsent;
		s->txoff = 0;
	}
	need = s->txlen + 2 + len;
	if (need > s->txcap) {
		size_t cap = s->txcap ? s->txcap : 4096;

		while (cap < need)
			cap *= 2;

		uint8_t *nb = realloc(s->txbuf, cap);

		if (!nb)
			return -ENOMEM;
		s->txbuf = nb;
		s->txcap = cap;
	}

	s->txbuf[s->txlen++] = (uint8_t)(len >> 8);
	s->txbuf[s->txlen++] = (uint8_t)(len & 0xff);
	memcpy(s->txbuf + s->txlen, pkt, len);
	s->txlen += len;
	return 0;
}

int ldco_tcp_queue(struct ldco_socket *s, const uint8_t *pkt, size_t len)
{
	int ret = tcp_enqueue(s, pkt, len);

	if (ret < 0)
		return ret;
	if (s->connecting) {
		tcp_update_events(s);
		return 0; /* sent once the connection is up */
	}
	return tcp_flush(s);
}

int ldco_tcp_queue_data(struct ldco_socket *s, const uint8_t *pkt, size_t len)
{
	if (!s->dco->in_events || s->connecting)
		return ldco_tcp_queue(s, pkt, len);

	int ret = tcp_enqueue(s, pkt, len);

	if (ret < 0)
		return ret;
	if (s->txlen - s->txoff >= TCP_DEFER_MAX)
		return tcp_flush(s);
	s->tx_deferred = true;
	s->dco->tcp_deferred = true;
	return 0;
}

/* Send the data packets the pass queued: one send() a connection */
static void tcp_flush_deferred(struct ldco_context *dco)
{
	if (!dco->tcp_deferred)
		return;
	dco->tcp_deferred = false;
	for (int i = 0; i < LDCO_MAX_SOCKETS; i++) {
		struct ldco_socket *s = &dco->socks[i];

		if (s->tx_deferred) {
			s->tx_deferred = false;
			tcp_flush(s);
		}
	}
}

/* The non-blocking connect() finished, one way or the other */
static void tcp_connected(struct ldco_socket *s)
{
#ifdef _WIN32
	int err = s->connect_err;
#else
	int err = 0;
	socklen_t el = sizeof(err);

	if (os_getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0)
		err = errno;
#endif
	if (err) {
		tcp_kill(s, -err);
		return;
	}
	s->connecting = false;
	tcp_flush(s); /* what was queued while connecting */
}

/*
 * One whole packet off the stream: a data packet to the backend, anything
 * else to the consumer
 */
static void tcp_dispatch(struct ldco_socket *s, const uint8_t *pkt, size_t len)
{
	struct ldco_context *dco = s->dco;

	if (is_data(pkt)) {
		/* kernel backend: the kernel takes them before they get here */
		if (dco->udco)
			udco_rx(dco, s->fd, pkt, len,
				(const struct sockaddr *)&s->remote,
				s->remote_len);
		return;
	}
	if (dco->cbs.control_rx)
		dco->cbs.control_rx(s, pkt, len,
				    (const struct sockaddr *)&s->remote,
				    s->remote_len, dco->user_data);
}

/*
 * How much tcp_read() may take in one recv().  On the kernel backend
 * ovpn takes the stream over once a peer is attached, from control_rx
 * mid-read, so until then stop at the end of the current packet.
 */
static size_t tcp_read_size(const struct ldco_socket *s)
{
	if (s->dco->udco || s->peers)
		return TCP_RXBUF_SIZE - s->rxlen;
	if (s->rxlen < 2)
		return 2 - s->rxlen;
	return 2 + (((size_t)s->rxbuf[0] << 8) | s->rxbuf[1]) - s->rxlen;
}

/* Read what the stream has and dispatch every whole packet in it */
static void tcp_read(struct ldco_socket *s)
{
	/* not at accept: a connection the consumer refuses costs nothing */
	if (!s->rxbuf) {
		s->rxbuf = malloc(TCP_RXBUF_SIZE);
		if (!s->rxbuf) {
			tcp_kill(s, -ENOMEM);
			return;
		}
	}
	/* level-triggered: a socket left readable comes back next pass */
	for (size_t total = 0; total < TCP_RX_BUDGET;) {
		ssize_t n = os_recv(s->fd, s->rxbuf + s->rxlen,
				    tcp_read_size(s));

		if (n == 0) {
			tcp_kill(s, 0); /* the remote end closed it */
			return;
		}
		if (n < 0) {
			if (errno == EINTR)
				continue;
			if (errno != EAGAIN && errno != EWOULDBLOCK)
				tcp_kill(s, -errno);
			return;
		}
		s->rxlen += (size_t)n;
		total += (size_t)n;

		size_t off = 0;

		while (s->rxlen - off >= 2) {
			size_t plen = ((size_t)s->rxbuf[off] << 8) |
				      s->rxbuf[off + 1];

			if (plen == 0) {
				tcp_kill(s, -EBADMSG);
				return;
			}
			if (s->rxlen - off < 2 + plen)
				break; /* the rest of it has yet to come */
			tcp_dispatch(s, s->rxbuf + off + 2, plen);
			off += 2 + plen;
			/* a callback closed it, or a send on it failed */
			if (s->closing || s->dead)
				return;
		}
		if (off) {
			memmove(s->rxbuf, s->rxbuf + off, s->rxlen - off);
			s->rxlen -= off;
		}
	}
#ifdef _WIN32
	/* FD_CLOSE comes once: it may be behind what the budget left */
	s->rx_more = true;
	SetEvent(s->dco->ev);
#endif
}

/*
 * Make @fd, a new connection to or from @remote, an owned TCP socket; on
 * failure close @fd and return NULL with errno set
 */
static struct ldco_socket *tcp_adopt(struct ldco_context *dco, int fd,
				     const struct sockaddr *remote,
				     socklen_t remote_len, bool connecting)
{
	struct ldco_socket *s = sock_alloc(dco);

	if (!s) {
		os_close(fd);
		return NULL;
	}
	tcp_set_nodelay(fd);
	if (sock_setup(dco, s, fd, LDCO_SOCK_TCP, remote->sa_family,
		       EPOLLIN | (connecting ? EPOLLOUT : 0)) < 0)
		return NULL;
	s->connecting = connecting;
	if (remote_len <= sizeof(s->remote)) {
		memcpy(&s->remote, remote, remote_len);
		s->remote_len = remote_len;
	}
	return s;
}

#ifdef _WIN32
/* Winsock has no per-process descriptor limit to work around */
static void spare_open(struct ldco_context *dco)
{
	(void)dco;
}

static bool tcp_refuse_one(struct ldco_socket *l)
{
	(void)l;
	return false;
}
#else
static void spare_open(struct ldco_context *dco)
{
	if (dco->spare_fd < 0)
		dco->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
}

/*
 * Out of descriptors: accept a pending connection on the spare's number
 * and close it, or the listener stays readable and the loop spins
 */
static bool tcp_refuse_one(struct ldco_socket *l)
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
#endif

/* Accept every pending connection on listener @l */
static void tcp_accept_all(struct ldco_socket *l)
{
	struct ldco_context *dco = l->dco;

	for (;;) {
		struct sockaddr_storage ss;
		socklen_t sl = sizeof(ss);
		int fd = os_accept(l->fd, (struct sockaddr *)&ss, &sl);

		if (fd < 0) {
			if (errno == EINTR || errno == ECONNABORTED)
				continue;
			if ((errno == EMFILE || errno == ENFILE) &&
			    tcp_refuse_one(l))
				continue;
			return; /* drained */
		}

		struct ldco_socket *s =
			tcp_adopt(dco, fd, (struct sockaddr *)&ss, sl, false);

		if (!s)
			continue; /* table full: the connection is closed */
		if (dco->cbs.tcp_accept)
			dco->cbs.tcp_accept(l, s, (struct sockaddr *)&s->remote,
					    s->remote_len, dco->user_data);
		else
			ldco_socket_close(dco, s);
		if (l->closing)
			return; /* the callback closed the listener */
	}
}

/* One event on TCP connection @s */
static void tcp_event(struct ldco_socket *s, uint32_t events)
{
	if (s->connecting) {
		if (events & (EPOLLOUT | EPOLLERR | EPOLLHUP))
			tcp_connected(s);
#ifdef _WIN32
		/* Winsock reports a read once, so take it now */
		if (s->connecting || s->dead)
			return;
#else
		return; /* anything readable is reported again next pass */
#endif
	}
	if (events & EPOLLOUT)
		tcp_flush(s);
	if (!s->dead && (events & (EPOLLIN | EPOLLHUP | EPOLLERR)))
		tcp_read(s); /* EOF or the socket's error ends it there */
}

/* Report each connection that died, once; a callback may kill another */
static void tcp_report_dead(struct ldco_context *dco)
{
	bool again;

	do {
		again = false;
		for (int i = 0; i < LDCO_MAX_SOCKETS; i++) {
			struct ldco_socket *s = &dco->socks[i];

			if (!s->used || s->closing || !s->dead ||
			    s->dead_reported)
				continue;
			s->dead_reported = true;
			again = true;
			if (dco->cbs.socket_closed)
				dco->cbs.socket_closed(s, s->dead_err,
						       dco->user_data);
		}
	} while (again);
}

/* ------------------------------------------------------------------ */
/* Event pass                                                           */
/* ------------------------------------------------------------------ */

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

#ifdef _WIN32
/* Each socket's events since the last pass, in epoll's bits */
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

int ldco_events_run(struct ldco_context *dco,
		    int (*backend_process)(struct ldco_context *dco))
{
	int ret = 0;

	if (dco->in_events)
		return -EBUSY;

	/* Reset first: whatever happens from here on sets it again */
	ResetEvent(dco->ev);
	dco->in_events = true;
	ret = backend_process(dco);
	for (int i = 0; i < LDCO_MAX_SOCKETS; i++) {
		struct ldco_socket *s = &dco->socks[i];
		uint32_t events;

		if (!s->used || s->closing || s->dead)
			continue;
		events = sock_events(s);
		if (!events)
			continue;
		switch (s->kind) {
		case LDCO_SOCK_UDP: {
			int r = udco_rx_socket(dco, s->fd, sock_control, s);

			if (r < 0)
				ret = r;
			break;
		}
		case LDCO_SOCK_TCP_LISTEN:
			tcp_accept_all(s);
			break;
		case LDCO_SOCK_TCP:
			tcp_event(s, events);
			break;
		}
	}
	tcp_flush_deferred(dco);
	tcp_report_dead(dco);
	if (dco->udco)
		udco_flush(dco);
	dco->in_events = false;

	for (int i = 0; i < LDCO_MAX_SOCKETS; i++)
		if (dco->socks[i].closing)
			sock_release(&dco->socks[i]);
	return ret;
}
#else
int ldco_events_run(struct ldco_context *dco,
		    int (*backend_process)(struct ldco_context *dco))
{
	struct epoll_event evs[LDCO_MAX_SOCKETS + EV_SOCK];
	int ret = 0;
	int n;

	/* From a callback: the outer pass may be part-way through a socket's
	 * batch, and would find its sockets released under it.
	 */
	if (dco->in_events)
		return -EBUSY;

	n = epoll_wait(dco->ev_fd, evs, LDCO_MAX_SOCKETS + EV_SOCK, 0);
	if (n < 0)
		return errno == EINTR ? 0 : -errno;

	dco->in_events = true;
	for (int i = 0; i < n; i++) {
		uint64_t id = evs[i].data.u64;

		if (id == EV_BACKEND) {
			int r = backend_process(dco);

			if (r < 0)
				ret = r;
			continue;
		}
		if (id == EV_NOTIFY) {
			uint64_t count;

			if (read(dco->notify_fd, &count, sizeof(count)) < 0) {
				/* nothing pending: another pass took it */
			}
			continue;
		}

		struct ldco_socket *s = &dco->socks[id - EV_SOCK];

		if (!s->used || s->closing)
			continue;
		switch (s->kind) {
		case LDCO_SOCK_UDP: {
			int r = udco_rx_socket(dco, s->fd, sock_control, s);

			if (r < 0)
				ret = r;
			break;
		}
		case LDCO_SOCK_TCP_LISTEN:
			tcp_accept_all(s);
			break;
		case LDCO_SOCK_TCP:
			if (!s->dead)
				tcp_event(s, evs[i].events);
			break;
		}
	}
	tcp_flush_deferred(dco);
	tcp_report_dead(dco);
	dco->in_events = false;

	for (int i = 0; i < LDCO_MAX_SOCKETS; i++)
		if (dco->socks[i].closing)
			sock_release(&dco->socks[i]);
	return ret;
}
#endif

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

static void sock_set_buffers(int fd, int size)
{
	if (size <= 0)
		return;
#ifdef _WIN32
	os_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	os_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
#else
	/* SO_*BUFFORCE bypasses net.core.*mem_max with CAP_NET_ADMIN */
	if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)) < 0)
		setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
	if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &size, sizeof(size)) < 0)
		setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
#endif
}

/*
 * A @type socket bound to @port on all addresses: dual-stack IPv6, or IPv4
 * where IPv6 is unavailable.  Returns the fd and sets *family, or -errno.
 * UDP stays blocking, so a full send buffer holds udco's sendto() back
 * (not on Windows, where WSAEventSelect makes every socket non-blocking).
 */
static int sock_bind(int type, uint16_t port, int *family)
{
	int one = 1;
	int fd = os_socket(AF_INET6, type, type == SOCK_STREAM);

	if (fd >= 0) {
		int off = 0;
		struct sockaddr_in6 any6 = {
			.sin6_family = AF_INET6,
			.sin6_port = htons(port),
		};

		os_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
		os_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (os_bind(fd, (struct sockaddr *)&any6, sizeof(any6)) == 0) {
			*family = AF_INET6;
			return fd;
		}
		os_close(fd);
	}

	fd = os_socket(AF_INET, type, type == SOCK_STREAM);
	if (fd < 0)
		return -errno;

	struct sockaddr_in any4 = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
	};

	os_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (os_bind(fd, (struct sockaddr *)&any4, sizeof(any4)) < 0) {
		int err = -errno;

		os_close(fd);
		return err;
	}
	*family = AF_INET;
	return fd;
}

ldco_socket_t *ldco_udp_open(ldco_context_t *dco, uint16_t port, int bufsize)
{
	struct ldco_socket *s = sock_alloc(dco);
	int family = 0;

	if (!s)
		return NULL;

	int fd = sock_bind(SOCK_DGRAM, port, &family);

	if (fd < 0) {
		errno = -fd;
		return NULL;
	}
	sock_set_buffers(fd, bufsize);
#ifdef _WIN32
	/* An ICMP unreachable must not fail the next recvfrom() */
	BOOL off = FALSE;
	DWORD n;

	WSAIoctl(os_sock(fd), SIO_UDP_CONNRESET, &off, sizeof(off), NULL, 0,
		 &n, NULL, NULL);
	udp_enable_uro(fd);
#endif
	if (sock_setup(dco, s, fd, LDCO_SOCK_UDP, family, EPOLLIN) < 0)
		return NULL;
	return s;
}

ldco_socket_t *ldco_tcp_listen(ldco_context_t *dco, uint16_t port)
{
	struct ldco_socket *s = sock_alloc(dco);
	int family = 0;

	if (!s)
		return NULL;

	int fd = sock_bind(SOCK_STREAM, port, &family);

	if (fd < 0) {
		errno = -fd;
		return NULL;
	}
	if (os_listen(fd, 64) < 0) {
		int err = errno;

		os_close(fd);
		errno = err;
		return NULL;
	}
	if (sock_setup(dco, s, fd, LDCO_SOCK_TCP_LISTEN, family, EPOLLIN) < 0)
		return NULL;
	spare_open(dco);
	return s;
}

ldco_socket_t *ldco_tcp_connect(ldco_context_t *dco, const struct sockaddr *dst,
				socklen_t dstlen)
{
	if (!dst || (dst->sa_family != AF_INET && dst->sa_family != AF_INET6)) {
		errno = EAFNOSUPPORT;
		return NULL;
	}

	int fd = os_socket(dst->sa_family, SOCK_STREAM, 1);

	if (fd < 0)
		return NULL;
	if (dst->sa_family == AF_INET6) {
		int off = 0; /* allow IPv4-mapped destinations */

		os_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
	}

	/* adopted first, so socket_created runs before the connect */
	struct ldco_socket *s = tcp_adopt(dco, fd, dst, dstlen, true);

	if (!s)
		return NULL;
	if (os_connect(fd, dst, dstlen) == 0) {
		s->connecting = false;
		tcp_update_events(s);
	} else if (errno != EINPROGRESS) {
		int err = errno;

		ev_unwatch(dco, fd);
		sock_release(s);
		errno = err;
		return NULL;
	}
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
	if (!s->dead)
		ev_unwatch(dco, s->fd);
	if (dco->in_events)
		s->closing = true; /* released when the event pass ends */
	else
		sock_release(s);
	return 0;
}

ldco_wait_handle_t ldco_get_wait_handle(ldco_context_t *dco)
{
#ifdef _WIN32
	return dco ? dco->ev : NULL;
#else
	return ldco_get_fd(dco);
#endif
}

int ldco_get_wait_handles(ldco_context_t *dco, ldco_wait_handle_t *handles,
			  int max)
{
	int n = 0;

	if (!dco || !handles || max < 1)
		return -EINVAL;
	handles[n++] = ldco_get_wait_handle(dco);
#ifdef _WIN32
	HANDLE h[LDCO_MAX_WAIT_HANDLES - 1];
	int k = dco->udco ? udco_wait_handles(dco, h, LDCO_MAX_WAIT_HANDLES - 1) :
			    0;

	if (n + k > max)
		return -ENOBUFS;
	for (int i = 0; i < k; i++)
		handles[n++] = h[i];
#endif
	return n;
}

const char *ldco_get_ifname(ldco_context_t *dco)
{
	return dco ? dco->ifname : NULL;
}

unsigned int ldco_get_ifindex(ldco_context_t *dco)
{
	if (!dco)
		return 0;
	/* The kernel backend has it; the userspace one looks it up */
#ifndef LIBDCO_USERSPACE_ONLY
	if (dco->ifindex)
		return dco->ifindex;
#endif
#ifdef _WIN32
	/* ifname is the adapter's alias, as Windows shows it */
	WCHAR alias[IFNAMSIZ];
	NET_LUID luid;
	NET_IFINDEX idx;

	if (!MultiByteToWideChar(CP_UTF8, 0, dco->ifname, -1, alias, IFNAMSIZ) ||
	    ConvertInterfaceAliasToLuid(alias, &luid) != NO_ERROR ||
	    ConvertInterfaceLuidToIndex(&luid, &idx) != NO_ERROR)
		return 0;
	return idx;
#else
	return if_nametoindex(dco->ifname);
#endif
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
	if (os_getsockname(s->fd, addr, addrlen) < 0)
		return -errno;
	return 0;
}

int ldco_socket_send(ldco_context_t *dco, ldco_socket_t *s, const uint8_t *pkt,
		     size_t len, const struct sockaddr *dst, socklen_t dstlen)
{
	int ret = sock_check(dco, s);

	if (ret < 0)
		return ret;
	switch (s->kind) {
	case LDCO_SOCK_TCP:
		return ldco_tcp_queue(s, pkt, len);
	case LDCO_SOCK_UDP:
		if (os_sendto(s->fd, s->family, pkt, len, dst, dstlen) < 0)
			return -errno;
		return 0;
	default:
		return -EINVAL;
	}
}

/*
 * Send all of @s's queue within @ms milliseconds: once ovpn owns the
 * stream, its data packets could split a half-sent packet.
 */
static int tcp_drain(struct ldco_socket *s, int ms)
{
	int64_t end = os_now_ms() + ms;

	for (;;) {
		int ret = tcp_flush(s);

		if (ret < 0)
			return ret;
		if (s->txoff == s->txlen)
			return 0;

		int64_t left = end - os_now_ms();

		if (left <= 0)
			return -ETIMEDOUT;
#ifdef _WIN32
		WSAPOLLFD pfd = { .fd = os_sock(s->fd), .events = POLLWRNORM };

		if (WSAPoll(&pfd, 1, (int)left) < 0) {
			os_fail();
			return -errno;
		}
#else
		struct pollfd pfd = { .fd = s->fd, .events = POLLOUT };

		if (poll(&pfd, 1, (int)left) < 0 && errno != EINTR)
			return -errno;
#endif
	}
}

int ldco_new_peer(ldco_context_t *dco, uint32_t peer_id, uint32_t tx_id,
		  uint32_t rx_id, ldco_socket_t *s,
		  const struct sockaddr *local, const struct sockaddr *remote,
		  const struct in_addr *vpn_ipv4,
		  const struct in6_addr *vpn_ipv6)
{
	int ret = sock_check(dco, s);

	if (ret < 0)
		return ret;
	switch (s->kind) {
	case LDCO_SOCK_UDP:
		if (!remote)
			return -EINVAL;
		break;
	case LDCO_SOCK_TCP:
		if (remote)
			return -EINVAL;
		if (s->dead || s->connecting)
			return -ENOTCONN;
		if (s->peers)
			return -EBUSY; /* one peer per connection */
		if (!dco->udco) {
			ret = tcp_drain(s, 1000);
			if (ret < 0)
				return ret;
		}
		break;
	default:
		return -EINVAL;
	}

	ret = ldco_backend_new_peer(dco, peer_id, tx_id, rx_id, s, local,
				    remote, vpn_ipv4, vpn_ipv6);
	if (ret < 0)
		return ret;
	ret = peer_sock_add(dco, peer_id, s);
	if (ret < 0)
		ldco_del_peer(dco, peer_id); /* untracked, it would pin s */
	return ret;
}
