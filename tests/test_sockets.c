// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for the library-owned sockets (socket.c): UDP sockets, TCP
 * listeners and TCP connections
 *
 * Runs the userspace backend without a tun device
 * (ldco_userspace_defer_tun), so it needs no privileges: every check sends
 * packets between sockets over loopback and drives the library through
 * ldco_get_fd() / ldco_process_events(), as a consumer does.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "libdco.h"

static int failures;

#define CHECK(cond)                                                          \
	do {                                                                 \
		if (!(cond)) {                                               \
			fprintf(stderr, "%s:%d: %s: check failed: %s\n",     \
				__FILE__, __LINE__, __func__, #cond);        \
			failures++;                                          \
		}                                                            \
	} while (0)

#define MAX_FDS 64
#define MAX_RX 16

/* What the callbacks saw */
struct state {
	ldco_context_t *dco;

	int fds[MAX_FDS]; /* from socket_created, in creation order */
	int nfds;

	int nrx;
	struct {
		ldco_socket_t *sock;
		uint8_t pkt[64];
		size_t len; /* of pkt[], at most 64 */
		size_t full_len; /* of the packet */
		uint16_t src_port;
	} rx[MAX_RX];

	/* tcp_accept */
	int naccepted;
	ldco_socket_t *accepted[MAX_RX];
	uint16_t accepted_port[MAX_RX];
	bool refuse; /* close each accepted connection at once */

	/* socket_closed */
	int nclosed;
	struct {
		ldco_socket_t *sock;
		int err;
	} closed[MAX_RX];

	/* control_rx behaviour knobs */
	ldco_socket_t *pair[2]; /* first of the two to receive closes the
				 * other (one-shot) */
	ldco_socket_t *closed_by_pair; /* which one that closed */
	bool close_self; /* close the receiving socket */
	int fd_open_in_cb; /* receiving socket's fd still open in the cb */
	bool nest; /* then run ldco_process_events() from the callback */
	int nested_ret;
};

static uint16_t sa_port(const struct sockaddr *sa)
{
	if (sa->sa_family == AF_INET6)
		return ntohs(((const struct sockaddr_in6 *)sa)->sin6_port);
	if (sa->sa_family == AF_INET)
		return ntohs(((const struct sockaddr_in *)sa)->sin_port);
	return 0;
}

static bool fd_open(int fd)
{
	return fcntl(fd, F_GETFD) != -1 || errno != EBADF;
}

static void on_socket_created(int fd, void *user_data)
{
	struct state *st = user_data;

	if (st->nfds < MAX_FDS)
		st->fds[st->nfds++] = fd;
}

static void on_control_rx(ldco_socket_t *sock, const uint8_t *pkt, size_t len,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	struct state *st = user_data;

	(void)srclen;
	if (st->nrx < MAX_RX) {
		st->rx[st->nrx].sock = sock;
		st->rx[st->nrx].len = len < 64 ? len : 64;
		st->rx[st->nrx].full_len = len;
		memcpy(st->rx[st->nrx].pkt, pkt, st->rx[st->nrx].len);
		st->rx[st->nrx].src_port = sa_port(src);
	}
	st->nrx++;

	if (st->close_self) {
		/* the fd of the socket being drained is the last one created
		 * in the tests that set this */
		st->fd_open_in_cb = fd_open(st->fds[st->nfds - 1]);
		ldco_socket_close(st->dco, sock);
	}
	if (st->nest)
		st->nested_ret = ldco_process_events(st->dco);
	if (st->pair[0] && (sock == st->pair[0] || sock == st->pair[1])) {
		st->closed_by_pair = sock == st->pair[0] ? st->pair[1] :
							   st->pair[0];
		ldco_socket_close(st->dco, st->closed_by_pair);
		st->pair[0] = st->pair[1] = NULL;
	}
}

static void on_tcp_accept(ldco_socket_t *listener, ldco_socket_t *conn,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	struct state *st = user_data;

	(void)listener;
	(void)srclen;
	if (st->refuse) {
		ldco_socket_close(st->dco, conn);
		return;
	}
	if (st->naccepted < MAX_RX) {
		st->accepted[st->naccepted] = conn;
		st->accepted_port[st->naccepted] = sa_port(src);
	}
	st->naccepted++;
}

static void on_socket_closed(ldco_socket_t *sock, int err, void *user_data)
{
	struct state *st = user_data;

	if (st->nclosed < MAX_RX) {
		st->closed[st->nclosed].sock = sock;
		st->closed[st->nclosed].err = err;
	}
	st->nclosed++;
}

static ldco_context_t *new_ctx(struct state *st)
{
	struct ldco_callbacks cbs = {
		.control_rx = on_control_rx,
		.tcp_accept = on_tcp_accept,
		.socket_closed = on_socket_closed,
		.socket_created = on_socket_created,
	};

	memset(st, 0, sizeof(*st));
	st->dco = ldco_new("ldcotest0", LDCO_MODE_MP, &cbs, st);
	if (!st->dco) {
		fprintf(stderr, "ldco_new: %s\n", strerror(errno));
		exit(1);
	}
	return st->dco;
}

/* The port @s is bound to */
static uint16_t bound_port(ldco_socket_t *s)
{
	struct sockaddr_storage ss;
	socklen_t sl = sizeof(ss);

	if (ldco_socket_local(s, (struct sockaddr *)&ss, &sl) < 0)
		return 0;
	return sa_port((struct sockaddr *)&ss);
}

/* Loopback destination for a socket of @family on @port */
static socklen_t loopback(int family, uint16_t port,
			  struct sockaddr_storage *ss)
{
	memset(ss, 0, sizeof(*ss));
	if (family == AF_INET6) {
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;

		s6->sin6_family = AF_INET6;
		s6->sin6_addr = in6addr_loopback;
		s6->sin6_port = htons(port);
		return sizeof(*s6);
	}

	struct sockaddr_in *s4 = (struct sockaddr_in *)ss;

	s4->sin_family = AF_INET;
	s4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	s4->sin_port = htons(port);
	return sizeof(*s4);
}

static int send_to(struct state *st, ldco_socket_t *from, uint16_t port,
		   const uint8_t *pkt, size_t len)
{
	struct sockaddr_storage dst;
	socklen_t dl = loopback(ldco_socket_family(from), port, &dst);

	return ldco_socket_send(st->dco, from, pkt, len,
				(struct sockaddr *)&dst, dl);
}

static long now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Run the event loop until *@count reaches @want or @ms pass */
static void pump_until(struct state *st, const int *count, int want, int ms)
{
	long end = now_ms() + ms;

	while (*count < want) {
		long left = end - now_ms();

		if (left <= 0)
			return;

		struct pollfd pfd = { .fd = ldco_get_fd(st->dco),
				      .events = POLLIN };

		if (poll(&pfd, 1, (int)left) > 0)
			ldco_process_events(st->dco);
	}
}

/* Run the event loop until @want packets have been delivered or @ms pass */
static void pump(struct state *st, int want, int ms)
{
	pump_until(st, &st->nrx, want, ms);
}

/* Control packets: P_CONTROL_HARD_RESET_CLIENT_V2 (opcode 7); data: P_DATA_V2
 * (opcode 9).  The opcode is the top five bits of the first byte. */
static const uint8_t CTRL1[] = { 7 << 3, 'o', 'n', 'e' };
static const uint8_t CTRL2[] = { 7 << 3, 't', 'w', 'o' };
static const uint8_t CTRL3[] = { 7 << 3, 's', 'i', 'x' };
static const uint8_t DATA[] = { 9 << 3, 0, 0, 1, 'd', 'a', 't', 'a' };

/* A control packet reaches control_rx on the right socket, with its payload
 * and source; a data packet does not reach it. */
static void test_send_receive(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *a = ldco_udp_open(dco, 0, 0);
	ldco_socket_t *b = ldco_udp_open(dco, 0, 1 << 20);

	CHECK(a && b && a != b);
	CHECK(st.nfds == 2);
	if (!a || !b || st.nfds != 2)
		goto out;

	int fam = ldco_socket_family(a);

	CHECK(fam == AF_INET6 || fam == AF_INET);
	CHECK(ldco_socket_family(NULL) == AF_UNSPEC);

	uint16_t pa = bound_port(a), pb = bound_port(b);

	CHECK(pa && pb && pa != pb);

	CHECK(send_to(&st, a, pb, DATA, sizeof(DATA)) == 0);
	CHECK(send_to(&st, a, pb, CTRL1, sizeof(CTRL1)) == 0);
	pump(&st, 1, 2000);
	pump(&st, 2, 200); /* a second delivery would be the data packet */

	CHECK(st.nrx == 1);
	CHECK(st.rx[0].sock == b);
	CHECK(st.rx[0].len == sizeof(CTRL1) &&
	      !memcmp(st.rx[0].pkt, CTRL1, sizeof(CTRL1)));
	CHECK(st.rx[0].src_port == pa);

	/* and the other way round */
	CHECK(send_to(&st, b, pa, CTRL2, sizeof(CTRL2)) == 0);
	pump(&st, 2, 2000);
	CHECK(st.nrx == 2);
	CHECK(st.rx[1].sock == a && st.rx[1].src_port == pb);
out:
	ldco_free(dco);
}

/* A socket closed from its own control_rx gets nothing more in that pass, its
 * fd stays open until the pass ends, and the handle is dead afterwards. */
static void test_close_self_in_callback(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *a = ldco_udp_open(dco, 0, 0);
	ldco_socket_t *b = ldco_udp_open(dco, 0, 0);

	CHECK(a && b);
	if (!a || !b)
		goto out;

	uint16_t pb = bound_port(b);
	int fd_b = st.fds[1];

	/* three packets queued on b before the pass that drains it */
	CHECK(send_to(&st, a, pb, CTRL1, sizeof(CTRL1)) == 0);
	CHECK(send_to(&st, a, pb, CTRL2, sizeof(CTRL2)) == 0);
	CHECK(send_to(&st, a, pb, CTRL3, sizeof(CTRL3)) == 0);

	st.close_self = true;
	pump(&st, 1, 2000);
	st.close_self = false;
	pump(&st, 2, 200);

	CHECK(st.nrx == 1);
	CHECK(st.fd_open_in_cb == 1);
	CHECK(!fd_open(fd_b)); /* released when the pass ended */
	CHECK(ldco_socket_send(dco, b, CTRL1, sizeof(CTRL1), NULL, 0) ==
	      -EBADF);

	/* a stays usable */
	uint16_t pa = bound_port(a);

	CHECK(send_to(&st, a, pa, CTRL2, sizeof(CTRL2)) == 0);
	pump(&st, 2, 2000);
	CHECK(st.nrx == 2 && st.rx[1].sock == a);
out:
	ldco_free(dco);
}

/* Two sockets readable in the same pass: the first one's callback closes the
 * other, which must then deliver nothing. */
static void test_close_other_in_callback(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *a = ldco_udp_open(dco, 0, 0);
	ldco_socket_t *b = ldco_udp_open(dco, 0, 0);
	ldco_socket_t *c = ldco_udp_open(dco, 0, 0);

	CHECK(a && b && c);
	if (!a || !b || !c)
		goto out;

	uint16_t pb = bound_port(b), pc = bound_port(c);

	/* both readable before the pass: loopback delivery is synchronous */
	CHECK(send_to(&st, a, pb, CTRL1, sizeof(CTRL1)) == 0);
	CHECK(send_to(&st, a, pc, CTRL2, sizeof(CTRL2)) == 0);

	/* one pass: whichever of b and c is drained first closes the other,
	 * whose event is then still pending in the same pass */
	st.pair[0] = b;
	st.pair[1] = c;
	struct pollfd pfd = { .fd = ldco_get_fd(dco), .events = POLLIN };

	CHECK(poll(&pfd, 1, 2000) == 1);
	ldco_process_events(dco);
	pump(&st, 2, 200);

	CHECK(st.nrx == 1);
	CHECK(st.closed_by_pair == b || st.closed_by_pair == c);
	CHECK(st.closed_by_pair != st.rx[0].sock);
	CHECK(ldco_socket_send(dco, st.closed_by_pair, CTRL1, sizeof(CTRL1),
			       NULL, 0) == -EBADF);
	CHECK(!fd_open(st.closed_by_pair == b ? st.fds[1] : st.fds[2]));
out:
	ldco_free(dco);
}

/* LDCO_MAX_SOCKETS sockets fit, one more fails with EMFILE, a closed slot is
 * reused. */
static void test_exhaustion(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *socks[LDCO_MAX_SOCKETS];
	int opened = 0;

	for (int i = 0; i < LDCO_MAX_SOCKETS; i++) {
		socks[i] = ldco_udp_open(dco, 0, 0);
		if (socks[i])
			opened++;
	}
	CHECK(opened == LDCO_MAX_SOCKETS);

	errno = 0;
	CHECK(ldco_udp_open(dco, 0, 0) == NULL);
	CHECK(errno == EMFILE);

	CHECK(ldco_socket_close(dco, socks[7]) == 0);
	ldco_socket_t *again = ldco_udp_open(dco, 0, 0);

	CHECK(again == socks[7]); /* the freed slot */
	ldco_free(dco);
}

/* Closed and NULL handles are refused, double close is harmless. */
static void test_closed_handles(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *a = ldco_udp_open(dco, 0, 0);
	struct sockaddr_storage dst;
	socklen_t dl;

	CHECK(a != NULL);
	if (!a)
		goto out;
	dl = loopback(ldco_socket_family(a), 9, &dst);

	CHECK(ldco_socket_close(dco, a) == 0);
	CHECK(ldco_socket_close(dco, a) == -EBADF); /* second close: no-op */
	CHECK(ldco_socket_close(dco, NULL) == -EBADF);
	CHECK(ldco_socket_local(a, (struct sockaddr *)&dst, &dl) == -EBADF);
	dl = loopback(ldco_socket_family(a), 9, &dst);

	CHECK(!fd_open(st.fds[0]));
	CHECK(ldco_socket_send(dco, a, CTRL1, sizeof(CTRL1),
			       (struct sockaddr *)&dst, dl) == -EBADF);
	CHECK(ldco_socket_send(dco, NULL, CTRL1, sizeof(CTRL1),
			       (struct sockaddr *)&dst, dl) == -EBADF);
	CHECK(ldco_new_peer_sock(dco, 1, 1, 1, a, NULL,
				 (struct sockaddr *)&dst, NULL, NULL) ==
	      -EBADF);
	CHECK(ldco_new_peer_sock(dco, 1, 1, 1, NULL, NULL,
				 (struct sockaddr *)&dst, NULL, NULL) ==
	      -EBADF);
out:
	ldco_free(dco);
}

/* A socket with a peer cannot be closed: udco would go on sending that
 * peer's packets from the fd number, whichever socket gets it next.  Once
 * the peer is deleted, the close goes through. */
static void test_close_with_peer(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *a = ldco_udp_open(dco, 0, 0);
	ldco_socket_t *b = ldco_udp_open(dco, 0, 0);
	struct sockaddr_storage dst;

	CHECK(a && b);
	if (!a || !b)
		goto out;
	loopback(ldco_socket_family(a), bound_port(b), &dst);

	CHECK(ldco_new_peer_sock(dco, 1, 1, 1, a, NULL,
				 (struct sockaddr *)&dst, NULL, NULL) == 0);
	CHECK(ldco_new_peer_sock(dco, 2, 2, 2, a, NULL,
				 (struct sockaddr *)&dst, NULL, NULL) == 0);
	CHECK(ldco_socket_close(dco, a) == -EBUSY);
	CHECK(fd_open(st.fds[0]));
	CHECK(ldco_socket_close(dco, b) == 0); /* no peers: fine */

	CHECK(ldco_del_peer(dco, 1) == 0);
	CHECK(ldco_socket_close(dco, a) == -EBUSY); /* peer 2 is left */
	CHECK(ldco_del_peer(dco, 2) == 0);
	CHECK(ldco_socket_close(dco, a) == 0);
	CHECK(!fd_open(st.fds[0]));
out:
	ldco_free(dco);
}

/* A socket is used only with the context that opened it. */
static void test_other_context(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_context_t *other = ldco_new("ldcotest1", LDCO_MODE_MP, NULL, NULL);
	ldco_socket_t *a = ldco_udp_open(dco, 0, 0);
	struct sockaddr_storage dst;
	socklen_t dl;

	CHECK(other && a);
	if (!other || !a)
		goto out;
	dl = loopback(ldco_socket_family(a), 9, &dst);

	CHECK(ldco_socket_send(other, a, CTRL1, sizeof(CTRL1),
			       (struct sockaddr *)&dst, dl) == -EINVAL);
	CHECK(ldco_new_peer_sock(other, 1, 1, 1, a, NULL,
				 (struct sockaddr *)&dst, NULL, NULL) ==
	      -EINVAL);
	CHECK(ldco_socket_close(other, a) == -EINVAL);
	CHECK(fd_open(st.fds[0]));
out:
	ldco_free(other);
	ldco_free(dco);
}

/* ldco_process_events() from a callback is refused: here control_rx closes
 * its socket, which still has packets queued, and pumps events.  Before, the
 * nested pass released the socket under the outer one, which then handed
 * the next packet to a cleared slot. */
static void test_nested_events(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *a = ldco_udp_open(dco, 0, 0);
	ldco_socket_t *b = ldco_udp_open(dco, 0, 0);

	CHECK(a && b);
	if (!a || !b)
		goto out;

	uint16_t pb = bound_port(b);

	CHECK(send_to(&st, a, pb, CTRL1, sizeof(CTRL1)) == 0);
	CHECK(send_to(&st, a, pb, CTRL2, sizeof(CTRL2)) == 0);
	CHECK(send_to(&st, a, pb, CTRL3, sizeof(CTRL3)) == 0);

	st.close_self = true;
	st.nest = true;
	pump(&st, 1, 2000);
	st.close_self = st.nest = false;
	pump(&st, 2, 200);

	CHECK(st.nrx == 1);
	CHECK(st.nested_ret == -EBUSY);
	CHECK(!fd_open(st.fds[1]));
out:
	ldco_free(dco);
}

/* ldco_free closes the sockets the caller left open. */
static void test_free_closes(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);

	CHECK(ldco_udp_open(dco, 0, 0) != NULL);
	CHECK(ldco_udp_open(dco, 0, 0) != NULL);
	CHECK(st.nfds == 2);

	int f0 = st.fds[0], f1 = st.fds[1];

	CHECK(fd_open(f0) && fd_open(f1));
	ldco_free(dco);
	CHECK(!fd_open(f0) && !fd_open(f1));
}

/* ------------------------------------------------------------------ */
/* TCP                                                                  */
/* ------------------------------------------------------------------ */

/* A plain (not library-owned) TCP client connected to @listener */
static int raw_connect(ldco_socket_t *listener)
{
	struct sockaddr_storage dst;
	socklen_t dl = loopback(ldco_socket_family(listener),
				bound_port(listener), &dst);
	int fd = socket(dst.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	if (connect(fd, (struct sockaddr *)&dst, dl) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* The local port of plain socket @fd */
static uint16_t fd_port(int fd)
{
	struct sockaddr_storage ss;
	socklen_t sl = sizeof(ss);

	if (getsockname(fd, (struct sockaddr *)&ss, &sl) < 0)
		return 0;
	return sa_port((struct sockaddr *)&ss);
}

/* Write @len bytes to plain socket @fd */
static bool raw_write(int fd, const void *buf, size_t len)
{
	return write(fd, buf, len) == (ssize_t)len;
}

/* Read one length-prefixed packet off plain socket @fd, waiting up to 2 s
 * while pumping the library: its length, or -1
 */
static ssize_t raw_read_pkt(struct state *st, int fd, uint8_t *buf,
			    size_t cap)
{
	uint8_t stream[2 + 4096];
	size_t have = 0;
	long end = now_ms() + 2000;

	while (now_ms() < end) {
		struct pollfd pfd[2] = {
			{ .fd = fd, .events = POLLIN },
			{ .fd = ldco_get_fd(st->dco), .events = POLLIN },
		};

		if (poll(pfd, 2, 50) <= 0)
			continue;
		if (pfd[1].revents & POLLIN)
			ldco_process_events(st->dco);
		if (!(pfd[0].revents & POLLIN))
			continue;

		ssize_t n = read(fd, stream + have, sizeof(stream) - have);

		if (n <= 0)
			return -1;
		have += (size_t)n;
		if (have >= 2) {
			size_t plen = ((size_t)stream[0] << 8) | stream[1];

			if (plen > cap)
				return -1;
			if (have >= 2 + plen) {
				memcpy(buf, stream + 2, plen);
				return (ssize_t)plen;
			}
		}
	}
	return -1;
}

/* A connection made with ldco_tcp_connect() reaches a library listener;
 * control packets go both ways as whole packets, including one queued
 * before the connection was up; a data packet does not reach control_rx. */
static void test_tcp_control(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	struct sockaddr_storage dst;

	CHECK(l != NULL);
	if (!l)
		goto out;
	CHECK(st.nfds == 1);

	socklen_t dl = loopback(ldco_socket_family(l), bound_port(l), &dst);
	ldco_socket_t *c = ldco_tcp_connect(dco, (struct sockaddr *)&dst, dl);

	CHECK(c != NULL && c != l);
	if (!c)
		goto out;
	CHECK(st.nfds == 2);
	/* queued at once, whether or not the connection is up yet */
	CHECK(ldco_socket_send(dco, c, DATA, sizeof(DATA), NULL, 0) == 0);
	CHECK(ldco_socket_send(dco, c, CTRL1, sizeof(CTRL1), NULL, 0) == 0);

	pump_until(&st, &st.naccepted, 1, 2000);
	CHECK(st.naccepted == 1);
	CHECK(st.nfds == 3);
	pump(&st, 1, 2000);
	pump(&st, 2, 200); /* a second delivery would be the data packet */
	CHECK(st.nrx == 1);
	if (st.naccepted != 1 || st.nrx != 1)
		goto out;

	ldco_socket_t *a = st.accepted[0];
	struct sockaddr_storage cl;
	socklen_t cll = sizeof(cl);

	CHECK(ldco_socket_local(c, (struct sockaddr *)&cl, &cll) == 0);
	CHECK(st.accepted_port[0] == sa_port((struct sockaddr *)&cl));
	CHECK(st.rx[0].sock == a);
	CHECK(st.rx[0].full_len == sizeof(CTRL1) &&
	      !memcmp(st.rx[0].pkt, CTRL1, sizeof(CTRL1)));
	CHECK(st.rx[0].src_port == st.accepted_port[0]);

	/* and the other way round; the listener takes no sends */
	CHECK(ldco_socket_send(dco, a, CTRL2, sizeof(CTRL2), NULL, 0) == 0);
	CHECK(ldco_socket_send(dco, l, CTRL2, sizeof(CTRL2), NULL, 0) ==
	      -EINVAL);
	pump(&st, 2, 2000);
	CHECK(st.nrx == 2);
	CHECK(st.rx[1].sock == c && st.rx[1].src_port == bound_port(l));
	CHECK(st.nclosed == 0);
out:
	ldco_free(dco);
}

/* The stream is cut into whole packets however it arrives: a packet split
 * across writes, several packets in one write, a large packet; and what the
 * library sends carries the length prefix. */
static void test_tcp_framing(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	static uint8_t big[2 + 3000];
	int fd = -1;

	CHECK(l != NULL);
	if (!l)
		goto out;
	fd = raw_connect(l);
	CHECK(fd >= 0);
	if (fd < 0)
		goto out;
	pump_until(&st, &st.naccepted, 1, 2000);
	CHECK(st.naccepted == 1);
	CHECK(st.accepted_port[0] == fd_port(fd));

	/* one packet, a byte at a time */
	uint8_t one[2 + sizeof(CTRL1)] = { 0, sizeof(CTRL1) };

	memcpy(one + 2, CTRL1, sizeof(CTRL1));
	for (size_t i = 0; i < sizeof(one); i++) {
		CHECK(raw_write(fd, one + i, 1));
		pump(&st, 1, 20);
	}
	pump(&st, 1, 2000);
	CHECK(st.nrx == 1 && st.rx[0].full_len == sizeof(CTRL1));

	/* two packets in one write */
	uint8_t two[2 * (2 + sizeof(CTRL2))] = { 0, sizeof(CTRL2) };

	memcpy(two + 2, CTRL2, sizeof(CTRL2));
	two[2 + sizeof(CTRL2)] = 0;
	two[3 + sizeof(CTRL2)] = sizeof(CTRL3);
	memcpy(two + 4 + sizeof(CTRL2), CTRL3, sizeof(CTRL3));
	CHECK(raw_write(fd, two, sizeof(two)));
	pump(&st, 3, 2000);
	CHECK(st.nrx == 3);
	CHECK(!memcmp(st.rx[1].pkt, CTRL2, sizeof(CTRL2)));
	CHECK(!memcmp(st.rx[2].pkt, CTRL3, sizeof(CTRL3)));

	/* a large one, in two writes */
	big[0] = 3000 >> 8;
	big[1] = 3000 & 0xff;
	big[2] = 7 << 3;
	CHECK(raw_write(fd, big, 1000));
	pump(&st, 4, 50);
	CHECK(raw_write(fd, big + 1000, sizeof(big) - 1000));
	pump(&st, 4, 2000);
	CHECK(st.nrx == 4 && st.rx[3].full_len == 3000);

	/* sent by the library: framed */
	uint8_t got[64];

	CHECK(ldco_socket_send(dco, st.accepted[0], CTRL2, sizeof(CTRL2),
			       NULL, 0) == 0);
	CHECK(raw_read_pkt(&st, fd, got, sizeof(got)) ==
	      (ssize_t)sizeof(CTRL2));
	CHECK(!memcmp(got, CTRL2, sizeof(CTRL2)));
	CHECK(st.nclosed == 0);
out:
	if (fd >= 0)
		close(fd);
	ldco_free(dco);
}

/* A connection with more queued than one pass may read is drained over
 * several passes, whole. */
static void test_tcp_budget(void)
{
	enum { PLEN = 1000, QUEUED = 512 * 1024 };
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	static uint8_t frame[2 + PLEN] = { PLEN >> 8, PLEN & 0xff, 7 << 3 };
	int fd = -1, frames = 0;

	CHECK(l != NULL);
	if (!l)
		goto out;
	fd = raw_connect(l);
	CHECK(fd >= 0);
	if (fd < 0)
		goto out;
	pump_until(&st, &st.naccepted, 1, 2000);
	CHECK(st.naccepted == 1);
	if (st.naccepted != 1)
		goto out;
	/* 1 MiB: the sender's buffer keeps the reader's topped up */
	for (; frames * (int)sizeof(frame) < 2 * QUEUED; frames++)
		CHECK(raw_write(fd, frame, sizeof(frame)));

	struct pollfd pfd = { .fd = ldco_get_fd(dco), .events = POLLIN };

	CHECK(poll(&pfd, 1, 2000) == 1);
	ldco_process_events(dco);
	CHECK(st.nrx > 0 && st.nrx * (int)sizeof(frame) < QUEUED);
	pump(&st, frames, 5000);
	CHECK(st.nrx == frames);
	CHECK(st.nclosed == 0);
out:
	if (fd >= 0)
		close(fd);
	ldco_free(dco);
}

/* A send queue the other end does not drain: data packets are dropped and
 * control packets still go, until they overflow it too and kill it. */
static void test_tcp_full_queue(void)
{
	enum { PLEN = 60000 };
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	static uint8_t data[PLEN] = { 9 << 3 }, ctrl[PLEN] = { 7 << 3 };
	int fd = -1, ret = 0;

	CHECK(l != NULL);
	if (!l)
		goto out;
	fd = raw_connect(l);
	CHECK(fd >= 0);
	if (fd < 0)
		goto out;
	pump_until(&st, &st.naccepted, 1, 2000);
	CHECK(st.naccepted == 1);
	if (st.naccepted != 1)
		goto out;

	ldco_socket_t *a = st.accepted[0];

	for (int i = 0; i < 1000 && ret == 0; i++)
		ret = ldco_socket_send(dco, a, data, sizeof(data), NULL, 0);
	CHECK(ret == -ENOBUFS);
	pump_until(&st, &st.nclosed, 1, 100);
	CHECK(st.nclosed == 0);
	CHECK(ldco_socket_send(dco, a, CTRL1, sizeof(CTRL1), NULL, 0) == 0);

	ret = 0;
	for (int i = 0; i < 1000 && ret == 0; i++)
		ret = ldco_socket_send(dco, a, ctrl, sizeof(ctrl), NULL, 0);
	CHECK(ret == -ENOBUFS);
	pump_until(&st, &st.nclosed, 1, 2000);
	CHECK(st.nclosed == 1 && st.closed[0].err == -ENOBUFS);
out:
	if (fd >= 0)
		close(fd);
	ldco_free(dco);
}

/* Out of descriptors, a pending connection is refused rather than left to
 * keep the listener readable. */
static void test_tcp_no_fds(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	struct rlimit old, low;
	int dups[256], ndups = 0, fd = -1;

	CHECK(l != NULL);
	if (!l)
		goto out;
	fd = raw_connect(l);
	CHECK(fd >= 0);
	if (fd < 0)
		goto out;

	getrlimit(RLIMIT_NOFILE, &old);
	low = old;
	low.rlim_cur = 256;
	CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0);
	while (ndups < 256 && (dups[ndups] = dup(fd)) >= 0)
		ndups++;
	CHECK(ndups < 256 && errno == EMFILE);

	struct pollfd pfd = { .fd = ldco_get_fd(dco), .events = POLLIN };

	CHECK(poll(&pfd, 1, 2000) == 1);
	ldco_process_events(dco);
	CHECK(poll(&pfd, 1, 0) == 0); /* no longer readable */
	CHECK(st.naccepted == 0);

	while (ndups)
		close(dups[--ndups]);
	setrlimit(RLIMIT_NOFILE, &old);

	char c;

	pfd.fd = fd;
	CHECK(poll(&pfd, 1, 2000) == 1 && read(fd, &c, 1) <= 0);
out:
	if (fd >= 0)
		close(fd);
	ldco_free(dco);
}

/* A connection that ends is reported once, with why: closed by the other end
 * (0) or broken framing (-EBADMSG).  Sends on it then fail and it can be
 * closed. */
static void test_tcp_closed(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	int fd1 = -1, fd2 = -1;

	CHECK(l != NULL);
	if (!l)
		goto out;
	fd1 = raw_connect(l);
	fd2 = raw_connect(l);
	CHECK(fd1 >= 0 && fd2 >= 0);
	if (fd1 < 0 || fd2 < 0)
		goto out;
	pump_until(&st, &st.naccepted, 2, 2000);
	CHECK(st.naccepted == 2);
	if (st.naccepted != 2)
		goto out;

	ldco_socket_t *a1 = st.accepted[0], *a2 = st.accepted[1];

	if (st.accepted_port[0] != fd_port(fd1)) {
		a1 = st.accepted[1];
		a2 = st.accepted[0];
	}

	close(fd1);
	fd1 = -1;
	pump_until(&st, &st.nclosed, 1, 2000);
	CHECK(st.nclosed == 1);
	CHECK(st.closed[0].sock == a1 && st.closed[0].err == 0);

	static const uint8_t bad[] = { 0, 0 }; /* a zero-length packet */

	CHECK(raw_write(fd2, bad, sizeof(bad)));
	pump_until(&st, &st.nclosed, 2, 2000);
	CHECK(st.nclosed == 2);
	CHECK(st.closed[1].sock == a2 && st.closed[1].err == -EBADMSG);

	pump_until(&st, &st.nclosed, 3, 200); /* reported once */
	CHECK(st.nclosed == 2);
	CHECK(ldco_socket_send(dco, a1, CTRL1, sizeof(CTRL1), NULL, 0) ==
	      -ENOTCONN);
	CHECK(ldco_socket_close(dco, a1) == 0);
	CHECK(ldco_socket_close(dco, a2) == 0);
	CHECK(ldco_socket_close(dco, a1) == -EBADF);
out:
	if (fd1 >= 0)
		close(fd1);
	if (fd2 >= 0)
		close(fd2);
	ldco_free(dco);
}

/* A connect that fails is reported through socket_closed. */
static void test_tcp_refused(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	struct sockaddr_storage dst;

	CHECK(l != NULL);
	if (!l)
		goto out;

	/* a port nothing listens on: the listener's, once it is closed */
	socklen_t dl = loopback(ldco_socket_family(l), bound_port(l), &dst);

	CHECK(ldco_socket_close(dco, l) == 0);

	ldco_socket_t *c = ldco_tcp_connect(dco, (struct sockaddr *)&dst, dl);

	if (!c) {
		CHECK(errno == ECONNREFUSED); /* failed at once: fine too */
		goto out;
	}
	CHECK(ldco_socket_send(dco, c, CTRL1, sizeof(CTRL1), NULL, 0) == 0);
	pump_until(&st, &st.nclosed, 1, 2000);
	CHECK(st.nclosed == 1);
	CHECK(st.closed[0].sock == c && st.closed[0].err == -ECONNREFUSED);
	CHECK(ldco_socket_close(dco, c) == 0);
out:
	ldco_free(dco);
}

/* A connection the application refuses is closed: the client sees it end.
 * A peer on a connection takes no remote address, and one connection carries
 * one peer; a listener carries none. */
static void test_tcp_peer(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	struct sockaddr_storage dst;
	int fd = -1;

	CHECK(l != NULL);
	if (!l)
		goto out;

	st.refuse = true;
	fd = raw_connect(l);
	CHECK(fd >= 0);
	if (fd >= 0) {
		uint8_t got[8];

		CHECK(raw_read_pkt(&st, fd, got, sizeof(got)) == -1);
		close(fd);
	}
	st.refuse = false;

	fd = raw_connect(l);
	CHECK(fd >= 0);
	pump_until(&st, &st.naccepted, 1, 2000);
	CHECK(st.naccepted == 1);
	if (st.naccepted != 1)
		goto out;

	ldco_socket_t *a = st.accepted[0];
	loopback(ldco_socket_family(l), 1194, &dst);
	CHECK(ldco_new_peer_sock(dco, 1, 1, 1, l, NULL, NULL, NULL, NULL) ==
	      -EINVAL);
	CHECK(ldco_new_peer_sock(dco, 1, 1, 1, a, NULL, (struct sockaddr *)&dst,
				 NULL, NULL) == -EINVAL);
	CHECK(ldco_new_peer_sock(dco, 1, 1, 1, a, NULL, NULL, NULL, NULL) == 0);
	CHECK(ldco_new_peer_sock(dco, 2, 2, 2, a, NULL, NULL, NULL, NULL) ==
	      -EBUSY);
	CHECK(ldco_socket_close(dco, a) == -EBUSY);
	CHECK(ldco_del_peer(dco, 1) == 0);
	CHECK(ldco_socket_close(dco, a) == 0);
out:
	if (fd >= 0)
		close(fd);
	ldco_free(dco);
}

int main(void)
{
	/* the userspace backend without a tun device: no privileges needed */
	setenv("LIBDCO_BACKEND", "userspace", 1);
	ldco_userspace_defer_tun();

	struct {
		const char *name;
		void (*fn)(void);
	} tests[] = {
		{ "send_receive", test_send_receive },
		{ "close_self_in_callback", test_close_self_in_callback },
		{ "close_other_in_callback", test_close_other_in_callback },
		{ "exhaustion", test_exhaustion },
		{ "closed_handles", test_closed_handles },
		{ "close_with_peer", test_close_with_peer },
		{ "other_context", test_other_context },
		{ "nested_events", test_nested_events },
		{ "free_closes", test_free_closes },
		{ "tcp_control", test_tcp_control },
		{ "tcp_framing", test_tcp_framing },
		{ "tcp_budget", test_tcp_budget },
		{ "tcp_full_queue", test_tcp_full_queue },
		{ "tcp_no_fds", test_tcp_no_fds },
		{ "tcp_closed", test_tcp_closed },
		{ "tcp_refused", test_tcp_refused },
		{ "tcp_peer", test_tcp_peer },
	};

	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		int before = failures;

		tests[i].fn();
		printf("%s %s\n", failures == before ? "PASS" : "FAIL",
		       tests[i].name);
	}
	return failures ? 1 : 0;
}
