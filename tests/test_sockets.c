// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — tests for the library-owned UDP sockets (socket.c)
 *
 * Runs the userspace backend without a tun device
 * (ldco_userspace_defer_tun), so it needs no privileges: every check sends
 * datagrams between owned sockets over loopback and drives the library
 * through ldco_get_fd() / ldco_process_events(), as a consumer does.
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
		size_t len;
		uint16_t src_port;
	} rx[MAX_RX];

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

static ldco_context_t *new_ctx(struct state *st)
{
	struct ldco_callbacks cbs = {
		.control_rx = on_control_rx,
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

/* Run the event loop until @want packets have been delivered or @ms pass */
static void pump(struct state *st, int want, int ms)
{
	long end = now_ms() + ms;

	while (st->nrx < want) {
		long left = end - now_ms();

		if (left <= 0)
			return;

		struct pollfd pfd = { .fd = ldco_get_fd(st->dco),
				      .events = POLLIN };

		if (poll(&pfd, 1, (int)left) > 0)
			ldco_process_events(st->dco);
	}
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
	};

	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		int before = failures;

		tests[i].fn();
		printf("%s %s\n", failures == before ? "PASS" : "FAIL",
		       tests[i].name);
	}
	return failures ? 1 : 0;
}
