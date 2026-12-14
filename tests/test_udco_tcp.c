// SPDX-License-Identifier: MPL-2.0
/*
 * The userspace backend's TCP transport on Windows, over loopback:
 * connect and accept, whole packets both ways however the stream is cut,
 * a send queue larger than the socket takes, a peer's close and a refused
 * connect.  Runs through the DLL with LIBDCO_BACKEND=userspace.
 */

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libdco.h"

static int failures;

#define CHECK(cond)                                                      \
	do {                                                             \
		if (!(cond)) {                                           \
			fprintf(stderr, "%s:%d: %s: check failed: %s\n", \
				__FILE__, __LINE__, __func__, #cond);    \
			failures++;                                      \
		}                                                        \
	} while (0)

#define MAX_RX 4096

struct state {
	ldco_context_t *dco;
	int nrx;
	ldco_socket_t *rx_sock[MAX_RX];
	size_t rx_len[MAX_RX];
	uint8_t rx_first[MAX_RX][4]; /* the first bytes of each */
	int naccepted;
	ldco_socket_t *accepted;
	int nclosed;
	ldco_socket_t *closed_sock;
	int closed_err;
};

static void on_control_rx(ldco_socket_t *sock, const uint8_t *pkt, size_t len,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	struct state *st = user_data;

	(void)src;
	(void)srclen;
	if (st->nrx < MAX_RX) {
		st->rx_sock[st->nrx] = sock;
		st->rx_len[st->nrx] = len;
		memcpy(st->rx_first[st->nrx], pkt, len < 4 ? len : 4);
	}
	st->nrx++;
}

static void on_tcp_accept(ldco_socket_t *listener, ldco_socket_t *conn,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	struct state *st = user_data;

	(void)listener;
	(void)src;
	(void)srclen;
	st->accepted = conn;
	st->naccepted++;
}

static void on_socket_closed(ldco_socket_t *sock, int err, void *user_data)
{
	struct state *st = user_data;

	st->closed_sock = sock;
	st->closed_err = err;
	st->nclosed++;
}

static ldco_context_t *new_ctx(struct state *st)
{
	struct ldco_callbacks cbs = {
		.control_rx = on_control_rx,
		.tcp_accept = on_tcp_accept,
		.socket_closed = on_socket_closed,
	};

	memset(st, 0, sizeof(*st));
	st->dco = ldco_new("tcptest", LDCO_MODE_MP, &cbs, st);
	if (!st->dco) {
		fprintf(stderr, "ldco_new: %s\n", strerror(errno));
		exit(1);
	}
	return st->dco;
}

/* Run the event loop until *@count reaches @want or @ms pass */
static void pump_until(struct state *st, const int *count, int want, int ms)
{
	ULONGLONG end = GetTickCount64() + (ULONGLONG)ms;

	while (*count < want) {
		ULONGLONG now = GetTickCount64();
		ldco_wait_handle_t h[LDCO_MAX_WAIT_HANDLES];
		int n;

		if (now >= end)
			return;
		n = ldco_get_wait_handles(st->dco, h, LDCO_MAX_WAIT_HANDLES);
		if (n < 1)
			return;
		if (WaitForMultipleObjects((DWORD)n, h, FALSE,
					   (DWORD)(end - now)) < WAIT_OBJECT_0 + (DWORD)n)
			ldco_process_events(st->dco);
	}
}

static uint16_t bound_port(ldco_socket_t *s)
{
	struct sockaddr_storage ss;
	socklen_t sl = sizeof(ss);

	if (ldco_socket_local(s, (struct sockaddr *)&ss, &sl) < 0)
		return 0;
	return ntohs(ss.ss_family == AF_INET6 ?
			     ((struct sockaddr_in6 *)&ss)->sin6_port :
			     ((struct sockaddr_in *)&ss)->sin_port);
}

static socklen_t loopback4(uint16_t port, struct sockaddr_in *sin)
{
	memset(sin, 0, sizeof(*sin));
	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin->sin_port = htons(port);
	return sizeof(*sin);
}

/* A plain Winsock connection to @port, blocking */
static SOCKET raw_connect(uint16_t port)
{
	struct sockaddr_in sin;
	SOCKET s = socket(AF_INET, SOCK_STREAM, 0);

	if (s == INVALID_SOCKET)
		return s;
	if (connect(s, (struct sockaddr *)&sin, loopback4(port, &sin)) != 0) {
		closesocket(s);
		return INVALID_SOCKET;
	}
	return s;
}

static bool raw_write(SOCKET s, const void *buf, int len)
{
	return send(s, buf, len, 0) == len;
}

/* Read exactly @len bytes from @s, pumping @st meanwhile so the library
 * keeps sending */
static bool raw_read(struct state *st, SOCKET s, uint8_t *buf, size_t len)
{
	size_t got = 0;
	ULONGLONG end = GetTickCount64() + 10000;
	u_long nb = 1;

	ioctlsocket(s, FIONBIO, &nb);
	while (got < len && GetTickCount64() < end) {
		int n = recv(s, (char *)buf + got, (int)(len - got), 0);

		if (n > 0) {
			got += (size_t)n;
			continue;
		}
		if (n == 0 || WSAGetLastError() != WSAEWOULDBLOCK)
			break;
		int zero = 0;

		pump_until(st, &zero, 1, 5); /* run one pass at most */
	}
	nb = 0;
	ioctlsocket(s, FIONBIO, &nb);
	return got == len;
}

static const uint8_t CTRL1[] = { 7 << 3, 'o', 'n', 'e' };
static const uint8_t CTRL2[] = { 7 << 3, 't', 'w', 'o' };
static const uint8_t DATA[] = { 9 << 3, 0, 0, 1, 'd', 'a', 't', 'a' };

/* ldco_tcp_connect() to a library listener; control packets both ways,
 * one queued before the connection is up; data does not reach control_rx */
static void test_connect(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	struct sockaddr_in dst;

	CHECK(l != NULL);
	if (!l)
		goto out;
	ldco_socket_t *c = ldco_tcp_connect(dco, (struct sockaddr *)&dst,
					    loopback4(bound_port(l), &dst));

	CHECK(c != NULL);
	if (!c)
		goto out;
	CHECK(ldco_socket_send(dco, c, DATA, sizeof(DATA), NULL, 0) == 0);
	CHECK(ldco_socket_send(dco, c, CTRL1, sizeof(CTRL1), NULL, 0) == 0);
	pump_until(&st, &st.naccepted, 1, 2000);
	pump_until(&st, &st.nrx, 1, 2000);
	pump_until(&st, &st.nrx, 2, 200); /* a second would be the data */
	CHECK(st.naccepted == 1 && st.nrx == 1);
	if (st.naccepted != 1 || st.nrx != 1)
		goto out;
	CHECK(st.rx_sock[0] == st.accepted && st.rx_len[0] == sizeof(CTRL1));

	CHECK(ldco_socket_send(dco, st.accepted, CTRL2, sizeof(CTRL2), NULL,
			       0) == 0);
	pump_until(&st, &st.nrx, 2, 2000);
	CHECK(st.nrx == 2 && st.rx_sock[1] == c &&
	      !memcmp(st.rx_first[1], CTRL2, 4));
	CHECK(st.nclosed == 0);
out:
	ldco_free(dco);
}

/* Whole packets however the stream is cut; what the library sends is
 * framed; the peer's close is reported with 0 */
static void test_framing(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	static uint8_t big[2 + 3000];
	SOCKET s = INVALID_SOCKET;

	CHECK(l != NULL);
	if (!l)
		goto out;
	s = raw_connect(bound_port(l));
	CHECK(s != INVALID_SOCKET);
	if (s == INVALID_SOCKET)
		goto out;
	pump_until(&st, &st.naccepted, 1, 2000);
	CHECK(st.naccepted == 1);

	uint8_t one[2 + sizeof(CTRL1)] = { 0, sizeof(CTRL1) };

	memcpy(one + 2, CTRL1, sizeof(CTRL1));
	for (size_t i = 0; i < sizeof(one); i++) {
		CHECK(raw_write(s, one + i, 1));
		pump_until(&st, &st.nrx, 1, 20);
	}
	pump_until(&st, &st.nrx, 1, 2000);
	CHECK(st.nrx == 1 && st.rx_len[0] == sizeof(CTRL1));

	uint8_t two[2 * (2 + sizeof(CTRL2))] = { 0, sizeof(CTRL2) };

	memcpy(two + 2, CTRL2, sizeof(CTRL2));
	two[3 + sizeof(CTRL2)] = sizeof(CTRL2);
	memcpy(two + 4 + sizeof(CTRL2), CTRL2, sizeof(CTRL2));
	CHECK(raw_write(s, two, sizeof(two)));
	pump_until(&st, &st.nrx, 3, 2000);
	CHECK(st.nrx == 3);

	big[0] = 3000 >> 8;
	big[1] = 3000 & 0xff;
	big[2] = 7 << 3;
	CHECK(raw_write(s, big, 1000));
	pump_until(&st, &st.nrx, 4, 50);
	CHECK(raw_write(s, big + 1000, sizeof(big) - 1000));
	pump_until(&st, &st.nrx, 4, 2000);
	CHECK(st.nrx == 4 && st.rx_len[3] == 3000);

	uint8_t got[2 + sizeof(CTRL2)];

	CHECK(ldco_socket_send(dco, st.accepted, CTRL2, sizeof(CTRL2), NULL,
			       0) == 0);
	CHECK(raw_read(&st, s, got, sizeof(got)));
	CHECK(got[0] == 0 && got[1] == sizeof(CTRL2) &&
	      !memcmp(got + 2, CTRL2, sizeof(CTRL2)));

	closesocket(s);
	s = INVALID_SOCKET;
	pump_until(&st, &st.nclosed, 1, 2000);
	CHECK(st.nclosed == 1 && st.closed_sock == st.accepted &&
	      st.closed_err == 0);
out:
	if (s != INVALID_SOCKET)
		closesocket(s);
	ldco_free(dco);
}

/* More queued than the socket takes at once goes out whole and in order,
 * as the reader catches up.  Data packets, so a full queue refuses one
 * rather than ending the connection. */
static void test_queue(void)
{
	enum { N = 1500, LEN = 1400 };
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	static uint8_t pkt[LEN], got[2 + LEN];
	SOCKET s = INVALID_SOCKET;
	int sent = 0;

	CHECK(l != NULL);
	if (!l)
		goto out;
	s = raw_connect(bound_port(l));
	pump_until(&st, &st.naccepted, 1, 2000);
	CHECK(s != INVALID_SOCKET && st.naccepted == 1);
	if (s == INVALID_SOCKET || st.naccepted != 1)
		goto out;
	pkt[0] = 9 << 3;
	for (int i = 0; i < N; i++) {
		int ret;

		pkt[1] = (uint8_t)(i >> 8);
		pkt[2] = (uint8_t)i;
		ret = ldco_socket_send(dco, st.accepted, pkt, LEN, NULL, 0);
		if (ret != 0) {
			CHECK(ret == -ENOBUFS);
			break;
		}
		sent++;
	}
	CHECK(sent > 100 && sent < N); /* filled the queue */
	for (int i = 0; i < sent; i++) {
		if (!raw_read(&st, s, got, sizeof(got))) {
			CHECK(!"short read");
			break;
		}
		if (got[0] != LEN >> 8 || got[1] != (LEN & 0xff) ||
		    got[3] != (uint8_t)(i >> 8) || got[4] != (uint8_t)i) {
			CHECK(!"packet out of order or misframed");
			break;
		}
	}
	CHECK(st.nclosed == 0);
out:
	if (s != INVALID_SOCKET)
		closesocket(s);
	ldco_free(dco);
}

/* A connect nobody answers is reported with an error */
static void test_refused(void)
{
	struct state st;
	ldco_context_t *dco = new_ctx(&st);
	ldco_socket_t *l = ldco_tcp_listen(dco, 0);
	uint16_t port = bound_port(l);
	struct sockaddr_in dst;

	ldco_socket_close(dco, l); /* nothing listens on @port now */
	ldco_socket_t *c = ldco_tcp_connect(dco, (struct sockaddr *)&dst,
					    loopback4(port, &dst));

	CHECK(c != NULL);
	pump_until(&st, &st.nclosed, 1, 5000);
	CHECK(st.nclosed == 1 && st.closed_sock == c && st.closed_err < 0);
	ldco_free(dco);
}

int main(void)
{
	WSADATA wsa;

	WSAStartup(MAKEWORD(2, 2), &wsa);
	if (strcmp(ldco_get_version(), "userspace") != 0) {
		fprintf(stderr, "needs LIBDCO_BACKEND=userspace, got %s\n",
			ldco_get_version());
		return 1;
	}
	test_connect();
	test_framing();
	test_queue();
	test_refused();
	if (failures) {
		printf("udco tcp: %d failures\n", failures);
		return 1;
	}
	printf("udco tcp: ok\n");
	return 0;
}
