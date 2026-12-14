// SPDX-License-Identifier: MPL-2.0
/*
 * udco_udp.c over loopback: batches cut back into the datagrams they
 * carried, in order, with or without USO.  Windows only.
 */

#include <stdio.h>
#include <string.h>

#include "ldco_os.h"
#include "win/udco_udp.h"

#define CHECK(c)                                                         \
	do {                                                             \
		if (!(c)) {                                              \
			printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); \
			return 1;                                        \
		}                                                        \
	} while (0)

static int udp_open(int family, struct sockaddr_in *bound)
{
	int fd = os_socket(family, SOCK_DGRAM, 0);
	struct sockaddr_in6 any6 = { .sin6_family = AF_INET6 };
	struct sockaddr_in lo = { .sin_family = AF_INET };
	socklen_t len = sizeof(*bound);
	int off = 0;

	lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (family == AF_INET6) {
		os_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
		os_bind(fd, (struct sockaddr *)&any6, sizeof(any6));
	} else {
		os_bind(fd, (struct sockaddr *)&lo, sizeof(lo));
	}
	if (bound) {
		int buf = 1 << 20; /* the test reads only after sending */
		struct sockaddr_storage ss;
		socklen_t sl = sizeof(ss);

		os_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));

		os_getsockname(fd, (struct sockaddr *)&ss, &sl);
		*bound = lo;
		bound->sin_port = ss.ss_family == AF_INET6 ?
					  ((struct sockaddr_in6 *)&ss)->sin6_port :
					  ((struct sockaddr_in *)&ss)->sin_port;
		(void)len;
	}
	return fd;
}

static void fill(uint8_t *p, size_t len, uint8_t tag)
{
	for (size_t i = 0; i < len; i++)
		p[i] = (uint8_t)(tag + i);
}

/* The next datagram on @fd: its length, or -1 after 1 s */
static int recv_one(int fd, uint8_t *buf, size_t cap)
{
	WSAPOLLFD pfd = { .fd = os_sock(fd), .events = POLLRDNORM };

	if (WSAPoll(&pfd, 1, 1000) != 1)
		return -1;
	return (int)os_recvfrom(fd, buf, cap, NULL, NULL);
}

static int expect(int fd, size_t len, uint8_t tag)
{
	uint8_t buf[0x10000], want[0x10000];
	int n = recv_one(fd, buf, sizeof(buf));

	fill(want, len, tag);
	if (n != (int)len || memcmp(buf, want, len) != 0) {
		printf("  got %d bytes, want %zu tag %u\n", n, len, tag);
		return 0;
	}
	return 1;
}

int main(void)
{
	static struct udp_batch b;
	WSADATA wsa;
	struct sockaddr_in ra, rb;
	uint8_t pkt[2000];
	int tx4, tx6, rxa, rxb;

	WSAStartup(MAKEWORD(2, 2), &wsa);
	tx4 = udp_open(AF_INET, NULL);
	tx6 = udp_open(AF_INET6, NULL);
	rxa = udp_open(AF_INET, &ra);
	rxb = udp_open(AF_INET, &rb);
	CHECK(tx4 >= 0 && tx6 >= 0 && rxa >= 0 && rxb >= 0);

	/* ten of 1000, one of 300 that ends the batch, from a v4 socket */
	for (int i = 0; i < 10; i++) {
		fill(pkt, 1000, (uint8_t)i);
		udp_batch_add(&b, tx4, AF_INET, (struct sockaddr *)&ra,
			      sizeof(ra), pkt, 1000);
	}
	fill(pkt, 300, 10);
	udp_batch_add(&b, tx4, AF_INET, (struct sockaddr *)&ra, sizeof(ra),
		      pkt, 300);
	/* after a short one, another of 1000 starts a new batch */
	fill(pkt, 1000, 11);
	udp_batch_add(&b, tx4, AF_INET, (struct sockaddr *)&ra, sizeof(ra),
		      pkt, 1000);
	udp_batch_flush(&b);

	for (int i = 0; i < 10; i++)
		CHECK(expect(rxa, 1000, (uint8_t)i));
	CHECK(expect(rxa, 300, 10));
	CHECK(expect(rxa, 1000, 11));

	/* a dual-stack socket to an IPv4 address; a change of destination
	 * sends what was queued
	 */
	for (int i = 0; i < 3; i++) {
		fill(pkt, 1400, (uint8_t)(20 + i));
		udp_batch_add(&b, tx6, AF_INET6, (struct sockaddr *)&ra,
			      sizeof(ra), pkt, 1400);
	}
	fill(pkt, 1400, 30);
	udp_batch_add(&b, tx6, AF_INET6, (struct sockaddr *)&rb, sizeof(rb),
		      pkt, 1400);
	udp_batch_flush(&b);
	for (int i = 0; i < 3; i++)
		CHECK(expect(rxa, 1400, (uint8_t)(20 + i)));
	CHECK(expect(rxb, 1400, 30));

	/* as many as a batch holds, and more */
	for (int i = 0; i < 100; i++) {
		fill(pkt, 1424, (uint8_t)i);
		udp_batch_add(&b, tx4, AF_INET, (struct sockaddr *)&ra,
			      sizeof(ra), pkt, 1424);
	}
	udp_batch_flush(&b);
	for (int i = 0; i < 100; i++)
		CHECK(expect(rxa, 1424, (uint8_t)i));

	/* URO: whatever the stack coalesces comes apart again, in order */
	struct sockaddr_in rc;
	int rxc = udp_open(AF_INET, &rc);
	static uint8_t rbuf[UDP_RECV_MAX];
	int got = 0, recvs = 0;

	int uro = udp_enable_uro(rxc) == 0;
	for (int i = 0; i < 20; i++) {
		fill(pkt, 1200, (uint8_t)(100 + i));
		udp_batch_add(&b, tx4, AF_INET, (struct sockaddr *)&rc,
			      sizeof(rc), pkt, 1200);
	}
	fill(pkt, 500, 120);
	udp_batch_add(&b, tx4, AF_INET, (struct sockaddr *)&rc, sizeof(rc),
		      pkt, 500);
	udp_batch_flush(&b);
	while (got < 21) {
		WSAPOLLFD pfd = { .fd = os_sock(rxc), .events = POLLRDNORM };
		struct sockaddr_storage src;
		socklen_t sl = sizeof(src);
		size_t seg;
		ssize_t n;

		CHECK(WSAPoll(&pfd, 1, 1000) == 1);
		n = udp_recv(rxc, rbuf, sizeof(rbuf), (struct sockaddr *)&src,
			     &sl, &seg);
		CHECK(n > 0 && seg > 0);
		CHECK(((struct sockaddr_in *)&src)->sin_port != 0);
		recvs++;
		for (size_t off = 0; off < (size_t)n; off += seg) {
			size_t len = (size_t)n - off < seg ? (size_t)n - off : seg;
			uint8_t want[1200];

			fill(want, got < 20 ? 1200 : 500, (uint8_t)(100 + got));
			CHECK(len == (got < 20 ? 1200u : 500u));
			CHECK(memcmp(rbuf + off, want, len) == 0);
			got++;
		}
	}

	printf("udco udp: ok (URO %s, 21 received in %d calls)\n",
	       uro ? "on" : "refused", recvs);
	return 0;
}
