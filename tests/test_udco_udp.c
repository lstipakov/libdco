// SPDX-License-Identifier: MPL-2.0
/*
 * udco_udp.c over loopback: batches cut back into the datagrams they
 * carried, in order, with or without segmentation offload, and coalesced
 * receives cut apart again.
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>

#include "ldco_os.h"
#include "udco_udp.h"

#ifndef _WIN32
#include <poll.h>
#endif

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

/* Whether @fd has something to read within 1 s */
static int readable(int fd)
{
#ifdef _WIN32
	WSAPOLLFD pfd = { .fd = os_sock(fd), .events = POLLRDNORM };

	return WSAPoll(&pfd, 1, 1000) == 1;
#else
	struct pollfd pfd = { .fd = fd, .events = POLLIN };

	return poll(&pfd, 1, 1000) == 1;
#endif
}

/* The next datagram on @fd: its length, or -1 after 1 s */
static int recv_one(int fd, uint8_t *buf, size_t cap)
{
	if (!readable(fd))
		return -1;
	return (int)os_recvfrom(fd, buf, cap, NULL, NULL);
}

/* One receive on @fd, maybe coalesced: its length, its datagram size in
 * *@seg and its source port in *@port */
static ssize_t recv_seg(int fd, uint8_t *buf, size_t cap, size_t *seg,
			uint16_t *port)
{
	struct sockaddr_storage src;
	socklen_t sl = sizeof(src);
	ssize_t n;
#ifdef _WIN32
	n = udp_recv(fd, buf, cap, (struct sockaddr *)&src, &sl, seg);
#else
	union {
		struct cmsghdr h;
		char b[UDP_GRO_CTRL];
	} ctrl;
	struct iovec iov = { .iov_base = buf, .iov_len = cap };
	struct msghdr m = {
		.msg_name = &src,
		.msg_namelen = sl,
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = &ctrl,
		.msg_controllen = sizeof(ctrl.b),
	};

	n = recvmsg(fd, &m, MSG_DONTWAIT);
	if (n > 0)
		*seg = udp_gro_seg(&m, (size_t)n);
#endif
	*port = ((struct sockaddr_in *)&src)->sin_port;
	return n;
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
	struct sockaddr_in ra, rb;
	uint8_t pkt[2000];
	int tx4, tx6, rxa, rxb;
#ifdef _WIN32
	WSADATA wsa;

	WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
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

	/* whatever the stack coalesces comes apart again, in order */
	struct sockaddr_in rc;
	int rxc = udp_open(AF_INET, &rc);
	static uint8_t rbuf[UDP_RECV_MAX];
	int got = 0, recvs = 0;

	int gro = udp_enable_gro(rxc) == 0;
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
		size_t seg = 0;
		uint16_t port = 0;
		ssize_t n;

		CHECK(readable(rxc));
		n = recv_seg(rxc, rbuf, sizeof(rbuf), &seg, &port);
		CHECK(n > 0 && seg > 0);
		CHECK(port != 0);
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

	printf("udco udp: ok (coalescing %s, 21 received in %d calls)\n",
	       gro ? "on" : "refused", recvs);
	return 0;
}
