// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's UDP offload on Linux: GSO (UDP_SEGMENT) on send, UDP_GRO
 * on receive
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#define _GNU_SOURCE /* before any system header */

#include <string.h>

#include "udco_udp.h"

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT /* linux/udp.h, 4.18 */
#define UDP_SEGMENT 103
#endif

static int gso = -1; /* unknown until the first batch, 0 once refused */

/* A kernel before 4.18 ignores UDP_SEGMENT and would send the whole batch
 * as one datagram: ask it first */
int udp_can_segment(int fd)
{
	if (gso < 0) {
		int v;
		socklen_t l = sizeof(v);

		gso = getsockopt(fd, SOL_UDP, UDP_SEGMENT, &v, &l) == 0;
	}
	return gso;
}

void udp_segment_off(void)
{
	gso = 0;
}

int udp_send_segmented(struct udp_batch *b)
{
	union {
		struct cmsghdr h;
		char b[CMSG_SPACE(sizeof(uint16_t))];
	} ctrl = { 0 };
	struct iovec iov = { .iov_base = b->buf, .iov_len = b->len };
	struct msghdr msg = {
		.msg_name = &b->dst,
		.msg_namelen = b->dstlen,
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = &ctrl,
		.msg_controllen = sizeof(ctrl.b),
	};
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	uint16_t seg = (uint16_t)b->seg;

	c->cmsg_level = SOL_UDP;
	c->cmsg_type = UDP_SEGMENT;
	c->cmsg_len = CMSG_LEN(sizeof(seg));
	memcpy(CMSG_DATA(c), &seg, sizeof(seg));
	if (sendmsg(b->fd, &msg, 0) >= 0) /* blocks, as sendto() does */
		return 0;
	if (errno == EIO) { /* no checksum offload on the route */
		gso = 0;
		return -1;
	}
	/* datagrams over the path MTU, or something else wrong */
	return errno == EINVAL || errno == EMSGSIZE ? -2 : -1;
}

#ifndef UDP_GRO /* linux/udp.h, 5.0 */
#define UDP_GRO 104
#endif

int udp_enable_gro(int fd)
{
	int on = 1;

	/* refused before 5.0: receives stay one datagram each */
	return setsockopt(fd, SOL_UDP, UDP_GRO, &on, sizeof(on)) == 0 ? 0 : -1;
}

size_t udp_gro_seg(const struct msghdr *m, size_t n)
{
	for (struct cmsghdr *c = CMSG_FIRSTHDR((struct msghdr *)m); c;
	     c = CMSG_NXTHDR((struct msghdr *)m, c)) {
		int size;

		if (c->cmsg_level != SOL_UDP || c->cmsg_type != UDP_GRO)
			continue;
		memcpy(&size, CMSG_DATA(c), sizeof(size));
		if (size > 0 && (size_t)size < n)
			return (size_t)size;
	}
	return n;
}
