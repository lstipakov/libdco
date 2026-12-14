/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — udco's UDP batching: segmentation offload on send
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#ifndef UDCO_UDP_H
#define UDCO_UDP_H

#include "ldco_os.h"

/* The most one batch carries: the limit of one send is 64 KB */
#define UDP_BATCH_MAX 0xF000
/* and the most datagrams: Linux takes 64 segments a send */
#define UDP_BATCH_SEGS 64

/*
 * Datagrams for one destination on one socket, all of one size but the
 * last, which may be shorter: what one USO send can carry
 */
struct udp_batch {
	int fd;
	struct sockaddr_in6 dst; /* or a sockaddr_in */
	socklen_t dstlen;
	size_t seg, len;
	unsigned int n;
	uint8_t buf[UDP_BATCH_MAX];
};

/* Queue a datagram; a batch it cannot join is sent first */
void udp_batch_add(struct udp_batch *b, int fd, int family,
		   const struct sockaddr *dst, socklen_t dstlen,
		   const uint8_t *pkt, size_t len);
/* Send what is queued: one segmented send where the stack takes it, else
 * one per datagram */
void udp_batch_flush(struct udp_batch *b);

/* Each platform's segmented send (udco_udp_linux.c, udco_udp_win.c) */
/* Whether the stack takes a segmented send on @fd: asked once */
int udp_can_segment(int fd);
/* @b in one send the stack segments: 0; -1 refused for good; -2 refused,
 * maybe for another reason
 */
int udp_send_segmented(struct udp_batch *b);
/* Segmented sends fail: one datagram a call from now on */
void udp_segment_off(void);

#endif /* UDCO_UDP_H */
