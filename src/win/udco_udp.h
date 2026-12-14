/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — udco's UDP batching on Windows: USO on send
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#ifndef UDCO_UDP_H
#define UDCO_UDP_H

#include "ldco_os.h"

/* The most one batch carries: USO's limit is 64 KB */
#define UDP_BATCH_MAX 0xF000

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
/* Send what is queued: one call with USO, else one per datagram */
void udp_batch_flush(struct udp_batch *b);

#endif /* UDCO_UDP_H */
