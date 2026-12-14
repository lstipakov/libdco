// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's UDP batching: segmentation offload on send, coalescing
 * on receive
 *
 * A data packet is queued, not sent, while it can join the batch: same
 * socket, same destination, the size of those before it or shorter (which
 * ends the batch).  A batch goes out as one send the stack cuts into the
 * datagrams again: WSASendMsg() with UDP_SEND_MSG_SIZE on Windows (USO),
 * sendmsg() with UDP_SEGMENT on Linux (GSO).  A stack without it gets one
 * send per datagram, and so does a batch whose segmented send fails, so it
 * loses what single sends would, not all of it.  Segmenting stops for good
 * when the stack says it cannot, or when a batch it refused goes out one
 * datagram a call: then it was the segmenting (say, datagrams over the
 * path MTU), and every later batch would fail the same way.
 *
 * On receive the stack hands over several datagrams from one source in one
 * buffer, with their size in a control message: UDP_COALESCED_INFO on
 * Windows (URO), UDP_GRO on Linux.  Without it each receive holds one
 * datagram.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#define _GNU_SOURCE /* before any system header */

#include <string.h>

#include "udco_udp.h"

void udp_batch_add(struct udp_batch *b, int fd, int family,
		   const struct sockaddr *dst, socklen_t dstlen,
		   const uint8_t *pkt, size_t len)
{
	struct sockaddr_in6 m6;
	const struct sockaddr *to = os_dst(family, dst, &dstlen, &m6);

	if (len > UDP_BATCH_MAX || dstlen > (socklen_t)sizeof(b->dst)) {
		os_sendto(fd, AF_UNSPEC, pkt, len, to, dstlen);
		return;
	}
	if (b->n && (b->fd != fd || b->dstlen != dstlen ||
		     memcmp(&b->dst, to, dstlen) != 0 || len > b->seg ||
		     b->len % b->seg != 0 || b->len + len > UDP_BATCH_MAX ||
		     b->n >= UDP_BATCH_SEGS))
		udp_batch_flush(b);
	if (!b->n) {
		b->fd = fd;
		memcpy(&b->dst, to, dstlen);
		b->dstlen = dstlen;
		b->seg = len;
	}
	memcpy(b->buf + b->len, pkt, len);
	b->len += len;
	b->n++;
}

void udp_batch_flush(struct udp_batch *b)
{
	int r = -1, sent = 1;

	if (!b->n)
		return;
	if (b->n > 1 && udp_can_segment(b->fd) && (r = udp_send_segmented(b)) == 0)
		goto done;
	for (size_t off = 0; off < b->len; off += b->seg) {
		size_t len = b->len - off < b->seg ? b->len - off : b->seg;

		if (os_sendto(b->fd, AF_UNSPEC, b->buf + off, len,
			      (struct sockaddr *)&b->dst, b->dstlen) < 0)
			sent = 0;
	}
	if (r == -2 && sent)
		udp_segment_off(); /* single sends pass: the segmenting failed */
done:
	b->n = 0;
	b->len = 0;
}
