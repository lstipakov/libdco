// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's UDP batching on Windows: USO on send
 *
 * A data packet is queued, not sent, while it can join the batch: same
 * socket, same destination, the size of those before it or shorter (which
 * ends the batch).  A batch goes out as one WSASendMsg() with
 * UDP_SEND_MSG_SIZE, which the stack cuts into the datagrams again.  A
 * stack that refuses USO gets one sendto() per datagram from then on.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <string.h>

#include "win/udco_udp.h"

#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2 /* ws2ipdef.h, Windows 10 2004 */
#endif

static int uso = 1; /* cleared once a send with USO is refused */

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
		     b->len % b->seg != 0 || b->len + len > UDP_BATCH_MAX))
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

static int send_uso(struct udp_batch *b)
{
	char ctrl[WSA_CMSG_SPACE(sizeof(DWORD))] = { 0 };
	WSABUF wb = { .len = (ULONG)b->len, .buf = (char *)b->buf };
	WSAMSG msg = {
		.name = (struct sockaddr *)&b->dst,
		.namelen = b->dstlen,
		.lpBuffers = &wb,
		.dwBufferCount = 1,
		.Control = { .len = sizeof(ctrl), .buf = ctrl },
	};
	WSACMSGHDR *c = WSA_CMSG_FIRSTHDR(&msg);
	DWORD seg = (DWORD)b->seg, sent;

	c->cmsg_len = WSA_CMSG_LEN(sizeof(seg));
	c->cmsg_level = IPPROTO_UDP;
	c->cmsg_type = UDP_SEND_MSG_SIZE;
	memcpy(WSA_CMSG_DATA(c), &seg, sizeof(seg));
	if (WSASendMsg(os_sock(b->fd), &msg, 0, &sent, NULL, NULL) == 0)
		return 0;
	return WSAGetLastError();
}

void udp_batch_flush(struct udp_batch *b)
{
	if (!b->n)
		return;
	if (b->n > 1 && uso) {
		int err = send_uso(b);

		if (!err)
			goto done;
		if (err == WSAEINVAL || err == WSAEOPNOTSUPP ||
		    err == WSAENOPROTOOPT)
			uso = 0; /* refused: one datagram a call from now on */
		/* any failure: this batch one datagram a call, so it loses
		 * what a datagram at a time would, not all of it */
	}
	for (size_t off = 0; off < b->len; off += b->seg) {
		size_t len = b->len - off < b->seg ? b->len - off : b->seg;

		os_sendto(b->fd, AF_UNSPEC, b->buf + off, len,
			  (struct sockaddr *)&b->dst, b->dstlen);
	}
done:
	b->n = 0;
	b->len = 0;
}
