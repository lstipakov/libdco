// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's UDP batching on Windows: USO on send, URO on receive
 *
 * A data packet is queued, not sent, while it can join the batch: same
 * socket, same destination, the size of those before it or shorter (which
 * ends the batch).  A batch goes out as one WSASendMsg() with
 * UDP_SEND_MSG_SIZE, which the stack cuts into the datagrams again.  A
 * stack that refuses USO gets one sendto() per datagram from then on.
 *
 * On receive, URO lets the stack hand over several datagrams from one
 * source in one buffer, with their size in a UDP_COALESCED_INFO control
 * message; without it each receive holds one datagram, as before.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <string.h>

#include "win/udco_udp.h"

#include <mswsock.h> /* after winsock2.h */

#ifndef UDP_SEND_MSG_SIZE /* ws2ipdef.h, Windows 10 2004 */
#define UDP_SEND_MSG_SIZE 2
#define UDP_RECV_MAX_COALESCED_SIZE 3
#define UDP_COALESCED_INFO 3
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

int udp_enable_uro(int fd)
{
	DWORD max = UDP_RECV_MAX - 0x100; /* under the buffer, with room */

	/* refused on stacks without URO: receives stay one datagram each */
	return setsockopt(os_sock(fd), IPPROTO_UDP,
			  UDP_RECV_MAX_COALESCED_SIZE, (const char *)&max,
			  sizeof(max)) == 0 ? 0 : -1;
}

static LPFN_WSARECVMSG recvmsg_fn(SOCKET s)
{
	static LPFN_WSARECVMSG fn;
	static int looked;
	GUID id = WSAID_WSARECVMSG;
	DWORD n;

	if (!looked) {
		looked = 1;
		if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &id,
			     sizeof(id), &fn, sizeof(fn), &n, NULL, NULL) != 0)
			fn = NULL;
	}
	return fn;
}

ssize_t udp_recv(int fd, uint8_t *buf, size_t cap, struct sockaddr *src,
		 socklen_t *srclen, size_t *seg)
{
	SOCKET s = os_sock(fd);
	LPFN_WSARECVMSG fn = recvmsg_fn(s);
	char ctrl[WSA_CMSG_SPACE(sizeof(DWORD))];
	WSABUF wb = { .len = (ULONG)cap, .buf = (char *)buf };
	WSAMSG msg = {
		.name = src,
		.namelen = *srclen,
		.lpBuffers = &wb,
		.dwBufferCount = 1,
		.Control = { .len = sizeof(ctrl), .buf = ctrl },
	};
	DWORD n = 0;

	if (!fn) {
		ssize_t r = os_recvfrom(fd, buf, cap, src, srclen);

		*seg = r > 0 ? (size_t)r : 0;
		return r;
	}
	if (fn(s, &msg, &n, NULL, NULL) != 0)
		return os_fail();
	*srclen = msg.namelen;
	*seg = n;
	for (WSACMSGHDR *c = WSA_CMSG_FIRSTHDR(&msg); c;
	     c = WSA_CMSG_NXTHDR(&msg, c)) {
		DWORD size;

		if (c->cmsg_level != IPPROTO_UDP ||
		    c->cmsg_type != UDP_COALESCED_INFO)
			continue;
		memcpy(&size, WSA_CMSG_DATA(c), sizeof(size));
		if (size > 0 && size < n)
			*seg = size;
	}
	return (ssize_t)n;
}
