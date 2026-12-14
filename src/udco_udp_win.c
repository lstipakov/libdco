// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's UDP offload on Windows: USO (UDP_SEND_MSG_SIZE) on send,
 * URO (UDP_RECV_MAX_COALESCED_SIZE) on receive
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <string.h>

#include "udco_udp.h"

#include <mswsock.h> /* after winsock2.h */

#ifndef UDP_SEND_MSG_SIZE /* ws2ipdef.h, Windows 10 2004 */
#define UDP_SEND_MSG_SIZE 2
#define UDP_RECV_MAX_COALESCED_SIZE 3
#define UDP_COALESCED_INFO 3
#endif

static int uso = -1; /* unknown until the first batch, 0 once refused */

/* A stack before Windows 10 2004 has no USO: ask it first */
int udp_can_segment(int fd)
{
	if (uso < 0) {
		DWORD v;
		int l = sizeof(v);

		uso = getsockopt(os_sock(fd), IPPROTO_UDP, UDP_SEND_MSG_SIZE,
				 (char *)&v, &l) == 0;
	}
	return uso;
}

void udp_segment_off(void)
{
	uso = 0;
}

int udp_send_segmented(struct udp_batch *b)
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
	int err;

	c->cmsg_len = WSA_CMSG_LEN(sizeof(seg));
	c->cmsg_level = IPPROTO_UDP;
	c->cmsg_type = UDP_SEND_MSG_SIZE;
	memcpy(WSA_CMSG_DATA(c), &seg, sizeof(seg));
	if (WSASendMsg(os_sock(b->fd), &msg, 0, &sent, NULL, NULL) == 0)
		return 0;
	err = WSAGetLastError();
	if (err == WSAEOPNOTSUPP || err == WSAENOPROTOOPT) {
		uso = 0;
		return -1;
	}
	return err == WSAEINVAL || err == WSAEMSGSIZE ? -2 : -1;
}

int udp_enable_gro(int fd)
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
