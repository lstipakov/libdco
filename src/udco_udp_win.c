// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's UDP offload on Windows: USO (UDP_SEND_MSG_SIZE) on
 * send
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <string.h>

#include "udco_udp.h"

#include <mswsock.h> /* after winsock2.h */

#ifndef UDP_SEND_MSG_SIZE /* ws2ipdef.h, Windows 10 2004 */
#define UDP_SEND_MSG_SIZE 2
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
