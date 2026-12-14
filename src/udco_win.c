// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's Windows half: the tun is an ovpn-dco-win device in packet
 * mode (udco_tun_win.c), the tick a threadpool timer, and the socket drain
 * one recvmsg() at a time, which URO may fill with several datagrams
 *
 * The timer sets dco->ev, the context's event, and the device its own read
 * event, which udco_wait_handles() adds: there is no backend fd.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <errno.h>
#include <stdlib.h>

#include "udco_os.h"
#include "udco_tun_win.h"
#include "udco_udp.h"

struct udco_os {
	/* The timer ticks by setting the context's event (dco->ev) */
	PTP_TIMER timer;
	int64_t next_tick; /* ms, os_now_ms() */
	struct pkt_dev *pkt; /* the tun: ovpn-dco-win in packet mode */
};

/* Windows has no tun fd */
void ldco_userspace_set_tun_fd(int fd)
{
	(void)fd;
}

void ldco_userspace_defer_tun(void)
{
}

int ldco_userspace_attach_tun_fd(int fd)
{
	(void)fd;
	return -EOPNOTSUPP;
}

static VOID CALLBACK timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx,
			      PTP_TIMER timer)
{
	(void)inst;
	(void)timer;
	SetEvent(ctx);
}

/* dco->ev is up: ldco_events_init() runs first on Windows */
int udco_os_init(struct ldco_context *dco, struct udco_os **os)
{
	struct udco_os *o = calloc(1, sizeof(*o));
	FILETIME due;
	ULARGE_INTEGER t;

	if (!o)
		return -ENOMEM;
	o->timer = CreateThreadpoolTimer(timer_cb, dco->ev, NULL);
	if (!o->timer) {
		free(o);
		return -ENOMEM;
	}
	/* negative: relative, in 100 ns */
	t.QuadPart = (ULONGLONG)-10000000LL;
	due.dwLowDateTime = t.LowPart;
	due.dwHighDateTime = t.HighPart;
	o->next_tick = os_now_ms() + 1000;
	SetThreadpoolTimer(o->timer, &due, 1000, 0);
	*os = o;
	return 0;
}

void udco_os_free(struct ldco_context *dco, struct udco_os *o)
{
	(void)dco;
	if (!o)
		return;
	SetThreadpoolTimer(o->timer, NULL, 0, 0);
	WaitForThreadpoolTimerCallbacks(o->timer, TRUE);
	CloseThreadpoolTimer(o->timer);
	pkt_close(o->pkt);
	free(o);
}

bool udco_os_tun_up(const struct udco_os *o)
{
	return o->pkt && pkt_alive(o->pkt);
}

int udco_os_tun_write(struct udco_os *o, const uint8_t *pkt, size_t len)
{
	return pkt_write(o->pkt, pkt, len);
}

void udco_os_flush(struct udco_os *o)
{
	if (o->pkt)
		pkt_flush(o->pkt);
}

int udco_get_fd(struct ldco_context *dco)
{
	(void)dco;
	return -1; /* the backend sets dco->ev instead */
}

int udco_attach_dev(struct ldco_context *dco, HANDLE dev)
{
	struct udco_os *o = udco_os_of(dco);

	pkt_close(o->pkt);
	o->pkt = pkt_open(dev);
	return o->pkt ? 0 : -errno;
}

int udco_wait_handles(struct ldco_context *dco, HANDLE *h, int max)
{
	struct udco_os *o = udco_os_of(dco);

	return o->pkt ? pkt_handles(o->pkt, h, max) : 0;
}

int udco_process_events(struct ldco_context *dco)
{
	struct udco_os *o = udco_os_of(dco);
	int64_t now = os_now_ms();
	uint8_t pkt[UDCO_MAX_PKT];
	size_t len;
	int burst = 0;

	while (burst++ < UDCO_TX_BURST && o->pkt &&
	       (len = pkt_read(o->pkt, pkt, sizeof(pkt))) > 0)
		udco_tun_tx(dco, pkt, len);
	/* a burst left more: come back */
	if (burst > UDCO_TX_BURST)
		SetEvent(dco->ev);

	if (now >= o->next_tick) {
		/* after a sleep, tick once, not once per missed second */
		o->next_tick = now - o->next_tick > 1000 ? now + 1000 :
							   o->next_tick + 1000;
		udco_timer_tick(dco);
	}
	if (o->pkt && !pkt_alive(o->pkt))
		return -ENODEV; /* the device is gone: no tunnel any more */
	return 0;
}

/* Winsock has no recvmmsg(); URO may coalesce datagrams instead */
int udco_rx_socket(struct ldco_context *dco, int socket_fd,
		   udco_control_cb on_control, void *user_data)
{
	static uint8_t buf[UDP_RECV_MAX];
	int total = 0;

	while (total < UDCO_RX_CAP) {
		struct sockaddr_storage src;
		socklen_t srclen = sizeof(src);
		size_t seg;
		ssize_t n = udp_recv(socket_fd, buf, sizeof(buf),
				     (struct sockaddr *)&src, &srclen, &seg);

		if (n < 0) {
			/* a datagram larger than buf: dropped, go on */
			if (errno == EMSGSIZE) {
				total++;
				continue;
			}
			return errno == EWOULDBLOCK ? total : -errno;
		}
		total += udco_rx_split(dco, socket_fd, buf, (size_t)n, seg,
				       (struct sockaddr *)&src, srclen,
				       on_control, user_data);
	}
	return total;
}
