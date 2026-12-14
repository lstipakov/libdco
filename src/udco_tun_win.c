// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's tun on Windows: an ovpn-dco-win device in packet mode
 *
 * A read on the device returns whole IP packets back to back, each padded
 * to 4 bytes; each one's length is in its IP header.  PKT_READS reads stay posted; the
 * driver fills them in the order they were posted, so they are consumed in
 * that order and each is posted again once drained.  They may complete out
 * of order, so they share one manual-reset event, reset only when the
 * oldest is found pending: a later read done early does not keep it set.  Packets for the OS gather in one buffer that a write hands over
 * at the end of each event pass.  The driver refuses a write
 * whole for one bad packet, so each packet is checked as it is queued.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <winsock2.h>
#include <windows.h>
#include <winioctl.h>
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "win/ovpn-dco.h"
#include "udco_tun_win.h"

#define PKT_MTU 1500 /* the most the driver takes or gives */

/* The length in the IP header of @pkt, of which @avail bytes are at hand:
 * IPv4 total length or 40 + IPv6 payload length; 0 for anything else or
 * a length shorter than the header
 */
static size_t ip_len(const uint8_t *pkt, size_t avail)
{
	size_t len;

	switch (avail >= 1 ? pkt[0] >> 4 : 0) {
	case 4:
		if (avail < 4)
			return 0;
		len = (size_t)pkt[2] << 8 | pkt[3];
		return len >= 20 ? len : 0;
	case 6:
		if (avail < 6)
			return 0;
		return 40 + ((size_t)pkt[4] << 8 | pkt[5]);
	default:
		return 0;
	}
}
#define PKT_RDBUF 0x10000
#define PKT_WRBUF 0x10000 /* the driver takes at most 256 KB */
#define PKT_CALL_MS 10000

struct pkt_read {
	OVERLAPPED ov;
	uint8_t *buf;
	DWORD len, off; /* records [off, len) are left */
	bool done; /* completed: being consumed */
	bool posted; /* the driver may write into buf */
};

struct pkt_dev {
	HANDLE dev;
	struct pkt_read rd[PKT_READS];
	unsigned int next; /* the read to consume next */
	HANDLE ev; /* every read signals it */
	uint8_t *wbuf;
	size_t wlen;
	bool dead;
};

static int pkt_err(DWORD err)
{
	switch (err) {
	case ERROR_ALREADY_INITIALIZED:
		return EALREADY;
	case ERROR_INVALID_FUNCTION:
	case ERROR_NOT_SUPPORTED:
	case ERROR_BAD_COMMAND:
		return EOPNOTSUPP;
	case ERROR_INVALID_PARAMETER:
	case ERROR_INSUFFICIENT_BUFFER:
		return EINVAL;
	case ERROR_NOT_ENOUGH_MEMORY:
	case ERROR_NO_SYSTEM_RESOURCES:
		return ENOMEM;
	default:
		return EIO;
	}
}

/* One synchronous ioctl, or a write when @code is 0, with its own event:
 * 0, or a negative errno
 */
static int pkt_call(HANDLE dev, DWORD code, const void *in, DWORD inlen,
		    void *out, DWORD outlen, DWORD *done)
{
	BOOL ok;
	OVERLAPPED ov = { 0 };
	DWORD n = 0;
	BOOL timed_out = FALSE;
	int ret = 0;

	ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!ov.hEvent)
		return -ENOMEM;
	if (code)
		ok = DeviceIoControl(dev, code, (void *)in, inlen, out, outlen,
				     NULL, &ov);
	else
		ok = WriteFile(dev, in, inlen, NULL, &ov);
	if (!ok && GetLastError() != ERROR_IO_PENDING) {
		ret = -pkt_err(GetLastError());
	} else {
		if (WaitForSingleObject(ov.hEvent, PKT_CALL_MS) ==
		    WAIT_TIMEOUT) {
			CancelIoEx(dev, &ov);
			timed_out = TRUE;
		}
		if (!GetOverlappedResult(dev, &ov, &n, TRUE))
			ret = timed_out ? -ETIMEDOUT : -pkt_err(GetLastError());
	}
	CloseHandle(ov.hEvent);
	if (done)
		*done = n;
	return ret;
}

static int read_post(struct pkt_dev *d, struct pkt_read *r)
{
	r->done = false;
	r->len = r->off = 0;
	if (!ReadFile(d->dev, r->buf, PKT_RDBUF, NULL, &r->ov) &&
	    GetLastError() != ERROR_IO_PENDING) {
		r->posted = false;
		return -pkt_err(GetLastError());
	}
	r->posted = true;
	return 0;
}

struct pkt_dev *pkt_open(HANDLE dev)
{
	OVPN_SET_MODE m = { .Mode = OVPN_MODE_PKT };
	struct pkt_dev *d = calloc(1, sizeof(*d));
	int ret;

	if (!d) {
		CloseHandle(dev);
		errno = ENOMEM;
		return NULL;
	}
	d->dev = dev;
	ret = pkt_call(dev, OVPN_IOCTL_SET_MODE, &m, sizeof(m), NULL, 0, NULL);
	if (ret < 0)
		goto err;

	d->wbuf = malloc(PKT_WRBUF);
	d->ev = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!d->wbuf || !d->ev) {
		ret = -ENOMEM;
		goto err;
	}
	for (int i = 0; i < PKT_READS; i++) {
		struct pkt_read *r = &d->rd[i];

		r->buf = malloc(PKT_RDBUF);
		r->ov.hEvent = d->ev;
		if (!r->buf) {
			ret = -ENOMEM;
			goto err;
		}
		ret = read_post(d, r);
		if (ret < 0)
			goto err;
	}
	return d;

err:
	pkt_close(d);
	errno = -ret;
	return NULL;
}

void pkt_close(struct pkt_dev *d)
{
	if (!d)
		return;
	/* the driver writes into a posted read's buffer until it ends; the
	 * shared event cannot tell which read ended, so look at each
	 */
	CancelIoEx(d->dev, NULL);
	for (int i = 0; i < PKT_READS; i++) {
		struct pkt_read *r = &d->rd[i];

		while (r->posted && !r->done && !HasOverlappedIoCompleted(&r->ov))
			Sleep(1);
		free(r->buf);
	}
	if (d->ev)
		CloseHandle(d->ev);
	CloseHandle(d->dev);
	free(d->wbuf);
	free(d);
}

int pkt_alive(const struct pkt_dev *d)
{
	return !d->dead;
}

size_t pkt_read(struct pkt_dev *d, uint8_t *buf, size_t cap)
{
	while (!d->dead) {
		struct pkt_read *r = &d->rd[d->next];
		DWORD n;

		if (!r->done) {
			if (!GetOverlappedResult(d->dev, &r->ov, &n, FALSE)) {
				if (GetLastError() == ERROR_IO_INCOMPLETE) {
					/* reset, then look again: a completion
					 * from here on sets it anew
					 */
					ResetEvent(d->ev);
					if (HasOverlappedIoCompleted(&r->ov))
						continue;
					return 0;
				}
				/* aborted (the mode ended) or failed */
				r->posted = false;
				d->dead = true;
				return 0;
			}
			r->done = true;
			r->len = n;
			r->off = 0;
		}
		if (r->off < r->len) {
			const uint8_t *pkt = r->buf + r->off;
			size_t left = r->len - r->off;
			size_t len = ip_len(pkt, left);
			size_t rec = OVPN_PKT_RECORD_SIZE(len);

			if (!len || len > left) {
				r->off = r->len; /* malformed: drop the rest */
				continue;
			}
			r->off = rec < left ? r->off + (DWORD)rec : r->len;
			if (len > cap)
				continue; /* dropped */
			memcpy(buf, pkt, len);
			return len;
		}
		/* drained: post it again, go on with the next */
		if (read_post(d, r) < 0) {
			d->dead = true;
			return 0;
		}
		d->next = (d->next + 1) % PKT_READS;
	}
	ResetEvent(d->ev); /* gone: nothing to wake for */
	return 0;
}

/* What the driver accepts: one bad packet would fail the whole write.
 * Its IP length must be its real one, which the driver walks the buffer by.
 */
static bool pkt_valid(const uint8_t *pkt, size_t len)
{
	return len <= PKT_MTU && ip_len(pkt, len) == len;
}

int pkt_write(struct pkt_dev *d, const uint8_t *pkt, size_t len)
{
	size_t rec = OVPN_PKT_RECORD_SIZE(len);

	if (d->dead)
		return -ENODEV;
	if (!pkt_valid(pkt, len))
		return -EINVAL;
	if (d->wlen + rec > PKT_WRBUF)
		pkt_flush(d);
	memcpy(d->wbuf + d->wlen, pkt, len);
	memset(d->wbuf + d->wlen + len, 0, rec - len);
	d->wlen += rec;
	return 0;
}

void pkt_flush(struct pkt_dev *d)
{
	if (!d->wlen || d->dead)
		return;
	/* ERROR_INVALID_PARAMETER would drop the batch; pkt_valid() keeps
	 * that from happening.  Anything else: the device is gone
	 */
	int ret = pkt_call(d->dev, 0, d->wbuf, (DWORD)d->wlen, NULL, 0, NULL);

	if (ret < 0 && ret != -EINVAL)
		d->dead = true;
	d->wlen = 0;
}

int pkt_handles(const struct pkt_dev *d, HANDLE *h, int max)
{
	if (d->dead || max < 1)
		return 0;
	h[0] = d->ev;
	return 1;
}
