// SPDX-License-Identifier: MPL-2.0
/*
 * udco_tun_win.c against a scripted ovpn-dco-win device in packet mode: the
 * reads in flight, records packed per read, padding, write batches and the
 * checks that keep the driver from refusing one.  Windows only.
 */

#include <winsock2.h>
#include <windows.h>
#include <winioctl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "win/ovpn-dco.h"

static BOOL fake_ioctl(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD,
		       LPOVERLAPPED);
static BOOL fake_read(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static BOOL fake_write(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
static BOOL fake_result(HANDLE, LPOVERLAPPED, LPDWORD, BOOL);
static BOOL fake_cancel(HANDLE, LPOVERLAPPED);

#define DeviceIoControl fake_ioctl
#define ReadFile fake_read
#define WriteFile fake_write
#define GetOverlappedResult fake_result
#define CancelIoEx fake_cancel
#include "../src/udco_tun_win.c"
#undef DeviceIoControl
#undef ReadFile
#undef WriteFile
#undef GetOverlappedResult
#undef CancelIoEx

#define CHECK(c)                                                         \
	do {                                                             \
		if (!(c)) {                                              \
			printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); \
			return 1;                                        \
		}                                                        \
	} while (0)

/* One request the fake device knows of */
struct req {
	OVERLAPPED *ov;
	uint8_t *buf;
	DWORD cap, n, err;
	bool pending;
	int seq; /* order posted */
};

static struct req reqs[16];
static int nreqs, seq;
static int mode_sets;
static uint8_t written[0x10000];
static DWORD written_len;
static int writes;

static struct req *req_for(OVERLAPPED *ov)
{
	for (int i = 0; i < nreqs; i++)
		if (reqs[i].ov == ov)
			return &reqs[i];
	reqs[nreqs].ov = ov;
	return &reqs[nreqs++];
}

static BOOL complete(struct req *r, DWORD n, DWORD err)
{
	r->pending = false;
	r->ov->Internal = 0; /* not STATUS_PENDING */
	r->n = n;
	r->err = err;
	SetEvent(r->ov->hEvent);
	return TRUE;
}

static BOOL fake_ioctl(HANDLE dev, DWORD code, LPVOID in, DWORD inlen,
		       LPVOID out, DWORD outlen, LPDWORD ret, LPOVERLAPPED ov)
{
	struct req *r = req_for(ov);

	(void)dev;
	(void)inlen;
	(void)ret;
	ResetEvent(ov->hEvent);
	r->buf = out;
	r->cap = outlen;
	switch (code) {
	case OVPN_IOCTL_GET_VERSION: {
		OVPN_VERSION v = { 3, 1, 0 };

		memcpy(out, &v, sizeof(v));
		return complete(r, sizeof(v), 0);
	}
	case OVPN_IOCTL_SET_MODE:
		if (mode_sets++ ||
		    ((OVPN_SET_MODE *)in)->Mode != OVPN_MODE_PKT) {
			SetLastError(ERROR_ALREADY_INITIALIZED);
			return FALSE;
		}
		return complete(r, 0, 0);
	}
	SetLastError(ERROR_BAD_COMMAND);
	return FALSE;
}

static BOOL fake_read(HANDLE dev, LPVOID buf, DWORD len, LPDWORD ret,
		      LPOVERLAPPED ov)
{
	struct req *r = req_for(ov);

	(void)dev;
	(void)ret;
	ResetEvent(ov->hEvent);
	r->buf = buf;
	r->cap = len;
	r->pending = true;
	r->seq = seq++;
	ov->Internal = STATUS_PENDING;
	SetLastError(ERROR_IO_PENDING);
	return FALSE;
}

static BOOL fake_write(HANDLE dev, LPCVOID buf, DWORD len, LPDWORD ret,
		       LPOVERLAPPED ov)
{
	struct req *r = req_for(ov);

	(void)dev;
	(void)ret;
	ResetEvent(ov->hEvent);
	memcpy(written + written_len, buf, len);
	written_len += len;
	writes++;
	return complete(r, len, 0);
}

static BOOL fake_result(HANDLE dev, LPOVERLAPPED ov, LPDWORD n, BOOL wait)
{
	struct req *r = req_for(ov);

	(void)dev;
	if (r->pending) {
		if (wait) /* nothing completes it: a hang in a real test */
			return FALSE;
		SetLastError(ERROR_IO_INCOMPLETE);
		return FALSE;
	}
	*n = r->n;
	if (r->err) {
		SetLastError(r->err);
		return FALSE;
	}
	return TRUE;
}

static BOOL fake_cancel(HANDLE dev, LPOVERLAPPED ov)
{
	(void)dev;
	(void)ov;
	for (int i = 0; i < nreqs; i++)
		if (reqs[i].pending)
			complete(&reqs[i], 0, ERROR_OPERATION_ABORTED);
	return TRUE;
}

/* The pending read posted @nth after the oldest */
static struct req *pending_read(int nth)
{
	struct req *o = NULL;
	int last = -1;

	for (int k = 0; k <= nth; k++) {
		o = NULL;
		for (int i = 0; i < nreqs; i++)
			if (reqs[i].pending && reqs[i].seq > last &&
			    (!o || reqs[i].seq < o->seq))
				o = &reqs[i];
		last = o->seq;
	}
	return o;
}

static struct req *oldest_read(void)
{
	return pending_read(0);
}

/* An IPv4 packet of @len bytes, its length in its header, byte i from the
 * 5th on being @first + i
 */
static void make_pkt(uint8_t *p, USHORT len, uint8_t first)
{
	p[0] = 0x45;
	p[1] = 0;
	p[2] = (uint8_t)(len >> 8);
	p[3] = (uint8_t)len;
	for (USHORT i = 4; i < len; i++)
		p[i] = (uint8_t)(first + i);
}

/* Fill read @r with packets of @lens bytes, packet k made with first + k,
 * padding every packet but the last
 */
static void deliver_to(struct req *r, const USHORT *lens, int count,
		       uint8_t first)
{
	DWORD off = 0;

	for (int k = 0; k < count; k++) {
		make_pkt(r->buf + off, lens[k], (uint8_t)(first + k));
		off += k + 1 < count ? (DWORD)OVPN_PKT_RECORD_SIZE(lens[k]) :
				       lens[k];
	}
	complete(r, off, 0);
}

static void deliver(const USHORT *lens, int count, uint8_t first)
{
	deliver_to(oldest_read(), lens, count, first);
}

static bool is_pkt(const uint8_t *p, size_t len, uint8_t first)
{
	uint8_t want[1500];

	make_pkt(want, (USHORT)len, first);
	return !memcmp(p, want, len);
}

static HANDLE fake_dev(void)
{
	return CreateEventW(NULL, TRUE, FALSE, NULL);
}

int main(void)
{
	static const USHORT three[] = { 21, 1500, 63 };
	static const USHORT one[] = { 40 };
	uint8_t buf[4096], pkt[1501];
	HANDLE h[8];
	struct pkt_dev *d;

	mode_sets = 1; /* the mode is set already */
	CHECK(!pkt_open(fake_dev()) && errno == EALREADY);
	mode_sets = 0;
	nreqs = 0;

	d = pkt_open(fake_dev());
	CHECK(d && pkt_alive(d));
	CHECK(pkt_handles(d, h, 8) == 1);
	CHECK(pkt_handles(d, h, 0) == 0);
	CHECK(pkt_read(d, buf, sizeof(buf)) == 0); /* nothing yet */

	/* three records in the first read, one in the second */
	deliver(three, 3, 10);
	deliver(one, 1, 50);
	CHECK(pkt_read(d, buf, sizeof(buf)) == 21 && is_pkt(buf, 21, 10));
	CHECK(pkt_read(d, buf, sizeof(buf)) == 1500 && is_pkt(buf, 1500, 11));
	CHECK(pkt_read(d, buf, sizeof(buf)) == 63 && is_pkt(buf, 63, 12));
	CHECK(pkt_read(d, buf, sizeof(buf)) == 40 && is_pkt(buf, 40, 50));
	CHECK(pkt_read(d, buf, sizeof(buf)) == 0);
	/* both drained reads went back to the driver */
	int pending = 0;
	for (int i = 0; i < nreqs; i++)
		pending += reqs[i].pending;
	CHECK(pending == PKT_READS);

	/* the second read completes first: nothing until the first does, and
	 * the event is not left set
	 */
	struct req *second = pending_read(1);

	deliver_to(second, one, 1, 70);
	CHECK(WaitForSingleObject(h[0], 0) == WAIT_OBJECT_0);
	CHECK(pkt_read(d, buf, sizeof(buf)) == 0);
	CHECK(WaitForSingleObject(h[0], 0) == WAIT_TIMEOUT);
	deliver(one, 1, 60);
	CHECK(WaitForSingleObject(h[0], 0) == WAIT_OBJECT_0);
	CHECK(pkt_read(d, buf, sizeof(buf)) == 40 && is_pkt(buf, 40, 60));
	CHECK(pkt_read(d, buf, sizeof(buf)) == 40 && is_pkt(buf, 40, 70));
	CHECK(pkt_read(d, buf, sizeof(buf)) == 0);

	/* B completes while A is consumed: reposting A resets the shared
	 * event, so B must be found by looking, not by the event
	 */
	static const USHORT two[] = { 40, 40 };

	deliver(two, 2, 80);
	CHECK(pkt_read(d, buf, sizeof(buf)) == 40 && is_pkt(buf, 40, 80));
	deliver_to(pending_read(0), one, 1, 90); /* B, the next pending */
	CHECK(pkt_read(d, buf, sizeof(buf)) == 40 && is_pkt(buf, 40, 81));
	CHECK(pkt_read(d, buf, sizeof(buf)) == 40 && is_pkt(buf, 40, 90));
	CHECK(pkt_read(d, buf, sizeof(buf)) == 0);
	CHECK(WaitForSingleObject(h[0], 0) == WAIT_TIMEOUT);

	/* a packet larger than the caller's buffer is dropped */
	deliver(three, 3, 10);
	CHECK(pkt_read(d, buf, 100) == 21);
	CHECK(pkt_read(d, buf, 100) == 63 && is_pkt(buf, 63, 12));

	/* a packet whose IP length runs past the read: the rest is dropped */
	struct req *bad = oldest_read();

	make_pkt(bad->buf, 40, 1);
	make_pkt(bad->buf + 40, 100, 2);
	complete(bad, 40 + 60, 0);
	CHECK(pkt_read(d, buf, sizeof(buf)) == 40 && is_pkt(buf, 40, 1));
	CHECK(pkt_read(d, buf, sizeof(buf)) == 0);

	/* writes: checked, padded, batched until the flush */
	memset(pkt, 0, sizeof(pkt));
	make_pkt(pkt, 19, 0);
	CHECK(pkt_write(d, pkt, 19) == -EINVAL); /* short */
	make_pkt(pkt, 1501, 0);
	CHECK(pkt_write(d, pkt, 1501) == -EINVAL); /* over the MTU */
	make_pkt(pkt, 30, 0);
	CHECK(pkt_write(d, pkt, 21) == -EINVAL); /* IP length is not its own */
	CHECK(pkt_write(d, pkt, 31) == -EINVAL);
	memset(pkt, 0, 64);
	pkt[0] = 0x60;
	CHECK(pkt_write(d, pkt, 39) == -EINVAL); /* short for IPv6 */
	pkt[0] = 0x15;
	CHECK(pkt_write(d, pkt, 40) == -EINVAL); /* no IP version */
	make_pkt(pkt, 21, 0);
	CHECK(pkt_write(d, pkt, 21) == 0);
	memset(pkt, 0, 64);
	pkt[0] = 0x60;
	pkt[5] = 8; /* payload length */
	CHECK(pkt_write(d, pkt, 48) == 0);
	CHECK(writes == 0);
	pkt_flush(d);
	CHECK(writes == 1);
	/* bare packets, the first padded to 4 bytes, the last not */
	CHECK(written_len == OVPN_PKT_RECORD_SIZE(21) + 48);
	CHECK(written[0] == 0x45 && written[3] == 21 && written[21] == 0);
	CHECK(written[OVPN_PKT_RECORD_SIZE(21)] == 0x60);
	pkt_flush(d); /* nothing queued: no call */
	CHECK(writes == 1);

	/* a full batch goes out by itself */
	written_len = 0;
	make_pkt(pkt, 1500, 0);
	for (int i = 0; i < 50; i++)
		CHECK(pkt_write(d, pkt, 1500) == 0);
	CHECK(writes == 2 && written_len <= PKT_WRBUF);

	/* the mode ended: reads abort, the device is dead */
	fake_cancel(NULL, NULL);
	CHECK(pkt_read(d, buf, sizeof(buf)) == 0 && !pkt_alive(d));
	CHECK(pkt_handles(d, h, 8) == 0);
	CHECK(pkt_write(d, pkt, 1500) == -ENODEV);
	pkt_close(d);

	printf("udco tun: ok\n");
	return 0;
}
