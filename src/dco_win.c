// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — Windows backend: ovpn-dco-win
 *
 * Drives the ovpn-dco-win driver through its device handle, using the
 * multisocket ABI (OVPN_IOCTL_MP_START_VPN_V3, OVPN_IOCTL_MP_NEW_PEER_V3,
 * OVPN_MP_CONTROL_HDR_V3).  The driver owns the UDP sockets and the data
 * plane; control packets reach userspace as overlapped ReadFile()s on the
 * handle, each prefixed with OVPN_MP_CONTROL_HDR_V3, and leave as
 * WriteFile()s with the same header.  Driver events (peer deleted, key
 * rotation, float) complete a pending OVPN_IOCTL_NOTIFY_EVENT.
 *
 * The read and the notify ioctl are always outstanding, and both signal one
 * manual-reset event: ldco_get_wait_handle() returns it, and
 * ldco_process_events() resets it, then finishes and re-posts whichever of
 * the two completed.  Resetting first loses nothing: an operation that
 * completes later sets the event again.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winioctl.h>
#include <initguid.h> /* define, not declare, the two GUIDs below */
#include <devguid.h> /* GUID_DEVCLASS_NET */
#ifdef __MINGW32__
#include <ddk/ndisguid.h> /* GUID_DEVINTERFACE_NET */
#else
#include <ndisguid.h>
#endif
#include <setupapi.h>
#include <cfgmgr32.h>
#include <iphlpapi.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "win/ovpn-dco.h"
#include "libdco.h"

/* The reference string of each adapter's own device interface */
#define DCO_INTERFACE_REF  L"ovpn-dco"
#define DCO_VERSION_DEVICE "\\\\.\\ovpn-dco-ver"

/* What the driver queues for a read: bufferpool.h's rx packet buffer */
#define DCO_RX_BUF 2048

/* Completions handled per ldco_process_events() call before yielding */
#define DCO_EVENT_BUDGET 64

/* How long ldco_free() waits for a cancelled request */
#define DCO_DRAIN_MS 5000

/* How long a synchronous request may take before it is cancelled; the
 * driver's slowest, stopping a socket, waits up to 5 s */
#define DCO_CALL_MS 10000

struct ldco_socket {
	struct ldco_context *dco;
	int id; /* the driver's SocketId */
	int family;
	SOCKADDR_INET local; /* as the driver bound it */
	unsigned int peers; /* created on it, not yet gone */
	bool used;
};

/* Which socket a peer was created on: see peer_sock_add() */
struct peer_sock {
	uint32_t peer_id;
	struct ldco_socket *sock;
};

struct dco_op {
	OVERLAPPED ov;
	bool pending;
};

struct ldco_context {
	HANDLE dev;
	HANDLE ev; /* signaled by the read and the notify ioctl */
	char ifname[3 * NDIS_IF_MAX_STRING_SIZE + 1]; /* friendly name, UTF-8 */
	NET_IFINDEX ifindex;
	struct ldco_callbacks cbs;
	void *user_data;

	struct dco_op rd;
	union {
		OVPN_MP_CONTROL_HDR_V3 hdr; /* for alignment */
		uint8_t buf[sizeof(OVPN_MP_CONTROL_HDR_V3) + DCO_RX_BUF];
	} rbuf;

	struct dco_op nt;
	OVPN_NOTIFY_EVENT notif;

	struct ldco_socket socks[OVPN_MP_MAX_SOCKETS];
	struct peer_sock *peer_socks;
	unsigned int n_peer_socks, cap_peer_socks;
	bool in_events; /* inside ldco_process_events() */
	int failed; /* a request could not be re-posted: the error */
};

static_assert(OVPN_MP_MAX_SOCKETS <= LDCO_MAX_SOCKETS,
	      "the driver allows more sockets than libdco documents");

/* ------------------------------------------------------------------ */
/* Helpers                                                              */
/* ------------------------------------------------------------------ */

static int win_err(DWORD err)
{
	switch (err) {
	case ERROR_FILE_NOT_FOUND:
	case ERROR_PATH_NOT_FOUND:
	case ERROR_DEV_NOT_EXIST:
	case ERROR_DEVICE_REMOVED:
		return ENODEV;
	case ERROR_ACCESS_DENIED:
		return EACCES;
	case ERROR_SHARING_VIOLATION:
	case ERROR_BUSY:
		return EBUSY;
	case ERROR_INVALID_PARAMETER:
	case ERROR_BAD_LENGTH:
	case ERROR_INSUFFICIENT_BUFFER:
		return EINVAL;
	case ERROR_MORE_DATA:
		return EMSGSIZE;
	case ERROR_INVALID_FUNCTION:
	case ERROR_NOT_SUPPORTED:
		return EOPNOTSUPP;
	case ERROR_NOT_ENOUGH_MEMORY:
	case ERROR_OUTOFMEMORY:
	case ERROR_NO_SYSTEM_RESOURCES:
		return ENOMEM;
	case ERROR_ALREADY_EXISTS:
	case ERROR_OBJECT_ALREADY_EXISTS:
		return EEXIST;
	case ERROR_TOO_MANY_NAMES: /* MP_START_VPN_V3: no socket id left */
		return EMFILE;
	case ERROR_INVALID_NETNAME:
		return EADDRNOTAVAIL;
	case ERROR_NOT_FOUND:
		return ENOENT;
	case ERROR_TOO_MANY_OPEN_FILES:
		return EMFILE;
	case ERROR_ADDRESS_ALREADY_ASSOCIATED:
		return EADDRINUSE;
	case ERROR_NETWORK_UNREACHABLE:
		return ENETUNREACH;
	case ERROR_HOST_UNREACHABLE:
		return EHOSTUNREACH;
	case ERROR_ALREADY_INITIALIZED: /* SET_MODE: the mode is already set */
		return EALREADY;
	default:
		return EIO;
	}
}

/*
 * One synchronous request on the overlapped device handle: an ioctl, or a
 * write when @code is 0.  Uses its own event, so it never disturbs the
 * outstanding read and notify ioctl.
 */
static int dev_call(struct ldco_context *dco, DWORD code, const void *in,
		    DWORD inlen, void *out, DWORD outlen, DWORD *done)
{
	OVERLAPPED ov = { 0 };
	DWORD n = 0;
	BOOL ok, timed_out = FALSE;
	int ret = 0;

	ov.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!ov.hEvent)
		return -win_err(GetLastError());

	if (code)
		ok = DeviceIoControl(dco->dev, code, (void *)in, inlen, out,
				     outlen, NULL, &ov);
	else
		ok = WriteFile(dco->dev, in, inlen, NULL, &ov);

	/* ERROR_MORE_DATA still returns data: GetOverlappedResult() counts it */
	if (!ok && GetLastError() != ERROR_IO_PENDING &&
	    GetLastError() != ERROR_MORE_DATA)
		ret = -win_err(GetLastError());
	else {
		if (WaitForSingleObject(ov.hEvent, DCO_CALL_MS) == WAIT_TIMEOUT) {
			CancelIoEx(dco->dev, &ov);
			timed_out = TRUE;
		}
		/* The driver writes into @out until the request ends */
		if (!GetOverlappedResult(dco->dev, &ov, &n, TRUE))
			ret = timed_out ? -ETIMEDOUT :
					  -win_err(GetLastError());
	}
	CloseHandle(ov.hEvent);
	if (done)
		*done = n;
	return ret;
}

static int dev_ioctl(struct ldco_context *dco, DWORD code, const void *in,
		     DWORD inlen)
{
	return dev_call(dco, code, in, inlen, NULL, 0, NULL);
}

static void copy_sockaddr(void *dst, size_t dstlen, const struct sockaddr *sa)
{
	size_t len = 0;

	if (!sa)
		return;
	if (sa->sa_family == AF_INET)
		len = sizeof(struct sockaddr_in);
	else if (sa->sa_family == AF_INET6)
		len = sizeof(struct sockaddr_in6);
	if (len && len <= dstlen)
		memcpy(dst, sa, len);
}

/*
 * Copy @sa into @dst in the form @s's family needs: the driver's dual-stack
 * sockets refuse an AF_INET address (ERROR_INVALID_NETNAME), so an IPv4
 * address becomes IPv4-mapped IPv6 on them, and an IPv4-mapped one becomes
 * plain IPv4 on an IPv4-only socket.
 */
static void copy_peer_addr(const struct ldco_socket *s, void *dst,
			   size_t dstlen, const struct sockaddr *sa)
{
	static const uint8_t mapped[12] = { [10] = 0xff, [11] = 0xff };

	if (s->family == AF_INET6 && sa->sa_family == AF_INET) {
		const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
		struct sockaddr_in6 m = { .sin6_family = AF_INET6,
					  .sin6_port = in->sin_port };

		memcpy(m.sin6_addr.s6_addr, mapped, sizeof(mapped));
		memcpy(m.sin6_addr.s6_addr + 12, &in->sin_addr, 4);
		copy_sockaddr(dst, dstlen, (struct sockaddr *)&m);
	} else if (s->family == AF_INET && sa->sa_family == AF_INET6 &&
		   !memcmp(((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr,
			   mapped, sizeof(mapped))) {
		const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)sa;
		struct sockaddr_in v4 = { .sin_family = AF_INET,
					  .sin_port = in6->sin6_port };

		memcpy(&v4.sin_addr, in6->sin6_addr.s6_addr + 12, 4);
		copy_sockaddr(dst, dstlen, (struct sockaddr *)&v4);
	} else {
		copy_sockaddr(dst, dstlen, sa);
	}
}

static socklen_t sockaddr_len(const void *sa)
{
	switch (((const struct sockaddr *)sa)->sa_family) {
	case AF_INET:
		return sizeof(struct sockaddr_in);
	case AF_INET6:
		return sizeof(struct sockaddr_in6);
	default:
		return 0;
	}
}

static struct ldco_socket *sock_by_id(struct ldco_context *dco, int id)
{
	for (int i = 0; i < OVPN_MP_MAX_SOCKETS; i++)
		if (dco->socks[i].used && dco->socks[i].id == id)
			return &dco->socks[i];
	return NULL;
}

/* ------------------------------------------------------------------ */
/* Outstanding read and notify ioctl                                    */
/* ------------------------------------------------------------------ */

static int post(struct ldco_context *dco, struct dco_op *op)
{
	BOOL ok;

	memset(&op->ov, 0, sizeof(op->ov));
	op->ov.hEvent = dco->ev;

	if (op == &dco->rd)
		ok = ReadFile(dco->dev, dco->rbuf.buf, sizeof(dco->rbuf.buf),
			      NULL, &op->ov);
	else
		ok = DeviceIoControl(dco->dev, OVPN_IOCTL_NOTIFY_EVENT, NULL, 0,
				     &dco->notif, sizeof(dco->notif), NULL,
				     &op->ov);

	/* A request that completes at once still sets the event */
	if (!ok && GetLastError() != ERROR_IO_PENDING)
		return -win_err(GetLastError());
	op->pending = true;
	return 0;
}

/*
 * Finish @op if it has completed.
 *
 * @return  1 and the byte count in @n when it completed, 2 when it
 *          completed with nothing to deliver (an oversized packet, a
 *          cancel), 0 when it is still pending, negative errno when the
 *          device failed
 */
static int finish(struct ldco_context *dco, struct dco_op *op, DWORD *n)
{
	DWORD err;

	if (!op->pending || !HasOverlappedIoCompleted(&op->ov))
		return 0;
	op->pending = false;
	if (GetOverlappedResult(dco->dev, &op->ov, n, FALSE))
		return 1;

	err = GetLastError();
	if (err == ERROR_MORE_DATA || err == ERROR_INSUFFICIENT_BUFFER ||
	    err == ERROR_OPERATION_ABORTED)
		return 2;
	return -win_err(err);
}

/*
 * Cancel @op and wait it out, as the driver writes into it until it ends.
 * False if it is still pending after DCO_DRAIN_MS.
 */
static bool drain(struct ldco_context *dco, struct dco_op *op)
{
	ULONGLONG end = GetTickCount64() + DCO_DRAIN_MS;

	if (!op->pending)
		return true;
	CancelIoEx(dco->dev, &op->ov);
	/* The event is shared, so it cannot tell which request is done */
	while (!HasOverlappedIoCompleted(&op->ov)) {
		if (GetTickCount64() > end)
			return false;
		SleepEx(1, FALSE);
	}
	op->pending = false;
	return true;
}

static void dispatch_control(struct ldco_context *dco, DWORD n)
{
	const OVPN_MP_CONTROL_HDR_V3 *hdr = &dco->rbuf.hdr;
	struct ldco_socket *s;
	socklen_t srclen;

	if (n < sizeof(*hdr) || !dco->cbs.control_rx)
		return;
	srclen = sockaddr_len(&hdr->Remote);
	s = sock_by_id(dco, hdr->SocketId);
	if (!s || !srclen)
		return;

	dco->cbs.control_rx(s, dco->rbuf.buf + sizeof(*hdr), n - sizeof(*hdr),
			    (const struct sockaddr *)&hdr->Remote, srclen,
			    dco->user_data);
}

static void peer_gone(struct ldco_context *dco, uint32_t peer_id);

static void dispatch_notify(struct ldco_context *dco)
{
	const OVPN_NOTIFY_EVENT *e = &dco->notif;

	switch (e->Cmd) {
	case OVPN_CMD_DEL_PEER:
		/* ldco_del_peer() dropped it already, and the id may be
		 * in use again by now */
		if (e->DelPeerReason != OVPN_DEL_PEER_REASON_USERSPACE)
			peer_gone(dco, (uint32_t)e->PeerId);
		if (dco->cbs.peer_del)
			dco->cbs.peer_del((uint32_t)e->PeerId,
					  (ldco_del_peer_reason_t)e->DelPeerReason,
					  dco->user_data);
		break;
	case OVPN_CMD_SWAP_KEYS:
		if (dco->cbs.key_swap_needed)
			dco->cbs.key_swap_needed((uint32_t)e->PeerId, -1,
						 dco->user_data);
		break;
	case OVPN_CMD_FLOAT_PEER:
		/* An unknown family is dropped, as in dispatch_control() */
		if (dco->cbs.peer_float && sockaddr_len(&e->FloatAddress))
			dco->cbs.peer_float((uint32_t)e->PeerId,
					    (const struct sockaddr *)&e->FloatAddress,
					    sockaddr_len(&e->FloatAddress),
					    dco->user_data);
		break;
	}
}

/* ------------------------------------------------------------------ */
/* Adapters                                                             */
/* ------------------------------------------------------------------ */

/*
 * Each ovpn-dco-win adapter registers its own GUID_DEVINTERFACE_NET
 * interface, with the reference string "ovpn-dco", and its device is
 * exclusive: one handle at a time.  ldco_new() opens an adapter through
 * that interface.  The global \\.\ovpn-dco link names only one adapter,
 * so it fails as soon as that one is in use, while others are free.
 */

/* The path of the "ovpn-dco" interface of device @instid, malloc()ed */
static WCHAR *adapter_path(const WCHAR *instid)
{
	WCHAR *list = NULL, *path = NULL;
	CONFIGRET cr;
	ULONG len;

	/* The list can grow between the two calls: size it again then */
	do {
		free(list);
		list = NULL;
		if (CM_Get_Device_Interface_List_SizeW(
			    &len, (LPGUID)&GUID_DEVINTERFACE_NET,
			    (DEVINSTID_W)instid,
			    CM_GET_DEVICE_INTERFACE_LIST_PRESENT) != CR_SUCCESS ||
		    len < 2)
			return NULL;
		list = malloc(len * sizeof(*list));
		if (!list)
			return NULL;
		cr = CM_Get_Device_Interface_ListW(
			(LPGUID)&GUID_DEVINTERFACE_NET, (DEVINSTID_W)instid, list,
			len, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
	} while (cr == CR_BUFFER_SMALL);
	if (cr == CR_SUCCESS) {
		/* a list of strings, ended by an empty one */
		for (WCHAR *p = list; *p; p += wcslen(p) + 1) {
			const WCHAR *ref = wcsrchr(p, L'\\');

			if (ref && !_wcsicmp(ref + 1, DCO_INTERFACE_REF)) {
				path = _wcsdup(p);
				break;
			}
		}
	}
	free(list);
	return path;
}

/* An adapter's names: its GUID (NetCfgInstanceId) and its friendly name */
struct adapter_id {
	WCHAR guid[40]; /* "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}", NUL, and
			 * one more so that the stored NUL always fits */
	NET_LUID luid;
	WCHAR alias[NDIS_IF_MAX_STRING_SIZE + 1];
};

/* "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" to a GUID */
static bool parse_guid(const WCHAR *s, GUID *g)
{
	uint8_t d[16];
	int n = 0;

	if (wcslen(s) != 38 || s[0] != L'{' || s[37] != L'}')
		return false;
	for (int i = 1; i < 37; i++) {
		WCHAR c = s[i];
		int v;

		if (i == 9 || i == 14 || i == 19 || i == 24) {
			if (c != L'-')
				return false;
			continue;
		}
		if (c >= L'0' && c <= L'9')
			v = c - L'0';
		else if (c >= L'a' && c <= L'f')
			v = c - L'a' + 10;
		else if (c >= L'A' && c <= L'F')
			v = c - L'A' + 10;
		else
			return false;
		d[n / 2] = (uint8_t)(n % 2 ? d[n / 2] | v : v << 4);
		n++;
	}
	g->Data1 = (ULONG)d[0] << 24 | (ULONG)d[1] << 16 | (ULONG)d[2] << 8 |
		   d[3];
	g->Data2 = (USHORT)(d[4] << 8 | d[5]);
	g->Data3 = (USHORT)(d[6] << 8 | d[7]);
	memcpy(g->Data4, d + 8, 8);
	return true;
}

static int adapter_id(HDEVINFO set, SP_DEVINFO_DATA *dev,
		      struct adapter_id *a)
{
	DWORD type, len = sizeof(a->guid) - sizeof(WCHAR);
	LSTATUS st;
	GUID g;
	HKEY k;

	memset(a, 0, sizeof(*a));
	k = SetupDiOpenDevRegKey(set, dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV,
				 KEY_QUERY_VALUE);
	if (k == INVALID_HANDLE_VALUE)
		return -1;
	st = RegQueryValueExW(k, L"NetCfgInstanceId", NULL, &type,
			      (BYTE *)a->guid, &len);
	RegCloseKey(k);
	if (st != ERROR_SUCCESS || type != REG_SZ)
		return -1;

	if (!parse_guid(a->guid, &g))
		return -1;
	if (ConvertInterfaceGuidToLuid(&g, &a->luid) != NO_ERROR ||
	    ConvertInterfaceLuidToAlias(&a->luid, a->alias,
					ARRAYSIZE(a->alias)) != NO_ERROR)
		return -1;
	return 0;
}

/*
 * Open the adapter whose friendly name or GUID is @ifname, or with
 * @ifname NULL the first one not in use.  Fills in dco->dev, ->ifname and
 * ->ifindex.  -EBUSY: the adapter, or with NULL every adapter, is in use
 * (or this process may not open it); -ENODEV: no such adapter.
 */
static int adapter_open(struct ldco_context *dco, const char *ifname)
{
	SP_DEVINFO_DATA dev = { .cbSize = sizeof(dev) };
	WCHAR want[NDIS_IF_MAX_STRING_SIZE + 1];
	WCHAR instid[MAX_DEVICE_ID_LEN];
	HDEVINFO set;
	int ret = -ENODEV;

	if (ifname && !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
					   ifname, -1, want, ARRAYSIZE(want)))
		return -EINVAL;

	set = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, NULL, NULL,
				   DIGCF_PRESENT);
	if (set == INVALID_HANDLE_VALUE)
		return -win_err(GetLastError());

	for (DWORD i = 0; SetupDiEnumDeviceInfo(set, i, &dev); i++) {
		struct adapter_id a;
		WCHAR *path;
		HANDLE h;
		DWORD err;

		if (!SetupDiGetDeviceInstanceIdW(set, &dev, instid,
						 ARRAYSIZE(instid), NULL))
			continue;
		path = adapter_path(instid);
		if (!path) /* not an ovpn-dco adapter */
			continue;
		if (adapter_id(set, &dev, &a) < 0 ||
		    (ifname && _wcsicmp(want, a.alias) &&
		     _wcsicmp(want, a.guid))) {
			free(path);
			continue;
		}

		h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
				OPEN_EXISTING,
				FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED,
				NULL);
		err = GetLastError();
		free(path);
		if (h == INVALID_HANDLE_VALUE) {
			/* the device is exclusive: in use is "access denied";
			 * of several adapters, one in use tells most */
			if (ret != -EBUSY)
				ret = err == ERROR_ACCESS_DENIED ||
						      err == ERROR_SHARING_VIOLATION ?
					      -EBUSY :
					      -win_err(err);
			if (ifname)
				break;
			continue;
		}

		dco->dev = h;
		if (ConvertInterfaceLuidToIndex(&a.luid, &dco->ifindex) !=
		    NO_ERROR)
			dco->ifindex = 0;
		WideCharToMultiByte(CP_UTF8, 0, a.alias, -1, dco->ifname,
				    sizeof(dco->ifname), NULL, NULL);
		ret = 0;
		break;
	}

	SetupDiDestroyDeviceInfoList(set);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

/*
 * The multisocket ioctls came with driver 3.0, whose ABI is not final yet;
 * an older driver refuses them
 */
static int check_version(struct ldco_context *dco)
{
	OVPN_VERSION v;
	DWORD n = 0;
	int ret = dev_call(dco, OVPN_IOCTL_GET_VERSION, NULL, 0, &v, sizeof(v),
			   &n);

	if (ret < 0)
		return ret;
	return n == sizeof(v) && v.Major >= 3 ? 0 : -EOPNOTSUPP;
}

static struct ldco_context *ctx_alloc(const struct ldco_callbacks *cbs,
				      void *user_data)
{
	struct ldco_context *dco = calloc(1, sizeof(*dco));

	if (!dco) {
		errno = ENOMEM;
		return NULL;
	}
	if (cbs)
		dco->cbs = *cbs;
	dco->user_data = user_data;
	for (int i = 0; i < OVPN_MP_MAX_SOCKETS; i++)
		dco->socks[i].dco = dco;
	return dco;
}

/* Set up @dco, whose adapter is open (dco->dev); frees it on failure */
static ldco_context_t *ctx_start(struct ldco_context *dco)
{
	OVPN_SET_MODE m = { .Mode = OVPN_MODE_MP };
	int ret;

	dco->ev = CreateEvent(NULL, TRUE, FALSE, NULL);
	if (!dco->ev) {
		ret = -win_err(GetLastError());
		goto err;
	}

	ret = check_version(dco);
	if (ret < 0)
		goto err;

	ret = dev_ioctl(dco, OVPN_IOCTL_SET_MODE, &m, sizeof(m));
	if (ret < 0)
		goto err;

	ret = post(dco, &dco->rd);
	if (ret < 0)
		goto err;
	ret = post(dco, &dco->nt);
	if (ret < 0)
		goto err;

	return dco;

err:
	ldco_free(dco);
	errno = -ret;
	return NULL;
}

ldco_context_t *ldco_new(const char *ifname, ldco_mode_t mode,
			 const struct ldco_callbacks *cbs, void *user_data)
{
	struct ldco_context *dco;
	int ret;

	(void)mode; /* always multi-peer, see libdco.h */

	if (ifname && !*ifname)
		ifname = NULL;

	dco = ctx_alloc(cbs, user_data);
	if (!dco)
		return NULL;

	ret = adapter_open(dco, ifname);
	if (ret < 0) {
		free(dco);
		errno = -ret;
		return NULL;
	}
	return ctx_start(dco);
}

/* Whether @h was opened with FILE_FLAG_OVERLAPPED */
static bool is_overlapped(HANDLE h)
{
	typedef LONG(NTAPI * query_fn)(HANDLE, ULONG_PTR *, void *, ULONG,
				       int);
	query_fn query = (query_fn)(void (*)(void))GetProcAddress(
		GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationFile");
	ULONG_PTR iosb[2]; /* IO_STATUS_BLOCK */
	ULONG mode = 0;

	/* FileModeInformation: FILE_SYNCHRONOUS_IO_(NON)ALERT, or neither */
	if (!query || query(h, iosb, &mode, sizeof(mode), 16) < 0)
		return false;
	return !(mode & 0x30);
}

/* Whether @dco->dev answers as an ovpn-dco device */
static bool is_dco(struct ldco_context *dco)
{
	OVPN_VERSION v;
	DWORD n = 0;

	return dev_call(dco, OVPN_IOCTL_GET_VERSION, NULL, 0, &v, sizeof(v),
			&n) == 0 &&
	       n == sizeof(v);
}

ldco_context_t *ldco_new_handle(void *dev, ldco_mode_t mode,
				const struct ldco_callbacks *cbs,
				void *user_data)
{
	struct ldco_context *dco;

	(void)mode;

	if (!dev || dev == INVALID_HANDLE_VALUE) {
		errno = EINVAL;
		return NULL;
	}
	dco = ctx_alloc(cbs, user_data);
	if (!dco) {
		CloseHandle(dev);
		return NULL;
	}
	dco->dev = dev; /* ifname stays "" and ifindex 0: see libdco.h */
	/* A synchronous handle would block the first read for good */
	if (!is_overlapped(dev) || !is_dco(dco)) {
		ldco_free(dco);
		errno = EINVAL;
		return NULL;
	}
	return ctx_start(dco);
}

void ldco_free(ldco_context_t *dco)
{
	if (!dco)
		return;

	if (dco->dev != INVALID_HANDLE_VALUE) {
		bool done = drain(dco, &dco->rd);

		done = drain(dco, &dco->nt) && done;
		CloseHandle(dco->dev);
		/* A request the driver never ended may still be written */
		if (!done)
			return;
	}
	if (dco->ev)
		CloseHandle(dco->ev);
	free(dco->peer_socks);
	free(dco);
}

/* ------------------------------------------------------------------ */
/* Event loop integration                                               */
/* ------------------------------------------------------------------ */

ldco_wait_handle_t ldco_get_wait_handle(ldco_context_t *dco)
{
	return dco ? dco->ev : NULL;
}

int ldco_get_wait_handles(ldco_context_t *dco, ldco_wait_handle_t *handles,
			  int max)
{
	if (!dco || !handles || max < 1)
		return -EINVAL;
	handles[0] = dco->ev;
	return 1;
}

int ldco_get_fd(ldco_context_t *dco)
{
	(void)dco;
	return -1;
}

const char *ldco_get_ifname(ldco_context_t *dco)
{
	return dco ? dco->ifname : NULL;
}

unsigned int ldco_get_ifindex(ldco_context_t *dco)
{
	return dco ? dco->ifindex : 0;
}

static int process(struct ldco_context *dco, int *budget);

int ldco_process_events(ldco_context_t *dco)
{
	int budget = DCO_EVENT_BUDGET;
	int r;

	if (!dco)
		return -EINVAL;
	/* From a callback: the outer call is part-way through a completion */
	if (dco->in_events)
		return -EBUSY;

	ResetEvent(dco->ev);

	dco->in_events = true;
	r = process(dco, &budget);
	dco->in_events = false;

	/* Out of budget with work left: come back on the next wait */
	if (!budget)
		SetEvent(dco->ev);
	return dco->failed ? dco->failed : r;
}

/*
 * ldco_process_events()'s loop: finish and re-post the read and notify.
 * A request that completed with an error is re-posted too, and the error
 * returned; one that cannot be re-posted makes every later call fail.
 */
static int process(struct ldco_context *dco, int *budget)
{
	struct dco_op *ops[] = { &dco->rd, &dco->nt };
	bool progress;
	int err = 0;
	DWORD n;

	do {
		progress = false;
		for (int i = 0; i < 2; i++) {
			int r = finish(dco, ops[i], &n);

			if (!r)
				continue;
			progress = true;
			if (r < 0 && !err)
				err = r;
			else if (r == 1 && ops[i] == &dco->rd)
				dispatch_control(dco, n);
			else if (r == 1 && n == sizeof(dco->notif))
				dispatch_notify(dco);
			r = post(dco, ops[i]);
			if (r < 0 && !dco->failed)
				dco->failed = r;
		}
	} while (progress && --*budget);
	return err;
}

/* ------------------------------------------------------------------ */
/* Owned transport sockets                                              */
/* ------------------------------------------------------------------ */

/*
 * ldco_socket_close() refuses while a peer remains on the socket, as on
 * Linux, which needs each peer's socket: recorded at ldco_new_peer(),
 * dropped when the peer goes (ldco_del_peer(), or the driver's DEL_PEER).
 */
static int peer_sock_add(struct ldco_context *dco, uint32_t peer_id,
			 struct ldco_socket *s)
{
	/* An older record of the same id stays: its DEL_PEER is still
	 * queued, and drops it (see peer_gone()) */
	if (dco->n_peer_socks == dco->cap_peer_socks) {
		unsigned int cap = dco->cap_peer_socks ?
					   dco->cap_peer_socks * 2 :
					   16;
		struct peer_sock *p =
			realloc(dco->peer_socks, cap * sizeof(*p));

		if (!p)
			return -ENOMEM;
		dco->peer_socks = p;
		dco->cap_peer_socks = cap;
	}
	dco->peer_socks[dco->n_peer_socks++] =
		(struct peer_sock){ .peer_id = peer_id, .sock = s };
	s->peers++;
	return 0;
}

/*
 * Drop the oldest record of @peer_id.  The order is kept: a late
 * expiry notification for a peer whose id was reused must hit the old
 * record, not the new one.
 */
static void peer_gone(struct ldco_context *dco, uint32_t peer_id)
{
	for (unsigned int i = 0; i < dco->n_peer_socks; i++) {
		if (dco->peer_socks[i].peer_id != peer_id)
			continue;
		dco->peer_socks[i].sock->peers--;
		memmove(&dco->peer_socks[i], &dco->peer_socks[i + 1],
			(--dco->n_peer_socks - i) * sizeof(dco->peer_socks[0]));
		return;
	}
}

ldco_socket_t *ldco_udp_open(ldco_context_t *dco, uint16_t port, int bufsize)
{
	struct ldco_socket *s = NULL;
	OVPN_MP_START_VPN_V3 in = { 0 }, out = { 0 };
	DWORD n = 0;
	int ret;

	(void)bufsize; /* the driver sizes its own sockets */

	if (!dco) {
		errno = EINVAL;
		return NULL;
	}
	for (int i = 0; i < OVPN_MP_MAX_SOCKETS; i++) {
		if (!dco->socks[i].used) {
			s = &dco->socks[i];
			break;
		}
	}
	if (!s) {
		errno = EMFILE;
		return NULL;
	}

	/* Dual-stack IPv6, or IPv4 where IPv6 is unavailable */
	in.ListenAddress.Addr6.sin6_family = AF_INET6;
	in.ListenAddress.Addr6.sin6_port = htons(port); /* address :: */
	in.IPv6Only = 0;
	in.Proto = OVPN_PROTO_UDP;
	ret = dev_call(dco, OVPN_IOCTL_MP_START_VPN_V3, &in, sizeof(in), &out,
		       sizeof(out), &n);
	s->family = AF_INET6;
	/* -EMFILE (ERROR_TOO_MANY_NAMES): no socket id free, for IPv4 either */
	if (ret < 0 && ret != -EMFILE) {
		memset(&in.ListenAddress, 0, sizeof(in.ListenAddress));
		in.ListenAddress.Addr4.sin_family = AF_INET;
		in.ListenAddress.Addr4.sin_port = htons(port);
		in.ListenAddress.Addr4.sin_addr.s_addr = htonl(INADDR_ANY);
		ret = dev_call(dco, OVPN_IOCTL_MP_START_VPN_V3, &in, sizeof(in),
			       &out, sizeof(out), &n);
		s->family = AF_INET;
	}
	if (ret < 0) {
		/* The driver's bind refuses a port in use as access denied */
		errno = ret == -EACCES ? EADDRINUSE : -ret;
		return NULL;
	}
	/* A short reply or a taken id would alias another socket */
	if (n != sizeof(out) || out.SocketId < 0 ||
	    out.SocketId >= OVPN_MP_MAX_SOCKETS || sock_by_id(dco, out.SocketId)) {
		errno = EIO;
		return NULL;
	}

	s->id = out.SocketId;
	memset(&s->local, 0, sizeof(s->local));
	memcpy(&s->local, &out.ListenAddress, sizeof(out.ListenAddress));
	s->peers = 0;
	s->used = true;
	return s;
}

/* A handle of @dco that is open: 0, or the error to return */
static int sock_check(const struct ldco_context *dco,
		      const struct ldco_socket *s)
{
	if (!s || !s->used)
		return -EBADF;
	return s->dco == dco ? 0 : -EINVAL;
}

/* The driver's multisocket mode is UDP only */
ldco_socket_t *ldco_tcp_listen(ldco_context_t *dco, uint16_t port)
{
	(void)dco, (void)port;
	errno = EOPNOTSUPP;
	return NULL;
}

ldco_socket_t *ldco_tcp_connect(ldco_context_t *dco, const struct sockaddr *dst,
				socklen_t dstlen)
{
	(void)dco, (void)dst, (void)dstlen;
	errno = EOPNOTSUPP;
	return NULL;
}

int ldco_socket_close(ldco_context_t *dco, ldco_socket_t *s)
{
	OVPN_MP_STOP_SOCKET_V3 stop = { 0 };
	int ret = sock_check(dco, s);

	if (ret < 0)
		return ret;
	if (s->peers)
		return -EBUSY;
	stop.SocketId = s->id;
	/* The driver waits for the socket to close (up to 5s), drops what it
	 * queued and only then frees its id, so nothing read later carries
	 * it.  Nothing else holds the handle: it can go now, even from
	 * control_rx.
	 */
	ret = dev_ioctl(dco, OVPN_IOCTL_MP_STOP_SOCKET_V3, &stop, sizeof(stop));
	if (ret < 0)
		return ret;
	s->used = false;
	return 0;
}

int ldco_socket_local(const ldco_socket_t *s, struct sockaddr *addr,
		      socklen_t *addrlen)
{
	socklen_t len;

	if (!s || !s->used)
		return -EBADF;
	if (!addr || !addrlen)
		return -EINVAL;
	len = sockaddr_len(&s->local);
	memcpy(addr, &s->local, (size_t)(len < *addrlen ? len : *addrlen));
	*addrlen = len;
	return 0;
}

int ldco_socket_family(const ldco_socket_t *s)
{
	return s ? s->family : AF_UNSPEC;
}

int ldco_socket_send(ldco_context_t *dco, ldco_socket_t *s, const uint8_t *pkt,
		     size_t len, const struct sockaddr *dst, socklen_t dstlen)
{
	union {
		OVPN_MP_CONTROL_HDR_V3 hdr;
		uint8_t buf[sizeof(OVPN_MP_CONTROL_HDR_V3) + DCO_RX_BUF];
	} w;

	int ret = sock_check(dco, s);

	if (ret < 0)
		return ret;
	if (!pkt || !dst || dstlen < (socklen_t)sizeof(struct sockaddr_in) ||
	    dstlen < sockaddr_len(dst) || len > DCO_RX_BUF)
		return -EINVAL;

	memset(&w.hdr, 0, sizeof(w.hdr));
	copy_peer_addr(s, &w.hdr.Remote, sizeof(w.hdr.Remote), dst);
	if (!sockaddr_len(&w.hdr.Remote))
		return -EAFNOSUPPORT;
	w.hdr.SocketId = (USHORT)s->id;
	memcpy(w.buf + sizeof(w.hdr), pkt, len);

	return dev_call(dco, 0, w.buf, (DWORD)(sizeof(w.hdr) + len), NULL, 0,
			NULL);
}

/* ------------------------------------------------------------------ */
/* Peer management                                                      */
/* ------------------------------------------------------------------ */

int ldco_new_peer(ldco_context_t *dco, uint32_t peer_id, uint32_t tx_id,
		  uint32_t rx_id, ldco_socket_t *s,
		  const struct sockaddr *local, const struct sockaddr *remote,
		  const struct in_addr *vpn_ipv4,
		  const struct in6_addr *vpn_ipv6)
{
	OVPN_MP_NEW_PEER_V3 np = { 0 };
	int ret = sock_check(dco, s);

	(void)local; /* the driver does not use it */

	if (ret < 0)
		return ret;
	if (!remote || tx_id > 0xFFFFFF || rx_id > 0xFFFFFF)
		return -EINVAL;

	copy_peer_addr(s, &np.V1.Remote, sizeof(np.V1.Remote), remote);
	if (!sockaddr_len(&np.V1.Remote))
		return -EAFNOSUPPORT;
	/* Unused by the driver, but its family must be valid */
	np.V1.Local.Addr4.sin_family = np.V1.Remote.Addr4.sin_family;
	if (vpn_ipv4)
		np.V1.VpnAddr4 = *vpn_ipv4;
	if (vpn_ipv6)
		np.V1.VpnAddr6 = *vpn_ipv6;
	np.V1.PeerId = (int)peer_id; /* the handle */
	np.SocketId = s->id;
	np.RxId = (int)rx_id;
	np.TxId = (int)tx_id;

	ret = dev_ioctl(dco, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np));
	if (ret < 0)
		return ret;
	ret = peer_sock_add(dco, peer_id, s);
	if (ret < 0) {
		/* Untracked, it would pin s.  Not ldco_del_peer(): an older
		 * record of this id awaits its DEL_PEER */
		OVPN_MP_DEL_PEER dp = { .PeerId = (int)peer_id };

		dev_ioctl(dco, OVPN_IOCTL_MP_DEL_PEER, &dp, sizeof(dp));
	}
	return ret;
}

int ldco_set_peer(ldco_context_t *dco, uint32_t peer_id, int keepalive_interval,
		  int keepalive_timeout, int mss)
{
	OVPN_MP_SET_PEER sp = {
		.PeerId = (int)peer_id,
		.KeepaliveInterval = keepalive_interval,
		.KeepaliveTimeout = keepalive_timeout,
		.MSS = mss,
	};

	if (!dco)
		return -EINVAL;
	return dev_ioctl(dco, OVPN_IOCTL_MP_SET_PEER, &sp, sizeof(sp));
}

int ldco_del_peer(ldco_context_t *dco, uint32_t peer_id)
{
	OVPN_MP_DEL_PEER dp = { .PeerId = (int)peer_id };
	int ret;

	if (!dco)
		return -EINVAL;
	ret = dev_ioctl(dco, OVPN_IOCTL_MP_DEL_PEER, &dp, sizeof(dp));
	if (ret == 0)
		peer_gone(dco, peer_id);
	return ret;
}

int ldco_route_add(ldco_context_t *dco, uint32_t peer_id,
		   const struct in_addr *dst4, const struct in6_addr *dst6,
		   int prefixlen)
{
	OVPN_MP_IROUTE r = { 0 };

	if (!dco || (!dst4 == !dst6))
		return -EINVAL;
	if (prefixlen < 0 || prefixlen > (dst4 ? 32 : 128))
		return -EINVAL;

	if (dst4) {
		r.Addr.Addr4 = *dst4;
	} else {
		r.Addr.Addr6 = *dst6;
		r.IPv6 = 1;
	}
	r.Netbits = prefixlen;
	r.PeerId = (int)peer_id;
	return dev_ioctl(dco, OVPN_IOCTL_MP_ADD_IROUTE, &r, sizeof(r));
}

int ldco_peer_set_snat(ldco_context_t *dco, uint32_t peer_id, int family,
		       const void *local, const void *peer)
{
	(void)dco, (void)peer_id, (void)family, (void)local, (void)peer;
	return 0; /* userspace backend only */
}

static void report_stats(struct ldco_context *dco, const OVPN_PEER_STATS *ps)
{
	struct ldco_peer_stats st = {
		.link_rx_bytes = (uint64_t)ps->LinkRxBytes,
		.link_tx_bytes = (uint64_t)ps->LinkTxBytes,
		.vpn_rx_bytes = (uint64_t)ps->VpnRxBytes,
		.vpn_tx_bytes = (uint64_t)ps->VpnTxBytes,
	};

	if (dco->cbs.peer_stats)
		dco->cbs.peer_stats((uint32_t)ps->PeerId, &st, dco->user_data);
}

int ldco_get_peer_stats(ldco_context_t *dco, uint32_t peer_id)
{
	OVPN_GET_PEER_STATS req = { .PeerId = (int)peer_id };
	OVPN_PEER_STATS ps;
	DWORD n = 0;
	int ret;

	if (!dco)
		return -EINVAL;
	if (dco->in_events)
		return 0; /* not from a callback: see libdco.h */
	ret = dev_call(dco, OVPN_IOCTL_GET_PEER_STATS, &req, sizeof(req), &ps,
		       sizeof(ps), &n);
	if (ret < 0)
		return ret;
	if (n != sizeof(ps))
		return -EIO;
	report_stats(dco, &ps);
	return 0;
}

int ldco_get_all_peer_stats(ldco_context_t *dco)
{
	OVPN_GET_PEER_STATS req = { .PeerId = -1 };
	OVPN_PEER_STATS *ps = NULL;
	DWORD size, n;
	int ret;

	if (!dco)
		return -EINVAL;
	if (dco->in_events)
		return 0;

	/* The table can grow between the two calls: then ask again, once */
	for (int tries = 0; tries < 2; tries++) {
		/* A DWORD-sized buffer asks for the size the whole table
		 * needs: the driver returns it with ERROR_MORE_DATA, or
		 * nothing for no peers */
		size = n = 0;
		ret = dev_call(dco, OVPN_IOCTL_GET_PEER_STATS, &req,
			       sizeof(req), &size, sizeof(size), &n);
		if (ret < 0 && ret != -EMSGSIZE)
			break;
		ret = 0;
		if (!n)
			break;
		if (n != sizeof(size) || size % sizeof(*ps)) {
			ret = -EIO;
			break;
		}

		free(ps);
		ps = malloc(size);
		if (!ps) {
			ret = -ENOMEM;
			break;
		}
		ret = dev_call(dco, OVPN_IOCTL_GET_PEER_STATS, &req,
			       sizeof(req), ps, size, &n);
		if (ret != -EMSGSIZE)
			break;
	}
	if (ret == 0) {
		for (DWORD i = 0; i < n / sizeof(*ps); i++)
			report_stats(dco, &ps[i]);
	}
	free(ps);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Key management                                                       */
/* ------------------------------------------------------------------ */

static void key_dir(OVPN_KEY_DIRECTION *kd, const uint8_t *key, size_t len,
		    const uint8_t *nonce_tail)
{
	memcpy(kd->Key, key, len);
	kd->KeyLen = (unsigned char)len;
	memcpy(kd->NonceTail, nonce_tail, sizeof(kd->NonceTail));
}

int ldco_new_key(ldco_context_t *dco, uint32_t peer_id, int key_id,
		 ldco_key_slot_t slot, ldco_cipher_t cipher,
		 const uint8_t *encrypt_key, size_t encrypt_key_len,
		 const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		 size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail)
{
	OVPN_CRYPTO_DATA_V2 cd = { 0 };
	int ret;

	if (!dco || key_id < 0 || key_id > 7 ||
	    (slot != LDCO_KEY_SLOT_PRIMARY && slot != LDCO_KEY_SLOT_SECONDARY))
		return -EINVAL;
	if (encrypt_key_len > sizeof(cd.V1.Encrypt.Key) ||
	    decrypt_key_len > sizeof(cd.V1.Decrypt.Key))
		return -EINVAL;

	switch (cipher) {
	case LDCO_CIPHER_AES_GCM:
		cd.V1.CipherAlg = OVPN_CIPHER_ALG_AES_GCM;
		break;
	case LDCO_CIPHER_CHACHA20_POLY1305:
		cd.V1.CipherAlg = OVPN_CIPHER_ALG_CHACHA20_POLY1305;
		break;
	case LDCO_CIPHER_NONE:
		cd.V1.CipherAlg = OVPN_CIPHER_ALG_NONE;
		break;
	default:
		return -EINVAL;
	}
	if (cipher != LDCO_CIPHER_NONE) {
		if (!encrypt_key || !decrypt_key || !encrypt_nonce_tail ||
		    !decrypt_nonce_tail)
			return -EINVAL;
		key_dir(&cd.V1.Encrypt, encrypt_key, encrypt_key_len,
			encrypt_nonce_tail);
		key_dir(&cd.V1.Decrypt, decrypt_key, decrypt_key_len,
			decrypt_nonce_tail);
	}
	cd.V1.KeySlot = slot == LDCO_KEY_SLOT_SECONDARY ?
				OVPN_KEY_SLOT_SECONDARY :
				OVPN_KEY_SLOT_PRIMARY;
	cd.V1.KeyId = (unsigned char)key_id;
	cd.V1.PeerId = (int)peer_id;

	ret = dev_ioctl(dco, OVPN_IOCTL_NEW_KEY_V2, &cd, sizeof(cd));
	SecureZeroMemory(&cd, sizeof(cd));
	return ret;
}

int ldco_swap_keys(ldco_context_t *dco, uint32_t peer_id)
{
	OVPN_MP_SWAP_KEYS sk = { .PeerId = (int)peer_id };

	if (!dco)
		return -EINVAL;
	return dev_ioctl(dco, OVPN_IOCTL_MP_SWAP_KEYS, &sk, sizeof(sk));
}

int ldco_del_key(ldco_context_t *dco, uint32_t peer_id, ldco_key_slot_t slot)
{
	(void)peer_id, (void)slot;
	/* The driver has no call for it; the next swap replaces the key */
	return dco ? 0 : -EINVAL;
}

/* ------------------------------------------------------------------ */
/* Userspace backend: not on Windows                                    */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* Introspection                                                        */
/* ------------------------------------------------------------------ */

static int driver_version(OVPN_VERSION *v)
{
	HANDLE h = CreateFileA(DCO_VERSION_DEVICE, GENERIC_READ, 0, NULL,
			       OPEN_EXISTING, 0, NULL);
	DWORD n = 0;
	BOOL ok;

	if (h == INVALID_HANDLE_VALUE)
		return -win_err(GetLastError());
	ok = DeviceIoControl(h, OVPN_IOCTL_GET_VERSION, NULL, 0, v, sizeof(*v),
			     &n, NULL);
	CloseHandle(h);
	return ok && n == sizeof(*v) ? 0 : -EIO;
}

int ldco_is_available(void)
{
	OVPN_VERSION v;

	return driver_version(&v) == 0;
}

int ldco_is_userspace(ldco_context_t *dco)
{
	(void)dco;
	return 0;
}

const char *ldco_get_version(void)
{
	static char buf[48];
	OVPN_VERSION v;

	if (driver_version(&v) < 0)
		return "N/A";
	snprintf(buf, sizeof(buf), "%ld.%ld.%ld", (long)v.Major, (long)v.Minor,
		 (long)v.Patch);
	return buf;
}
