# libdco

> [!WARNING]
> libdco is under active development and **not yet ready for production use**.
> Its API and behaviour may change without notice.

libdco is a C library for OpenVPN-compatible data channel offload (DCO). One
API drives the data plane in the Linux `ovpn` kernel module, in the
[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) driver on Windows, or,
where neither is available, in a portable userspace engine ("udco") that is
wire-compatible with them.

libdco handles the data channel only: interfaces, peers, keys and traffic. The
control channel (TLS handshake, key derivation, renegotiation) belongs to the
application. [uvpn](https://github.com/clavenza/uvpn) is the reference
consumer.

## Features

- **Kernel backend**: drives the `ovpn` module (in-tree since Linux 6.16)
  over generic netlink and creates the interface over rtnetlink. Kernel events
  (peer removed, peer floated, key rotation needed) are delivered as callbacks.
- **Userspace backend (udco)**: DATA_V2 AEAD framing, replay protection,
  keepalive and peer expiry, inner-IP routing and source checks, byte-for-byte
  compatible with the kernel module. Runs over a tun device it creates, or over
  a tun fd supplied by the embedder (e.g. Android's `VpnService`).
- **Windows backend**: drives ovpn-dco-win in multi-peer mode, with several
  UDP sockets per adapter. It opens a free ovpn-dco adapter, or the one named
  by friendly name or GUID. udco runs on Windows too, over the driver's
  packet mode.
- Point-to-point and multi-peer modes, asymmetric peer-ids, UDP and TCP
  transports, IPv4 and IPv6.
- Event-driven API that plugs into any `poll`/`epoll` loop, or a
  `WaitForMultipleObjects` loop on Windows.

## Building

Dependencies: meson, ninja, libnl-3.0, libnl-genl-3.0 and a crypto library for
udco: OpenSSL 3 (`libcrypto`, the default) or wolfSSL.

```sh
meson setup build
ninja -C build
meson install -C build      # libdco.so, libdco.h, libdco.pc
```

To use wolfSSL instead of OpenSSL: `meson setup build -Dcrypto=wolfssl`.

Platforms without libnl or the kernel module (Android) can build udco alone:
compile `src/udco.c`, `src/udco_udp.c`, `src/udco_udp_linux.c`,
`src/udco_linux.c`, `src/socket.c`, `src/socket_linux.c` and
`src/dco_userspace_only.c` with
`-DLIBDCO_USERSPACE_ONLY`.

On Windows the same meson build drives
[ovpn-dco-win](https://github.com/OpenVPN/ovpn-dco-win) instead, and builds
udco into the same DLL, which needs libcrypto (e.g. from vcpkg, found through
`PKG_CONFIG` and `PKG_CONFIG_PATH`). The ovpn-dco-win backend uses the driver's multisocket ioctls
(`OVPN_IOCTL_MP_START_VPN_V3`, `OVPN_IOCTL_MP_NEW_PEER_V3`), which are not in
a released driver yet: their ABI can still change. `ldco_new()` requires
driver 3.0 or later. `src/win/ovpn-dco.h` is a copy of the driver's uapi
header (MIT, see `src/win/COPYRIGHT.MIT`). Windows builds use MSVC only:
run meson from a Developer Command Prompt, or pass `--vsenv`.

## Choosing a backend

The kernel backend is the default. Setting `LIBDCO_BACKEND=userspace` in the
environment makes `ldco_new()` start udco instead; `ldco_is_userspace()`
reports which one is active.

On Windows the default is ovpn-dco-win, and `LIBDCO_BACKEND=userspace`
picks udco, once per process. udco runs over a device handle passed to
`ldco_new_handle()`, which it puts in the driver's packet mode: the adapter's packets come to libdco, which encrypts them and
sends them over its own UDP or TCP sockets. `ldco_new()` on udco gives a
context without an adapter.

The ovpn-dco-win backend runs the adapter in multi-peer mode, so a client is a multi-peer interface with one peer that
reaches its networks through `ldco_route_add()` (a driver iroute). Peers live
on owned UDP sockets only; TCP is not supported yet. A peer's rx peer-id and remote address belong to
its socket, so two servers that push the same peer-id can both be pulled,
each over a socket of its own. `include/libdco.h` lists what else differs.

`ldco_new()` does not create a Windows adapter: it opens an existing ovpn-dco
adapter, the one its `ifname` names (friendly name or GUID) or, given NULL,
the first one no other process holds. It fails with `EBUSY` when the adapters
are all in use and `ENODEV` when there are none. `ldco_get_ifname()` and
`ldco_get_ifindex()` report the adapter opened, on every backend.
`ldco_new_handle()` drives a device handle another process opened and passed
down, such as a privileged service; libdco cannot name that adapter.

## Event loop

`ldco_get_wait_handle()` returns what to wait on: the fd that `ldco_get_fd()`
returns on Linux, a manual-reset event HANDLE on Windows. Call
`ldco_process_events()` when it fires. With ovpn-dco-win only control packets
reach the application, so this path carries little traffic. udco on Windows
has a second handle, signalled by its reads from the adapter:
`ldco_get_wait_handles()` returns every handle to wait on.

## Transport sockets

libdco owns the application's transport sockets: `ldco_udp_open()` opens a
UDP socket, `ldco_tcp_listen()` a TCP listener, whose connections arrive
through the `tcp_accept` callback, and `ldco_tcp_connect()` a TCP connection.
`ldco_get_fd()` covers them all. `ldco_process_events()` drains every readable
socket, handles the data packets itself on either backend, and hands only
control packets to the `control_rx` callback. The application sends its
control packets with `ldco_socket_send()` and registers each peer on its
socket with `ldco_new_peer()`. This keeps the transport behind libdco's API,
so a backend whose data plane owns the sockets itself can be added without
changing the application.

Over TCP libdco adds and removes the 2-byte length prefix, and keeps one
ordered send queue per connection that control and data packets share. A
connection that fails or closes is reported once through the `socket_closed`
callback; the application then deletes its peer and closes the socket.

udco currently supports AES-GCM keys and up to 32 peers per interface.

## Usage

```c
#include <libdco.h>

static void on_peer_del(uint32_t peer_id, ldco_del_peer_reason_t reason,
			void *user_data)
{
	/* the peer timed out or its transport failed: tear the session down */
}

static void on_control_rx(ldco_socket_t *sock, const uint8_t *pkt, size_t len,
			  const struct sockaddr *src, socklen_t srclen,
			  void *user_data)
{
	/* a control-channel packet: feed it to the TLS state machine */
}

struct ldco_callbacks cbs = {
	.peer_del = on_peer_del,
	.control_rx = on_control_rx,
};
ldco_context_t *dco = ldco_new("tun0", LDCO_MODE_P2P, &cbs, NULL);
ldco_socket_t *sock = ldco_udp_open(dco, 1194, 0);

/* control packets out */
ldco_socket_send(dco, sock, pkt, len, (struct sockaddr *)&remote, remote_len);

/* once the control channel has authenticated the peer and derived keys */
ldco_new_peer(dco, peer_id, peer_id, peer_id, sock, NULL,
	      (struct sockaddr *)&remote, &peer_vpn_ip4, NULL);
ldco_new_key(dco, peer_id, key_id, LDCO_KEY_SLOT_PRIMARY,
	     LDCO_CIPHER_AES_GCM, enc_key, 32, enc_nonce_tail,
	     dec_key, 32, dec_nonce_tail);
ldco_set_peer(dco, peer_id, 10, 60, 0);   /* keepalive 10s, timeout 60s */

/* in the event loop: when ldco_get_wait_handle(dco) fires */
ldco_process_events(dco);

ldco_free(dco);
```

Rekeying installs the next key in the secondary slot and promotes it with
`ldco_swap_keys()`. The full API is documented in `include/libdco.h`.

The kernel backend needs `CAP_NET_ADMIN`.

## Testing

libdco is tested end to end through uvpn's integration suite, which runs every
test on both backends.

`meson test -C build` runs libdco's own unit tests. They cover the owned
transport sockets (`tests/test_sockets.c`) on the userspace backend without a
tun device, so they need no privileges.

On Windows, `tests/test_udco_tun.c` runs udco's packet-mode I/O against a
scripted device, and `tests/test_win.c` runs against the installed ovpn-dco-win
driver: it opens adapters by name, busy and missing, loops a control packet
between two owned sockets, adds and deletes peers, and checks the socket
limits. It is skipped without the driver, and stops after the device checks
on a driver without the multisocket ioctls.

## License

libdco is developed and owned by Clavenza Srl and licensed under the
[Mozilla Public License 2.0](COPYING) (see [LICENSING.md](LICENSING.md)).
Contributions are accepted under the [Contributor License Agreement](CLA.md).
