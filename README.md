# libdco

> [!WARNING]
> libdco is under active development and **not yet ready for production use**.
> Its API and behaviour may change without notice.

libdco is a C library for OpenVPN-compatible data channel offload (DCO). One
API drives the data plane either in the Linux `ovpn` kernel module or, where
the module is not available, in a portable userspace engine ("udco") that is
wire-compatible with it.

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
- Point-to-point and multi-peer modes, asymmetric peer-ids, UDP and TCP
  transports, IPv4 and IPv6.
- Event-driven API that plugs into any `poll`/`epoll` loop.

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
compile `src/udco.c`, `src/socket.c` and `src/dco_userspace_only.c` with
`-DLIBDCO_USERSPACE_ONLY`.

## Choosing a backend

The kernel backend is the default. Setting `LIBDCO_BACKEND=userspace` in the
environment makes `ldco_new()` start udco instead; `ldco_is_userspace()`
reports which one is active.

## Transport sockets

libdco can own the UDP transport sockets: `ldco_udp_open()` opens one, and
`ldco_get_fd()` then covers it too. `ldco_process_events()` drains every
readable socket, handles the data packets itself on either backend, and hands
only control packets to the `control_rx` callback. The application sends its
control packets with `ldco_socket_send()` and registers peers with
`ldco_new_peer_sock()`. This keeps the transport behind libdco's API, so a
backend whose data plane owns the sockets itself can be added without changing
the application.

An application that keeps its own sockets (TCP peers, for now) registers them
with `ldco_new_peer()` instead. With udco the data packets then surface on its
sockets, and it hands every received data packet to libdco: either one at a
time with `ldco_rx()`, or by letting `ldco_rx_socket()` drain a readable
socket in batches and return only the control packets.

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
ldco_new_peer_sock(dco, peer_id, peer_id, peer_id, sock, NULL,
		   (struct sockaddr *)&remote, &peer_vpn_ip4, NULL);
ldco_new_key(dco, peer_id, key_id, LDCO_KEY_SLOT_PRIMARY,
	     LDCO_CIPHER_AES_GCM, enc_key, 32, enc_nonce_tail,
	     dec_key, 32, dec_nonce_tail);
ldco_set_peer(dco, peer_id, 10, 60, 0);   /* keepalive 10s, timeout 60s */

/* in the event loop: when ldco_get_fd(dco) is readable */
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

## License

libdco is developed and owned by Clavenza Srl and licensed under the
[Mozilla Public License 2.0](COPYING) (see [LICENSING.md](LICENSING.md)).
Contributions are accepted under the [Contributor License Agreement](CLA.md).
