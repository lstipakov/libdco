/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — userspace driver for the Linux ovpn kernel module
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */
#ifndef LIBDCO_H
#define LIBDCO_H

#include <stddef.h>
#include <stdint.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** Size of the per-direction nonce tail appended by the AEAD cipher */
#define LDCO_NONCE_TAIL_SIZE 8

/**
 * Operating mode of the ovpn interface.
 * Must be fixed at creation time.
 */
typedef enum {
	LDCO_MODE_P2P = 0, /**< point-to-point (client / static peer) */
	LDCO_MODE_MP = 1, /**< multi-peer (server) */
} ldco_mode_t;

/** AEAD cipher algorithm for data-channel encryption */
typedef enum {
	LDCO_CIPHER_NONE,
	LDCO_CIPHER_AES_GCM,
	LDCO_CIPHER_CHACHA20_POLY1305,
} ldco_cipher_t;

/**
 * Key slot identifier.
 * The primary slot is used for active encryption; the secondary slot
 * holds the next key during a renegotiation.  After renegotiation the
 * caller promotes the secondary to primary via ldco_swap_keys().
 */
typedef enum {
	LDCO_KEY_SLOT_PRIMARY = 0,
	LDCO_KEY_SLOT_SECONDARY = 1,
} ldco_key_slot_t;

/** Reason the kernel deleted a peer */
typedef enum {
	LDCO_DEL_PEER_REASON_TEARDOWN,
	LDCO_DEL_PEER_REASON_USERSPACE,
	LDCO_DEL_PEER_REASON_EXPIRED,
	LDCO_DEL_PEER_REASON_TRANSPORT_ERROR,
	LDCO_DEL_PEER_REASON_TRANSPORT_DISCONNECT,
} ldco_del_peer_reason_t;

/** Per-peer traffic counters, delivered by the peer_stats callback */
struct ldco_peer_stats {
	uint64_t link_rx_bytes;
	uint64_t link_tx_bytes;
	uint64_t link_rx_packets;
	uint64_t link_tx_packets;
	uint64_t vpn_rx_bytes;
	uint64_t vpn_tx_bytes;
	uint64_t vpn_rx_packets;
	uint64_t vpn_tx_packets;
};

/**
 * A transport socket owned by the library: a UDP socket (ldco_udp_open()),
 * a TCP listener (ldco_tcp_listen()) or a TCP connection (ldco_tcp_connect(),
 * or accepted by a listener).  Opaque; valid until ldco_socket_close() or
 * ldco_free().  A handle points into a fixed table, so one kept past
 * ldco_socket_close() refers to whatever socket a later open puts in its
 * place: drop it on close.
 */
typedef struct ldco_socket ldco_socket_t;

/**
 * Owned sockets a context holds at once, of all kinds: an open fails past
 * it, and a listener closes the connections it cannot take
 */
#define LDCO_MAX_SOCKETS 128

/**
 * Asynchronous event callbacks.
 *
 * All callbacks are invoked from within ldco_process_events().  The
 * @user_data pointer is the one passed to ldco_new().
 *
 * ldco_process_events() called from within a callback does nothing and
 * returns -EBUSY.  ldco_free() must not be called from within a callback.
 * Calling ldco_del_peer() from within peer_del() is permitted.
 * Calling ldco_get_peer_stats() from within any callback is silently
 * ignored (the lock guard returns 0 without sending the request).
 *
 * Any callback may be NULL if the event is not of interest.
 */
struct ldco_callbacks {
	/** Kernel removed a peer (keepalive timeout, transport error, …) */
	void (*peer_del)(uint32_t peer_id, ldco_del_peer_reason_t reason,
			 void *user_data);

	/**
	 * Peer's remote endpoint changed (UDP roaming / NAT rebinding).
	 * The userspace backend reports the source as seen on the socket
	 * (IPv4-mapped on a dual-stack socket), up to 1s after the change.
	 */
	void (*peer_float)(uint32_t peer_id, const struct sockaddr *addr,
			   socklen_t addrlen, void *user_data);

	/**
	 * Kernel requests a key rotation for this peer.
	 * The caller should install a new key in the secondary slot and,
	 * once ready, call ldco_swap_keys().  @key_id is -1 on Windows,
	 * whose driver does not report it.
	 */
	void (*key_swap_needed)(uint32_t peer_id, int key_id, void *user_data);

	/**
	 * Peer statistics, delivered after ldco_get_peer_stats() or
	 * ldco_get_all_peer_stats() completes.
	 */
	void (*peer_stats)(uint32_t peer_id, const struct ldco_peer_stats *stats,
			   void *user_data);

	/**
	 * A control-channel packet arrived on an owned socket.  Data packets
	 * never reach this callback: the backend handles them.  On a TCP
	 * connection @pkt is one packet with its length prefix removed, and
	 * @src is the connection's remote end.  @pkt is valid only for the
	 * duration of the call.  The callback may call ldco_socket_close(),
	 * on @sock too.
	 */
	void (*control_rx)(ldco_socket_t *sock, const uint8_t *pkt, size_t len,
			   const struct sockaddr *src, socklen_t srclen,
			   void *user_data);

	/**
	 * A TCP listener accepted connection @conn from @src.  The consumer
	 * owns @conn from here: it keeps it, or refuses it with
	 * ldco_socket_close().  Without this callback a listener closes
	 * every connection it accepts.
	 */
	void (*tcp_accept)(ldco_socket_t *listener, ldco_socket_t *conn,
			   const struct sockaddr *src, socklen_t srclen,
			   void *user_data);

	/**
	 * TCP connection @sock is gone.  @err is 0 when the remote end
	 * closed it, else a negative errno (-EBADMSG: bad framing,
	 * -ENOBUFS: send queue full).  Fires once.  Sends fail until
	 * ldco_socket_close(); delete its peer first.
	 */
	void (*socket_closed)(ldco_socket_t *sock, int err, void *user_data);

	/**
	 * Linux only: an owned socket was created, with OS descriptor @fd
	 * (a UDP socket, a TCP listener or a TCP connection).
	 * For embedders that must act on every transport socket before it
	 * carries traffic, e.g. Android's VpnService.protect().  The library
	 * keeps ownership of @fd.
	 */
	void (*socket_created)(int fd, void *user_data);
};

/** Opaque library handle */
typedef struct ldco_context ldco_context_t;

/*
 * Windows
 * -------
 * On Windows libdco drives the ovpn-dco-win driver (multisocket ABI,
 * OVPN_IOCTL_MP_START_VPN_V3 and OVPN_IOCTL_MP_NEW_PEER_V3).  It always runs
 * the adapter in multi-peer mode, whatever @mode ldco_new() gets: a client
 * is a multi-peer interface with one peer, and reaches networks through it
 * with ldco_route_add().  The same routes are the driver's source check on
 * received packets, so a client that takes traffic from anywhere needs
 * 0.0.0.0/0 and ::/0 routed to its server.  Unlike P2P mode, MP mode does
 * not keep the server's own address out of the tunnel: the application
 * must add a host route to the server through the physical gateway.  The
 * adapter shows connected from ldco_new() until ldco_free().  Peers live
 * on owned UDP sockets only.  There is no userspace backend:
 * ldco_userspace_attach_tun_fd() returns -EOPNOTSUPP and the other tun
 * calls do nothing.  Peer stats count bytes; the packet counters are 0.
 * ldco_del_key() does nothing, as the driver cannot delete a key:
 * ldco_new_key() into the slot replaces it.  A peer's @rx_id and remote
 * belong to its socket: peers on different sockets may share them, and on
 * one socket a duplicate is refused (-EEXIST).
 *
 * ldco_new() does not create an adapter on Windows: it opens an existing
 * ovpn-dco adapter, each of which one process at a time can hold.
 * @ifname names it by friendly name ("OpenVPN Data Channel Offload") or
 * by GUID ("{...}"), and is -EBUSY if that adapter is in use.  NULL or ""
 * takes the first free one; -EBUSY if all are in use, -ENODEV if there is
 * none, -EINVAL if @ifname is not UTF-8.  The driver refuses a process
 * without the rights the same way as an adapter in use, so that is -EBUSY
 * too.  ldco_get_ifname() and ldco_get_ifindex() tell which one it got.
 */

/*
 * Backend selection
 * -----------------
 * libdco normally drives the ovpn kernel module ("kernel" backend).  When
 * the environment variable LIBDCO_BACKEND is set to "userspace", ldco_new()
 * instead activates the userspace data-plane backend ("udco"): a tun
 * device named @ifname is created and the data channel (DATA_V2 AEAD
 * encrypt/decrypt, replay protection, keepalive, inner-IP routing) runs in
 * this process, wire-compatible with kernel DCO and stock OpenVPN.  Meant
 * for platforms without the ovpn kernel module (e.g. Android).  The API is
 * identical: the library owns every transport socket, so it receives and
 * sends data packets itself on either backend.
 */

/**
 * ldco_userspace_set_tun_fd - run the userspace data plane over a given fd
 *
 * Userspace backend only.  By default udco creates its own tun device;
 * call this (before ldco_new()) to make the next userspace ldco_new() use
 * @fd as the tunnel device instead.  This is how an embedder supplies a
 * tun fd whose creation it does not control — most importantly Android's
 * VpnService.establish() (use detachFd() to transfer ownership).
 *
 * libdco takes ownership of @fd (closes it in ldco_free()) and sets it
 * non-blocking; the embedder remains responsible for the interface's
 * addresses, routes and MTU (e.g. via VpnService.Builder), as udco only
 * reads and writes packets.  Pass -1 to clear a previously-set fd.
 *
 * Process-global, mirroring the LIBDCO_BACKEND selection: one engine per
 * process.  No effect on the kernel backend.
 */
void ldco_userspace_set_tun_fd(int fd);

/**
 * ldco_userspace_defer_tun - start the userspace backend without a tun fd
 *
 * Call before ldco_new() when the tunnel fd does not exist yet: the engine
 * comes up tun-less (decrypted packets are dropped, nothing is read for
 * encryption) and the fd is supplied later via
 * ldco_userspace_attach_tun_fd().  This matches Android's VpnService flow,
 * where the fd is only born from Builder.establish() once the pushed
 * configuration is known — i.e. mid-handshake, long after ldco_new().
 */
void ldco_userspace_defer_tun(void);

/**
 * ldco_userspace_attach_tun_fd - attach/replace the tun fd at runtime
 *
 * Attach @fd (made non-blocking, ownership transferred) to the running
 * userspace engine, replacing and closing any previous tunnel fd.  If the
 * engine is not up yet, behaves like ldco_userspace_set_tun_fd().
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_userspace_attach_tun_fd(int fd);

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

/**
 * ldco_new - create a new ovpn interface and initialise the library
 *
 * Creates a network interface of type "ovpn" with the given @ifname and
 * @mode, opens a generic-netlink socket and subscribes to kernel event
 * notifications.
 *
 * @ifname     interface name to create (e.g. "tun0"); on Windows, the
 *             adapter to open, or NULL for any free one (see "Windows")
 * @mode       LDCO_MODE_P2P for client/p2p, LDCO_MODE_MP for server
 * @cbs        callback table; individual entries may be NULL
 * @user_data  opaque pointer forwarded verbatim to every callback
 *
 * @return  allocated handle on success; NULL on failure with errno set
 */
ldco_context_t *ldco_new(const char *ifname, ldco_mode_t mode,
		       const struct ldco_callbacks *cbs, void *user_data);

#ifdef _WIN32
/**
 * ldco_new_handle - initialise the library on an adapter opened elsewhere
 *
 * Windows only.  As ldco_new(), but on @dev, an ovpn-dco device that
 * another process opened (GENERIC_READ | GENERIC_WRITE,
 * FILE_FLAG_OVERLAPPED) and let this one inherit: a privileged service
 * opens the device, and a process without privileges drives it, since the
 * rights come with the handle.  libdco takes ownership of @dev and closes
 * it in ldco_free(), also when this call fails.  libdco sets the device's
 * mode: the process that opened it must not.
 *
 * libdco does not learn which adapter @dev is: ldco_get_ifname() returns
 * "" and ldco_get_ifindex() 0.  The process that opened it knows.
 *
 * The userspace backend (LIBDCO_BACKEND=userspace) puts @dev in packet
 * mode: the adapter's packets come to libdco, which
 * encrypts them and sends them over its own sockets.
 *
 * @return  allocated handle on success; NULL on failure with errno set:
 *          EINVAL if @dev is not an overlapped ovpn-dco device handle,
 *          EALREADY if its mode is already set
 */
ldco_context_t *ldco_new_handle(void *dev, ldco_mode_t mode,
				const struct ldco_callbacks *cbs,
				void *user_data);
#endif

/**
 * ldco_free - destroy the ovpn interface and release all resources
 *
 * Deletes the network interface created by ldco_new() and closes the
 * netlink socket.  The handle must not be used after this call.
 */
void ldco_free(ldco_context_t *dco);

/* ------------------------------------------------------------------ */
/* Event loop integration                                               */
/* ------------------------------------------------------------------ */

/**
 * What an event loop waits on for library events: a file descriptor that
 * becomes readable on Linux, an event HANDLE that becomes signaled on
 * Windows.
 */
#ifdef _WIN32
typedef void *ldco_wait_handle_t; /* HANDLE */
#else
typedef int ldco_wait_handle_t;
#endif

/**
 * ldco_get_wait_handle - return what to wait on for library events
 *
 * On Linux, the fd ldco_get_fd() returns.  On Windows, a manual-reset event
 * HANDLE for WaitForMultipleObjects() or MsgWaitForMultipleObjects(); the
 * library resets it in ldco_process_events().  Either way, call
 * ldco_process_events() when it fires.  It covers the backend's own events
 * and every socket opened with ldco_udp_open().
 *
 * @return  the fd or HANDLE; -1 (Linux) or NULL (Windows) on error
 */
ldco_wait_handle_t ldco_get_wait_handle(ldco_context_t *dco);

/* Most handles ldco_get_wait_handles() returns */
#define LDCO_MAX_WAIT_HANDLES 8

/**
 * ldco_get_wait_handles - return everything to wait on for library events
 *
 * ldco_get_wait_handle() first, then what the backend has besides: the
 * userspace backend on Windows waits on its reads from the adapter.  Call
 * ldco_process_events() when any of them fires.
 *
 * @return  how many were stored in @handles; -EINVAL, or -ENOBUFS if more
 *          than @max are needed
 */
int ldco_get_wait_handles(ldco_context_t *dco, ldco_wait_handle_t *handles,
			  int max);

/**
 * ldco_get_fd - return the file descriptor to poll for library events
 *
 * Add the returned fd to an event loop (epoll, poll, select, …) and
 * call ldco_process_events() when it becomes readable.  It covers the
 * backend's own events and every owned socket (UDP sockets, TCP listeners
 * and TCP connections), so those sockets need no polling of their own.  It
 * also becomes readable when a TCP connection fails outside
 * ldco_process_events(), so that socket_closed can report it.  Linux only:
 * on Windows use ldco_get_wait_handle().
 *
 * @return  fd ≥ 0, or -1 on error (always -1 on Windows)
 */
int ldco_get_fd(ldco_context_t *dco);

/**
 * ldco_get_ifname - return the name of the interface
 *
 * The name given to ldco_new() on Linux; on Windows, the friendly name of
 * the adapter ldco_new() opened (UTF-8).  Valid until ldco_free().
 */
const char *ldco_get_ifname(ldco_context_t *dco);

/**
 * ldco_get_ifindex - return the interface index of the interface
 *
 * For the routing and address calls of the OS (rtnetlink, the IP Helper
 * API).  The userspace backend's tun device may not exist yet
 * (ldco_userspace_defer_tun()), and then the index is 0.
 *
 * @return  the index, or 0 if unknown
 */
unsigned int ldco_get_ifindex(ldco_context_t *dco);

/**
 * ldco_process_events - read and dispatch pending events
 *
 * Processes the backend's pending notifications and drains every readable
 * owned socket, firing the appropriate ldco_callbacks (control packets go
 * to control_rx).  Non-blocking: returns once nothing more is ready.
 *
 * @return  0 on success; negative errno on a fatal error, or on a receive
 *          error on an owned socket (the other sockets are still drained);
 *          -EBUSY when called from within a callback; -ENODEV on Windows
 *          once the adapter is gone, which leaves the context without a
 *          tunnel
 */
int ldco_process_events(ldco_context_t *dco);

/* ------------------------------------------------------------------ */
/* Owned transport sockets                                              */
/* ------------------------------------------------------------------ */

/*
 * The library owns the consumer's transport sockets: UDP sockets, TCP
 * listeners and TCP connections.  It polls them (through ldco_get_fd()),
 * drains them in ldco_process_events(), handles data packets itself and
 * hands control packets to the control_rx callback.  The consumer sends its
 * control packets with ldco_socket_send() and registers each peer on its
 * socket with ldco_new_peer().
 *
 * This keeps the transport behind the library's API, so a backend whose
 * data plane owns the sockets itself can be used without changing the
 * consumer.
 *
 * Over TCP every packet, control and data, travels on the one stream with
 * a 2-byte big-endian length prefix.  The library adds and removes the
 * prefix and keeps one ordered send queue per connection, so the
 * consumer only ever sees whole packets.
 *
 * Windows, ovpn-dco-win backend: owned UDP sockets are the only transport,
 * and ldco_tcp_listen() and ldco_tcp_connect() fail with EOPNOTSUPP (udco
 * on Windows has TCP too).  The
 * driver creates each socket and carries its control packets over the
 * device handle; there is no fd, so socket_created never fires and @bufsize
 * is ignored.  The driver's own limit on open sockets (OVPN_MP_MAX_SOCKETS
 * in its uapi header) is at most LDCO_MAX_SOCKETS; ldco_udp_open() fails
 * with EMFILE at it.  ldco_socket_close() waits for the driver to close the
 * socket, up to 5 seconds, so its port is free when it returns.
 */

/**
 * ldco_udp_open - open a UDP transport socket owned by the library
 *
 * Opens a dual-stack IPv6 socket (IPv4 where IPv6 is unavailable) bound to
 * @port on all addresses; 0 picks an ephemeral port, which
 * ldco_socket_local() reports.  The socket_created callback fires before
 * this returns.
 *
 * @bufsize  send and receive buffer size in bytes; 0 leaves the defaults
 *
 * @return  the socket, or NULL with errno set: EMFILE when the context
 *          already holds LDCO_MAX_SOCKETS sockets, or on Windows once
 *          the driver's limit is reached (below)
 */
ldco_socket_t *ldco_udp_open(ldco_context_t *dco, uint16_t port, int bufsize);

/**
 * ldco_tcp_listen - open a TCP listener owned by the library
 *
 * Listens on @port on all addresses, dual-stack IPv6 (IPv4 where IPv6 is
 * unavailable).  Each connection it accepts goes to the tcp_accept
 * callback.  The socket_created callback fires for the listener before
 * this returns, and for each accepted connection before tcp_accept.
 *
 * @return  the listener, or NULL with errno set: EMFILE when the context
 *          already holds LDCO_MAX_SOCKETS sockets
 */
ldco_socket_t *ldco_tcp_listen(ldco_context_t *dco, uint16_t port);

/**
 * ldco_tcp_connect - start a TCP connection owned by the library
 *
 * Connects to @dst without blocking.  Packets sent with ldco_socket_send()
 * before the connection is up are queued and go out once it is; if it
 * fails, the socket_closed callback reports it.  The socket_created
 * callback fires before this returns.
 *
 * @return  the connection, or NULL with errno set: EMFILE when the context
 *          already holds LDCO_MAX_SOCKETS sockets
 */
ldco_socket_t *ldco_tcp_connect(ldco_context_t *dco, const struct sockaddr *dst,
				socklen_t dstlen);

/**
 * ldco_socket_close - close an owned socket
 *
 * Refused while a peer created on it with ldco_new_peer() remains: delete
 * those peers first (ldco_del_peer()), or wait for their peer_del.  A TCP
 * connection's unsent packets are dropped.  Safe from within any callback,
 * including control_rx for this socket.  ldco_free() closes the sockets
 * that are still open, peers or not.
 *
 * @return  0; -EBUSY while the socket has peers; -EBADF if it is not open;
 *          -EINVAL if it belongs to another context; on Windows, the
 *          driver's error if it cannot close the socket (still open)
 */
int ldco_socket_close(ldco_context_t *dco, ldco_socket_t *sock);

/**
 * ldco_socket_family - the socket's address family
 *
 * @return  AF_INET6 for a dual-stack socket (IPv4 peers appear as
 *          IPv4-mapped addresses), AF_INET for an IPv4-only one; for a TCP
 *          connection, the family of its addresses
 */
int ldco_socket_family(const ldco_socket_t *sock);

/**
 * ldco_socket_local - the address and port the socket is bound to
 *
 * As getsockname(): @addrlen holds the size of @addr on entry and the
 * address's length on return.
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_socket_local(const ldco_socket_t *sock, struct sockaddr *addr,
		      socklen_t *addrlen);

/**
 * ldco_socket_send - send one control-channel packet from an owned socket
 *
 * UDP: one datagram to @dst.  TCP connection: the packet is framed and
 * queued on the connection's ordered send queue, behind data packets
 * already there; @dst is ignored and may be NULL.
 *
 * @return  0 on success, negative errno on failure: -EINVAL for a socket
 *          of another context or a listener; for a TCP connection,
 *          -ENOTCONN once it is gone, -EMSGSIZE for an empty packet or one
 *          over 65535 bytes, -ENOBUFS when its send queue overflows (the
 *          connection is then dropped, and socket_closed reports it)
 */
int ldco_socket_send(ldco_context_t *dco, ldco_socket_t *sock,
		     const uint8_t *pkt, size_t len, const struct sockaddr *dst,
		     socklen_t dstlen);

/* ------------------------------------------------------------------ */
/* Peer management                                                      */
/* ------------------------------------------------------------------ */

/**
 * ldco_new_peer - register a new peer on an owned socket
 *
 * @peer_id    caller-assigned identifier; must be unique per interface
 *             (the netlink handle reported in events and used by the
 *             other peer calls).
 * @tx_id      peer-id stamped on outgoing data packets, as requested by
 *             the remote.  Pass the same value as @peer_id when no
 *             asymmetric id was negotiated (the attribute is then
 *             omitted, preserving compatibility with kernels that lack
 *             asymmetric-id support).  Range 0..16777215 (24-bit).
 * @rx_id      peer-id matched on data packets received from this peer.
 *             Pass the same value as @peer_id for the default symmetric
 *             behaviour (the attribute is then omitted, as for @tx_id).
 *             Unlike @peer_id it need not be unique: peers may share an
 *             rx_id as long as each is on its own socket — the data
 *             plane then tells them apart by the receiving socket.  This
 *             is how several remote servers that independently chose
 *             (and stamp) the same peer-id can coexist on one MP
 *             interface.  Range 0..16777215 (24-bit).
 * @sock       the peer's socket: a UDP socket, or a TCP connection (one
 *             peer per connection).  While the peer exists, @sock cannot
 *             be closed (see ldco_socket_close()).
 * @local      local endpoint address (may be NULL)
 * @remote     remote endpoint address: required on a UDP socket, NULL on
 *             a TCP connection (the kernel rejects one there)
 * @vpn_ipv4   peer's inner VPN IPv4 address (may be NULL)
 * @vpn_ipv6   peer's inner VPN IPv6 address (may be NULL)
 *
 * On the kernel backend a TCP connection's send queue is sent first,
 * waiting up to a second.
 *
 * @return  0 on success, negative errno on failure (-EINVAL for a socket
 *          of another context, a listener, or a missing or extra @remote;
 *          on a TCP connection, -ENOTCONN when it is not up or is gone,
 *          -EBUSY when it already carries a peer, -ETIMEDOUT when its
 *          send queue could not be sent)
 */
int ldco_new_peer(ldco_context_t *dco, uint32_t peer_id, uint32_t tx_id,
		  uint32_t rx_id, ldco_socket_t *sock,
		  const struct sockaddr *local, const struct sockaddr *remote,
		  const struct in_addr *vpn_ipv4,
		  const struct in6_addr *vpn_ipv6);

/**
 * ldco_set_peer - configure keepalive parameters for a peer
 *
 * Pass 0 to disable a timer, -1 to leave the current value unchanged.
 * @mss is reserved for future MSS clamping support and currently ignored.
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_set_peer(ldco_context_t *dco, uint32_t peer_id, int keepalive_interval,
		 int keepalive_timeout, int mss);

/**
 * ldco_del_peer - remove a peer from the kernel
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_del_peer(ldco_context_t *dco, uint32_t peer_id);

/**
 * ldco_route_add - map a destination prefix to the peer that serves it
 *
 * Adds an entry to the data plane's inner-IP routing table: traffic to
 * @dst4/@dst6 (a /@prefixlen prefix) is forwarded to @peer_id.  This is
 * how networks behind a peer — a pushed subnet, the default route under
 * redirect-gateway, a network behind a mesh peer — are reached, in mesh
 * and multi-server setups as well as a single client.  Exactly one of
 * @dst4 / @dst6 must be non-NULL.  A peer's own VPN address is an implicit
 * host route and need not be added.  Entries are removed automatically
 * when their peer is deleted.
 *
 * Userspace backend and Windows: the Linux kernel backend resolves routes
 * through the system routing table (install the route with the peer's VPN
 * address as next-hop), so this call is a no-op there and returns 0.  On
 * Windows it adds a driver iroute (OVPN_IOCTL_MP_ADD_IROUTE).
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_route_add(ldco_context_t *dco, uint32_t peer_id,
		  const struct in_addr *dst4, const struct in6_addr *dst6,
		  int prefixlen);

/**
 * ldco_peer_set_snat - static per-peer source-NAT for a single-address tun
 *
 * For embedders whose device carries a single VPN address (Android's
 * VpnService cannot attach a per-route source address, so the OS sources
 * every off-subnet packet from the one tun address), this makes the wire
 * still carry each server's own assigned address: on TX the inner source
 * @local is rewritten to @peer, and on RX the inner destination @peer is
 * rewritten back to @local (IP/TCP/UDP/ICMPv6 checksums fixed).  Set it on
 * every peer whose assigned address differs from the tun's single address;
 * the peer that owns that address needs no mapping.
 *
 * Exactly one family: pass @local and @peer as a struct in_addr (@family
 * AF_INET) or in6_addr (AF_INET6).  Passing NULL for either clears the
 * mapping for that family.  A mapping where @local == @peer is a no-op.
 *
 * Userspace backend only: the kernel backend has the system routing table
 * (install per-route src hints instead), so this is a no-op there and
 * returns 0.
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_peer_set_snat(ldco_context_t *dco, uint32_t peer_id, int family,
		      const void *local, const void *peer);

/**
 * ldco_get_peer_stats - request traffic statistics for one peer
 *
 * Synchronous: blocks until the kernel reply is received, then invokes
 * the peer_stats callback before returning.  If called from within a
 * ldco_process_events() callback the call is a no-op (returns 0).
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_get_peer_stats(ldco_context_t *dco, uint32_t peer_id);

/**
 * ldco_get_all_peer_stats - request statistics for all peers (MP mode)
 *
 * Issues a netlink dump; the peer_stats callback is invoked once per
 * peer.  Same re-entrancy rules as ldco_get_peer_stats() apply.
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_get_all_peer_stats(ldco_context_t *dco);

/* ------------------------------------------------------------------ */
/* Key management                                                       */
/* ------------------------------------------------------------------ */

/**
 * ldco_new_key - install a data-channel key for a peer
 *
 * @peer_id             target peer
 * @key_id              key identifier (0–7, matching the OpenVPN key-id)
 * @slot                LDCO_KEY_SLOT_PRIMARY or LDCO_KEY_SLOT_SECONDARY
 * @cipher              cipher algorithm
 * @encrypt_key         raw encryption key material
 * @encrypt_key_len     length of @encrypt_key in bytes
 * @encrypt_nonce_tail  LDCO_NONCE_TAIL_SIZE bytes; nonce suffix for encryption
 * @decrypt_key         raw decryption key material
 * @decrypt_key_len     length of @decrypt_key in bytes
 * @decrypt_nonce_tail  LDCO_NONCE_TAIL_SIZE bytes; nonce suffix for decryption
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_new_key(ldco_context_t *dco, uint32_t peer_id, int key_id,
		ldco_key_slot_t slot, ldco_cipher_t cipher,
		const uint8_t *encrypt_key, size_t encrypt_key_len,
		const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail);

/**
 * ldco_swap_keys - atomically promote the secondary key to primary
 *
 * The previous primary key moves to the secondary slot and will be
 * removed on the next ldco_del_key() call.
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_swap_keys(ldco_context_t *dco, uint32_t peer_id);

/**
 * ldco_del_key - remove the key in a given slot for a peer
 *
 * @return  0 on success, negative errno on failure
 */
int ldco_del_key(ldco_context_t *dco, uint32_t peer_id, ldco_key_slot_t slot);

/* ------------------------------------------------------------------ */
/* Introspection                                                        */
/* ------------------------------------------------------------------ */

/**
 * ldco_is_available - check whether the ovpn kernel module is loaded
 *
 * @return  1 if the module is present and the genl family resolves,
 *          0 otherwise
 */
int ldco_is_available(void);

/**
 * ldco_is_userspace - report whether the userspace (udco) backend is active
 *
 * @return  1 if this context runs the in-process userspace data plane,
 *          0 for the kernel backend.  On Windows, where the process picks
 *          one backend for every context, @dco may be NULL.
 */
int ldco_is_userspace(ldco_context_t *dco);

/**
 * ldco_get_version - return a string identifying the kernel module version
 *
 * For the in-tree ovpn module (Linux ≥ 6.16) returns the kernel release
 * string.  For the backports module reads /sys/module/ovpn/version.
 * Returns "N/A" if the module is not loaded.
 *
 * The returned pointer is valid until the next call to ldco_get_version().
 */
const char *ldco_get_version(void);

#ifdef __cplusplus
}
#endif

#endif /* LIBDCO_H */
