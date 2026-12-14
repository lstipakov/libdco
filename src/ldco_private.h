/* SPDX-License-Identifier: MPL-2.0 */
#ifndef LDCO_PRIVATE_H
#define LDCO_PRIVATE_H

#include <stdbool.h>

#include "ldco_os.h"

/*
 * LIBDCO_USERSPACE_ONLY builds the library without the kernel/netlink
 * backend (no libnl, no linux/ovpn.h): only udco.c plus the
 * dco_userspace_only.c API shim are compiled.  For platforms without the
 * ovpn module or libnl — Android above all.
 */
#ifndef LIBDCO_USERSPACE_ONLY
#include <netlink/netlink.h>
#include <netlink/socket.h>
#endif

#include "libdco.h"

/* Kernels that predate the in-tree ovpn (< 6.16) or distro headers that
 * haven't been updated yet may be missing OVPN_CMD_PEER_FLOAT_NTF.
 * The value is stable; it is the last command defined in the spec.
 */
#ifndef OVPN_CMD_PEER_FLOAT_NTF
#define OVPN_CMD_PEER_FLOAT_NTF 11
#endif

/* OVPN_A_PEER_TX_ID (asymmetric peer-id support: the id stamped on
 * outgoing data packets, distinct from the local RX-lookup id) is newer
 * than most installed uapi headers.  The value is stable.
 */
#ifndef OVPN_A_PEER_TX_ID
#define OVPN_A_PEER_TX_ID 24
#endif

/* OVPN_A_PEER_RX_ID (the id matched on data packets received from this
 * peer; may be shared by peers attached to different sockets) is newer
 * still.  The value is stable.
 */
#ifndef OVPN_A_PEER_RX_ID
#define OVPN_A_PEER_RX_ID 25
#endif

/* <linux/if_link.h> defines IFLA_OVPN_MODE, IFLA_OVPN_MAX and enum ovpn_mode
 * (OVPN_MODE_P2P, OVPN_MODE_MP) on kernels >= 6.16.  No local fallback is
 * needed because this library targets that kernel ABI.
 */
#ifndef LIBDCO_USERSPACE_ONLY
#include <linux/if_link.h>
#endif

/*
 * Pending async event.
 *
 * libnl is not re-entrant, so a netlink message handler may not fire a
 * user callback directly: it builds one of these and queues it, and the
 * callbacks fire from ldco_drain_pending() AFTER nl_recvmsgs() returns.
 *
 * A queue (not a single slot) is required because one nl_recvmsgs()
 * batch can carry several notifications, and notifications can arrive
 * interleaved with a synchronous command's reply — both would otherwise
 * clobber a single slot before it is ever dispatched.
 */
struct ldco_pending_event {
	int type;
	uint32_t peer_id;
	int key_id;
	uint32_t del_reason;
	struct sockaddr_storage float_addr;
};

/* Max notifications buffered between two dispatch points.  Generous: one
 * nl_recvmsgs() batch holds far fewer in practice.
 */
#define LDCO_PENDING_MAX 64

enum ldco_sock_kind {
	LDCO_SOCK_UDP,
	LDCO_SOCK_TCP_LISTEN,
	LDCO_SOCK_TCP, /* a connection, connected or accepted */
};

/*
 * A transport socket owned by the library (socket.c).  Handles are pointers
 * into ldco_context.socks[], so they stay valid for the context's lifetime;
 * a closed slot is reused by a later open.
 */
struct ldco_socket {
	struct ldco_context *dco;
	int fd;
	int family; /* AF_INET6 (dual-stack) or AF_INET */
	enum ldco_sock_kind kind;
	unsigned int peers; /* peers on it: ldco_socket_close() refuses */
	bool used;
	bool closing; /* closed during an event pass: freed when it ends */

	/* TCP connection state */
	bool connecting; /* non-blocking connect() in flight */
	bool dead; /* gone: sends fail, socket_closed reported */
	bool dead_reported; /* socket_closed has fired */
	int dead_err; /* for socket_closed: 0 or a negative errno */
	bool want_write; /* EPOLLOUT armed: queued bytes await the socket */
	bool tx_deferred; /* data packets queued for the end of the pass */
#ifdef _WIN32
	int connect_err; /* the connect's outcome, from FD_CONNECT */
	bool rx_more; /* the read budget ran out: read again next pass */
#endif
	struct sockaddr_storage remote;
	socklen_t remote_len;
	/* RX: the stream is gathered here and cut into whole packets */
	uint8_t *rxbuf;
	size_t rxlen;
	/* TX: framed bytes [txoff, txlen) await the socket */
	uint8_t *txbuf;
	size_t txcap, txoff, txlen;
};

/* Which owned socket a peer was created on (ldco_new_peer) */
struct ldco_peer_sock {
	uint32_t peer_id;
	struct ldco_socket *sock;
};

struct ldco_context {
#ifndef LIBDCO_USERSPACE_ONLY
	struct nl_sock *nl_sock;
	struct nl_cb *nl_cb;

	int ovpn_dco_id; /* genl family id for "ovpn"   */
	int ovpn_mcast_id; /* multicast group id "peers"  */
	int ctrlid; /* nlctrl family id            */

	unsigned int ifindex;

	int status; /* drives synchronous cmd completion: 1 = pending   */
	bool locked; /* re-entrancy guard: set while inside nl_recvmsgs() */
	bool draining; /* re-entrancy guard for ldco_drain_pending()         */

	/* FIFO ring of deferred notifications awaiting dispatch */
	struct ldco_pending_event pending[LDCO_PENDING_MAX];
	unsigned int pending_head; /* index of the next event to dispatch */
	unsigned int pending_count; /* number of queued events             */
#endif /* !LIBDCO_USERSPACE_ONLY */

	ldco_mode_t mode;
	char ifname[IFNAMSIZ];

	struct ldco_callbacks cbs;
	void *user_data;

	/* Userspace data-plane backend state; non-NULL selects the udco
	 * backend (udco.c) and every public entry point dispatches to it
	 * instead of the kernel/netlink implementation.
	 */
	struct udco *udco;

	/* Event loop on Linux (socket_linux.c): ev_fd is the epoll set
	 * ldco_get_fd() returns.  It holds the backend's own fd (the netlink socket, or
	 * udco's epoll set) and every owned transport socket.
	 */
	int ev_fd;
	/* eventfd in ev_fd: a TCP connection died outside an event pass,
	 * and its socket_closed waits for the next one
	 */
	int notify_fd;
	/* held open by a context with a listener, to refuse connections
	 * with when out of descriptors
	 */
	int spare_fd;
#ifdef _WIN32
	/* Windows: no epoll.  Every owned socket (WSAEventSelect), the
	 * backend and a dead TCP connection set this manual-reset event,
	 * which ldco_get_wait_handle() returns
	 */
	HANDLE ev;
#endif
	bool in_events; /* inside ldco_events_run(): defer socket frees */
	bool tcp_deferred; /* a TCP socket has tx_deferred set */
	struct ldco_socket socks[LDCO_MAX_SOCKETS];
	struct ldco_peer_sock *peer_socks; /* unordered */
	unsigned int n_peer_socks, cap_peer_socks;
};

/* ------------------------------------------------------------------ */
/* Shared internal helpers (implemented in dco.c)                       */
/* ------------------------------------------------------------------ */

/* socket.c and its platform half: owned transport sockets and the event
 * loop that drains them
 */
int ldco_events_init(struct ldco_context *dco, int backend_fd);
void ldco_events_free(struct ldco_context *dco);
/* A peer is gone, by ldco_del_peer() or the backend: its socket is free */
void ldco_sock_peer_gone(struct ldco_context *dco, uint32_t peer_id);
/* Frame @pkt and queue it on TCP connection @s: 0, or a negative errno */
int ldco_tcp_queue(struct ldco_socket *s, const uint8_t *pkt, size_t len);
/* The same for a data packet, which an event pass sends at its end */
int ldco_tcp_queue_data(struct ldco_socket *s, const uint8_t *pkt, size_t len);
/* Register @peer_id with the backend on socket @s (dco.c, the shims) */
int ldco_backend_new_peer(struct ldco_context *dco, uint32_t peer_id,
			  uint32_t tx_id, uint32_t rx_id, struct ldco_socket *s,
			  const struct sockaddr *local,
			  const struct sockaddr *remote,
			  const struct in_addr *vpn_ipv4,
			  const struct in6_addr *vpn_ipv6);
int ldco_events_run(struct ldco_context *dco,
		    int (*backend_process)(struct ldco_context *dco));

/*
 * socket.c's platform half (socket_linux.c, socket_win.c).  Socket
 * events are in epoll's bits everywhere.
 */
struct ldco_ev {
	struct ldco_socket *s;
	uint32_t events;
};

void ev_free(struct ldco_context *dco);
/* Watch @fd, the socket of @s, for @events: 0, or -1 with errno set */
int ev_watch(struct ldco_context *dco, struct ldco_socket *s, int fd,
	     uint32_t events);
void ev_unwatch(struct ldco_context *dco, int fd);
/* Watch @s for writability or stop: 0, or -1 */
int ev_set_write(struct ldco_socket *s, bool want);
/* Wake the consumer for a pass */
void ev_wake(struct ldco_context *dco);
/* @s has more to read than the pass's budget took */
void ev_read_more(struct ldco_socket *s);
/* What happened since the last pass: the sockets with events in @out, at
 * most LDCO_MAX_SOCKETS, and whether the backend has work in *@backend.
 * How many sockets, or -errno */
int ev_poll(struct ldco_context *dco, struct ldco_ev *out, bool *backend);
/* The errno a finished connect on @s ended with, 0 if it connected */
int ev_connect_err(struct ldco_socket *s);
/* Handles to wait on besides ldco_get_wait_handle()'s, at most @max */
int ev_wait_handles(struct ldco_context *dco, ldco_wait_handle_t *h, int max);
/* @dco has a listener */
void sock_listening(struct ldco_context *dco);
/* Out of descriptors: refuse one connection pending on @l, if any */
bool sock_refuse_one(struct ldco_socket *l);
void sock_set_buffers(int fd, int size);
/* A new UDP socket of @dco */
void sock_udp_setup(struct ldco_context *dco, int fd);
/* Until @fd can take more, at most @ms: 0, or -errno */
int sock_wait_writable(int fd, int ms);
unsigned int sock_ifindex(const char *ifname);

#ifndef LIBDCO_USERSPACE_ONLY
struct nl_msg *ldco_nlmsg_create(struct ldco_context *dco, uint8_t cmd);
int ldco_nl_msg_send(struct ldco_context *dco, struct nl_msg *msg,
		    const char *prefix);
int ldco_nl_recvmsgs(struct ldco_context *dco, const char *prefix);
#endif

/* ------------------------------------------------------------------ */
/* Userspace data-plane backend (implemented in udco.c)                 */
/* ------------------------------------------------------------------ */

int udco_init(struct ldco_context *dco);
void udco_free(struct ldco_context *dco);
int udco_get_fd(struct ldco_context *dco);
#ifdef _WIN32
/* Run the tun over @dev, an ovpn-dco-win device; takes @dev */
int udco_attach_dev(struct ldco_context *dco, HANDLE dev);
/* The tun's own handles to wait on, at most @max: how many */
int udco_wait_handles(struct ldco_context *dco, HANDLE *h, int max);
#endif
/* Send what the pass queued, to peers and to the tun */
void udco_flush(struct ldco_context *dco);
int udco_process_events(struct ldco_context *dco);
int udco_new_peer(struct ldco_context *dco, uint32_t peer_id, uint32_t tx_id,
		  uint32_t rx_id, struct ldco_socket *sock,
		  const struct sockaddr *remote,
		  const struct in_addr *vpn_ipv4,
		  const struct in6_addr *vpn_ipv6);
int udco_set_peer(struct ldco_context *dco, uint32_t peer_id,
		  int keepalive_interval, int keepalive_timeout);
int udco_del_peer(struct ldco_context *dco, uint32_t peer_id);
int udco_get_peer_stats(struct ldco_context *dco, uint32_t peer_id);
int udco_get_all_peer_stats(struct ldco_context *dco);
int udco_new_key(struct ldco_context *dco, uint32_t peer_id, int key_id,
		 ldco_key_slot_t slot, ldco_cipher_t cipher,
		 const uint8_t *encrypt_key, size_t encrypt_key_len,
		 const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		 size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail);
int udco_swap_keys(struct ldco_context *dco, uint32_t peer_id);
int udco_del_key(struct ldco_context *dco, uint32_t peer_id,
		 ldco_key_slot_t slot);
int udco_rx(struct ldco_context *dco, int socket_fd, const uint8_t *pkt,
	    size_t len, const struct sockaddr *src, socklen_t srclen);
/* A drained datagram that is not a data packet, for udco_rx_socket() */
typedef void (*udco_control_cb)(int socket_fd, const uint8_t *pkt, size_t len,
				const struct sockaddr *src, socklen_t srclen,
				void *user_data);
int udco_rx_socket(struct ldco_context *dco, int socket_fd,
		   udco_control_cb on_control, void *user_data);
int udco_route_add(struct ldco_context *dco, uint32_t peer_id, int family,
		   const uint8_t *addr, int prefixlen);
int udco_peer_set_snat(struct ldco_context *dco, uint32_t peer_id, int family,
		       const uint8_t *local, const uint8_t *peer);

#endif /* LDCO_PRIVATE_H */
