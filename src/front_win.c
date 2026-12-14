// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — the Windows DLL's entry points: ovpn-dco-win or udco
 *
 * Both backends are built in, each as a static library whose public names
 * meson renames (dwin_ldco_*, uw_ldco_*, from libdco.def).  Every entry
 * point forwards to the backend the process picked: udco when
 * LIBDCO_BACKEND is "userspace", ovpn-dco-win otherwise.  The pick is made
 * once, on the first call, so contexts never mix.
 *
 * Copyright (C) 2026 OpenVPN Inc.
 * Author: Lev Stipakov <lev@lestisoftware.fi>
 */

#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdlib.h>
#include <string.h>

#include "libdco.h"

static int use_udco(void)
{
	static int pick = -1;

	if (pick < 0) {
		const char *b = getenv("LIBDCO_BACKEND");

		pick = b && !strcmp(b, "userspace");
	}
	return pick;
}

#define DECL(ret, fn, args) \
	ret dwin_##fn args; \
	ret uw_##fn args;
#define FWD(fn, ...) \
	(use_udco() ? uw_##fn(__VA_ARGS__) : dwin_##fn(__VA_ARGS__))
#define FWD0(fn) (use_udco() ? uw_##fn() : dwin_##fn())

/* clang-format off */
DECL(int, ldco_del_key, (ldco_context_t *dco, uint32_t peer_id, ldco_key_slot_t slot))
DECL(int, ldco_del_peer, (ldco_context_t *dco, uint32_t peer_id))
DECL(void, ldco_free, (ldco_context_t *dco))
DECL(int, ldco_get_all_peer_stats, (ldco_context_t *dco))
DECL(int, ldco_get_fd, (ldco_context_t *dco))
DECL(unsigned int, ldco_get_ifindex, (ldco_context_t *dco))
DECL(const char *, ldco_get_ifname, (ldco_context_t *dco))
DECL(int, ldco_get_peer_stats, (ldco_context_t *dco, uint32_t peer_id))
DECL(const char *, ldco_get_version, (void))
DECL(ldco_wait_handle_t, ldco_get_wait_handle, (ldco_context_t *dco))
DECL(int, ldco_get_wait_handles, (ldco_context_t *dco, ldco_wait_handle_t *handles, int max))
DECL(int, ldco_is_available, (void))
DECL(int, ldco_is_userspace, (ldco_context_t *dco))
DECL(ldco_context_t *, ldco_new, (const char *ifname, ldco_mode_t mode, const struct ldco_callbacks *cbs, void *user_data))
DECL(ldco_context_t *, ldco_new_handle, (void *dev, ldco_mode_t mode, const struct ldco_callbacks *cbs, void *user_data))
DECL(int, ldco_new_key, (ldco_context_t *dco, uint32_t peer_id, int key_id, ldco_key_slot_t slot, ldco_cipher_t cipher, const uint8_t *encrypt_key, size_t encrypt_key_len, const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key, size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail))
DECL(int, ldco_new_peer, (ldco_context_t *dco, uint32_t peer_id, uint32_t tx_id, uint32_t rx_id, ldco_socket_t *sock, const struct sockaddr *local, const struct sockaddr *remote, const struct in_addr *vpn_ipv4, const struct in6_addr *vpn_ipv6))
DECL(int, ldco_peer_set_snat, (ldco_context_t *dco, uint32_t peer_id, int family, const void *local, const void *peer))
DECL(int, ldco_process_events, (ldco_context_t *dco))
DECL(int, ldco_route_add, (ldco_context_t *dco, uint32_t peer_id, const struct in_addr *dst4, const struct in6_addr *dst6, int prefixlen))
DECL(int, ldco_set_peer, (ldco_context_t *dco, uint32_t peer_id, int keepalive_interval, int keepalive_timeout, int mss))
DECL(int, ldco_socket_close, (ldco_context_t *dco, ldco_socket_t *sock))
DECL(int, ldco_socket_family, (const ldco_socket_t *sock))
DECL(int, ldco_socket_local, (const ldco_socket_t *sock, struct sockaddr *addr, socklen_t *addrlen))
DECL(int, ldco_socket_send, (ldco_context_t *dco, ldco_socket_t *sock, const uint8_t *pkt, size_t len, const struct sockaddr *dst, socklen_t dstlen))
DECL(int, ldco_swap_keys, (ldco_context_t *dco, uint32_t peer_id))
DECL(ldco_socket_t *, ldco_tcp_connect, (ldco_context_t *dco, const struct sockaddr *dst, socklen_t dstlen))
DECL(ldco_socket_t *, ldco_tcp_listen, (ldco_context_t *dco, uint16_t port))
DECL(ldco_socket_t *, ldco_udp_open, (ldco_context_t *dco, uint16_t port, int bufsize))
DECL(int, ldco_userspace_attach_tun_fd, (int fd))
DECL(void, ldco_userspace_defer_tun, (void))
DECL(void, ldco_userspace_set_tun_fd, (int fd))
/* clang-format on */

int ldco_del_key(ldco_context_t *dco, uint32_t peer_id, ldco_key_slot_t slot)
{
	return FWD(ldco_del_key, dco, peer_id, slot);
}

int ldco_del_peer(ldco_context_t *dco, uint32_t peer_id)
{
	return FWD(ldco_del_peer, dco, peer_id);
}

void ldco_free(ldco_context_t *dco)
{
	FWD(ldco_free, dco);
}

int ldco_get_all_peer_stats(ldco_context_t *dco)
{
	return FWD(ldco_get_all_peer_stats, dco);
}

int ldco_get_fd(ldco_context_t *dco)
{
	return FWD(ldco_get_fd, dco);
}

unsigned int ldco_get_ifindex(ldco_context_t *dco)
{
	return FWD(ldco_get_ifindex, dco);
}

const char *ldco_get_ifname(ldco_context_t *dco)
{
	return FWD(ldco_get_ifname, dco);
}

int ldco_get_peer_stats(ldco_context_t *dco, uint32_t peer_id)
{
	return FWD(ldco_get_peer_stats, dco, peer_id);
}

const char *ldco_get_version(void)
{
	return FWD0(ldco_get_version);
}

ldco_wait_handle_t ldco_get_wait_handle(ldco_context_t *dco)
{
	return FWD(ldco_get_wait_handle, dco);
}

int ldco_get_wait_handles(ldco_context_t *dco, ldco_wait_handle_t *handles,
			  int max)
{
	return FWD(ldco_get_wait_handles, dco, handles, max);
}

int ldco_is_available(void)
{
	return FWD0(ldco_is_available);
}

int ldco_is_userspace(ldco_context_t *dco)
{
	return FWD(ldco_is_userspace, dco);
}

ldco_context_t *ldco_new(const char *ifname, ldco_mode_t mode,
			 const struct ldco_callbacks *cbs, void *user_data)
{
	return FWD(ldco_new, ifname, mode, cbs, user_data);
}

ldco_context_t *ldco_new_handle(void *dev, ldco_mode_t mode,
				const struct ldco_callbacks *cbs,
				void *user_data)
{
	return FWD(ldco_new_handle, dev, mode, cbs, user_data);
}

int ldco_new_key(ldco_context_t *dco, uint32_t peer_id, int key_id,
		 ldco_key_slot_t slot, ldco_cipher_t cipher,
		 const uint8_t *encrypt_key, size_t encrypt_key_len,
		 const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		 size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail)
{
	return FWD(ldco_new_key, dco, peer_id, key_id, slot, cipher,
		   encrypt_key, encrypt_key_len, encrypt_nonce_tail,
		   decrypt_key, decrypt_key_len, decrypt_nonce_tail);
}

int ldco_new_peer(ldco_context_t *dco, uint32_t peer_id, uint32_t tx_id,
		  uint32_t rx_id, ldco_socket_t *sock,
		  const struct sockaddr *local, const struct sockaddr *remote,
		  const struct in_addr *vpn_ipv4,
		  const struct in6_addr *vpn_ipv6)
{
	return FWD(ldco_new_peer, dco, peer_id, tx_id, rx_id, sock, local,
		   remote, vpn_ipv4, vpn_ipv6);
}

int ldco_peer_set_snat(ldco_context_t *dco, uint32_t peer_id, int family,
		       const void *local, const void *peer)
{
	return FWD(ldco_peer_set_snat, dco, peer_id, family, local, peer);
}

int ldco_process_events(ldco_context_t *dco)
{
	return FWD(ldco_process_events, dco);
}

int ldco_route_add(ldco_context_t *dco, uint32_t peer_id,
		   const struct in_addr *dst4, const struct in6_addr *dst6,
		   int prefixlen)
{
	return FWD(ldco_route_add, dco, peer_id, dst4, dst6, prefixlen);
}

int ldco_set_peer(ldco_context_t *dco, uint32_t peer_id, int keepalive_interval,
		  int keepalive_timeout, int mss)
{
	return FWD(ldco_set_peer, dco, peer_id, keepalive_interval,
		   keepalive_timeout, mss);
}

int ldco_socket_close(ldco_context_t *dco, ldco_socket_t *sock)
{
	return FWD(ldco_socket_close, dco, sock);
}

int ldco_socket_family(const ldco_socket_t *sock)
{
	return FWD(ldco_socket_family, sock);
}

int ldco_socket_local(const ldco_socket_t *sock, struct sockaddr *addr,
		      socklen_t *addrlen)
{
	return FWD(ldco_socket_local, sock, addr, addrlen);
}

int ldco_socket_send(ldco_context_t *dco, ldco_socket_t *sock,
		     const uint8_t *pkt, size_t len, const struct sockaddr *dst,
		     socklen_t dstlen)
{
	return FWD(ldco_socket_send, dco, sock, pkt, len, dst, dstlen);
}

int ldco_swap_keys(ldco_context_t *dco, uint32_t peer_id)
{
	return FWD(ldco_swap_keys, dco, peer_id);
}

ldco_socket_t *ldco_tcp_connect(ldco_context_t *dco, const struct sockaddr *dst,
				socklen_t dstlen)
{
	return FWD(ldco_tcp_connect, dco, dst, dstlen);
}

ldco_socket_t *ldco_tcp_listen(ldco_context_t *dco, uint16_t port)
{
	return FWD(ldco_tcp_listen, dco, port);
}

ldco_socket_t *ldco_udp_open(ldco_context_t *dco, uint16_t port, int bufsize)
{
	return FWD(ldco_udp_open, dco, port, bufsize);
}

int ldco_userspace_attach_tun_fd(int fd)
{
	return FWD(ldco_userspace_attach_tun_fd, fd);
}

void ldco_userspace_defer_tun(void)
{
	FWD0(ldco_userspace_defer_tun);
}

void ldco_userspace_set_tun_fd(int fd)
{
	FWD(ldco_userspace_set_tun_fd, fd);
}
