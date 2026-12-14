// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — public API for userspace-only builds (LIBDCO_USERSPACE_ONLY)
 *
 * Replaces dco.c on platforms without the ovpn kernel module and without
 * libnl (Android above all): every entry point goes straight to the udco
 * backend, no LIBDCO_BACKEND env check involved.  Compile this file plus
 * udco.c with -DLIBDCO_USERSPACE_ONLY; do NOT compile dco.c.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#ifndef LIBDCO_USERSPACE_ONLY
#error "dco_userspace_only.c is only part of LIBDCO_USERSPACE_ONLY builds"
#endif

#define _GNU_SOURCE /* accept4() */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "ldco_private.h"

static ldco_context_t *ctx_new(const char *ifname, ldco_mode_t mode,
			       const struct ldco_callbacks *cbs,
			       void *user_data)
{
	struct ldco_context *dco;
	int ret;

	dco = calloc(1, sizeof(*dco));
	if (!dco)
		return NULL;
	dco->ev_fd = dco->notify_fd = dco->spare_fd = -1;
	strncpy(dco->ifname, ifname, IFNAMSIZ - 1);
	dco->mode = mode;
	dco->user_data = user_data;
	if (cbs)
		dco->cbs = *cbs;
#ifdef _WIN32
	/* udco signals the event ldco_events_init() creates */
	ret = ldco_events_init(dco, -1);
	if (ret < 0) {
		free(dco);
		errno = -ret;
		return NULL;
	}
	ret = udco_init(dco);
	if (ret < 0) {
		ldco_events_free(dco);
		free(dco);
		errno = -ret;
		return NULL;
	}
#else
	ret = udco_init(dco);
	if (ret < 0) {
		free(dco);
		errno = -ret;
		return NULL;
	}
	ret = ldco_events_init(dco, udco_get_fd(dco));
	if (ret < 0) {
		udco_free(dco);
		free(dco);
		errno = -ret;
		return NULL;
	}
#endif
	return dco;
}

ldco_context_t *ldco_new(const char *ifname, ldco_mode_t mode,
			 const struct ldco_callbacks *cbs, void *user_data)
{
	if (!ifname || !*ifname || strlen(ifname) >= IFNAMSIZ) {
		errno = EINVAL;
		return NULL;
	}
	return ctx_new(ifname, mode, cbs, user_data);
}

#ifdef _WIN32
ldco_context_t *ldco_new_handle(void *dev, ldco_mode_t mode,
				const struct ldco_callbacks *cbs,
				void *user_data)
{
	ldco_context_t *dco;
	int ret;

	if (!dev || dev == INVALID_HANDLE_VALUE) {
		errno = EINVAL;
		return NULL;
	}
	dco = ctx_new("", mode, cbs, user_data);
	if (!dco) {
		CloseHandle(dev);
		return NULL;
	}
	ret = udco_attach_dev(dco, dev);
	if (ret < 0) {
		ldco_free(dco);
		errno = -ret;
		return NULL;
	}
	return dco;
}
#endif

void ldco_free(ldco_context_t *dco)
{
	if (!dco)
		return;
#ifdef _WIN32
	udco_free(dco); /* its timer sets dco->ev: stop it first */
	ldco_events_free(dco);
#else
	ldco_events_free(dco); /* owned sockets, before the backend goes */
	udco_free(dco);
#endif
	free(dco);
}

int ldco_get_fd(ldco_context_t *dco)
{
	return dco ? dco->ev_fd : -1;
}

int ldco_process_events(ldco_context_t *dco)
{
	return ldco_events_run(dco, udco_process_events);
}

int ldco_route_add(ldco_context_t *dco, uint32_t peer_id,
		  const struct in_addr *dst4, const struct in6_addr *dst6,
		  int prefixlen)
{
	if (dst4)
		return udco_route_add(dco, peer_id, AF_INET,
				      (const uint8_t *)dst4, prefixlen);
	if (dst6)
		return udco_route_add(dco, peer_id, AF_INET6,
				      (const uint8_t *)dst6, prefixlen);
	return -EINVAL;
}

int ldco_peer_set_snat(ldco_context_t *dco, uint32_t peer_id, int family,
		      const void *local, const void *peer)
{
	return udco_peer_set_snat(dco, peer_id, family, local, peer);
}

int ldco_backend_new_peer(struct ldco_context *dco, uint32_t peer_id,
			  uint32_t tx_id, uint32_t rx_id, struct ldco_socket *s,
			  const struct sockaddr *local,
			  const struct sockaddr *remote,
			  const struct in_addr *vpn_ipv4,
			  const struct in6_addr *vpn_ipv6)
{
	(void)local;
	return udco_new_peer(dco, peer_id, tx_id, rx_id, s, remote, vpn_ipv4,
			     vpn_ipv6);
}

int ldco_set_peer(ldco_context_t *dco, uint32_t peer_id, int keepalive_interval,
		 int keepalive_timeout, int mss)
{
	(void)mss;
	return udco_set_peer(dco, peer_id, keepalive_interval,
			     keepalive_timeout);
}

int ldco_del_peer(ldco_context_t *dco, uint32_t peer_id)
{
	ldco_sock_peer_gone(dco, peer_id);
	return udco_del_peer(dco, peer_id);
}

int ldco_get_peer_stats(ldco_context_t *dco, uint32_t peer_id)
{
	return udco_get_peer_stats(dco, peer_id);
}

int ldco_get_all_peer_stats(ldco_context_t *dco)
{
	return udco_get_all_peer_stats(dco);
}

int ldco_new_key(ldco_context_t *dco, uint32_t peer_id, int key_id,
		ldco_key_slot_t slot, ldco_cipher_t cipher,
		const uint8_t *encrypt_key, size_t encrypt_key_len,
		const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail)
{
	return udco_new_key(dco, peer_id, key_id, slot, cipher, encrypt_key,
			    encrypt_key_len, encrypt_nonce_tail, decrypt_key,
			    decrypt_key_len, decrypt_nonce_tail);
}

int ldco_swap_keys(ldco_context_t *dco, uint32_t peer_id)
{
	return udco_swap_keys(dco, peer_id);
}

int ldco_del_key(ldco_context_t *dco, uint32_t peer_id, ldco_key_slot_t slot)
{
	return udco_del_key(dco, peer_id, slot);
}

int ldco_is_available(void)
{
	return 1; /* no kernel module needed */
}

int ldco_is_userspace(ldco_context_t *dco)
{
	(void)dco;
	return 1; /* userspace-only build */
}

const char *ldco_get_version(void)
{
	return "userspace";
}
