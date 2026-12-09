// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — userspace driver for the Linux ovpn kernel module
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#define _GNU_SOURCE

#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <poll.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/ovpn.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <netlink/attr.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/family.h>
#include <netlink/genl/genl.h>
#include <netlink/msg.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>

#include "ldco_private.h"
#include "libdco.h"

/*
 * libnl < 3.5.0 does not set NLA_F_NESTED automatically.  Override the
 * macro unconditionally so the kernel accepts nested attributes regardless
 * of the libnl version in use.
 */
#ifdef nla_nest_start
#undef nla_nest_start
#endif
#define nla_nest_start(_msg, _type) nla_nest_start(_msg, (_type) | NLA_F_NESTED)

/* ------------------------------------------------------------------ */
/* rtnetlink helper: interface create / delete                          */
/* ------------------------------------------------------------------ */

/*
 * Minimal rtattr builder used only for RTM_NEWLINK / RTM_DELLINK.
 * We avoid pulling in libnl-route to keep the dependency set small.
 */
struct rtnl_buf {
	struct nlmsghdr nlh;
	struct ifinfomsg ifi;
	uint8_t data[512];
};

static struct rtattr *rtnl_buf_tail(struct rtnl_buf *buf)
{
	return (struct rtattr *)((uint8_t *)buf + buf->nlh.nlmsg_len);
}

static void rtnl_buf_put_str(struct rtnl_buf *buf, uint16_t type,
			     const char *str)
{
	struct rtattr *rta = rtnl_buf_tail(buf);
	size_t slen = strlen(str) + 1;

	rta->rta_type = type;
	rta->rta_len = RTA_LENGTH(slen);
	memcpy(RTA_DATA(rta), str, slen);
	buf->nlh.nlmsg_len =
		NLMSG_ALIGN(buf->nlh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

static void rtnl_buf_put_u8(struct rtnl_buf *buf, uint16_t type, uint8_t val)
{
	struct rtattr *rta = rtnl_buf_tail(buf);

	rta->rta_type = type;
	rta->rta_len = RTA_LENGTH(sizeof(uint8_t));
	memcpy(RTA_DATA(rta), &val, sizeof(val));
	buf->nlh.nlmsg_len =
		NLMSG_ALIGN(buf->nlh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

static struct rtattr *rtnl_buf_nest_start(struct rtnl_buf *buf, uint16_t type)
{
	struct rtattr *nest = rtnl_buf_tail(buf);

	nest->rta_type = type;
	nest->rta_len = RTA_LENGTH(0);
	buf->nlh.nlmsg_len =
		NLMSG_ALIGN(buf->nlh.nlmsg_len) + RTA_ALIGN(nest->rta_len);
	return nest;
}

static void rtnl_buf_nest_end(struct rtnl_buf *buf, struct rtattr *nest)
{
	nest->rta_len = (uint8_t *)rtnl_buf_tail(buf) - (uint8_t *)nest;
}

/* Send @buf and wait for the ACK; returns 0 or negative errno. */
static int rtnl_talk(struct rtnl_buf *buf)
{
	int sock = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);

	if (sock < 0)
		return -errno;

	struct sockaddr_nl snl = { .nl_family = AF_NETLINK };

	if (bind(sock, (struct sockaddr *)&snl, sizeof(snl)) < 0) {
		int err = -errno;

		close(sock);
		return err;
	}

	buf->nlh.nlmsg_flags |= NLM_F_ACK;
	if (send(sock, buf, buf->nlh.nlmsg_len, 0) < 0) {
		int err = -errno;

		close(sock);
		return err;
	}

	/* Read the ACK (NLMSG_ERROR with err==0) or an error reply */
	uint8_t reply[4096];
	ssize_t n = recv(sock, reply, sizeof(reply), 0);

	close(sock);

	if (n < 0)
		return -errno;

	struct nlmsghdr *nlh = (struct nlmsghdr *)reply;

	if (!NLMSG_OK(nlh, (uint32_t)n))
		return -EIO;

	if (nlh->nlmsg_type == NLMSG_ERROR) {
		struct nlmsgerr *err = NLMSG_DATA(nlh);

		return err->error;
	}

	return 0;
}

static int ovpn_iface_new(const char *ifname, ldco_mode_t mode)
{
	struct rtnl_buf buf = {};

	buf.nlh.nlmsg_type = RTM_NEWLINK;
	buf.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL;
	buf.nlh.nlmsg_seq = 1;
	buf.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(buf.ifi));

	rtnl_buf_put_str(&buf, IFLA_IFNAME, ifname);

	struct rtattr *linkinfo = rtnl_buf_nest_start(&buf, IFLA_LINKINFO);

	rtnl_buf_put_str(&buf, IFLA_INFO_KIND, "ovpn");

	struct rtattr *info_data = rtnl_buf_nest_start(&buf, IFLA_INFO_DATA);
	/* IFLA_OVPN_MODE is NLA_U8 in the kernel policy */
	rtnl_buf_put_u8(&buf, IFLA_OVPN_MODE,
			mode == LDCO_MODE_MP ? OVPN_MODE_MP : OVPN_MODE_P2P);
	rtnl_buf_nest_end(&buf, info_data);
	rtnl_buf_nest_end(&buf, linkinfo);

	return rtnl_talk(&buf);
}

static int ovpn_iface_del(unsigned int ifindex)
{
	struct rtnl_buf buf = {};

	buf.nlh.nlmsg_type = RTM_DELLINK;
	buf.nlh.nlmsg_flags = NLM_F_REQUEST;
	buf.nlh.nlmsg_seq = 1;
	buf.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(buf.ifi));
	buf.ifi.ifi_index = (int)ifindex;

	return rtnl_talk(&buf);
}

/* ------------------------------------------------------------------ */
/* Netlink error/finish callbacks                                        */
/* ------------------------------------------------------------------ */

/* Extended ACK attribute indices (kernel ≥ 6.1; may be absent in older
 * installed headers — define locally to be safe).
 */
enum {
	_DCO_NLMSGERR_ATTR_MSG = 1,
	_DCO_NLMSGERR_ATTR_OFFS = 2,
	_DCO_NLMSGERR_ATTR_COOKIE = 3,
	_DCO_NLMSGERR_ATTR_POLICY = 4,
	_DCO_NLMSGERR_ATTR_MISS_TYPE = 5,
	_DCO_NLMSGERR_ATTR_MISS_NEST = 6,
	_DCO_NLMSGERR_ATTR_MAX = 6,
};

static int nl_cb_finish(struct nl_msg *msg __attribute__((unused)), void *arg)
{
	*(int *)arg = 0;
	return NL_SKIP;
}

static int nl_cb_error(struct sockaddr_nl *nla __attribute__((unused)),
		       struct nlmsgerr *err, void *arg)
{
	struct nlmsghdr *nlh = (struct nlmsghdr *)err - 1;
	int len = nlh->nlmsg_len;
	int ack_len = sizeof(*nlh) + sizeof(int) + sizeof(*nlh);
	int *ret = arg;

	*ret = err->error;

	/* Skip, not stop: stopping turns the errno into an NLE_* code */
	if (!(nlh->nlmsg_flags & NLM_F_ACK_TLVS))
		return NL_SKIP;

	if (!(nlh->nlmsg_flags & NLM_F_CAPPED))
		ack_len += err->msg.nlmsg_len - (int)sizeof(*nlh);

	if (len <= ack_len)
		return NL_SKIP;

	struct nlattr *attrs = (void *)((unsigned char *)nlh + ack_len);
	struct nlattr *tb[_DCO_NLMSGERR_ATTR_MAX + 1];

	nla_parse(tb, _DCO_NLMSGERR_ATTR_MAX, attrs, len - ack_len, NULL);

	if (tb[_DCO_NLMSGERR_ATTR_MSG]) {
		int slen = (int)strnlen(nla_data(tb[_DCO_NLMSGERR_ATTR_MSG]),
					nla_len(tb[_DCO_NLMSGERR_ATTR_MSG]));
		fprintf(stderr, "libdco: kernel error: %.*s\n", slen,
			(char *)nla_data(tb[_DCO_NLMSGERR_ATTR_MSG]));
	}
	if (tb[_DCO_NLMSGERR_ATTR_MISS_TYPE])
		fprintf(stderr, "libdco: missing required attribute type %u\n",
			nla_get_u32(tb[_DCO_NLMSGERR_ATTR_MISS_TYPE]));
	if (tb[_DCO_NLMSGERR_ATTR_MISS_NEST])
		fprintf(stderr, "libdco: missing required nesting type %u\n",
			nla_get_u32(tb[_DCO_NLMSGERR_ATTR_MISS_NEST]));

	return NL_SKIP;
}

/* ------------------------------------------------------------------ */
/* Message parsing                                                      */
/* ------------------------------------------------------------------ */

/* libnl < 3.11.0 does not have nla_get_uint(); implement locally. */
static uint64_t ldco_nla_get_uint(struct nlattr *attr)
{
	return nla_len(attr) == sizeof(uint32_t) ? (uint64_t)nla_get_u32(attr) :
						   nla_get_u64(attr);
}

static void parse_peer_stats(struct ldco_peer_stats *s, struct nlattr *tb[])
{
	if (tb[OVPN_A_PEER_LINK_RX_BYTES])
		s->link_rx_bytes =
			ldco_nla_get_uint(tb[OVPN_A_PEER_LINK_RX_BYTES]);
	if (tb[OVPN_A_PEER_LINK_TX_BYTES])
		s->link_tx_bytes =
			ldco_nla_get_uint(tb[OVPN_A_PEER_LINK_TX_BYTES]);
	if (tb[OVPN_A_PEER_LINK_RX_PACKETS])
		s->link_rx_packets =
			ldco_nla_get_uint(tb[OVPN_A_PEER_LINK_RX_PACKETS]);
	if (tb[OVPN_A_PEER_LINK_TX_PACKETS])
		s->link_tx_packets =
			ldco_nla_get_uint(tb[OVPN_A_PEER_LINK_TX_PACKETS]);
	if (tb[OVPN_A_PEER_VPN_RX_BYTES])
		s->vpn_rx_bytes =
			ldco_nla_get_uint(tb[OVPN_A_PEER_VPN_RX_BYTES]);
	if (tb[OVPN_A_PEER_VPN_TX_BYTES])
		s->vpn_tx_bytes =
			ldco_nla_get_uint(tb[OVPN_A_PEER_VPN_TX_BYTES]);
	if (tb[OVPN_A_PEER_VPN_RX_PACKETS])
		s->vpn_rx_packets =
			ldco_nla_get_uint(tb[OVPN_A_PEER_VPN_RX_PACKETS]);
	if (tb[OVPN_A_PEER_VPN_TX_PACKETS])
		s->vpn_tx_packets =
			ldco_nla_get_uint(tb[OVPN_A_PEER_VPN_TX_PACKETS]);
}

/*
 * Handle PEER_GET reply (stat dump for one peer).
 * The stats are delivered immediately via the peer_stats callback because
 * PEER_GET replies arrive inside the synchronous ovpn_nl_msg_send() loop
 * and there is no deferred pending event to dispatch afterwards.
 */
static int handle_peer_get(struct ldco_context *dco, struct nlattr *attrs[])
{
	if (!attrs[OVPN_A_PEER])
		return NL_SKIP;

	struct nlattr *tb[OVPN_A_PEER_MAX + 1];

	nla_parse_nested(tb, OVPN_A_PEER_MAX, attrs[OVPN_A_PEER], NULL);

	if (!tb[OVPN_A_PEER_ID])
		return NL_SKIP;

	uint32_t peer_id = nla_get_u32(tb[OVPN_A_PEER_ID]);
	struct ldco_peer_stats stats = {};

	parse_peer_stats(&stats, tb);

	if (dco->cbs.peer_stats)
		dco->cbs.peer_stats(peer_id, &stats, dco->user_data);

	return NL_OK;
}

/* Verify the message targets our interface; ignore foreign messages. */
static bool iface_check(struct ldco_context *dco, struct nlattr *attrs[])
{
	if (!attrs[OVPN_A_IFINDEX])
		return false;
	return nla_get_u32(attrs[OVPN_A_IFINDEX]) == dco->ifindex;
}

/* Queue a deferred notification for later dispatch (see ldco_drain_pending).
 * Called from message handlers inside nl_recvmsgs(), where firing a user
 * callback directly would re-enter the non-re-entrant libnl.
 */
static void pending_push(struct ldco_context *dco,
			 const struct ldco_pending_event *ev)
{
	if (dco->pending_count >= LDCO_PENDING_MAX) {
		fprintf(stderr,
			"libdco: pending event queue full, dropping notification (type %d peer %u)\n",
			ev->type, ev->peer_id);
		return;
	}
	unsigned int tail =
		(dco->pending_head + dco->pending_count) % LDCO_PENDING_MAX;
	dco->pending[tail] = *ev;
	dco->pending_count++;
}

static int handle_peer_del_ntf(struct ldco_context *dco, struct nlattr *attrs[])
{
	if (!iface_check(dco, attrs) || !attrs[OVPN_A_PEER])
		return NL_STOP;

	struct nlattr *tb[OVPN_A_PEER_MAX + 1];

	if (nla_parse_nested(tb, OVPN_A_PEER_MAX, attrs[OVPN_A_PEER], NULL))
		return NL_STOP;

	if (!tb[OVPN_A_PEER_ID] || !tb[OVPN_A_PEER_DEL_REASON])
		return NL_STOP;

	struct ldco_pending_event ev = {
		.type = OVPN_CMD_PEER_DEL_NTF,
		.peer_id = nla_get_u32(tb[OVPN_A_PEER_ID]),
		.del_reason = nla_get_u32(tb[OVPN_A_PEER_DEL_REASON]),
	};
	pending_push(dco, &ev);
	return NL_OK;
}

static int handle_peer_float_ntf(struct ldco_context *dco,
				 struct nlattr *attrs[])
{
	if (!iface_check(dco, attrs) || !attrs[OVPN_A_PEER])
		return NL_STOP;

	struct nlattr *tb[OVPN_A_PEER_MAX + 1];

	if (nla_parse_nested(tb, OVPN_A_PEER_MAX, attrs[OVPN_A_PEER], NULL))
		return NL_STOP;

	if (!tb[OVPN_A_PEER_ID] || !tb[OVPN_A_PEER_REMOTE_PORT])
		return NL_STOP;

	struct ldco_pending_event ev = { .type = OVPN_CMD_PEER_FLOAT_NTF };
	struct sockaddr_storage *ss = &ev.float_addr;

	if (tb[OVPN_A_PEER_REMOTE_IPV4]) {
		struct sockaddr_in *a4 = (struct sockaddr_in *)ss;

		a4->sin_family = AF_INET;
		a4->sin_port = nla_get_u16(tb[OVPN_A_PEER_REMOTE_PORT]);
		a4->sin_addr.s_addr = nla_get_u32(tb[OVPN_A_PEER_REMOTE_IPV4]);
	} else if (tb[OVPN_A_PEER_REMOTE_IPV6] &&
		   nla_len(tb[OVPN_A_PEER_REMOTE_IPV6]) ==
			   sizeof(struct in6_addr)) {
		struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;

		a6->sin6_family = AF_INET6;
		a6->sin6_port = nla_get_u16(tb[OVPN_A_PEER_REMOTE_PORT]);
		memcpy(&a6->sin6_addr, nla_data(tb[OVPN_A_PEER_REMOTE_IPV6]),
		       sizeof(a6->sin6_addr));
		if (tb[OVPN_A_PEER_REMOTE_IPV6_SCOPE_ID])
			a6->sin6_scope_id = nla_get_u32(
				tb[OVPN_A_PEER_REMOTE_IPV6_SCOPE_ID]);
	} else {
		return NL_STOP;
	}

	ev.peer_id = nla_get_u32(tb[OVPN_A_PEER_ID]);
	pending_push(dco, &ev);
	return NL_OK;
}

static int handle_key_swap_ntf(struct ldco_context *dco, struct nlattr *attrs[])
{
	if (!iface_check(dco, attrs) || !attrs[OVPN_A_KEYCONF])
		return NL_STOP;

	struct nlattr *tb[OVPN_A_KEYCONF_MAX + 1];

	if (nla_parse_nested(tb, OVPN_A_KEYCONF_MAX, attrs[OVPN_A_KEYCONF],
			     NULL))
		return NL_STOP;

	if (!tb[OVPN_A_KEYCONF_PEER_ID] || !tb[OVPN_A_KEYCONF_KEY_ID])
		return NL_STOP;

	struct ldco_pending_event ev = {
		.type = OVPN_CMD_KEY_SWAP_NTF,
		.peer_id = nla_get_u32(tb[OVPN_A_KEYCONF_PEER_ID]),
		.key_id = nla_get_u16(tb[OVPN_A_KEYCONF_KEY_ID]),
	};
	pending_push(dco, &ev);
	return NL_OK;
}

/*
 * Parse a reply to CTRL_CMD_GETFAMILY to extract the multicast group ID
 * for OVPN_MCGRP_PEERS.
 */
static int mcast_family_handler(struct nl_msg *msg, void *arg)
{
	struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
	struct nlattr *tb[CTRL_ATTR_MAX + 1];
	struct ldco_context *dco = arg;

	nla_parse(tb, CTRL_ATTR_MAX, genlmsg_attrdata(gnlh, 0),
		  genlmsg_attrlen(gnlh, 0), NULL);

	if (!tb[CTRL_ATTR_MCAST_GROUPS])
		return NL_SKIP;

	struct nlattr *grp;
	int rem;

	nla_for_each_nested(grp, tb[CTRL_ATTR_MCAST_GROUPS], rem) {
		struct nlattr *tb2[CTRL_ATTR_MCAST_GRP_MAX + 1];

		nla_parse(tb2, CTRL_ATTR_MCAST_GRP_MAX, nla_data(grp),
			  nla_len(grp), NULL);

		if (!tb2[CTRL_ATTR_MCAST_GRP_NAME] ||
		    !tb2[CTRL_ATTR_MCAST_GRP_ID])
			continue;

		if (strncmp(nla_data(tb2[CTRL_ATTR_MCAST_GRP_NAME]),
			    OVPN_MCGRP_PEERS,
			    nla_len(tb2[CTRL_ATTR_MCAST_GRP_NAME])) != 0)
			continue;

		dco->ovpn_mcast_id =
			(int)nla_get_u32(tb2[CTRL_ATTR_MCAST_GRP_ID]);
		break;
	}
	return NL_SKIP;
}

/* Top-level message dispatcher, registered as NL_CB_VALID */
static int ovpn_handle_msg(struct nl_msg *msg, void *arg)
{
	struct ldco_context *dco = arg;
	struct nlmsghdr *nlh = nlmsg_hdr(msg);
	struct genlmsghdr *gnlh = genlmsg_hdr(nlh);

	/* nlctrl reply: mcast group resolution during init */
	if (nlh->nlmsg_type == (uint16_t)dco->ctrlid)
		return mcast_family_handler(msg, dco);

	if (!genlmsg_valid_hdr(nlh, 0))
		return NL_STOP;

	struct nlattr *attrs[OVPN_A_MAX + 1];

	if (nla_parse(attrs, OVPN_A_MAX, genlmsg_attrdata(gnlh, 0),
		      genlmsg_attrlen(gnlh, 0), NULL))
		return NL_STOP;

	switch (gnlh->cmd) {
	case OVPN_CMD_PEER_GET:
		return handle_peer_get(dco, attrs);

	case OVPN_CMD_PEER_DEL_NTF:
		return handle_peer_del_ntf(dco, attrs);

	case OVPN_CMD_PEER_FLOAT_NTF:
		return handle_peer_float_ntf(dco, attrs);

	case OVPN_CMD_KEY_SWAP_NTF:
		return handle_key_swap_ntf(dco, attrs);

	default:
		return NL_SKIP;
	}
}

/* ------------------------------------------------------------------ */
/* Internal send / receive helpers                                       */
/* ------------------------------------------------------------------ */

int ldco_nl_recvmsgs(struct ldco_context *dco, const char *prefix)
{
	dco->locked = true;
	int ret = nl_recvmsgs(dco->nl_sock, dco->nl_cb);

	dco->locked = false;

	switch (ret) {
	case -NLE_INTR:
		/* signal interrupted recv; caller may retry */
		break;
	case -NLE_NOMEM:
		fprintf(stderr, "libdco %s: netlink out of memory\n", prefix);
		break;
	case -NLE_AGAIN:
		/* non-blocking and nothing to read; not an error */
		ret = 0;
		break;
	default:
		if (ret)
			fprintf(stderr, "libdco %s: netlink error %d: %s\n",
				prefix, ret, nl_geterror(ret));
		break;
	}
	return ret;
}

struct nl_msg *ldco_nlmsg_create(struct ldco_context *dco, uint8_t cmd)
{
	struct nl_msg *msg = nlmsg_alloc();

	if (!msg)
		return NULL;

	genlmsg_put(msg, 0, 0, dco->ovpn_dco_id, 0, 0, cmd, 0);
	if (nla_put_u32(msg, OVPN_A_IFINDEX, dco->ifindex) < 0) {
		nlmsg_free(msg);
		return NULL;
	}
	return msg;
}

static void ldco_drain_pending(struct ldco_context *dco);

/* Safety bound so a never-arriving reply cannot hang the caller forever */
#define LDCO_REPLY_TIMEOUT_MS 5000

/*
 * Send @msg synchronously: wait until the kernel ACKs or returns an
 * error.  Frees @msg before returning.  Returns 0 on success or a
 * negative errno.
 *
 * The socket is non-blocking and shared with the peers multicast group,
 * so we poll() between receive batches (rather than busy-spinning) and
 * any notifications that arrive interleaved with the reply are queued
 * and dispatched once the command completes.
 */
int ldco_nl_msg_send(struct ldco_context *dco, struct nl_msg *msg,
		    const char *prefix)
{
	int fd = nl_socket_get_fd(dco->nl_sock);
	int ret;

	dco->status = 1;
	ret = nl_send_auto(dco->nl_sock, msg);
	nlmsg_free(msg);
	if (ret < 0) {
		fprintf(stderr, "libdco %s: nl_send failed: %s\n", prefix,
			nl_geterror(ret));
		dco->status = 0;
		ldco_drain_pending(dco);
		return -EIO;
	}

	while (dco->status == 1) {
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int p = poll(&pfd, 1, LDCO_REPLY_TIMEOUT_MS);

		if (p < 0) {
			if (errno == EINTR)
				continue;
			ret = -errno;
			fprintf(stderr, "libdco %s: poll failed: %s\n", prefix,
				strerror(errno));
			dco->status = 0;
			ldco_drain_pending(dco);
			return ret;
		}
		if (p == 0) {
			fprintf(stderr,
				"libdco %s: timed out waiting for kernel reply\n",
				prefix);
			dco->status = 0;
			ldco_drain_pending(dco);
			return -ETIMEDOUT;
		}

		ret = ldco_nl_recvmsgs(dco, prefix);
		if (ret < 0 && ret != -NLE_INTR && ret != -NLE_AGAIN) {
			/* fatal receive error: stop, don't spin forever */
			dco->status = 0;
			ldco_drain_pending(dco);
			return ret;
		}
	}

	ret = dco->status;
	if (ret < 0)
		fprintf(stderr, "libdco %s: %s\n", prefix, strerror(-ret));
	/* dispatch any notifications collected alongside the reply */
	ldco_drain_pending(dco);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Multicast group registration                                          */
/* ------------------------------------------------------------------ */

static int ovpn_get_mcast_id(struct ldco_context *dco)
{
	dco->ovpn_mcast_id = -ENOENT;

	dco->ctrlid = genl_ctrl_resolve(dco->nl_sock, "nlctrl");
	if (dco->ctrlid < 0)
		return -ENOENT;

	struct nl_msg *msg = nlmsg_alloc();

	if (!msg)
		return -ENOMEM;

	genlmsg_put(msg, 0, 0, dco->ctrlid, 0, 0, CTRL_CMD_GETFAMILY, 0);
	if (nla_put_string(msg, CTRL_ATTR_FAMILY_NAME, OVPN_FAMILY_NAME) < 0) {
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	int ret = ldco_nl_msg_send(dco, msg, __func__);

	if (ret < 0)
		return ret;

	return dco->ovpn_mcast_id;
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

static void ldco_context_free(struct ldco_context *dco)
{
	if (!dco)
		return;
	if (dco->nl_sock)
		nl_socket_free(dco->nl_sock);
	if (dco->nl_cb)
		nl_cb_put(dco->nl_cb);
	free(dco);
}

/* The userspace backend is selected by LIBDCO_BACKEND=userspace */
static bool ldco_backend_userspace(void)
{
	const char *env = getenv("LIBDCO_BACKEND");

	return env && strcmp(env, "userspace") == 0;
}

ldco_context_t *ldco_new(const char *ifname, ldco_mode_t mode,
		       const struct ldco_callbacks *cbs, void *user_data)
{
	int ret;

	if (!ifname || !*ifname || strlen(ifname) >= IFNAMSIZ) {
		errno = EINVAL;
		return NULL;
	}

	if (ldco_backend_userspace()) {
		struct ldco_context *dco = calloc(1, sizeof(*dco));

		if (!dco)
			return NULL;
		dco->ev_fd = dco->notify_fd = dco->spare_fd = -1;
		strncpy(dco->ifname, ifname, IFNAMSIZ - 1);
		dco->mode = mode;
		dco->user_data = user_data;
		if (cbs)
			dco->cbs = *cbs;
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
		return dco;
	}

	ret = ovpn_iface_new(ifname, mode);
	if (ret < 0) {
		errno = -ret;
		return NULL;
	}

	struct ldco_context *dco = calloc(1, sizeof(*dco));

	if (!dco) {
		ovpn_iface_del(if_nametoindex(ifname));
		return NULL;
	}

	dco->ev_fd = dco->notify_fd = dco->spare_fd = -1;
	strncpy(dco->ifname, ifname, IFNAMSIZ - 1);
	dco->mode = mode;
	dco->ifindex = if_nametoindex(ifname);
	dco->user_data = user_data;
	if (cbs)
		dco->cbs = *cbs;

	if (!dco->ifindex) {
		fprintf(stderr, "libdco: cannot get ifindex for %s\n", ifname);
		goto err_iface;
	}

	dco->nl_sock = nl_socket_alloc();
	if (!dco->nl_sock)
		goto err_iface;

	ret = genl_connect(dco->nl_sock);
	if (ret) {
		fprintf(stderr, "libdco: cannot connect to genl: %s\n",
			nl_geterror(ret));
		goto err_iface;
	}

	/* Enable Extended ACK for human-readable kernel error messages */
	int one = 1;

	setsockopt(nl_socket_get_fd(dco->nl_sock), SOL_NETLINK, NETLINK_EXT_ACK,
		   &one, sizeof(one));

	/* Non-blocking so ldco_process_events() can drain without hanging */
	nl_socket_set_nonblocking(dco->nl_sock);

	/* CLOEXEC so child processes don't inherit the socket */
	fcntl(nl_socket_get_fd(dco->nl_sock), F_SETFD, FD_CLOEXEC);

	dco->ovpn_dco_id = genl_ctrl_resolve(dco->nl_sock, OVPN_FAMILY_NAME);
	if (dco->ovpn_dco_id < 0) {
		fprintf(stderr, "libdco: cannot resolve ovpn genl family: %s\n",
			nl_geterror(dco->ovpn_dco_id));
		goto err_iface;
	}

	dco->nl_cb = nl_cb_alloc(NL_CB_DEFAULT);
	if (!dco->nl_cb)
		goto err_iface;

	nl_socket_set_cb(dco->nl_sock, dco->nl_cb);

	nl_cb_err(dco->nl_cb, NL_CB_CUSTOM, nl_cb_error, &dco->status);
	nl_cb_set(dco->nl_cb, NL_CB_FINISH, NL_CB_CUSTOM, nl_cb_finish,
		  &dco->status);
	nl_cb_set(dco->nl_cb, NL_CB_ACK, NL_CB_CUSTOM, nl_cb_finish,
		  &dco->status);
	nl_cb_set(dco->nl_cb, NL_CB_VALID, NL_CB_CUSTOM, ovpn_handle_msg, dco);

	ret = ovpn_get_mcast_id(dco);
	if (ret < 0) {
		fprintf(stderr, "libdco: cannot get peers mcast group: %s\n",
			strerror(-ret));
		goto err_iface;
	}

	ret = nl_socket_add_membership(dco->nl_sock, dco->ovpn_mcast_id);
	if (ret) {
		fprintf(stderr, "libdco: cannot join peers mcast group: %s\n",
			nl_geterror(ret));
		goto err_iface;
	}

	/*
	 * Multicast messages carry an independent sequence space; disable
	 * libnl's sequence number check to prevent NLE_SEQ_MISMATCH drops.
	 */
	nl_socket_disable_seq_check(dco->nl_sock);

	/*
	 * The default 32 KiB socket buffer can overflow when clients connect
	 * and disconnect rapidly.  1 MiB gives reasonable headroom.
	 */
	nl_socket_set_buffer_size(dco->nl_sock, 1024 * 1024, 1024 * 1024);

	ret = ldco_events_init(dco, nl_socket_get_fd(dco->nl_sock));
	if (ret < 0) {
		fprintf(stderr, "libdco: cannot create event set: %s\n",
			strerror(-ret));
		goto err_iface;
	}

	return dco;

err_iface:
	ovpn_iface_del(dco->ifindex);
	ldco_context_free(dco);
	return NULL;
}

void ldco_free(ldco_context_t *dco)
{
	if (!dco)
		return;
	ldco_events_free(dco); /* owned sockets, before the backend goes */
	if (dco->udco) {
		udco_free(dco);
		free(dco);
		return;
	}
	ovpn_iface_del(dco->ifindex);
	ldco_context_free(dco);
}

/* ------------------------------------------------------------------ */
/* Event loop integration                                               */
/* ------------------------------------------------------------------ */

int ldco_get_fd(ldco_context_t *dco)
{
	return dco ? dco->ev_fd : -1;
}

/*
 * Fire the appropriate callback for the pending event that was populated
 * by a message handler, then clear the pending state.
 */
static void dispatch_one(struct ldco_context *dco,
			 const struct ldco_pending_event *ev)
{
	switch (ev->type) {
	case OVPN_CMD_PEER_DEL_NTF:
		ldco_sock_peer_gone(dco, ev->peer_id);
		if (dco->cbs.peer_del)
			dco->cbs.peer_del(ev->peer_id,
					  (ldco_del_peer_reason_t)ev->del_reason,
					  dco->user_data);
		break;

	case OVPN_CMD_PEER_FLOAT_NTF: {
		socklen_t addrlen = ev->float_addr.ss_family == AF_INET6 ?
					    sizeof(struct sockaddr_in6) :
					    sizeof(struct sockaddr_in);
		if (dco->cbs.peer_float)
			dco->cbs.peer_float(ev->peer_id,
					    (struct sockaddr *)&ev->float_addr,
					    addrlen, dco->user_data);
		break;
	}

	case OVPN_CMD_KEY_SWAP_NTF:
		if (dco->cbs.key_swap_needed)
			dco->cbs.key_swap_needed(ev->peer_id, ev->key_id,
						 dco->user_data);
		break;

	default:
		break;
	}
}

/*
 * Fire callbacks for all queued notifications, in arrival order.  Runs
 * with the libnl lock released, so a callback may legitimately issue a
 * synchronous command (e.g. ldco_del_peer from peer_del); that nested
 * call may enqueue more events but its own drain returns immediately
 * thanks to @draining, and this outer loop picks them up.  Each event is
 * copied out before its callback runs, so the queue may be mutated
 * (re-entrantly) during dispatch without invalidating it.
 */
static void ldco_drain_pending(struct ldco_context *dco)
{
	if (dco->draining)
		return;
	dco->draining = true;
	while (dco->pending_count > 0) {
		struct ldco_pending_event ev = dco->pending[dco->pending_head];

		dco->pending_head = (dco->pending_head + 1) % LDCO_PENDING_MAX;
		dco->pending_count--;
		dispatch_one(dco, &ev);
	}
	dco->draining = false;
}

/* The backend's own events: netlink notifications, or udco's tun + timer */
static int backend_process(struct ldco_context *dco)
{
	if (dco->udco)
		return udco_process_events(dco);

	int ret = ldco_nl_recvmsgs(dco, "ldco_process_events");

	ldco_drain_pending(dco);
	return ret;
}

int ldco_process_events(ldco_context_t *dco)
{
	return ldco_events_run(dco, backend_process);
}

/* ------------------------------------------------------------------ */
/* Peer management                                                      */
/* ------------------------------------------------------------------ */

int ldco_backend_new_peer(struct ldco_context *dco, uint32_t peer_id,
			  uint32_t tx_id, uint32_t rx_id, int socket_fd,
			  struct ldco_socket *s,
			  const struct sockaddr *local,
			  const struct sockaddr *remote,
			  const struct in_addr *vpn_ipv4,
			  const struct in6_addr *vpn_ipv6)
{
	if (dco->udco)
		return udco_new_peer(dco, peer_id, tx_id, rx_id, socket_fd,
				     s, remote, vpn_ipv4, vpn_ipv6);

	struct nl_msg *msg = ldco_nlmsg_create(dco, OVPN_CMD_PEER_NEW);

	if (!msg)
		return -ENOMEM;

	struct nlattr *peer_nest = nla_nest_start(msg, OVPN_A_PEER);

	if (!peer_nest)
		goto err;

	if (nla_put_u32(msg, OVPN_A_PEER_ID, peer_id) < 0)
		goto err;
	/* The kernel defaults tx_id and rx_id to peer_id; only send the
	 * attributes when they differ so that kernels without asymmetric-id
	 * (or rx-id) support — which reject unknown attributes under strict
	 * validation — keep working.
	 */
	if (tx_id != peer_id && nla_put_u32(msg, OVPN_A_PEER_TX_ID, tx_id) < 0)
		goto err;
	if (rx_id != peer_id && nla_put_u32(msg, OVPN_A_PEER_RX_ID, rx_id) < 0)
		goto err;
	if (nla_put_u32(msg, OVPN_A_PEER_SOCKET, (uint32_t)socket_fd) < 0)
		goto err;

	if (remote) {
		if (remote->sa_family == AF_INET) {
			const struct sockaddr_in *r4 =
				(const struct sockaddr_in *)remote;
			if (nla_put(msg, OVPN_A_PEER_REMOTE_IPV4,
				    sizeof(r4->sin_addr), &r4->sin_addr) < 0)
				goto err;
			if (nla_put_u16(msg, OVPN_A_PEER_REMOTE_PORT,
					r4->sin_port) < 0)
				goto err;
		} else if (remote->sa_family == AF_INET6) {
			const struct sockaddr_in6 *r6 =
				(const struct sockaddr_in6 *)remote;
			if (nla_put(msg, OVPN_A_PEER_REMOTE_IPV6,
				    sizeof(r6->sin6_addr), &r6->sin6_addr) < 0)
				goto err;
			if (nla_put_u16(msg, OVPN_A_PEER_REMOTE_PORT,
					r6->sin6_port) < 0)
				goto err;
			if (r6->sin6_scope_id &&
			    nla_put_u32(msg, OVPN_A_PEER_REMOTE_IPV6_SCOPE_ID,
					r6->sin6_scope_id) < 0)
				goto err;
		}
	}

	if (local) {
		if (local->sa_family == AF_INET) {
			const struct sockaddr_in *l4 =
				(const struct sockaddr_in *)local;
			if (nla_put(msg, OVPN_A_PEER_LOCAL_IPV4,
				    sizeof(l4->sin_addr), &l4->sin_addr) < 0)
				goto err;
		} else if (local->sa_family == AF_INET6) {
			const struct sockaddr_in6 *l6 =
				(const struct sockaddr_in6 *)local;
			if (nla_put(msg, OVPN_A_PEER_LOCAL_IPV6,
				    sizeof(l6->sin6_addr), &l6->sin6_addr) < 0)
				goto err;
		}
	}

	if (vpn_ipv4 &&
	    nla_put_u32(msg, OVPN_A_PEER_VPN_IPV4, vpn_ipv4->s_addr) < 0)
		goto err;

	if (vpn_ipv6 &&
	    nla_put(msg, OVPN_A_PEER_VPN_IPV6, sizeof(*vpn_ipv6), vpn_ipv6) < 0)
		goto err;

	nla_nest_end(msg, peer_nest);
	return ldco_nl_msg_send(dco, msg, __func__);

err:
	nlmsg_free(msg);
	return -EMSGSIZE;
}

int ldco_set_peer(ldco_context_t *dco, uint32_t peer_id, int keepalive_interval,
		 int keepalive_timeout, int mss __attribute__((unused)))
{
	if (dco->udco)
		return udco_set_peer(dco, peer_id, keepalive_interval,
				     keepalive_timeout);

	struct nl_msg *msg = ldco_nlmsg_create(dco, OVPN_CMD_PEER_SET);

	if (!msg)
		return -ENOMEM;

	struct nlattr *peer_nest = nla_nest_start(msg, OVPN_A_PEER);

	if (!peer_nest)
		goto err;

	if (nla_put_u32(msg, OVPN_A_PEER_ID, peer_id) < 0)
		goto err;
	if (keepalive_interval >= 0 &&
	    nla_put_u32(msg, OVPN_A_PEER_KEEPALIVE_INTERVAL,
			(uint32_t)keepalive_interval) < 0)
		goto err;
	if (keepalive_timeout >= 0 &&
	    nla_put_u32(msg, OVPN_A_PEER_KEEPALIVE_TIMEOUT,
			(uint32_t)keepalive_timeout) < 0)
		goto err;

	nla_nest_end(msg, peer_nest);
	return ldco_nl_msg_send(dco, msg, __func__);

err:
	nlmsg_free(msg);
	return -EMSGSIZE;
}

int ldco_del_peer(ldco_context_t *dco, uint32_t peer_id)
{
	/* even if the backend lost it already: the socket is free either way */
	ldco_sock_peer_gone(dco, peer_id);
	if (dco->udco)
		return udco_del_peer(dco, peer_id);

	struct nl_msg *msg = ldco_nlmsg_create(dco, OVPN_CMD_PEER_DEL);

	if (!msg)
		return -ENOMEM;

	struct nlattr *peer_nest = nla_nest_start(msg, OVPN_A_PEER);

	if (!peer_nest)
		goto err;
	if (nla_put_u32(msg, OVPN_A_PEER_ID, peer_id) < 0)
		goto err;
	nla_nest_end(msg, peer_nest);

	return ldco_nl_msg_send(dco, msg, __func__);

err:
	nlmsg_free(msg);
	return -EMSGSIZE;
}

static int get_peer_stats_impl(ldco_context_t *dco, uint32_t peer_id, bool dump)
{
	if (dco->locked)
		return 0;

	struct nl_msg *msg = ldco_nlmsg_create(dco, OVPN_CMD_PEER_GET);

	if (!msg)
		return -ENOMEM;

	if (dump) {
		/* The PEER_GET dump policy only permits OVPN_A_IFINDEX (already
		 * added by ldco_nlmsg_create); an OVPN_A_PEER nest here would be
		 * rejected with EINVAL by strict dump validation.
		 */
		nlmsg_hdr(msg)->nlmsg_flags |= NLM_F_DUMP;
	} else {
		struct nlattr *peer_nest = nla_nest_start(msg, OVPN_A_PEER);

		if (!peer_nest)
			goto err;
		if (nla_put_u32(msg, OVPN_A_PEER_ID, peer_id) < 0)
			goto err;
		nla_nest_end(msg, peer_nest);
	}

	return ldco_nl_msg_send(dco, msg, __func__);

err:
	nlmsg_free(msg);
	return -EMSGSIZE;
}

int ldco_get_peer_stats(ldco_context_t *dco, uint32_t peer_id)
{
	if (dco->udco)
		return udco_get_peer_stats(dco, peer_id);
	return get_peer_stats_impl(dco, peer_id, false);
}

int ldco_get_all_peer_stats(ldco_context_t *dco)
{
	if (dco->udco)
		return udco_get_all_peer_stats(dco);
	return get_peer_stats_impl(dco, 0, true);
}

/* ------------------------------------------------------------------ */
/* Key management                                                       */
/* ------------------------------------------------------------------ */

static enum ovpn_cipher_alg cipher_to_ovpn(ldco_cipher_t cipher)
{
	switch (cipher) {
	case LDCO_CIPHER_AES_GCM:
		return OVPN_CIPHER_ALG_AES_GCM;
	case LDCO_CIPHER_CHACHA20_POLY1305:
		return OVPN_CIPHER_ALG_CHACHA20_POLY1305;
	default:
		return OVPN_CIPHER_ALG_NONE;
	}
}

int ldco_new_key(ldco_context_t *dco, uint32_t peer_id, int key_id,
		ldco_key_slot_t slot, ldco_cipher_t cipher,
		const uint8_t *encrypt_key, size_t encrypt_key_len,
		const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail)
{
	if (dco->udco)
		return udco_new_key(dco, peer_id, key_id, slot, cipher,
				    encrypt_key, encrypt_key_len,
				    encrypt_nonce_tail, decrypt_key,
				    decrypt_key_len, decrypt_nonce_tail);

	enum ovpn_cipher_alg alg = cipher_to_ovpn(cipher);

	struct nl_msg *msg = ldco_nlmsg_create(dco, OVPN_CMD_KEY_NEW);

	if (!msg)
		return -ENOMEM;

	struct nlattr *kconf = nla_nest_start(msg, OVPN_A_KEYCONF);

	if (!kconf)
		goto err;

	if (nla_put_u32(msg, OVPN_A_KEYCONF_PEER_ID, peer_id) < 0 ||
	    nla_put_u32(msg, OVPN_A_KEYCONF_SLOT, slot) < 0 ||
	    nla_put_u32(msg, OVPN_A_KEYCONF_KEY_ID, (uint32_t)key_id) < 0 ||
	    nla_put_u32(msg, OVPN_A_KEYCONF_CIPHER_ALG, alg) < 0)
		goto err;

	struct nlattr *enc = nla_nest_start(msg, OVPN_A_KEYCONF_ENCRYPT_DIR);

	if (!enc)
		goto err;
	if (alg != OVPN_CIPHER_ALG_NONE) {
		if (nla_put(msg, OVPN_A_KEYDIR_CIPHER_KEY, (int)encrypt_key_len,
			    encrypt_key) < 0)
			goto err;
		if (nla_put(msg, OVPN_A_KEYDIR_NONCE_TAIL, LDCO_NONCE_TAIL_SIZE,
			    encrypt_nonce_tail) < 0)
			goto err;
	}
	nla_nest_end(msg, enc);

	struct nlattr *dec = nla_nest_start(msg, OVPN_A_KEYCONF_DECRYPT_DIR);

	if (!dec)
		goto err;
	if (alg != OVPN_CIPHER_ALG_NONE) {
		if (nla_put(msg, OVPN_A_KEYDIR_CIPHER_KEY, (int)decrypt_key_len,
			    decrypt_key) < 0)
			goto err;
		if (nla_put(msg, OVPN_A_KEYDIR_NONCE_TAIL, LDCO_NONCE_TAIL_SIZE,
			    decrypt_nonce_tail) < 0)
			goto err;
	}
	nla_nest_end(msg, dec);

	nla_nest_end(msg, kconf);
	return ldco_nl_msg_send(dco, msg, __func__);

err:
	nlmsg_free(msg);
	return -EMSGSIZE;
}

int ldco_swap_keys(ldco_context_t *dco, uint32_t peer_id)
{
	if (dco->udco)
		return udco_swap_keys(dco, peer_id);

	struct nl_msg *msg = ldco_nlmsg_create(dco, OVPN_CMD_KEY_SWAP);

	if (!msg)
		return -ENOMEM;

	struct nlattr *kconf = nla_nest_start(msg, OVPN_A_KEYCONF);

	if (!kconf)
		goto err;
	if (nla_put_u32(msg, OVPN_A_KEYCONF_PEER_ID, peer_id) < 0)
		goto err;
	nla_nest_end(msg, kconf);

	return ldco_nl_msg_send(dco, msg, __func__);

err:
	nlmsg_free(msg);
	return -EMSGSIZE;
}

int ldco_del_key(ldco_context_t *dco, uint32_t peer_id, ldco_key_slot_t slot)
{
	if (dco->udco)
		return udco_del_key(dco, peer_id, slot);

	struct nl_msg *msg = ldco_nlmsg_create(dco, OVPN_CMD_KEY_DEL);

	if (!msg)
		return -ENOMEM;

	struct nlattr *kconf = nla_nest_start(msg, OVPN_A_KEYCONF);

	if (!kconf)
		goto err;
	if (nla_put_u32(msg, OVPN_A_KEYCONF_PEER_ID, peer_id) < 0 ||
	    nla_put_u32(msg, OVPN_A_KEYCONF_SLOT, slot) < 0)
		goto err;
	nla_nest_end(msg, kconf);

	return ldco_nl_msg_send(dco, msg, __func__);

err:
	nlmsg_free(msg);
	return -EMSGSIZE;
}

int ldco_rx(ldco_context_t *dco, int socket_fd, const uint8_t *pkt, size_t len,
	   const struct sockaddr *src, socklen_t srclen)
{
	if (!dco->udco)
		return 0; /* kernel backend: data packets never reach userspace */
	return udco_rx(dco, socket_fd, pkt, len, src, srclen);
}

int ldco_rx_socket(ldco_context_t *dco, int socket_fd,
		   ldco_control_cb on_control, void *user_data)
{
	/* udco_rx_socket also handles the kernel backend: with no udco engine
	 * every drained datagram is a control packet and goes to on_control */
	return udco_rx_socket(dco, socket_fd, on_control, user_data);
}

int ldco_route_add(ldco_context_t *dco, uint32_t peer_id,
		  const struct in_addr *dst4, const struct in6_addr *dst6,
		  int prefixlen)
{
	if (!dco->udco)
		return 0; /* kernel backend: routing is in the system FIB */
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
	if (!dco->udco)
		return 0; /* kernel backend: use per-route src hints instead */
	return udco_peer_set_snat(dco, peer_id, family, local, peer);
}

/* ------------------------------------------------------------------ */
/* Introspection                                                        */
/* ------------------------------------------------------------------ */

int ldco_is_available(void)
{
	if (ldco_backend_userspace())
		return 1; /* no kernel module needed */

	struct nl_sock *sock = nl_socket_alloc();

	if (!sock)
		return 0;

	int ret = 0;

	if (genl_connect(sock) == 0 &&
	    genl_ctrl_resolve(sock, OVPN_FAMILY_NAME) >= 0)
		ret = 1;

	nl_socket_free(sock);
	return ret;
}

int ldco_is_userspace(ldco_context_t *dco)
{
	return dco && dco->udco ? 1 : 0;
}

const char *ldco_get_version(void)
{
	if (ldco_backend_userspace())
		return "userspace";

	static char buf[256];

	struct stat sb;

	if (stat("/sys/module/ovpn", &sb) != 0 || !S_ISDIR(sb.st_mode))
		return "N/A";

	/* backports module: version file present */
	FILE *fp = fopen("/sys/module/ovpn/version", "r");

	if (fp) {
		if (fgets(buf, sizeof(buf), fp)) {
			char *nl = strchr(buf, '\n');

			if (nl)
				*nl = '\0';
		} else {
			strncpy(buf, "ERR", sizeof(buf));
		}
		fclose(fp);
		return buf;
	}

	/* in-tree module: report kernel release + version */
	struct utsname uts;

	if (uname(&uts) != 0)
		return "ERR";
	snprintf(buf, sizeof(buf), "%s %s", uts.release, uts.version);
	return buf;
}
