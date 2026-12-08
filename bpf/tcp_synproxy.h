/**
 *	Tempesta xFW gateway SYN proxy.
 *
 * Adapted from:
 * linux/tools/testing/selftests/bpf/progs/xdp_synproxy_kern.c
 *
 * Netdev 0x15 talk by Maxim Mikityanskiy:
 * https://netdevconf.info/0x15/session.html?Accelerating-synproxy-with-XDP
 *
 * SPDX-License-Identifier: LGPL-2.1 OR BSD-2-Clause
 * Copyright (c) 2022, NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 *
 * SPDX-FileCopyrightText: © 2026 Tempesta Technologies, Inc.
 */
#pragma once

#include <bpf/bpf_core_read.h>

#pragma push_macro("BANNER")
#undef BANNER
#define BANNER "synproxy"
#include "log.h"

#include "../bpf_uapi/tcp_synproxy.h"

#include "tcp_auth.h"
#include "tcp_common.h"

const volatile bool synproxy_mode = false;

SHADOW_MAP(MAP_SYNPROXY_4_BASENAME, BPF_MAP_TYPE_LPM_TRIE,
	   XFW_SYNPROXY_MAX_TARGETS, XfwSynproxyKey4, uint8_t, BPF_F_NO_PREALLOC);
SHADOW_MAP(MAP_SYNPROXY_6_BASENAME, BPF_MAP_TYPE_LPM_TRIE,
	   XFW_SYNPROXY_MAX_TARGETS, XfwSynproxyKey6, uint8_t, BPF_F_NO_PREALLOC);
/* ACK selectors contain the union of active and retired targets. */
SHADOW_MAP(MAP_SYNPROXY_ACK_4_BASENAME, BPF_MAP_TYPE_LPM_TRIE,
	   XFW_SYNPROXY_MAX_ACK, XfwSynproxyKey4, uint8_t, BPF_F_NO_PREALLOC);
SHADOW_MAP(MAP_SYNPROXY_ACK_6_BASENAME, BPF_MAP_TYPE_LPM_TRIE,
	   XFW_SYNPROXY_MAX_ACK, XfwSynproxyKey6, uint8_t, BPF_F_NO_PREALLOC);

enum XfwSynproxyScope {
	XFW_SYNPROXY_SCOPE_ERROR = -1,
	XFW_SYNPROXY_SCOPE_NONE,
	XFW_SYNPROXY_SCOPE_MATCH,
};

static __always_inline enum XfwSynproxyScope
tcp_synproxy_scope_lookup(const XfwGlobalCtx *ctx, const struct tcphdr *th,
			 uint32_t slot)
{
	const XfwSynproxyMeta *meta = &ctx->cfg->synproxy.slots[slot];
	const uint64_t deadline = READ_ONCE(meta->retired_until_ns);
	const bool ack = deadline && th->ack && !th->syn && !th->fin && !th->rst
			 && bpf_ktime_get_ns() <= deadline;
	const uint32_t flags = ack ? READ_ONCE(meta->ack_flags)
				   : READ_ONCE(meta->active_flags);

	if (ctx->ipver == bpf_htons(ETH_P_IP)) {
		if (!(flags & (XFW_SYNPROXY_IP4_ALL | XFW_SYNPROXY_IP4_PORT)))
			return XFW_SYNPROXY_SCOPE_NONE;
		struct iphdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      XFW_SYNPROXY_SCOPE_ERROR);
		XfwSynproxyKey4 key = {
			.prefixlen = XFW_SYNPROXY_PORT_BITS + 32,
			.addr = iph->daddr,
		};
		void *map = ack
			? SELECT_SHADOW_MAP(MAP_SYNPROXY_ACK_4_BASENAME, slot)
			: SELECT_SHADOW_MAP(MAP_SYNPROXY_4_BASENAME, slot);
		if (flags & XFW_SYNPROXY_IP4_ALL) {
			if (bpf_map_lookup_elem(map, &key))
				return XFW_SYNPROXY_SCOPE_MATCH;
		}
		if (flags & XFW_SYNPROXY_IP4_PORT) {
			key.port = th->dest;
			if (bpf_map_lookup_elem(map, &key))
				return XFW_SYNPROXY_SCOPE_MATCH;
		}
	} else {
		if (!(flags & (XFW_SYNPROXY_IP6_ALL | XFW_SYNPROXY_IP6_PORT)))
			return XFW_SYNPROXY_SCOPE_NONE;
		struct ipv6hdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      XFW_SYNPROXY_SCOPE_ERROR);
		XfwSynproxyKey6 key = {
			.prefixlen = XFW_SYNPROXY_PORT_BITS + 128,
		};
		xfw_ipv6_addr_cpy(key.addr, &iph->daddr);
		void *map = ack
			? SELECT_SHADOW_MAP(MAP_SYNPROXY_ACK_6_BASENAME, slot)
			: SELECT_SHADOW_MAP(MAP_SYNPROXY_6_BASENAME, slot);
		if (flags & XFW_SYNPROXY_IP6_ALL) {
			if (bpf_map_lookup_elem(map, &key))
				return XFW_SYNPROXY_SCOPE_MATCH;
		}
		if (flags & XFW_SYNPROXY_IP6_PORT) {
			key.port = th->dest;
			if (bpf_map_lookup_elem(map, &key))
				return XFW_SYNPROXY_SCOPE_MATCH;
		}
	}
	return XFW_SYNPROXY_SCOPE_NONE;
}

static __always_inline enum XfwSynproxyScope
tcp_synproxy_scope_match(const XfwGlobalCtx *ctx, const struct tcphdr *th)
{
	const uint64_t *published = &ctx->cfg->synproxy.generation;

	/* A second publication may already be rewriting the earlier slot. */
#pragma unroll
	for (int i = 0; i < 2; i++) {
		uint64_t generation = READ_ONCE(*published);
		enum XfwSynproxyScope match =
			tcp_synproxy_scope_lookup(ctx, th, generation & 1);
		barrier();
		if (generation == READ_ONCE(*published))
			return match;
	}
	/* Never interpret a mixed-generation miss as an unprotected endpoint. */
	return XFW_SYNPROXY_SCOPE_ERROR;
}

/* Keep the original twelve-byte ABI usable with modular conntrack. */
struct bpf_ct_opts___xfw {
	int32_t		netns_id;
	int32_t		error;
	uint8_t		l4proto;
	uint8_t		dir;
	uint8_t		reserved[2];
} __attribute__((preserve_access_index));

/* Do not require conntrack types in the build host's vmlinux BTF. */
struct nf_conn;
struct nf_conn___xfw {
	unsigned long status;
	union {
		struct {
			uint8_t state;
		} tcp;
	} proto;
} __attribute__((preserve_access_index));

/* Stable values from the nf_conntrack_common/tcp UAPI headers. */
enum {
	XFW_CT_CONFIRMED = 1 << 3,
	XFW_CT_FIN_WAIT = 4,
	XFW_CT_CLOSE = 8,
};

/* Use the local types in case of CONFIG_NF_CONNTRACK=m. */
extern struct nf_conn *bpf_xdp_ct_lookup(struct xdp_md *ctx,
				       struct bpf_sock_tuple *tuple,
				       uint32_t tuple_len,
				       struct bpf_ct_opts___xfw *opts,
				       uint32_t opts_len) __ksym __weak;
extern void bpf_ct_release(struct nf_conn *ct) __ksym __weak;

enum XfwSynproxyConn {
	XFW_SYNPROXY_CONN_ERROR = -1,
	XFW_SYNPROXY_CONN_MISSING,
	XFW_SYNPROXY_CONN_CONFIRMED,
	XFW_SYNPROXY_CONN_CLOSING,
};

static __always_inline int
tcp_synproxy_conn_lookup(const XfwGlobalCtx *ctx, const struct tcphdr *th)
{
	struct bpf_ct_opts___xfw opts = {
		.netns_id = BPF_F_CURRENT_NETNS,
		.l4proto = XFW_L4_PROTO_TCP,
	};
	struct bpf_sock_tuple tuple = {0};
	uint32_t tuple_len;

	if (!bpf_ksym_exists(bpf_xdp_ct_lookup)
	    || !bpf_ksym_exists(bpf_ct_release)
	    || !bpf_core_type_exists(struct nf_conn___xfw))
		return XFW_SYNPROXY_CONN_ERROR;

	if (ctx->ipver == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      XFW_SYNPROXY_CONN_ERROR);
		tuple.ipv4.saddr = iph->saddr;
		tuple.ipv4.daddr = iph->daddr;
		tuple.ipv4.sport = th->source;
		tuple.ipv4.dport = th->dest;
		tuple_len = sizeof(tuple.ipv4);
	} else {
		struct ipv6hdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      XFW_SYNPROXY_CONN_ERROR);
		xfw_ipv6_addr_cpy(tuple.ipv6.saddr, &iph->saddr);
		xfw_ipv6_addr_cpy(tuple.ipv6.daddr, &iph->daddr);
		tuple.ipv6.sport = th->source;
		tuple.ipv6.dport = th->dest;
		tuple_len = sizeof(tuple.ipv6);
	}

	struct nf_conn *ct = bpf_xdp_ct_lookup(ctx->ctx, &tuple, tuple_len,
					    &opts, sizeof(opts));
	if (!ct)
		return opts.error == -ENOENT
			? XFW_SYNPROXY_CONN_MISSING : XFW_SYNPROXY_CONN_ERROR;

	const struct nf_conn___xfw *view = (const void *)ct;
	unsigned long status = READ_ONCE(view->status);
	uint8_t state = 0;
	if ((status & XFW_CT_CONFIRMED) && th->syn && !th->ack)
		state = READ_ONCE(view->proto.tcp.state);
	bpf_ct_release(ct);

	if (!(status & XFW_CT_CONFIRMED))
		return XFW_SYNPROXY_CONN_MISSING;
	/* Retain the kernel's closing state until its normal expiry. */
	if (th->syn && !th->ack && state >= XFW_CT_FIN_WAIT
	    && state <= XFW_CT_CLOSE)
		return XFW_SYNPROXY_CONN_CLOSING;
	return XFW_SYNPROXY_CONN_CONFIRMED;
}

static __always_inline int64_t
tcp_synproxy_gen_cookie(XfwGlobalCtx *ctx, struct tcphdr *th, XfwTCPOpts *opts)
{
	const uint32_t tcp_len = th->doff * 4;
	int64_t csum;

	VERIFY_TRUE_OR_RETURN(tcp_len >= sizeof(*th) && tcp_len <= TCP_MAXLEN,
			      -EINVAL);
	VERIFY_TRUE_OR_RETURN((void *)th + tcp_len <= ctx->hdr_cur.end, -EINVAL);
	struct {
		/* Align opt without a gap between the TCP header and options. */
		uint32_t	pad;
		struct tcphdr	th;
		XfwTCPOptCtx	opt;
	} c = {
		.th = {0},
		.opt = {
			.buf		= {0},
			.opts		= opts,
			.opt_len	= tcp_len - sizeof(*th),
			.off		= 0,
			.err		= -E2BIG,
		},
	};
	STATIC_ASSERT(offsetof(typeof(c), opt.buf)
		      == offsetof(typeof(c), th) + sizeof(c.th),
		      "TCP option buffer must immediately follow its header");
	/*
	 * Copy once for checksum validation, option parsing and cookie generation
	 * for simpler implementation.
	 *
	 * The Linux usptream implementation extends the paccket to accomodate a
	 * maximum TCP header, reloads and revalidates packet pointers, and
	 * later trims the reply.
	 */
	VERIFY_TRUE_OR_RETURN(!bpf_xdp_load_bytes(ctx->ctx, ctx->l4_off, &c.th,
					       tcp_len), -EINVAL);
	csum = bpf_csum_diff(0, 0, (void *)&c.th, tcp_len, 0);
	VERIFY_TRUE_OR_RETURN(csum >= 0, csum);

	if (ctx->ipver == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		uint32_t ip_len = iph->ihl * 4;
		VERIFY_TRUE_OR_RETURN(ip_len >= sizeof(*iph)
				      && ip_len <= IPV4_MAXLEN, -EINVAL);
		VERIFY_TRUE_OR_RETURN((void *)iph + ip_len <= ctx->hdr_cur.end,
				      -EINVAL);
		VERIFY_TRUE_OR_RETURN(tcp_ipv4_csum(iph, tcp_len, csum) == 0,
				      -EINVAL);
		csum = bpf_csum_diff(0, 0, (void *)iph, ip_len, 0);
		VERIFY_TRUE_OR_RETURN(csum >= 0 && csum_fold(csum) == 0, -EINVAL);
		VERIFY_TRUE_OR_RETURN(!tcp_parse_opts_buffer(&c.opt), -EINVAL);
		return bpf_tcp_raw_gen_syncookie_ipv4(iph, &c.th, tcp_len);
	}

	struct ipv6hdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
	VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end, -EINVAL);
	VERIFY_TRUE_OR_RETURN(tcp_ipv6_csum(iph, tcp_len, csum) == 0, -EINVAL);
	VERIFY_TRUE_OR_RETURN(!tcp_parse_opts_buffer(&c.opt), -EINVAL);
	return bpf_tcp_raw_gen_syncookie_ipv6(iph, &c.th, tcp_len);
}

static __always_inline int
tcp_synproxy_ack_filter(const XfwGlobalCtx *ctx, struct tcphdr *th)
{
	if (ctx->ipver == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		return bpf_tcp_raw_check_syncookie_ipv4(iph, th);
	}
	struct ipv6hdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
	VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end, -EINVAL);
	return bpf_tcp_raw_check_syncookie_ipv6(iph, th);
}

/*
 * This map is bookkeeping for ordinary TCP auth after removing proxy policy.
 */
static __always_inline void
tcp_synproxy_auth_close(const XfwGlobalCtx *ctx, const struct tcphdr *th,
			const XfwSockAddr *addr)
{
	if (th->rst) {
		tcp_auth_conn_delete(addr);
	}
	else if (th->fin) {
		XfwTcpConnState *conn = tcp_auth_conn_lookup(addr);
		if (conn)
			tcp_auth_conn_set_fin_time(conn, ctx->ts_jiff);
	}
}

static __always_inline int
tcp_synproxy_filter(XfwGlobalCtx *ctx, struct tcphdr *th,
		    const XfwSockAddr *addr)
{
	if (!th->source || !th->dest)
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNPROXY_FAILED);

	int r = tcp_synproxy_conn_lookup(ctx, th);
	if (r == XFW_SYNPROXY_CONN_CONFIRMED) {
		tcp_synproxy_auth_close(ctx, th, addr);
		return XFW_CTX_CONTINUE;
	}
	if (r != XFW_SYNPROXY_CONN_MISSING)
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNPROXY_FAILED);

	if (th->fin || th->rst || (th->syn ^ th->ack) != 1)
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNPROXY_FAILED);
	int len = tcp_segment_len(ctx, th);
	if (len < 0)
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNPROXY_FAILED);
	if (!th->syn) {
		if (tcp_synproxy_ack_filter(ctx, th))
			return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNPROXY_FAILED);
		tcp_auth_conn_add(addr);
		count_traffic_stat(ctx, XFW_SYNPROXY_RECEIVED);
		/* No packet changes: Linux SYNPROXY owns the backend handshake. */
		return XFW_CTX_CONTINUE;
	}
	if (len != th->doff * 4)
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNPROXY_FAILED);

	XfwTCPOpts opts = {0};
	int64_t cookie = tcp_synproxy_gen_cookie(ctx, th, &opts);
	if (cookie < 0)
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNPROXY_FAILED);

	const uint16_t mss = ctx->ipver == bpf_htons(ETH_P_IP)
			     ? XFW_SYNPROXY_MSS4
			     : XFW_SYNPROXY_MSS6;
	/* Keep the receive window closed until the backend handshake completes. */
	if (tcp_cookie_make_synack(ctx, th, (uint32_t)cookie, mss, 0, &opts))
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNPROXY_FAILED);

	return MAKE_XDP_TX(ctx, XFW_SYNPROXY_GENERATED);
}

#undef BANNER
#pragma pop_macro("BANNER")
