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

#include "tcp_common.h"
#include "tcp_flow_filter.h"

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, uint32_t);
	__type(value, uint64_t);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} MAP_SYNPROXY_REF SEC(".maps");

static __always_inline bool
tcp_synproxy_enabled(const XfwGlobalCtx *ctx)
{
	return deployment_mode == XFW_MODE_GW && ctx->cfg->rules.synproxy.enabled;
}

/**
 * Disabling SYN proxy stops new SYN challenges immediately. A client may
 * still be completing a handshake for a cookie issued before disable, so
 * keep checking ACKs until the gateway's cookie grace period expires.
 */
static __always_inline bool
tcp_synproxy_ack_enabled(const XfwGlobalCtx *ctx)
{
	if (deployment_mode != XFW_MODE_GW)
		return false;
	if (ctx->cfg->rules.synproxy.enabled)
		return true;

	const uint32_t zero = 0;
	const uint64_t *retired = bpf_map_lookup_elem(&MAP_SYNPROXY_REF, &zero);
	if (!retired)
		return false;
	uint64_t deadline = READ_ONCE(*retired);

	return deadline && bpf_ktime_get_ns() <= deadline;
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

/* Stable values from the nf_conntrack_common.h header. */
enum {
	XFW_CT_CONFIRMED = 1 << 3,	/* IPS_CONFIRMED */
	XFW_CT_DIR_ORIGINAL = 0,
	XFW_CT_SYN_SENT = 1,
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

/**
 * @dir	- direction of the packet in the found connection, may be NULL.
 */
static __always_inline int
tcp_synproxy_conn_lookup(const XfwGlobalCtx *ctx, const struct tcphdr *th,
			 uint8_t *dir)
{
	struct bpf_ct_opts___xfw opts = {
		.netns_id = BPF_F_CURRENT_NETNS,
		.l4proto = XFW_L4_PROTO_TCP,
	};
	struct bpf_sock_tuple tuple = {0};
	uint32_t tuple_len;

	if (unlikely(!th->source || !th->dest))
		return -EINVAL;

	VERIFY_TRUE_OR_RETURN(bpf_ksym_exists(bpf_xdp_ct_lookup)
			      && bpf_ksym_exists(bpf_ct_release)
			      && bpf_core_type_exists(struct nf_conn___xfw),
			      -EPIPE);

	if (ctx->ipver == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		tuple.ipv4.saddr = iph->saddr;
		tuple.ipv4.daddr = iph->daddr;
		tuple.ipv4.sport = th->source;
		tuple.ipv4.dport = th->dest;
		tuple_len = sizeof(tuple.ipv4);
	} else {
		struct ipv6hdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off,
						  struct ipv6hdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		xfw_ipv6_addr_cpy(tuple.ipv6.saddr, &iph->saddr);
		xfw_ipv6_addr_cpy(tuple.ipv6.daddr, &iph->daddr);
		tuple.ipv6.sport = th->source;
		tuple.ipv6.dport = th->dest;
		tuple_len = sizeof(tuple.ipv6);
	}

	struct nf_conn *ct = bpf_xdp_ct_lookup(ctx->ctx, &tuple, tuple_len,
					       &opts, sizeof(opts));
	if (!ct)
		return opts.error < 0 ? opts.error : -EINVAL;

	const struct nf_conn___xfw *view = (const void *)ct;
	unsigned long status = READ_ONCE(view->status);
	int state = (status & XFW_CT_CONFIRMED)
			? READ_ONCE(view->proto.tcp.state)
			: -ENOENT;
	bpf_ct_release(ct);
	if (dir)
		*dir = opts.dir;

	return state;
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
		VERIFY_TRUE_OR_RETURN(tcp_ipv4_csum(iph, tcp_len, csum) == 0,
				      -EINVAL);
		/*
		 * The verifier can prove only the base header is readable at
		 * iph. Sum the options one bounds-checked word at a time.
		 */
		csum = bpf_csum_diff(0, 0, (void *)iph, sizeof(*iph), 0);
		VERIFY_TRUE_OR_RETURN(csum >= 0, csum);
		for (uint32_t off = sizeof(*iph); off < ip_len;
		     off += sizeof(__be32)) {
			const __be32 *word = (const void *)iph + off;
			VERIFY_TRUE_OR_RETURN((void *)(word + 1) <= ctx->hdr_cur.end,
					      -EINVAL);
			csum += *word;
		}
		VERIFY_TRUE_OR_RETURN(csum_fold(csum) == 0, -EINVAL);
		VERIFY_TRUE_OR_RETURN(!tcp_parse_opts_buffer(&c.opt), -EINVAL);
		return bpf_tcp_raw_gen_syncookie_ipv4(iph, &c.th, tcp_len);
	}

	struct ipv6hdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
	VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end, -EINVAL);
	VERIFY_TRUE_OR_RETURN(tcp_ipv6_csum(iph, tcp_len, csum) == 0, -EINVAL);
	VERIFY_TRUE_OR_RETURN(!tcp_parse_opts_buffer(&c.opt), -EINVAL);
	return bpf_tcp_raw_gen_syncookie_ipv6(iph, &c.th, tcp_len);
}

/**
 * Count every rejection independently of incident logging.
 */
static __always_inline int
tcp_synproxy_drop(const XfwGlobalCtx *ctx)
{
	count_traffic_stat(ctx, XFW_SYNPROXY_FAILED);
	return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNPROXY_FAILED);
}

static __always_inline int
tcp_synproxy_ack_filter(const XfwGlobalCtx *ctx, struct tcphdr *th)
{
	int r;

	/*
	 * The flow is known from a valid cookie ACK or from the egress path,
	 * so skip the conntrack lookup: Linux matches the packet against its
	 * conntrack entry anyway.
	 */
	if (tcp_flow_has_conn(ctx))
		return XFW_CTX_CONTINUE;

	r = tcp_synproxy_conn_lookup(ctx, th, NULL);
	if (r >= 0)
		return tcp_flow_conn_ingress_filter(ctx, TCP_FLOW_EVENT_NORMAL);
	if (r != -ENOENT || tcp_segment_len(ctx, th) < 0)
		return tcp_synproxy_drop(ctx);

	r = tcp_cookie_check(ctx, th);
	if (r) {
		XFW_CTX_DBG("Invalid cookie, retcode=%d", r);
		return tcp_synproxy_drop(ctx);
	}

	count_traffic_stat(ctx, XFW_SYNPROXY_RECEIVED);
	tcp_flow_conn_add(ctx);

	return XFW_CTX_CONTINUE;
}

static __always_inline int
tcp_synproxy_syn_filter(XfwGlobalCtx *ctx, struct tcphdr *th)
{
	uint8_t dir = XFW_CT_DIR_ORIGINAL;
	int r = tcp_synproxy_conn_lookup(ctx, th, &dir);
	/*
	 * In difference with the Linux SYN proxy, we drop SYNs if there is a
	 * half-closed TCP connection with the same 5-tuple. Linux connection
	 * tracking can not handle multiple connections with the same 5-tuples
	 * and different TCP sequence numbers, so challenging an ingress SYN
	 * and passing it to the Linux connection tracking would remove the
	 * half-closing connection or create an ambiguity.
	 */
	if (r >= XFW_CT_FIN_WAIT && r <= XFW_CT_CLOSE) {
		XFW_CTX_DBG("TCP SYN on closing connection");
		return tcp_synproxy_drop(ctx);
	}
	/*
	 * The client has acknowledged the cookie and Linux SYNPROXY is
	 * connecting to the server. In this state its hook takes the cookie
	 * ISN and timestamp from any SYN of the connection, so a duplicate
	 * client SYN would break the sequence number translation.
	 */
	if (r == XFW_CT_SYN_SENT && dir == XFW_CT_DIR_ORIGINAL) {
		XFW_CTX_DBG("Duplicate TCP SYN during the server handshake");
		return tcp_synproxy_drop(ctx);
	}
	if (r >= 0)
		return XFW_CTX_CONTINUE;
	if (r != -ENOENT || tcp_segment_len(ctx, th) != th->doff * 4)
		return tcp_synproxy_drop(ctx);

	XfwTCPOpts opts = {0};
	int64_t cookie = tcp_synproxy_gen_cookie(ctx, th, &opts);
	if (cookie < 0)
		return tcp_synproxy_drop(ctx);

	const uint16_t mss = ctx->ipver == bpf_htons(ETH_P_IP)
			     ? XFW_SYNPROXY_MSS4
			     : XFW_SYNPROXY_MSS6;
	/* Keep the receive window closed until the backend handshake completes. */
	if (tcp_cookie_make_synack(ctx, th, (uint32_t)cookie, mss, 0,
				   ctx->cfg->rules.synproxy.wscale, &opts))
		return tcp_synproxy_drop(ctx);

	return MAKE_XDP_TX(ctx, XFW_SYNPROXY_GENERATED);
}

#undef BANNER
#pragma pop_macro("BANNER")
