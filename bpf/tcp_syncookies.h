/**
 *	Tempesta xFW TCP SYN Cookies implementation
 *
 * The design reference is "Issuing SYN Cookies in XDP" by P.Penkov et al,
 * https://netdevconf.info/0x14/pub/papers/50/0x14-paper50-talk-paper.pdf
 *
 * SPDX-FileCopyrightText: © 2026 Tempesta Technologies, Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "vmlinux.h"

#pragma push_macro("BANNER")
#undef BANNER
#define BANNER "syncookie"
#include "log.h"

#include "filter.h"
#include "tcp_common.h"

#define XFW_DEFAULT_WINDOW	(__be16)0xffff /* byte order invariant */

/*
 * Timestamps used to control SYN cookie generation frequency. These globals are
 * accessed lock-free. In the worst case, cookie generation may temporarily 
 * deviate from the configured rules, but this does not affect correctness.
 *
 * @last_try	- Time of the last SYN cookie attempt
 * @last_gen_ts	- Time of the last SYN cookie successfully generated
 */
typedef struct XfwTcpSynCookieTs {
	uint64_t	last_try_jiff;
	uint64_t	last_gen_jiff;
} XfwTcpSynCookieTs;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, uint32_t);
	__type(value, XfwTcpSynCookieTs);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 1);
} MAP_SYNCOOKIES_REF SEC(".maps");

static __always_inline XfwTcpSynCookieTs *
__tcp_get_tcp_syncookie_ts(void)
{
	const uint32_t zero_idx = 0;

	return bpf_map_lookup_elem(&MAP_SYNCOOKIES_REF, &zero_idx);
}

/**
 * Check if SYN cookie flood mode should be active.
 *
 * Flood mode is active if the time since the last SYN cookie
 * generation is less than flood_timer. In this mode, cookie
 * generation/validation is never skipped.
 */
static __always_inline bool
tcp_syncookies_flood_mode(const XfwGlobalCtx *ctx, XfwTcpSynCookieTs *ts)
{
	if (ctx->cfg->rules.syncookie.flood_timer_jiff
	    >= ctx->ts_jiff - ts->last_gen_jiff)
	{
		XFW_CTX_DBG("Flood mode is on");
		ts->last_try_jiff = ctx->ts_jiff;
		return true;
	}
	return false;
}

/**
 * Check if SYN cookies can be tried in passive mode.
 *
 * Passive mode allows generating/checking cookies at intervals
 * defined by passive_timer. If the interval has not passed,
 * this attempt is skipped.
 *
 * Basically, xFW always starts in passive mode since ts->last_try_jiff
 * is initialized with 0.
 */
static __always_inline bool
tcp_syncookies_passive_mode(const XfwGlobalCtx *ctx, XfwTcpSynCookieTs *ts)
{
	if (ctx->cfg->rules.syncookie.passive_timer_jiff
	    <= ctx->ts_jiff - ts->last_try_jiff)
	{
		XFW_CTX_DBG("Passive mode - try to send a cookie");
		ts->last_try_jiff = ctx->ts_jiff;
		return true;
	}
	return false;
}

/**
 * Lookup a listening TCP socket using the parsed packet headers.
 *
 * This function constructs a `bpf_sock_tuple` from the IP/TCP headers in `ctx`
 * and performs a socket lookup via `bpf_skc_lookup_tcp()`.
 *
 * Notes:
 * - IPv4 and IPv6 are supported; tuple size is adjusted accordingly.
 * - This operation is relatively expensive and should be minimized where possible.
 * - Returns a pointer to a `bpf_sock` if found, or NULL if no matching socket exists.
 */
static __always_inline struct bpf_sock *
tcp_sk_listen_lookup(const XfwGlobalCtx *ctx, struct tcphdr *th)
{
	struct bpf_sock_tuple t;
	size_t tlen;

	if (ctx->ipver == bpf_ntohs(ETH_P_IP)) {
		struct iphdr *iph4 =
			XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph4 + 1) <= ctx->hdr_cur.end,
				      NULL);
		tlen = sizeof(t.ipv4);
		t.ipv4.sport = th->source;
		t.ipv4.dport = th->dest;
		t.ipv4.saddr = iph4->saddr;
		t.ipv4.daddr = iph4->daddr;
	}
	else if (ctx->ipver == bpf_ntohs(ETH_P_IPV6)) {
		struct ipv6hdr *iph6 =
			XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph6 + 1) <= ctx->hdr_cur.end,
				      NULL);
		tlen = sizeof(t.ipv6);
		t.ipv6.sport = th->source;
		t.ipv6.dport = th->dest;
		xfw_ipv6_addr_cpy(t.ipv6.saddr, &iph6->saddr);
		xfw_ipv6_addr_cpy(t.ipv6.daddr, &iph6->daddr);
	}
	else {
		return NULL;
	}

	return bpf_sk_lookup_tcp(ctx->ctx, &t, tlen, BPF_F_CURRENT_NETNS, 0);
}

/**
 * Handle incoming SYN packets (without ACK) using SYN cookies.
 * 
 * This logic intentionally diverges slightly from strict TCP behavior under
 * flood conditions to prioritize protection. Out-of-order or malformed packets
 * are tolerated where possible.
 */
static __always_inline int
tcp_syncookies_syn_filter(XfwGlobalCtx *ctx, struct tcphdr *th)
{
	const bool is_ip4 = ctx->ipver == bpf_htons(ETH_P_IP);
	const uint32_t iph_len = is_ip4 ? sizeof(struct iphdr)
				      : sizeof(struct ipv6hdr);
	/*
	 * IPv4 options and IPv6 extension headers are not cleared on this path.
	 * Leave these SYNs intact for Linux's IP and TCP processing: source routes
	 * may require a return route (RFC 9293 3.9.2.1), IPv6 options can require
	 * discarding a packet (RFC 8200 4.2), and AH needs authentication.
	 * Stripping them in XDP would bypass those semantics. Linux applies its
	 * own SYN-cookie policy; our shared builder handles plain host headers.
	 * This leaves ACK filtering unchanged: during xFW flood mode, a stateful
	 * Linux handshake without a TCP auth trusted entry can still have its
	 * final ACK rejected as a non-cookie.
	 */
	if (ctx->l4_off != ctx->ip_off + iph_len)
		return XFW_CTX_CONTINUE;

	XfwTcpSynCookieTs *ts = __tcp_get_tcp_syncookie_ts();
	XFW_ASSERT(ts);

	if (!tcp_syncookies_flood_mode(ctx, ts)
	    && !tcp_syncookies_passive_mode(ctx, ts))
		return XFW_CTX_CONTINUE;

	void *iph = is_ip4 ?
		(void *)XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr) :
		(void *)XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
	XFW_ASSERT(iph && iph + iph_len <= ctx->hdr_cur.end);

	/*
	 * The kernel syncookie helper expects a minimal SYN header. Temporarily
	 * hide TCP options from the helper and then restore/encode the options
	 * we can safely preserve in the generated SYN-ACK.
	 *
	 * In flood mode, parse failures mean option preservation is skipped.
	 * Passive mode keeps using the parsed option data. Make the emitted
	 * option profile configurable later.
	 */
	uint16_t old_doff = th->doff;
	th->doff = (sizeof(struct tcphdr) / 4) & 0xF;
	struct bpf_sock *sk = tcp_sk_listen_lookup(ctx, th);
	if (unlikely(!sk)) {
		/* Treat a SYN for a non-listening or absent socket as flooding. */
		ts->last_gen_jiff = ctx->ts_jiff;
		count_traffic_stat(ctx, XFW_SYNCOOKIE_FAILED);
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNCOOKIE_FAILED,
					 "No listening socket");
	}

	int64_t seq_mss = bpf_tcp_gen_syncookie(sk, iph, iph_len, th,
						sizeof(struct tcphdr));
	bpf_sk_release(sk);
	th->doff = old_doff & 0xF;

	/*
	 * The kernel tcp_get_syncookie_mss() may decide to not to
	 * generate a cookie, e.g. if there is no SYN flood, and
	 * -ENOENT is returned.
	 */
	if (unlikely(seq_mss == -ENOENT))
		return XFW_CTX_CONTINUE;

	/* Treat all, even invalid SYNs, as flooding. */
	ts->last_gen_jiff = ctx->ts_jiff;

	if (unlikely(seq_mss < 0)) {
		XFW_CTX_DBG("Cannot generate syncookie, %d", seq_mss);
		count_traffic_stat(ctx, XFW_SYNCOOKIE_FAILED);
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNCOOKIE_FAILED, "bad MSS");
	}

	int r = tcp_segment_len(ctx, th);
	if (unlikely(r < 0)) {
		count_traffic_stat(ctx, XFW_SYNCOOKIE_FAILED);
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNCOOKIE_FAILED,
					 "bad IP/TCP length in SYN");
	}
	XfwTCPOpts opts = { 0 };
	r = tcp_parse_opts(ctx, th, &opts);
	if (unlikely(r)) {
		XFW_CTX_DBG("Cannot parse TCP options, %d", r);
		count_traffic_stat(ctx, XFW_SYNCOOKIE_FAILED);
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNCOOKIE_FAILED,
					 "bad TCP options in SYN");
	}

	r = tcp_cookie_make_synack(ctx, th, (uint32_t)seq_mss,
				   (uint16_t)(seq_mss >> 32), XFW_DEFAULT_WINDOW,
				   &opts);
	if (unlikely(r)) {
		count_traffic_stat(ctx, XFW_SYNCOOKIE_FAILED);
		return XFW_MAKE_CTX_DROP_EXT(ctx, XFW_DROP_SYNCOOKIE_FAILED,
					     "Cannot generate SYN-ACK, %d", r);
	}

	return MAKE_XDP_TX(ctx, XFW_SYNCOOKIE_GENERATED);
}

/**
 * Handle ACK packets related to SYN cookies only.
 *
 * Returns:
 *  - XFW_CTX_CONTINUE if packet is valid
 *  - DROP if SYN cookie is invalid or host socket not found
 */
static __always_inline int
tcp_syncookies_ack_filter(const XfwGlobalCtx *ctx, struct tcphdr *th)
{
	/* Lookup socket to validate ACK against SYN cookie */
	struct bpf_sock *sk = tcp_sk_listen_lookup(ctx, th);
	if (!sk) {
		count_traffic_stat(ctx, XFW_SYNCOOKIE_FAILED);
		return XFW_MAKE_CTX_DROP(ctx, XFW_DROP_SYNCOOKIE_FAILED,
					 "No host socket");
	}

	const bool in_listen_state = sk->state == BPF_TCP_LISTEN;
	bpf_sk_release(sk);

	/* Only handle ACKs destined to listening sockets */
	if (!in_listen_state)
		return XFW_CTX_CONTINUE;

	/*
	 * Use raw SYN cookie verification API.
	 *
	 * bpf_tcp_check_syncookie() return -EINVAL for disables tcp_syncookies
	 * or bad TCP or IP header lengths, -ENOENT for no recent overflow or
	 * unexpected TCP flags. This makes hard to process the function return
	 * code.
	 *
	 * There was a patch to fix this, it was rejected, it seems because of
	 * API backward compatibility. Reference:
	 * https://groups.google.com/g/clang-built-linux/c/Ehb-mZnip-E/m/nRWGW24PBAAJ
	 */
	if (ctx->ipver == bpf_ntohs(ETH_P_IP)) {
		struct iphdr *iph4 =
			XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		/* This check is just to satisfy the verifier. */
		XFW_ASSERT((void *)(iph4 + 1) <= ctx->hdr_cur.end);
		int r = bpf_tcp_raw_check_syncookie_ipv4(iph4, th);
		if (r < 0) {
			count_traffic_stat(ctx, XFW_SYNCOOKIE_FAILED);
			return XFW_MAKE_CTX_DROP_EXT(ctx, XFW_DROP_SYNCOOKIE_FAILED,
				"IPv4 ACK with invalid cookie, retcode=%d.", r);
		}
	}
	else if (ctx->ipver == bpf_ntohs(ETH_P_IPV6)) {
		struct ipv6hdr *iph6 =
			XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
		/* This check is just to satisfy the verifier. */
		XFW_ASSERT((void *)(iph6 + 1) <= ctx->hdr_cur.end);

		int r = bpf_tcp_raw_check_syncookie_ipv6(iph6, th);
		if (r < 0) {
			count_traffic_stat(ctx, XFW_SYNCOOKIE_FAILED);
			return XFW_MAKE_CTX_DROP_EXT(ctx, XFW_DROP_SYNCOOKIE_FAILED,
				"IPv6 ACK with invalid cookie, retcode=%d.", r);
		}
	}

	count_traffic_stat(ctx, XFW_SYNCOOKIE_RECEIVED);
	return XFW_CTX_CONTINUE;
}

#undef BANNER
#pragma pop_macro("BANNER")
