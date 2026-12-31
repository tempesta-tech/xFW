/**
 *	Tempesta xFW TCP code common for SYN proxy and SYN cookies
 *
 * The fixed advertisements match current host cookies: IPv4 MSS 536,
 * IPv6 MSS 1220 and TTL/hop limit 64.
 *
 * The receive window scale is configured by the manager. The peer applies it
 * to the windows of all the following segments, which are sent by the real
 * receiver and are never rescaled, so it must be the scale of the local Linux
 * TCP for host cookies and of the protected servers for the SYN proxy.
 *
 * Host cookies and SYN proxy write SYN-ACK options only into the received
 * packet's available space; neither grows a SYN to add options.
 *
 * WSCALE and SACK are advertised only if offered. They and ECN require a
 * timestamp cookie that fits; WSCALE also needs room for its own option.
 * Otherwise those features are declined. MSS is sent when space permits.
 *
 * SYN data is rejected by the proxy.
 *
 * Both modes build the SYN-ACK in the received Ethernet frame. XDP_TX sends
 * the full frame. Any unused bytes from the SYN follow the reply IP datagram
 * as an Ethernet trailer and are outside the TCP checksum.
 *
 * TCP reply construction and option packing adapted from Linux
 * tools/testing/selftests/bpf/progs/xdp_synproxy_kern.c, licensed under
 * LGPL-2.1 OR BSD-2-Clause:
 * Copyright (c) 2022, NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 *
 * SPDX-FileCopyrightText: © 2026 Tempesta Technologies, Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "vmlinux.h"

#include "filter.h"
#include "parsing_helpers.h"

#ifndef BPF_F_CURRENT_NETNS
#define BPF_F_CURRENT_NETNS	-1
#endif

#define XFW_DEFAULT_TTL		64
#define TCP_TS_HZ		1000

static __always_inline __sum16
csum_fold(uint64_t csum64)
{
	int i;

#pragma unroll
	for (i = 0; i < 4; i++)
		if (csum64 >> 16)
			csum64 = (csum64 & 0xffff) + (csum64 >> 16);

	return (__sum16)~csum64;
}

static __always_inline __sum16
tcp_ipv4_csum(const struct iphdr *iph4, uint16_t tcp_len, uint64_t csum)
{
	/*
	 * Sum addresses stored in network byte order w/o converting to little
	 * endian on x86-64 (reference csum_tcpudp_magic() in
	 * linux/arch/x86/include/asm/checksum_64.h).
	 */
	csum += (__be32)iph4->saddr;
	csum += (__be32)iph4->daddr;
	csum += (XFW_L4_PROTO_TCP + tcp_len) << 8;

	csum = (csum & 0xffffffffUL) + (csum >> 32);
	csum = (csum & 0xffffffffUL) + (csum >> 32);

	return csum_fold(csum & 0xffffffffUL);
}

static __always_inline __sum16
tcp_ipv6_csum(const struct ipv6hdr *iph6, uint16_t tcp_len, uint64_t csum)
{
	int i;

#pragma unroll
	for (i = 0; i < 4; i++)
		csum += (__be32)iph6->saddr.in6_u.u6_addr32[i];
#pragma unroll
	for (i = 0; i < 4; i++)
		csum += (__be32)iph6->daddr.in6_u.u6_addr32[i];

	csum += bpf_htonl(tcp_len);
	csum += bpf_htonl(XFW_L4_PROTO_TCP);

	csum = (csum & 0xffffffffUL) + (csum >> 32);
	csum = (csum & 0xffffffffUL) + (csum >> 32);

	return csum_fold(csum & 0xffffffffUL);
}

static __always_inline uint32_t
tcp_clock_ms(void)
{
	return bpf_ktime_get_ns() / (NSEC_PER_SEC / TCP_TS_HZ);
}

/*
 * Zero timestamp and window scale are valid values, so use @wscale_present
 * and @ts_present bits to distingish zero and absent options.
 */
typedef struct {
	__be32			ts;
	uint8_t			wscale;
	uint8_t			sack_perm : 1,
				wscale_present : 1,
				ts_present : 1,
				__reserved : 5;
} XfwTCPOpts;

/**
 * Build cookie SYN-ACK options using only the received packet's space.
 *
 * Preserve the MSS, Window Scale, SACK Permitted, Timestamp wire order.
 * An option-less reply is valid when the received frame has no room for MSS.
 *
 * Linux recovers WS, SACK and ECN from the echoed timestamp cookie. If TS is
 * absent or cannot fit, decline those features too. Encode only options that
 * we actually emit, so lack of space cannot change the final ACK's meaning.
 *
 * @rcv_wscale	- receive window scale of the SYN-ACK sender.
 *
 * @return option length in 32-bit words: 0/1 without TS, 4/5 with TS.
 */
static __always_inline uint8_t
tcp_cookie_write_opts(struct tcphdr *th, const void *data_end, uint16_t mss,
		      uint8_t rcv_wscale, const XfwTCPOpts *opts, bool ecn)
{
	__be32 *o = (__be32 *)(th + 1);

	if ((void *)(o + 1) > data_end)
		return 0;
	/*
	 * RFC 9293 3.7.1: MSS may be sent in any SYN, independently of peer MSS.
	 * MSS is the most important, so wrtite it first.
	 * Format: kind, len=4, 2 bytes val.
	 * Convert all 4 bytes at once to network byte order.
	 */
	*o++ = bpf_htonl((TCPOPT_MSS << 24) | (TCPOPT_MSS_SZ << 16) | mss);

	/* RFC 7323 3.2: TS requires a peer offer; a TSval of zero is valid. */
	if (!opts->ts_present || (void *)(o + 3) > data_end)
		return 1;

	/*
	 * RFC 7323 1.3, 2.2-2.3: send WS only if offered, including WS=0.
	 * Our receive-window shift is independent of the client's shift.
	 * Reserve three words for TS before spending another word on WS.
	 */
	const bool wscale = opts->wscale_present && (void *)(o + 4) <= data_end;
	if (wscale)
		*o++ = bpf_htonl((TCPOPT_NOP << 24) | (TCPOPT_WSCALE << 16)
				 | (TCPOPT_WSCALE_SZ << 8) | rcv_wscale);
	/*
	 * RFC 2018 2, 4: SACK Permitted belongs in SYNs; SACK use requires
	 * peer permission. Preserve the offer in the timestamp cookie.
	 * RFC 9293 3.1: NOPs fill the unused SACK slot without ending options.
	 */
	if (opts->sack_perm)
		*o++ = bpf_htonl((TCPOPT_SACK_PERM << 24)
				 | (TCPOPT_SACK_PERM_SZ << 16)
				 | (TCPOPT_TIMESTAMP << 8) | TCPOPT_TIMESTAMP_SZ);
	else
		*o++ = bpf_htonl((TCPOPT_NOP << 24) | (TCPOPT_NOP << 16)
				 | (TCPOPT_TIMESTAMP << 8) | TCPOPT_TIMESTAMP_SZ);

	/*
	 * Linux cookie_init_timestamp()/synproxy_init_timestamp_cookie():
	 * bits 0..3 hold the peer WS (15 = disabled), bit 4 SACK, bit 5 ECN.
	 * Keep the host cookie timestamp at or before the current clock.
	 *
	 * We can't use XfwGlobalCtx->ts_jiff as SYN cookies handoff operation
	 * to the Linux TCP and has to provide monotonic time.
	 *
	 * With the default net.ipv4.tcp_timestamps=1, Linux adds a random
	 * per-address-pair offset to every TSval and subtracts it from the
	 * echoed value before decoding cookie bits
	 * (see cookie_tcp_check() and tcp_established_options()).
	 *
	 * We require tcp_timestamps=2 (see Xfw::set_config() in the manager).
	 * bpf_sk_assign_tcp_reqsk() works only at TC ingress, so it doesn't
	 * fix the problem with no performance lost.
	 */
	const uint32_t now = tcp_clock_ms();
	uint32_t ts = (now & ~0x3fU)
		      | (wscale ? opts->wscale : TCPOPT_WSCALE_MASK)
		      | (opts->sack_perm ? 1 << 4 : 0) | (ecn ? 1 << 5 : 0);
	if (ts > now)
		ts -= 1U << 6;
	*o++ = bpf_htonl(ts);
	/* RFC 7323 3.2, 4.3: echo the received SYN's TSval, including zero. */
	*o = opts->ts;

	return wscale ? 5 : 4;
}

/**
 * Validate declared IP lengths, independently of Ethernet padding.
 */
static __always_inline int
tcp_segment_len(const XfwGlobalCtx *ctx, const struct tcphdr *th)
{
	uint32_t ip_len, ip_hdr_len;

	VERIFY_TRUE_OR_RETURN(ctx->l4_off >= ctx->ip_off, -EINVAL);
	ip_hdr_len = ctx->l4_off - ctx->ip_off;
	if (ctx->ipver == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		ip_len = bpf_ntohs(iph->tot_len);
	} else {
		struct ipv6hdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		ip_len = sizeof(*iph) + bpf_ntohs(iph->payload_len);
	}
	VERIFY_TRUE_OR_RETURN(ip_len >= ip_hdr_len + sizeof(*th), -EINVAL);
	VERIFY_TRUE_OR_RETURN(ctx->ip_off + ip_len <= ctx->pkt_sz, -EINVAL);
	uint32_t len = ip_len - ip_hdr_len;
	VERIFY_TRUE_OR_RETURN(th->doff >= 5 && th->doff * 4 <= len, -EINVAL);

	return len;
}

/*
 * Build a header-only SYN-ACK after the caller validates the SYN and parses
 * its options. The host supplies its receive window; SYNPROXY supplies zero
 * until the backend handshake completes. Both supply the window scale of the
 * receiver of the connection data.
 */
static __always_inline int
tcp_cookie_make_synack(XfwGlobalCtx *ctx, struct tcphdr *th, uint32_t cookie,
		       uint16_t mss, __be16 window, uint8_t rcv_wscale,
		       const XfwTCPOpts *opts)
{
	VERIFY_TRUE_OR_RETURN((void *)(th + 1) <= ctx->hdr_cur.end, -EINVAL);
	const bool ipv4 = ctx->ipver == bpf_htons(ETH_P_IP);
	const bool ecn = th->ece && th->cwr;

	/*
	 * Save the input fields before the relocated reply can overwrite them.
	 * RFC 9293 3.1: initialize reserved bits and unused flags to zero.
	 */
	struct tcphdr reply = {
		.source	= th->dest,
		.dest	= th->source,
		.seq	= bpf_htonl(cookie),
		.ack_seq = bpf_htonl(bpf_ntohl(th->seq) + 1),
		.window	= window,
	};
	tcp_flag_word(&reply) = TCP_FLAG_SYN | TCP_FLAG_ACK;

	/*
	 * Like Linux SYNPROXY, emit a fresh base IP header, without IPv4 options
	 * or IPv6 extension headers. Write TCP immediately after the base header
	 * and set the IP length below to cover just the SYN-ACK.
	 * This constructs a reply, not full source-route or IPsec processing.
	 */
	const uint32_t l4_off = ctx->ip_off + (ipv4
					       ? sizeof(struct iphdr)
					       : sizeof(struct ipv6hdr));
	ctx->l4_off = l4_off;
	VERIFY_TRUE_OR_RETURN(ctx->l4_off <= L4_OFF_MAX, -EINVAL);
	th = XFW_PKT_PTR(ctx, ctx->l4_off, struct tcphdr);
	VERIFY_TRUE_OR_RETURN((void *)(th + 1) <= ctx->hdr_cur.end, -EINVAL);
	*th = reply;

	const uint8_t opt_words = tcp_cookie_write_opts(th, ctx->hdr_cur.end,
							mss, rcv_wscale, opts,
							ecn);
	const uint32_t tcp_len = sizeof(*th) + opt_words * 4;
	VERIFY_TRUE_OR_RETURN((void *)th + tcp_len <= ctx->hdr_cur.end, -EINVAL);
	th->doff = tcp_len / 4;
	/* RFC 3168 6.1.1: ECE only, if the ECE+CWR offer survives in the cookie. */
	th->ece = ecn && opt_words >= 4;

	struct ethhdr *eth = XFW_PKT_PTR(ctx, 0, struct ethhdr);
	VERIFY_TRUE_OR_RETURN((void *)(eth + 1) <= ctx->hdr_cur.end, -EINVAL);
	/* Preserve EtherType and VLAN tags to reply over the same L2 framing. */
	uint8_t mac[sizeof(eth->h_source)];
	memcpy(mac, eth->h_source, sizeof(mac));
	memcpy(eth->h_source, eth->h_dest, sizeof(mac));
	memcpy(eth->h_dest, mac, sizeof(mac));

	/*
	 * Empty input and a zero seed make bpf_csum_diff() sum the complete new
	 * TCP header and options, with th->check still zero from reply. This is
	 * not an incremental update of the received checksum. Add the IP pseudo-
	 * header below, then fold and complement (RFC 9293 3.1, RFC 8200 8.1).
	 */
	int64_t csum = bpf_csum_diff(0, 0, (void *)th, tcp_len, 0);
	VERIFY_TRUE_OR_RETURN(csum >= 0, csum);
	if (ipv4) {
		struct iphdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		/* Initialize all fields; only endpoint addresses are reused. */
		SWAP(iph->saddr, iph->daddr);
		iph->version = 4;
		iph->ihl = sizeof(*iph) / 4;
		iph->tos = 0;
		iph->id = 0;
		iph->frag_off = bpf_htons(0x4000); /* Don't fragment our SYN-ACK. */
		iph->ttl = XFW_DEFAULT_TTL;
		iph->protocol = XFW_L4_PROTO_TCP;
		iph->tot_len = bpf_htons(sizeof(*iph) + tcp_len);
		iph->check = 0;
		th->check = tcp_ipv4_csum(iph, tcp_len, csum);
		/* Recompute IPv4's header checksum after setting every field. */
		csum = bpf_csum_diff(0, 0, (void *)iph, sizeof(*iph), 0);
		VERIFY_TRUE_OR_RETURN(csum >= 0, csum);
		iph->check = csum_fold(csum);
	} else {
		struct ipv6hdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		SWAP(iph->saddr, iph->daddr);
		/* Version 6, zero traffic class and flow label, as in SYNPROXY. */
		*(__be32 *)iph = bpf_htonl(0x60000000);
		iph->nexthdr = XFW_L4_PROTO_TCP;
		iph->hop_limit = XFW_DEFAULT_TTL;
		iph->payload_len = bpf_htons(tcp_len);
		th->check = tcp_ipv6_csum(iph, tcp_len, csum);
	}

	return 0;
}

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
static __always_inline int
tcp_cookie_check(const XfwGlobalCtx *ctx, struct tcphdr *th)
{
	if (ctx->ipver == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct iphdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		return bpf_tcp_raw_check_syncookie_ipv4(iph, th);
	}
	if (ctx->ipver == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *iph = XFW_PKT_PTR(ctx, ctx->ip_off, struct ipv6hdr);
		VERIFY_TRUE_OR_RETURN((void *)(iph + 1) <= ctx->hdr_cur.end,
				      -EINVAL);
		return bpf_tcp_raw_check_syncookie_ipv6(iph, th);
	}
	return -EINVAL;
}

/*
 * The maximum length of options is 40 bytes (RFC 9293 3.1).
 *
 * A practical limit for TCP options would be 30: 10 x <NOP, NOP, 2 byte option>.
 * However, there are options-stripping and TCP normalizing middleboxes that
 * typically just rewrite options with NOPs instead of moving the options.
 */
#define TCP_OPTS_MAX		40
/*
 * The parsing buffer is a bit larger than the options area, so the verifier
 * can prove in-bounds access for all option value reads knowing only that
 * the option offset is less than TCP_OPTS_MAX: the largest access is a 4-byte
 * timestamp value read at offset 39 (kind) + 2 (option header) = 45. Use 48
 * as the smallest 8-byte alignment.
 */
#define TCP_OPTS_BUF_SZ		48

typedef struct {
	uint8_t			buf[TCP_OPTS_BUF_SZ];
	XfwTCPOpts		*opts;
	const uint64_t		opt_len;
	uint64_t		off;
	int			err;
} XfwTCPOptCtx;

/**
 * Parse a single TCP option from the stack buffer @c->buf.
 *
 * All the offset arithmetic is 64-bit: with 32-bit types clang zero-extends
 * values with the '<<= 32; >>= 32' shift pairs in separate registers, so the
 * verifier refines the bounds of the zero-extended copy, but sees the
 * original register, used in the buffer access, as unbounded.
 *
 * @return 0 to continue the loop, 1 to stop it (@c->err holds the result).
 */
static long
tcp_parse_one_opt(uint64_t index, void *cb_data)
{
	XfwTCPOptCtx *c = cb_data;
	const uint64_t off = c->off, opt_len = c->opt_len;

	/*
	 * Enforce the TCP limit, not the padded buffer capacity. This also gives
	 * the verifier an explicit bound for subsequent option value reads.
	 */
	if (unlikely(opt_len > TCP_OPTS_MAX))
		goto bad_opt;

	/*
	 * This is the normal loop termination condition.
	 * We use 1 extra step in bpf_loop() exactly to call the callback last
	 * time and return with zero error code on reaching end of data.
	 */
	if (off >= opt_len) {
		c->err = 0;
		return 1;
	}

	/* The first byte is the kind of the option. */
	const uint8_t kind = c->buf[off];

	if (kind == TCPOPT_EOL) {
		/*
		 * If non zero values are present after EOL, then the
		 * segment is anomalous (RFC 9293 3).
		 * Do not read out all trailing zeros at the moment due
		 * to performance reasons - maybe we should add this for
		 * the TCP anomaly filter.
		 */
		c->err = 0;
		return 1;
	}
	if (kind == TCPOPT_NOP) {
		c->off = off + 1;
		return 0;
	}

	/*
	 * All other options carry the length in the second byte (RFC 9293 3.1)
	 * and must fit into the options area.
	 */
	if (unlikely(off + 2 > opt_len))
		goto bad_opt;

	const uint64_t len = c->buf[off + 1];
	if (unlikely(len < 2 || off + len > opt_len))
		goto bad_opt;

	switch (kind) {
	case TCPOPT_WSCALE: {
		/* RFC 7323 2.2: kind, len=3, 1 byte val. */
		if (unlikely(len != TCPOPT_WSCALE_SZ))
			goto bad_opt;
		const uint8_t ws = c->buf[off + 2];
		/* RFC 7323 2.3: values above 14 are capped to 14. */
		c->opts->wscale_present = 1;
		c->opts->wscale = ws <= TCPOPT_WSCALE_MAX
				  ? ws : TCPOPT_WSCALE_MAX;
		break;
	}
	case TCPOPT_SACK_PERM:
		/* RFC 2018 2: kind, len=2. */
		if (unlikely(len != TCPOPT_SACK_PERM_SZ))
			goto bad_opt;
		c->opts->sack_perm = 1;
		break;
	case TCPOPT_TIMESTAMP:
		/*
		 * RFC 7323 3.2:
		 * kind, len=10, TS val 4 bytes, TS echo 4 bytes.
		 */
		if (unlikely(len != TCPOPT_TIMESTAMP_SZ))
			goto bad_opt;
		/* RFC 7323 4.3: ignore duplicate timestamp options. */
		if (!c->opts->ts_present) {
			c->opts->ts_present = 1;
			c->opts->ts = get_unaligned((__be32 *)&c->buf[off + 2]);
		}
		break;
	}

	c->off = off + len;
	return 0;

bad_opt:
	c->err = -EINVAL;
	return 1;
}

static __always_inline int
tcp_parse_opts_buffer(XfwTCPOptCtx *c)
{
	if (unlikely(c->opt_len == 0))
		return 0;

	/*
	 * One option per iteration: TCP_OPTS_MAX + 1 iterations guarantee
	 * that the terminal check in the callback is reached even for
	 * TCP_OPTS_MAX one-byte options.
	 */
	long r = bpf_loop(TCP_OPTS_MAX + 1, tcp_parse_one_opt, c, 0);
	if (unlikely(r < 0))
		return r;

	return c->err;
}

/*
 * Parse TCP Options, RFC 9293 chapter 3.
 *
 * RFC does not specify what to do with duplicate MSS, Window Scale and SACK
 * Permited options, so for now we just use the last one for simplicity.
 * This can be added to the TCP anomaly filter later.
 *
 * The options are copied to a zeroed stack buffer and parsed from the stack,
 * one option per bpf_loop() iteration. This way the verifier proves the
 * parsing loop in isolation, converging on the widened loop state, and
 * continues after the loop with a single state, no matter how complex the
 * surrounding program is.
 */
static __always_inline int
tcp_parse_opts(XfwGlobalCtx *ctx, struct tcphdr *th, XfwTCPOpts *opts)
{
	const uint8_t *const o = (uint8_t *)th + sizeof(struct tcphdr);
	const uint64_t th_len = th->doff * 4;

	VERIFY_TRUE_OR_RETURN(th_len >= sizeof(struct tcphdr), -EINVAL);
	const uint64_t opt_len = th_len - sizeof(struct tcphdr);
	VERIFY_TRUE_OR_RETURN(opt_len <= TCP_OPTS_MAX, -E2BIG);
	if (unlikely(opt_len == 0))
		return 0;

	XfwTCPOptCtx c = {
		.buf		= {0},
		.opts		= opts,
		.opt_len	= opt_len,
		.off		= 0,
		/* Reaching the iterations limit isn't normal. */
		.err		= -E2BIG,
	};

	/*
	 * Copy the options to the parsing buffer. The helper validates the
	 * packet bounds, so a truncated packet ends up with -EINVAL.
	 */
	const uint64_t opt_off = (void *)o - XFW_CTX_DATA_BGN(ctx->ctx);
	if (unlikely(bpf_xdp_load_bytes(ctx->ctx, opt_off, c.buf, opt_len)))
		return -EINVAL;

	return tcp_parse_opts_buffer(&c);
}

