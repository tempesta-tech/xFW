/**
 *	Tempesta xFW configuration structures
 *
 * See the rules for shared struct declarations in types.h.
 *
 * SPDX-FileCopyrightText: © 2026 Tempesta Technologies, Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "default_index.h"
#include "supported_protocols.h"
#include "tcp_control_bits.h"

#include "bpf_bitset.h"
#include "action_rules.h"

#include "limits.h"

DECLARE_BITSET64(XfwTcpControlBitset, XFW_BIT_CONTROL_MAX);

typedef struct XfwRulesCfgTcpAnomaly {
	bool			enabled;
	bool			syn_without_opt_enabled;
	bool			syn_with_payload_enabled;
	bool			syn_seqno_enabled;
	__be32			syn_seqno_value;
	XfwTcpControlBitset	bad_flags;
} XfwRulesCfgTcpAnomaly;

typedef struct XfwEvaluationMode {
	bool			enabled;
} XfwEvaluationMode;

typedef struct XfwRulesCfgTcpFlow {
	bool			enabled;
} XfwRulesCfgTcpFlow;

/**
 * @wscale	- receive window scale advertised in cookie SYN-ACKs, must be
 *		  the scale used by the protected servers
 */
typedef struct XfwRulesCfgSynproxy {
	bool			enabled;
	uint8_t			wscale;
} XfwRulesCfgSynproxy;

typedef struct XfwRulesCfgDns {
	bool			enabled;
} XfwRulesCfgDns;

enum XfwFlagsFilter : uint8_t {
	XFW_FLAGS_FILTER_SYN,
	XFW_FLAGS_FILTER_RST,
	XFW_FLAGS_FILTER_MAX
};

typedef struct XfwRulesCfgSyncookie {
	uint64_t		passive_timer_jiff; /* In jiffies */
	uint64_t		flood_timer_jiff; /* In jiffies */
	bool			enabled;
	uint8_t			wscale; /* Linux receive window scale */
} XfwRulesCfgSyncookie;

DECLARE_BITSET64(XfwSupportedProtocolsBitset, XFW_SUPPORTED_PROTOCOL_MAX);

typedef struct XfwRulesCfgIpProto {
	XfwSupportedProtocolsBitset	protocols;
} XfwRulesCfgIpProto;

typedef struct XfwRulesCfgTcpSynDrop {
	uint64_t	min_delay_jiff;
	uint64_t	max_delay_jiff;
	uint64_t	block_timeout_jiff;
	uint32_t	retry_count;
	uint8_t		enabled;
} XfwRulesCfgTcpSynDrop;

typedef struct XfwRulesCfg {
	XfwEvaluationMode	evaluation_mode;
	XfwRulesCfgIpProto	ip_proto;
	XfwRulesCfgSyncookie	syncookie;
	XfwRulesCfgTcpSynDrop	tcp_syn_drop;
	XfwRulesCfgTcpAnomaly	tcp_anomaly;
	XfwRulesCfgTcpFlow	tcp_flow;
	XfwRulesCfgDns		dns;
	XfwRulesCfgSynproxy	synproxy;
	XfwActionRule		tcp_flags[XFW_FLAGS_FILTER_MAX];
	XfwActionRule		defaults[XFW_DEFAULT_MAX];
} __attribute__((aligned(8))) XfwRulesCfg;

typedef struct XfwPacketRate {
	uint64_t	packets;
	uint64_t	bytes;
} XfwPacketRate;

/**
 * Sliding-window parameters used by the rate limiter.
 *
 * To avoid expensive division and modulo operations in the hot path,
 * the configured window size is rounded to the nearest power of two
 * during userspace initialization. This allows window calculations to
 * use only bit shifts and masks:
 *	window_idx = ts_jiff >> shift;
 *	offset     = ts_jiff & mask;
 *
 * @jiffies  Sliding-window size in jiffies (power of two).
 * @shift    log2(@jiffies), used instead of division.
 * @mask     @jiffies - 1, used instead of modulo.
 */
typedef struct XfwRlWindow {
	uint32_t	jiffies;
	uint32_t	shift;
	uint32_t	mask;
} XfwRlWindow;

/**
 * The main configuration handler.
 *
 * @amap_*	- active map id, MAP_PRIMARY_IDX or MAP_SECONDARY_IDX
 * @named_rates	- named rate limits configuration
 * @log_limit	- log events per time window
 */
typedef struct XfwFilterCfg {
	XfwRulesCfg		rules;
	bool			rules_active;

	uint8_t			amap_src;
	uint8_t			amap_icmp;
	uint8_t			amap_dst;
	uint8_t			amap_prot_net;

	XfwRlWindow		rl_window;
	uint32_t		log_limit;
	XfwPacketRate		named_rates[XFW_MAX_NAMED_RATELIMITS];
} XfwFilterCfg;
