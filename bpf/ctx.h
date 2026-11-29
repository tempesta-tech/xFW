/**
 *	Tempesta xFW packet context API
 *
 * SPDX-FileCopyrightText: © 2026 Tempesta Technologies, Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "../bpf_uapi/config.h"
#include "../bpf_uapi/stats.h"
#include "../bpf_uapi/types.h"
#include "../bpf_uapi/map_names.h"
#include "compiler.h"

/* Use type redefinitions instead of typedefs to not to confuse BTF/CO-RE. */
#if defined(XFW_TC)
#define XfwMd				struct __sk_buff
#elif defined(XFW_XDP)
#define XfwMd				struct xdp_md
#else
#error "Undefined program type: should be TC or XDP"
#endif

/*
 * Read the packet data pointer directly from the BPF context.
 *
 * Normally this could be expressed as:
 *
 *     (void *)(long)XFW_CTX_MD(ctx)->data
 *
 * However, when the resulting packet pointer participates in further
 * pointer arithmetic, Clang/LLVM may reassociate the expression and move
 * that arithmetic to the context pointer before loading the `data` field.
 * The generated BPF can then effectively look like:
 *
 *     ctx += offset;
 *     data = ctx->data;
 *
 * instead of:
 *
 *     data = ctx->data;
 *     data += offset;
 *
 * The BPF verifier does not allow dereferencing such a modified context
 * pointer and rejects the program with:
 *
 *     dereference of modified ctx ptr ... disallowed
 *
 * Use inline assembly to force a direct load of `data` from the original
 * context and prevent LLVM from reassociating the access.
 */
static __always_inline void *
xfw_ctx_data_bgn(const XfwMd *ctx)
{
	void *data;

	asm volatile(
		"%[res] = *(u32 *)(%[base] + %[offset])"
		: [res] "=r"(data)
		: [base] "r"(ctx),
		  [offset] "i"(offsetof(XfwMd, data)),
		  "m"(*ctx)
	);

	return data;
}

static __always_inline void *
xfw_ctx_data_end(const XfwMd *ctx)
{
	void *data_end;

	asm volatile(
		"%[res] = *(u32 *)(%[base] + %[offset])"
		: [res] "=r"(data_end)
		: [base] "r"(ctx),
		  [offset] "i"(offsetof(XfwMd, data_end)),
		  "m"(*ctx)
	);

	return data_end;
}

#define XFW_CTX_MD(ctx)			((XfwMd *)ctx)
#define XFW_CTX_DATA_BGN(ctx)		xfw_ctx_data_bgn(XFW_CTX_MD(ctx))
#define XFW_CTX_DATA_END(ctx)		xfw_ctx_data_end(XFW_CTX_MD(ctx))

/*
 * Return code meaning that we should continue the packet processing through
 * all following finters.
 * Should be big enough so as not to match the XDP_* or TC_ACT_* values.
 */
#define XFW_CTX_CONTINUE		128

/**
 * A cursor for packet headers parsing.
 */
typedef struct XfwHdrCursor {
	void		*pos;
	void const	*end;
} XfwHdrCursor;

/**
 * Global processing context.
 * This is required as eBPF has a limit to 5 function arguments.
 *
 * The context is intentionally kept on the stack and passed through the call
 * chain to avoid unnecessary accesses to BPF maps. In some cases, verifier
 * limitations (for example, stack depth restrictions, tail calls, or program
 * splitting) may require moving part of the processing state (scalar values)
 * into a shared BPF map. This approach should be considered as a possible
 * optimization and compatibility strategy if verifier constraints become a
 * limiting factor (see doc/ebpf_verifier.md for more detailes).
 *
 * @ipver      - ETH_P_IP or ETH_P_IPV6
 * @ctx        - xdp_md or __sk_buff, depending on hook
 * @ts_jiff    - current jiffies timestamp shared by all filters
 * @l4_proto   - XFW_L4_PROTO_UDP or XFW_L4_PROTO_TCP if != 0
 */
typedef struct XfwGlobalCtx {
	XfwMd		*ctx;
	XfwFilterCfg	*cfg;
	XfwPerCpuStats	*g_stats;
	XfwHdrCursor	hdr_cur;
	XfwIp		ilog_addr;
	uint64_t	ts_jiff;
	uint32_t	pkt_sz;
	uint16_t	ipver;
	uint16_t	l4_off;
	uint8_t		ip_off;
	uint8_t		l4_proto;
} XfwGlobalCtx;

/*
 * Do not use XFW_CTX_DATA_BGN() here. It forces a reload of the packet data
 * pointer, which may lose the verifier's packet pointer range tracking.
 * Load ctx->data directly so bounds checks on the resulting packet pointer
 * remain visible to the verifier.
 */
#define XFW_PKT_PTR(ctx, off, type) \
	((type *)((void *)(long)XFW_CTX_MD((ctx)->ctx)->data + (off)))

/**
 * Read-only for eBPF.
 * Directly mmaped to user-space for direct updates of @synproxy configuration.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, uint32_t);
	__type(value, XfwFilterCfg);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 1);
} MAP_CFG_REF SEC(".maps");

/* Read-only for the manager, write-only for eBPF. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, uint32_t);
	__type(value, XfwPerCpuStats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, 1);
} MAP_GLBL_STAT_REF SEC(".maps");

#define INIT_CURSOR_FROM_BPF_CONTEXT(pkt_ctx, cur)			\
do {									\
	(cur)->pos = XFW_CTX_DATA_BGN(pkt_ctx);				\
	(cur)->end = XFW_CTX_DATA_END(pkt_ctx);				\
} while (0)

/*
 * Global load-time configuration.
 * These constants are supposed to be defined in each .c file and updated
 * in the byte code object at load time.
 */
enum {
	XFW_MODE_HOST,
	XFW_MODE_GW,
	XFW_MODE_SCRUBBER,
};

const volatile uint8_t deployment_mode = XFW_MODE_HOST;
const volatile bool dns_mode = false;

static __always_inline void
xfw_ctx_init(XfwGlobalCtx *ctx, XfwMd *pkt_ctx)
{
	const unsigned zero = 0;

	memset(ctx, 0, sizeof(*ctx));
	/*
	 * TODO #224: probably we can merge these 2 maps and even with
	 * the syncookies map.
	 * Consider also libbpf skeleton (e.g. linux-6.12.12-tfw/tools/bpf/runqslower)
	 * to use the configuration as static variables and avoid maps at all.
	 */
	ctx->cfg = bpf_map_lookup_elem(&MAP_CFG_REF, &zero);
	ctx->g_stats = bpf_map_lookup_elem(&MAP_GLBL_STAT_REF, &zero);
	INIT_CURSOR_FROM_BPF_CONTEXT(pkt_ctx, &ctx->hdr_cur);
	ctx->pkt_sz = ctx->hdr_cur.end - ctx->hdr_cur.pos;
	ctx->ctx = pkt_ctx;
	ctx->ts_jiff = bpf_jiffies64();
}
