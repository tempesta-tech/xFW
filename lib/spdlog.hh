/**
 * SPDX-FileCopyrightText: © 2026 Tempesta Technologies, Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once
#include <spdlog/common.h>
/*
 * fmt before 11.1 converts the FMT_STRING wrapper twice during constant
 * evaluation. Pass the literal directly so Clang can check its format.
 * https://github.com/fmtlib/fmt/issues/4807
 */
#if defined(__clang__) && __clang_major__ >= 20 && defined(SPDLOG_FMT_STRING) \
    && defined(FMT_VERSION) && FMT_VERSION >= 80000 && FMT_VERSION < 110100
#undef SPDLOG_FMT_STRING
#define SPDLOG_FMT_STRING(s) s
#endif

#include <spdlog/spdlog.h>
