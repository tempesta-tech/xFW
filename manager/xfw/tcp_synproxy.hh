/**
 *	Tempesta xFW gateway SYN proxy runtime configuration
 *
 * SPDX-FileCopyrightText: © 2026 Tempesta Technologies, Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include <cstdint>
#include <optional>
#include <unistd.h>
#include <boost/property_tree/ptree_fwd.hpp>
#include "../../lib/fd_guard.hh"

class BpfMapsManager;

class SynproxyManager {
public:
	explicit SynproxyManager(BpfMapsManager &maps);
	void validate(bool enabled, bool evaluation) const;
	void set_config(bool enabled);
	bool config() const noexcept { return enabled_; }

private:
	void recover(const boost::property_tree::ptree &metadata);
	void set_deadline(uint64_t deadline);

	BpfMapsManager &maps_;
	std::optional<FdGuard> retirement_;
	uint64_t deadline_ = 0;
	bool enabled_ = false;
	bool dirty_ = false;
};
