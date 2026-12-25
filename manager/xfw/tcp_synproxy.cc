/**
 *	Tempesta xFW gateway SYN proxy runtime configuration
 *
 * SPDX-FileCopyrightText: © 2026 Tempesta Technologies, Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <bpf/bpf.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <spawn.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <experimental/scope>
#include <fstream>
#include <sstream>

#include <boost/property_tree/json_parser.hpp>
#include <boost/property_tree/ptree.hpp>

#include "../../bpf_uapi/map_names.h"
#include "../../bpf_uapi/tcp_synproxy.h"
#include "../../lib/fd_guard.hh"
#include "../../lib/log.hh"
#include "../xfw_update_error.hh"
#include "maps_manager.hh"
#include "tcp_synproxy.hh"

extern char **environ;

namespace {

using Tree = boost::property_tree::ptree;
const std::string state_dir = "/run/tempesta/xfw/synproxy/";
const std::string state_path = state_dir + "state.json";
const char *const loose_path = "/proc/sys/net/netfilter/nf_conntrack_tcp_loose";

bool
exists(const std::string &path)
{
	struct stat info;
	if (lstat(path.c_str(), &info) == 0)
		return true;
	verify(errno == ENOENT, "Unable to inspect SYN-proxy state {}", path);
	return false;
}

uint64_t
now_ns()
{
	return std::chrono::duration_cast<std::chrono::nanoseconds>(
		std::chrono::steady_clock::now().time_since_epoch()).count();
}

FdGuard
lock_lifecycle()
{
	FdGuard fd(open("/run/tempesta/xfw/synproxy.lock",
			O_RDWR | O_CLOEXEC | O_NOFOLLOW));
	struct stat info;
	verify(fstat(fd.get(), &info) == 0 && S_ISREG(info.st_mode)
	       && info.st_uid == 0 && !(info.st_mode & 0022),
	       "Unsafe SYN-proxy lifecycle lock");
	verify(flock(fd.get(), LOCK_EX | LOCK_NB) == 0,
	       "SYN-proxy lifecycle operation is already in progress");
	return fd;
}

void
write_all(int fd, const std::string &text)
{
	size_t off = 0;
	while (off < text.size()) {
		ssize_t n = write(fd, text.data() + off, text.size() - off);
		if (n < 0 && errno == EINTR)
			continue;
		verify(n > 0, "Unable to write SYN-proxy configuration");
		off += n;
	}
}

Tree
read_json_file(const std::string &path)
{
	FdGuard fd(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW), path);
	struct stat info;
	verify(fstat(fd.get(), &info) == 0 && S_ISREG(info.st_mode)
	       && info.st_uid == 0 && !(info.st_mode & 0077)
	       && info.st_size <= 4 * 1024 * 1024,
	       "Unsafe SYN-proxy state file {}", path);

	std::string text;
	char buf[4096];
	ssize_t n;
	while ((n = read(fd.get(), buf, sizeof(buf))) != 0) {
		if (n < 0 && errno == EINTR)
			continue;
		verify(n > 0, "Unable to read SYN-proxy state {}", path);
		text.append(buf, n);
		verify(text.size() <= 4 * 1024 * 1024, "SYN-proxy state is too large");
	}

	Tree tree;
	std::istringstream input(text);
	boost::property_tree::read_json(input, tree);

	return tree;
}

void
save_json(const std::string &path, const Tree &tree)
{
	std::ostringstream text;
	boost::property_tree::write_json(text, tree, false);
	const std::string tmp = path + ".tmp";
	unlink(tmp.c_str());

	FdGuard fd(open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC
				     | O_NOFOLLOW, 0600),
		   tmp);
	write_all(fd.get(), text.str());
	verify(fsync(fd.get()) == 0
	       && rename(tmp.c_str(), path.c_str()) == 0,
	       "Unable to commit SYN-proxy state {}", path);
}

std::string
nft(const std::string &input, bool list = false)
{
	FdGuard source(memfd_create("xfw-synproxy-nft", MFD_CLOEXEC));
	write_all(source.get(), input);
	verify(lseek(source.get(), 0, SEEK_SET) == 0, "Unable to rewind nft input");
	int descriptors[2];
	verify(pipe2(descriptors, O_CLOEXEC) == 0, "Unable to capture nft output");
	FdGuard reader(descriptors[0]);
	std::optional<FdGuard> writer(std::in_place, descriptors[1]);
	posix_spawn_file_actions_t actions;
	verify(posix_spawn_file_actions_init(&actions) == 0,
	       "Unable to initialize nft process");
	int r = posix_spawn_file_actions_adddup2(&actions, source.get(), STDIN_FILENO);
	r = r ?: posix_spawn_file_actions_adddup2(&actions, writer->get(), STDOUT_FILENO);
	r = r ?: posix_spawn_file_actions_adddup2(&actions, writer->get(), STDERR_FILENO);
	char *apply_args[] = {const_cast<char *>("nft"), const_cast<char *>("-f"),
		const_cast<char *>("-"), nullptr};
	char *list_args[] = {const_cast<char *>("nft"), const_cast<char *>("-j"),
		const_cast<char *>("list"), const_cast<char *>("table"),
		const_cast<char *>("inet"), const_cast<char *>("xfw_synproxy"), nullptr};
	pid_t child = -1;
	if (!r)
		r = posix_spawn(&child, "/usr/sbin/nft", &actions, nullptr,
				list ? list_args : apply_args, environ);
	posix_spawn_file_actions_destroy(&actions);
	verify(r == 0, "Unable to execute nft: {}", std::strerror(r));
	bool exited = false;
	auto process_guard = std::experimental::scope_exit([&] {
		if (!exited) {
			kill(child, SIGKILL);
			while (waitpid(child, nullptr, 0) < 0 && errno == EINTR)
				;
		}
	});
	/* Close the parent's writer so EOF is observable after the child exits. */
	writer.reset();
	verify(fcntl(reader.get(), F_SETFL, O_NONBLOCK) == 0,
	       "Unable to configure nft output capture");
	std::string output;
	bool eof = false, excessive = false;
	int status = 0;
	uint64_t deadline = now_ns() + 10000000000ULL;
	while (!exited || !eof) {
		char buffer[4096];
		ssize_t count;
		while ((count = read(reader.get(), buffer, sizeof(buffer))) > 0) {
			if (output.size() + count <= 8 * 1024 * 1024)
				output.append(buffer, count);
			else
				excessive = true;
		}
		eof = count == 0;
		if (!exited)
			exited = waitpid(child, &status, WNOHANG) == child;
		if (exited && eof)
			break;
		if (now_ns() >= deadline) {
			throw UpdateError("nft SYN-proxy operation timed out");
		}
		pollfd event{reader.get(), POLLIN, 0};
		poll(&event, 1, 50);
	}
	verify(!excessive && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	       "nft SYN-proxy operation failed: {}", output);
	return output;
}

Tree
prepared()
{
	struct stat directory, netns;
	verify(lstat(state_dir.c_str(), &directory) == 0 && S_ISDIR(directory.st_mode)
	       && directory.st_uid == 0 && !(directory.st_mode & 0077),
	       "SYN-proxy preparation directory is unavailable or unsafe");
	Tree tree = read_json_file(state_dir + "prepared.json");
	verify(tree.get<bool>("active"), "SYN-proxy startup capability is inactive");
	verify(stat("/proc/self/ns/net", &netns) == 0
	       && tree.get<uint64_t>("netns_inode") == netns.st_ino,
	       "SYN-proxy preparation belongs to a different network namespace");

	/*
	 * xfwctl records the kernel boot ID in prepared.json. A manager restart
	 * sees the same ID. A reboot changes it, so we can reject stale state
	 * even if the namespace inode and interface indexes have been reused.
	 */
	std::ifstream boot("/proc/sys/kernel/random/boot_id");
	std::string boot_id;
	std::getline(boot, boot_id);
	verify(!boot_id.empty() && tree.get<std::string>("boot_id") == boot_id,
	       "SYN-proxy preparation belongs to a different boot");

	/*
	 * xfwctl encodes 16 random bytes as lowercase hex in prepared.json.
	 * Check that every character in the saved token is a lowercase hex digit.
	 */
	const auto owner = tree.get<std::string>("owner");
	verify(owner.size() >= 16 && owner.size() <= 128
	       && owner.find_first_not_of("0123456789abcdef") == std::string::npos,
	       "Invalid SYN-proxy ownership token");

	Tree table;
	std::istringstream input(nft({}, true));
	boost::property_tree::read_json(input, table);
	/*
	 * xfwctl also puts the token in the table comment when creating it.
	 * Require a match before modifying a table named inet xfw_synproxy.
	 */
	bool owned = false;
	for (const auto &entry : table.get_child("nftables")) {
		auto comment = entry.second.get_optional<std::string>("table.comment");
		if (comment && *comment == "xfw-synproxy:" + owner)
			owned = true;
	}
	verify(owned, "SYN-proxy nft table ownership does not match preparation");

	return tree;
}

int
read_loose()
{
	std::ifstream loose(loose_path);
	int value = -1;
	loose >> value;
	verify(value == 0 || value == 1, "Unable to read nf_conntrack_tcp_loose");
	return value;
}

void
set_loose(int value)
{
	FdGuard fd(open(loose_path, O_WRONLY | O_CLOEXEC), loose_path);
	write_all(fd.get(), value ? "1\n" : "0\n");
}

int
saved_loose()
{
	Tree tree = read_json_file(state_path);
	int old = tree.get<int>("old_loose");
	verify(old == 0 || old == 1, "Invalid saved nf_conntrack_tcp_loose");
	return old;
}

/**
 * /proc/sys/net/netfilter/nf_conntrack_tcp_loose controls whether conntrack can
 * start tracking a TCP connection, after it missed the opening SYN:
 *
 *   1 (default): An ACK with no matching conntrack entry can cause conntrack to
 *     create an entry for a connection it assumes is already established.
 *
 *   0: Conntrack declines to create an entry from that ACK. The packet reaches
 *      nftables with ct state invalid, and the matching firewall rule decides
 *      what happens next.
 *
 * xFW needs 0 because XDP answers the SYN itself. Conntrack never sees the
 * original SYN or the SYN-ACK sent by XDP. The client’s final ACK is therefore
 * the first packet conntrack sees for that tuple. With 0, xFW’s ct state invalid
 * rule hands that ACK to Linux SYNPROXY, which validates the cookie and starts
 * the server-side handshake.
 *
 * With 1, conntrack can pick up the flow from the ACK, causing it to miss the
 * handoff rule.
 */
void
enable_strict()
{
	int current = read_loose();
	if (exists(state_path)) {
		saved_loose();
		verify(current == 0, "SYN proxy requires nf_conntrack_tcp_loose=0");
		return;
	}
	Tree tree;
	tree.put("old_loose", current);
	save_json(state_path, tree);
	if (current)
		set_loose(0);
}

void
restore_loose()
{
	if (saved_loose() && read_loose() == 0)
		set_loose(1);
	verify(unlink(state_path.c_str()) == 0, "Unable to remove SYN-proxy state");
}

void
install_nft(const Tree &metadata, uint64_t until)
{
	const uint64_t now = now_ns();
	const bool handoff = until > now;
	std::ostringstream batch;
	/*
	 * Keep ingress interface indexes in a named set shared by IPv4 and
	 * IPv6. The timeout flag lets each entry expire after proxy disable.
	 */
	batch << "add set inet xfw_synproxy handoff_iif"
	      << " { type iface_index; flags timeout; }\n";
	/* Clear old indexes and their timeouts before applying this update. */
	batch << "flush set inet xfw_synproxy handoff_iif\n";

	if (handoff) {
		std::string devs, timeout;
		if (until != UINT64_MAX) {
			auto remaining = std::chrono::nanoseconds(until - now);
			auto ms = std::chrono::ceil<std::chrono::milliseconds>(remaining);
			timeout = " timeout " + std::to_string(ms.count()) + "ms";
		}
		for (const auto &entry : metadata.get_child("ifindexes")) {
			unsigned index = entry.second.get_value<unsigned>();
			char name[IF_NAMESIZE];
			verify(index && if_indextoname(index, name),
			       "Prepared SYN-proxy interface disappeared");
			devs += (devs.empty() ? "" : ", ") + std::to_string(index)
				+ timeout;
		}
		verify(!devs.empty(), "SYN-proxy preparation contains no interfaces");

		/*
		 * Each element is one prepared ingress ifindex. While enabled,
		 * entries stay in the set. During the grace period each gets
		 * the remaining time to accept ACKs for outstanding cookies.
		 */
		batch << "add element inet xfw_synproxy handoff_iif { " << devs
		      << " }\n";
	}

	/*
	 * XDP challenges SYNs for both local services (INPUT) and hosts
	 * reached through the gateway (FORWARD).
	 */
	for (const auto &[hook, chain] : {std::pair{"input", "local_ack"},
					  std::pair{"forward", "ack"}})
	{
		std::string name = std::string("inet xfw_synproxy ") + chain;

		/* Ensure the chain exists so cleanup also works on first use. */
		batch << "add chain " << name << "\n";

		/* Empty the chain and release its rules' references to the set. */
		batch << "flush chain " << name << "\n";

		/* Remove the old chain and its hook before rebuilding or stopping. */
		batch << "delete chain " << name << "\n";

		if (!handoff)
			continue;

		/*
		 * Attach at priority 10, after the usual filter priority of 0.
		 * Site ACLs must run earlier to filter ACKs the proxy consumes.
		 * A return here uses the accept policy and later chains can run.
		 */
		batch << "add chain " << name
		      << " { type filter hook " << hook
		      << " priority 10; policy accept; }\n";

		std::string rule = "add rule " + name;

		/*
		 * Skip all states except INVALID. Strict conntrack missed the
		 * SYN answered by XDP, so even a valid cookie ACK is INVALID.
		 */
		batch << rule << " ct state != invalid return\n";

		/* Leave non-TCP traffic to the rest of the firewall. */
		batch << rule << " meta l4proto != tcp return\n";

		/* Skip packets whose incoming interface is outside our set. */
		batch << rule << " meta iif != @handoff_iif return\n";

		/*
		 * Match ACK with FIN, SYN and RST clear. The "handoff" SYNPROXY
		 * object created by xfwctl validates the cookie. It consumes a
		 * valid ACK and starts the server handshake, or drops a bad ACK.
		 */
		batch << rule << " tcp flags & (fin | syn | rst | ack) == ack"
				 " synproxy name \"handoff\"\n";

		/* Drop any remaining INVALID TCP on the selected interfaces. */
		batch << rule << " drop\n";
	}

	/*
	 * After removing both chains, delete their set. The named SYNPROXY
	 * object keeps the translation hooks registered for established flows.
	 */
	if (!handoff)
		batch << "delete set inet xfw_synproxy handoff_iif\n";

	/* Commit the set, chains and rules together in one nft transaction. */
	nft(batch.str());
}

} // anonymous namespace

SynproxyManager::SynproxyManager(BpfMapsManager &maps)
	: maps_(maps)
{
	int fd = bpf_obj_get("/sys/fs/bpf/xfw/" MAP_SYNPROXY_STR);
	if (fd < 0) {
		verify(errno == ENOENT, "Unable to inspect gateway SYN-proxy map");
		return;
	}

	retirement_.emplace(fd);
	bpf_map_info info{};
	uint32_t size = sizeof(info);
	verify(!bpf_obj_get_info_by_fd(fd, &info, &size)
	       && info.type == BPF_MAP_TYPE_ARRAY
	       && info.key_size == sizeof(uint32_t)
	       && info.value_size == sizeof(uint64_t)
	       && info.max_entries == 1,
	       "Incompatible gateway SYN-proxy map");

	auto lock = lock_lifecycle();
	recover(prepared());
}

void
SynproxyManager::set_deadline(uint64_t deadline)
{
	const uint32_t zero = 0;
	verify(!bpf_map_update_elem(retirement_->get(), &zero, &deadline, BPF_ANY),
	       "Unable to publish SYN-proxy retirement deadline");
	deadline_ = deadline;
}

void
SynproxyManager::recover(const Tree &metadata)
{
	const uint32_t zero = 0;
	enabled_ = maps_.synproxy_enabled();
	verify(!bpf_map_lookup_elem(retirement_->get(), &zero, &deadline_),
	       "Unable to read SYN-proxy retirement deadline");
	bool saved = exists(state_path);
	if (saved)
		saved_loose();
	if (enabled_ || deadline_ > now_ns()) {
		verify(saved && read_loose() == 0,
		       "SYN-proxy conntrack preparation is missing");
		if (enabled_ && deadline_)
			set_deadline(0);
		else if (!enabled_ && deadline_ == UINT64_MAX)
			set_deadline(now_ns() + XFW_SYNPROXY_GRACE_NS);
		install_nft(metadata, enabled_ ? UINT64_MAX : deadline_);
	} else if (saved || deadline_) {
		install_nft(metadata, 0);
		if (saved)
			restore_loose();
		set_deadline(0);
	}
	dirty_ = false;
}

void
SynproxyManager::validate(bool enabled, bool evaluation) const
{
	verify(!enabled || retirement_, "tcp_synproxy requires gateway deployment");
	verify(!evaluation || (!enabled && !enabled_ && !deadline_ && !dirty_),
	       "Disable SYN proxy and finish retirement cleanup before enabling"
	       " evaluation mode");
	if (retirement_ && (enabled != enabled_ || dirty_
			    || (deadline_ && deadline_ <= now_ns())))
	{
		auto lock = lock_lifecycle();
		prepared();
	}
}

void
SynproxyManager::set_config(bool enabled)
{
	verify(!enabled || retirement_, "tcp_synproxy requires gateway deployment");
	if (enabled == enabled_ && !dirty_ && (!deadline_ || deadline_ > now_ns()))
		return;

	auto lock = lock_lifecycle();
	Tree metadata = prepared();
	if (dirty_)
		recover(metadata);

	dirty_ = true;
	auto rollback = std::experimental::scope_exit([&] {
		if (dirty_) {
			try {
				recover(metadata);
			} catch (const std::exception &r) {
				TE_ERR("SYN-proxy recovery pending: {}", r.what());
			}
		}
	});
	if (enabled && !enabled_) {
		enable_strict();
		install_nft(metadata, UINT64_MAX);
		maps_.set_synproxy_enabled(true);
		enabled_ = true;
		if (deadline_)
			set_deadline(0);
	}
	else if (!enabled && enabled_) {
		/* Cover cookies issued up to publication of the disabled bit. */
		set_deadline(UINT64_MAX);
		maps_.set_synproxy_enabled(false);
		enabled_ = false;
		set_deadline(now_ns() + XFW_SYNPROXY_GRACE_NS);
		install_nft(metadata, deadline_);
	}
	else if (!enabled && deadline_ && deadline_ <= now_ns()) {
		install_nft(metadata, 0);
		restore_loose();
		set_deadline(0);
	}

	dirty_ = false;
}
