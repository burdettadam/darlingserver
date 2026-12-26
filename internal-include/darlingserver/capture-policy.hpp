// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <cstdint>
#include <sys/types.h>
#include <algorithm>
#include <string_view>

namespace DarlingServer {
// Shared native capture binding. The initial image establishes the guest
// process identity. Only a later image of that process may use replacement.
struct SupervisorCaptureBinding {
	uint32_t format = 1;
	int32_t nativeProcess = -1;
	uint64_t processIdentity = UINT64_MAX;
	uint64_t imageSequence = 0;

	bool initialFor(pid_t pid) const noexcept {
		return pid > 0 && format == 1 && nativeProcess == pid && processIdentity &&
			processIdentity != UINT64_MAX && !imageSequence;
	}
	bool replacementFor(pid_t pid, uint64_t identity) const noexcept {
		return pid > 0 && format == 2 && nativeProcess == pid && identity &&
			identity != UINT64_MAX && processIdentity == identity && imageSequence;
	}
};
static_assert(sizeof(SupervisorCaptureBinding) == 24, "fixed supervisor capture binding");

// Consume one complete procfs record. Only a literal, unquoted kernel
// argument can satisfy the prerequisite. This grants no memory access.
inline constexpr size_t captureCommandLineLimit = 65536;
inline int nonforcingCaptureStatus(std::string_view line) noexcept {
	constexpr std::string_view key = "proc_mem.force_override";
	if (line.size() > captureCommandLineLimit) return -E2BIG;
	if (line.empty() || line.back() != '\n') return -EOPNOTSUPP;
	bool found = false, init = false, quoted = false;
	size_t start = 0;
	for (size_t i = 0; i < line.size(); ++i) {
		const unsigned char c = line[i];
		if (i + 1 != line.size() && c != '\t' && (c < ' ' || c > '~' || c == '\\' || c == '\''))
			return -EOPNOTSUPP;
		// Allow a quoted value on unrelated arguments. Refuse ambiguous
		// quoting instead of interpreting fragments as separate options.
		if (c == '"') {
			if (!quoted && (i == start || line[i - 1] != '=')) return -EOPNOTSUPP;
			if (quoted && line[i + 1] != ' ' && line[i + 1] != '\t' && line[i + 1] != '\n')
				return -EOPNOTSUPP;
			quoted = !quoted;
		}
		if (quoted || (c != ' ' && c != '\t' && c != '\n')) continue;
		const auto word = line.substr(start, i - start);
		start = i + 1;
		if (word == "--") init = true;
		// Linux parameter names compare dashes as underscores. Reject
		// aliases and duplicates even if the canonical argument is present.
		const auto name = word.substr(0, word.find('='));
		if (!std::equal(name.begin(), name.end(), key.begin(), key.end(),
			[](char a, char b) { return (a == '-' ? '_' : a) == b; })) continue;
		if (init || found || word != "proc_mem.force_override=never") return -EOPNOTSUPP;
		found = true;
	}
	return found && !quoted ? 0 : -EOPNOTSUPP;
}
}
