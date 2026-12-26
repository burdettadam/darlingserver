// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <cstdint>
#include <sys/types.h>
#include <istream>
#include <string>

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

// Pure eligibility check. Only the native capture owner reads /proc/cmdline.
// A policy match never grants access to a process or its memory.
inline int nonforcingCaptureStatus(std::istream& words) {
	std::string word;
	bool found = false, init = false;
	while (words >> word) {
		if (word == "--") init = true; // Remaining arguments belong to init.
		if (word.rfind("proc_mem.force_override=", 0) != 0) continue;
		if (init || word != "proc_mem.force_override=never" || found) return -EOPNOTSUPP;
		found = true;
	}
	if (words.bad()) return -EIO;
	return found ? 0 : -EOPNOTSUPP;
}
}
