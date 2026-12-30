// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer {
// Single-threaded startup only. Preserve standard streams and up to two
// private endpoints. A caller may retry with its existing procfs fallback.
inline bool closeInheritedRanges(int keep, int report) noexcept {
#ifdef SYS_close_range
	unsigned int first = 3;
	bool closed = true;
	if (report < keep) std::swap(report, keep);
	for (int retained : {keep, report}) {
		if (retained < 3) continue;
		unsigned int next = static_cast<unsigned int>(retained);
		if (first < next && syscall(SYS_close_range, first, next - 1, 0)) {
			closed = false;
			break;
		}
		first = next + 1;
	}
	if (closed && syscall(SYS_close_range, first, ~0U, 0) == 0) return true;
#else
	(void)keep; (void)report;
#endif
	return false;
}
}
