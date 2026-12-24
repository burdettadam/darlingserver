// SPDX-License-Identifier: GPL-3.0-or-later
// Selected startup replacement admission, independent of mutable Process state.
// This check must run under Process's lock before retiring the old image.
#pragma once

#include <cerrno>

namespace DarlingServer {
constexpr int replacementCaptureAdmission(bool selectedStartup, bool nativeX86_64,
	bool captureAvailable, bool lifetimeAvailable) noexcept {
	if (!selectedStartup) return 0; // Legacy policy is unchanged, not authorized here.
	if (!nativeX86_64 || !captureAvailable) return -EOPNOTSUPP;
	if (!lifetimeAvailable) return -ESRCH;
	return 0;
}
}
