// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <sys/apparmor.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

namespace DarlingServer::ObservedAppArmor {
int pinPolicy(FD& output, FD& scopeChanges, bool restricted) noexcept;
int policyStatus(const FD& revision, const FD& scopeChanges) noexcept;


// These are mandatory role checks in the qualification build only. A label
// is not a grant or evidence of policy contents or preexisting access.
constexpr auto supervisorLabel = "darling-qual-supervisor";
constexpr auto clientLabel = "darling-qual-client//&darling-qual-runtime//&darling-qual-supervisor";
constexpr auto runtimeLabel = "darling-qual-runtime//&darling-qual-supervisor";

inline int checkRole(pid_t pid, const char* expected) noexcept {
	if (pid <= 1) return -EINVAL;
	char* label = nullptr;
	char* mode = nullptr;
	if (aa_gettaskcon(pid, &label, &mode) < 0) return errno ? -errno : -EIO;
	const bool match = label && mode && !strcmp(mode, "enforce") && !strcmp(label, expected);
	std::free(label);
	return match ? 0 : -EPERM;
}

inline int stackRole(bool client) noexcept {
	if (aa_stack_profile(client ? "darling-qual-client" : "darling-qual-runtime") < 0)
		return errno ? -errno : -EPERM;
	return checkRole(getpid(), client ? clientLabel : runtimeLabel);
}
}
