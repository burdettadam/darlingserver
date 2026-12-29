// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <darlingserver/run-mode.hpp>
#include <cstring>
#include <sched.h>
#include <sys/mount.h>
#include <sys/utsname.h>

namespace DarlingServer::StartupMounts {

inline bool isOnWsl1() {
	// WSL2 reports lowercase "microsoft-standard" and needs no workaround.
	static const bool result = [] {
		struct utsname name;
		return uname(&name) == 0 && std::strstr(name.release, "Microsoft") != nullptr;
	}();
	return result;
}

// Call in the server itself before pinning the prefix. A failed attempt may
// already have changed the mount namespace. The caller must exit on error.
[[nodiscard]] inline const char* prepare(RunMode::Mode mode) {
	if (mode == RunMode::Mode::NonRoot) {
		return nullptr;
	}

	if (unshare(CLONE_NEWNS) != 0) {
		return "Cannot unshare mount namespace";
	}
	// Prevent the new tmpfs and subsequent overlays propagating to the host.
	if (mount(nullptr, "/", nullptr, MS_REC | MS_SLAVE, nullptr) != 0) {
		return "Cannot remount / as slave";
	}

	unsigned long flags = MS_NOSUID | MS_NODEV;
	// https://github.com/microsoft/WSL/issues/8777
	if (!isOnWsl1()) {
		flags |= MS_NOEXEC;
	}
	umount("/dev/shm");
	if (mount("tmpfs", "/dev/shm", "tmpfs", flags, nullptr) != 0) {
		return "Cannot mount new /dev/shm";
	}
	return nullptr;
}

} // namespace DarlingServer::StartupMounts
