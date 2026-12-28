// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace DarlingServer::NativeChild {
enum class PidNamespace { Inherit, New };

// Single-threaded native startup only. Raw clone does not run atfork
// handlers. The parent owns both reaping and the kernel-issued handle.
// A handle establishes lifetime, never authorization for enrollment.
inline pid_t create(PidNamespace scope, int& pin) noexcept {
	pin = -1;
#if defined(SYS_clone) && defined(CLONE_PIDFD)
	const int flags = CLONE_PIDFD | SIGCHLD | (scope == PidNamespace::New ? CLONE_NEWPID : 0);
	const pid_t pid = syscall(SYS_clone, flags, nullptr, &pin, nullptr, 0);
	return pid < 0 ? -errno : pid;
#else
	(void)scope;
	return -ENOSYS;
#endif
}
}
