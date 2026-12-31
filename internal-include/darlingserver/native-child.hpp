// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <poll.h>
#include <sysexits.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <time.h>
#include <sched.h>
#include <linux/sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace DarlingServer::NativeChild {
enum class PidNamespace { Inherit, New };
enum class Birth { Inherit, Observed };

// Check the inherited state, never repair it after creating a child.
// Each observed generation must start protected before running setup.
inline int observedBirthStatus() noexcept {
	const int dumpable = prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
	if (dumpable < 0) return -errno;
	if (dumpable) return -EPERM;
	const int locked = prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL);
	if (locked < 0) return -errno;
	return locked == 1 ? 0 : -EPERM;
}

// Single-threaded native startup only. Raw clone does not run atfork
// handlers. The parent owns both reaping and the kernel-issued handle.
// A handle establishes lifetime, never authorization for enrollment.
inline pid_t create(PidNamespace scope, int& pin, Birth birth = Birth::Inherit) noexcept {
	pin = -1;
	if (birth == Birth::Observed) {
#if defined(SYS_clone3) && defined(CLONE_CLEAR_SIGHAND) && defined(CLONE_PIDFD)
		// No inherited caught handler may run before the child's first
		// role transition. Never retry this request with legacy clone.
		struct clone_args args{};
		args.flags = CLONE_PIDFD | CLONE_CLEAR_SIGHAND | (scope == PidNamespace::New ? CLONE_NEWPID : 0);
		args.pidfd = reinterpret_cast<uintptr_t>(&pin);
		args.exit_signal = SIGCHLD;
		if (int error = observedBirthStatus()) return error;
		const pid_t pid = syscall(SYS_clone3, &args, sizeof(args));
		if (!pid && observedBirthStatus()) _exit(125);
		return pid < 0 ? -errno : pid;
#else
		return -ENOSYS;
#endif
	}
	if (birth != Birth::Inherit) return -EINVAL;
#if defined(SYS_clone) && defined(CLONE_PIDFD)
	const int flags = CLONE_PIDFD | SIGCHLD | (scope == PidNamespace::New ? CLONE_NEWPID : 0);
	const pid_t pid = syscall(SYS_clone, flags, nullptr, &pin, nullptr, 0);
	return pid < 0 ? -errno : pid;
#else
	(void)scope;
	return -ENOSYS;
#endif
}

inline int64_t milliseconds() {
	struct timespec now{};
	if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return -1;
	return int64_t(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
}

// Use the same kernel handle for observation, signaling and reaping. A
// numeric wait is only for adoption or cleanup before a pin was acquired.
inline int waitStartupChild(pid_t process, int pidfd, siginfo_t& info, int flags) noexcept {
	// Timed callers must revisit their deadlines on interruption.
	info = {};
	int result = waitid(pidfd >= 0 ? P_PIDFD : P_PID, pidfd >= 0 ? pidfd : process,
		&info, WEXITED | WNOHANG | flags);
	if (result < 0) return -errno;
	return info.si_pid && info.si_pid != process ? -ESTALE : 0;
}

inline int checkWaitingChild(pid_t process, int pidfd) noexcept {
	if (pidfd < 0) return -EBADF;
	siginfo_t info{};
	if (int error = waitStartupChild(process, pidfd, info, WNOWAIT)) return error;
	return info.si_pid ? -ECHILD : 0;
}

inline void reapBounded(pid_t process, int pidfd, siginfo_t& info) noexcept {
	int64_t start = milliseconds();
	if (start < 0) _exit(EX_OSERR);
	for (;;) {
		int error = waitStartupChild(process, pidfd, info, 0);
		if (error == -ECHILD || (!error && info.si_pid)) return;
		if (error && error != -EINTR) _exit(EX_OSERR);
		int64_t now = milliseconds();
		if (now < 0 || now - start >= 5000) _exit(EX_OSERR);
		if (error == -EINTR) continue;
		struct pollfd wait{pidfd, POLLIN, 0};
		int ready = poll(pidfd < 0 ? nullptr : &wait, pidfd < 0 ? 0 : 1,
			pidfd < 0 ? 10 : static_cast<int>(5000 - (now - start)));
		if (ready < 0 && errno != EINTR) _exit(EX_OSERR);
	}
}

inline void killAndReap(pid_t process, int pidfd) noexcept {
	if (process <= 0) return;
#if defined(SYS_pidfd_send_signal)
	int killed = pidfd >= 0 ? syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, nullptr, 0) : kill(process, SIGKILL);
#else
	(void)pidfd; int killed = kill(process, SIGKILL);
#endif
	if (killed < 0 && errno != ESRCH) {
		// Never wait indefinitely for a process we could not signal.
		fprintf(stderr, "Cannot retire protected startup process: %s\n", strerror(errno));
		_exit(EX_OSERR);
	}
	siginfo_t info{};
	reapBounded(process, pidfd, info);
}
}
