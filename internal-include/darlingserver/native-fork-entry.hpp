// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
#include <linux/audit.h>
#include <sched.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>

namespace DarlingServer::NativeForkEntry {
// The tracer checks the returned byte count through entry.args[0] first.
// Check ABI before interpreting even a non-creation syscall number.
inline bool nativeEntry(const __ptrace_syscall_info& info) noexcept {
	if (info.op != PTRACE_SYSCALL_INFO_ENTRY) return false;
#if defined(__x86_64__)
	// The x32 ABI shares AUDIT_ARCH_X86_64 but tags its syscall numbers.
	return info.arch == AUDIT_ARCH_X86_64 &&
		(info.entry.nr & __X32_SYSCALL_BIT) == (SYS_clone & __X32_SYSCALL_BIT);
#elif defined(__aarch64__)
	return info.arch == AUDIT_ARCH_AARCH64;
#else
	return false;
#endif
}

// This identifies a syscall form only. A kernel birth event is still required.
inline bool matches(const __ptrace_syscall_info& info) noexcept {
	if (!nativeEntry(info)) return false;
	switch (info.entry.nr) {
#ifdef SYS_fork
		case SYS_fork: return true;
#endif
		// Only Linux libc fork's optional child TID updates are in scope.
		// clone3's pointer-backed flags cannot be verified at this stop.
		case SYS_clone:
			return (info.entry.args[0] & ~uint64_t(CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)) == SIGCHLD;
		default: return false;
	}
}
}
