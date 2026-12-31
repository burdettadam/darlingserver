// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-fork-entry.hpp>
#include <cassert>
#include <initializer_list>

using DarlingServer::NativeForkEntry::matches;
using DarlingServer::NativeForkEntry::nativeEntry;

int main() {
	__ptrace_syscall_info info{};
	info.op = PTRACE_SYSCALL_INFO_ENTRY;
	info.entry.nr = SYS_clone;
	info.entry.args[0] = SIGCHLD;
#if defined(__x86_64__)
	info.arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
	info.arch = AUDIT_ARCH_AARCH64;
#else
	assert(!matches(info));
	return 0;
#endif
	assert(nativeEntry(info));
#if defined(__x86_64__)
	info.entry.nr ^= __X32_SYSCALL_BIT;
	assert(!nativeEntry(info) && !matches(info));
	info.entry.nr ^= __X32_SYSCALL_BIT;
#endif
	for (int flags : {0, CLONE_CHILD_SETTID, CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID}) {
		info.entry.args[0] = SIGCHLD | flags;
		assert(matches(info));
	}
	for (int flags : {CLONE_THREAD, CLONE_VFORK, CLONE_VM, CLONE_FILES, CLONE_PARENT, CLONE_SIGHAND}) {
		info.entry.args[0] = SIGCHLD | flags;
		assert(!matches(info));
	}
	info.entry.args[0] = SIGUSR1;
	assert(!matches(info));
	info.entry.args[0] = SIGCHLD;
#ifdef SYS_clone3
	info.entry.nr = SYS_clone3;
	assert(!matches(info));
#endif
#ifdef SYS_vfork
	info.entry.nr = SYS_vfork;
	assert(!matches(info));
#endif
#ifdef SYS_fork
	info.entry.nr = SYS_fork;
#else
	info.entry.nr = SYS_clone;
#endif
	assert(matches(info));
	const auto arch = info.arch;
	info.arch = AUDIT_ARCH_I386;
	assert(!nativeEntry(info) && !matches(info));
	info.arch = arch;
	for (auto op : {PTRACE_SYSCALL_INFO_NONE, PTRACE_SYSCALL_INFO_EXIT, PTRACE_SYSCALL_INFO_SECCOMP}) {
		info.op = op;
		assert(!nativeEntry(info) && !matches(info));
	}
}
