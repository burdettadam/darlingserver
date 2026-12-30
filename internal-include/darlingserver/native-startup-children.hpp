// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-proc-record.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <sys/syscall.h>
#include <charconv>
#include <cstdio>

namespace DarlingServer::NativeProc {
// Single-threaded startup snapshot only. The caller must independently
// verify both process pins. A PID from procfs cannot authorize a sibling.
inline int readChildren(pid_t parent, pid_t& child, pid_t sibling = -1) noexcept {
	char path[80], buffer[64];
	int size = std::snprintf(path, sizeof(path), "/proc/%d/task/%d/children", parent, parent);
	if (size <= 0 || static_cast<size_t>(size) >= sizeof(path)) return -EOVERFLOW;
	std::string_view record;
	if (int error = readRecord(path, buffer, sizeof(buffer), record)) return error;
	if (record.empty()) return -ECHILD;
	pid_t found = -1;
	bool sawSibling = false;
	while (!record.empty()) {
		pid_t candidate;
		auto result = std::from_chars(record.data(), record.data() + record.size(), candidate);
		if (result.ec != std::errc{} || candidate <= 1) return -EPROTO;
		record.remove_prefix(result.ptr - record.data());
		if (candidate == sibling && !sawSibling) sawSibling = true;
		else if (candidate == sibling || found > 0) return -EPROTO;
		else found = candidate;
		if (!record.empty() && record.front() != ' ') return -EPROTO;
		while (!record.empty() && record.front() == ' ') record.remove_prefix(1);
	}
	if (found < 0 || (sibling != -1 && !sawSibling)) return -ECHILD;
	child = found;
	return 0;
}

// Only children of the thread-group leader are visible here. This is
// sufficient to locate the ordinary init forked by the server main thread.
// It says nothing about children of other threads. Recheck after pinning.
inline int openLeaderChild(pid_t parent, pid_t& child, FD& pin, pid_t sibling = -1) {
	if (pin.fd() >= 0) return -EBUSY;
	if (int error = NativeProc::readChildren(parent, child, sibling)) return error;
	pin = FD(syscall(SYS_pidfd_open, child, 0));
	if (pin.fd() < 0) return -errno;
	return moveAboveStdio(pin);
}

// For the single-threaded startup path the leader is the only parent.
inline int openChild(pid_t parent, pid_t& child, FD& pin, pid_t sibling = -1) {
	return openLeaderChild(parent, child, pin, sibling);
}
}
