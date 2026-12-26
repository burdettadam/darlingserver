// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/utility.hpp>
#include <charconv>
#include <cstdio>
#include <fcntl.h>
#include <string_view>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>

namespace DarlingServer::ExecNativeObservers {
// Only negative evidence. A tracer outside the procfs PID namespace can be
// invisible and a clean status cannot revoke a previously acquired handle.
inline int field(std::string_view input, std::string_view key, int& value) noexcept {
	bool seen = false;
	while (!input.empty()) {
		auto end = input.find('\n');
		if (end == input.npos) return -EPROTO;
		auto row = input.substr(0, end);
		input.remove_prefix(end + 1);
		if (row.substr(0, key.size()) != key) continue;
		if (seen) return -EPROTO;
		seen = true;
		row.remove_prefix(key.size());
		auto first = row.find_first_not_of(" \t");
		if (first == row.npos) return -EPROTO;
		row.remove_prefix(first);
		auto parsed = std::from_chars(row.data(), row.data() + row.size(), value);
		if (parsed.ec != std::errc{} || parsed.ptr != row.data() + row.size() || value < 0) return -EPROTO;
	}
	return seen ? 0 : -EPROTO;
}

inline int checkStatus(std::string_view status, int pid) noexcept {
	int subject, tracer, threads;
	if (field(status, "Pid:", subject) || field(status, "TracerPid:", tracer) ||
		field(status, "Threads:", threads)) return -EPROTO;
	if (subject != pid || pid <= 0) return -ESTALE;
	if (tracer) return -EPERM;
	return threads == 1 ? 0 : -EBUSY;
}

inline int readRecord(const char* path, char* buffer, size_t capacity, std::string_view& record) noexcept {
	FD input(open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
	if (input.fd() < 0) return -errno;
	struct statfs info{};
	if (fstatfs(input.fd(), &info)) return -errno;
	if (info.f_type != PROC_SUPER_MAGIC) return -EPROTO;
	size_t used = 0;
	while (used < capacity) {
		ssize_t n = read(input.fd(), buffer + used, capacity - used);
		if (n < 0 && errno == EINTR) continue;
		if (n < 0) return -errno;
		if (!n) {
			record = {buffer, used};
			return 0;
		}
		used += n;
	}
	return -EOVERFLOW;
}

// Compatibility for legacy kernels. fdinfo reports PIDs relative to the
// procfs mount, while PIDFD_GET_INFO uses the caller's PID namespace.
inline int procLifetimePid(int pidfd, int& pid) noexcept {
	char path[64], buffer[8192];
	std::string_view record;
	std::snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", pidfd);
	if (int error = readRecord(path, buffer, sizeof(buffer), record)) return error;
	if (field(record, "Pid:", pid) || pid <= 0) return -ESTALE;
	return 0;
}

// Publish only a live PID. A policy refusal or malformed ioctl result must
// never be downgraded to an unsupported-kernel fallback.
inline int lifetimePid(int pidfd, int& pid) noexcept {
	if (int error = processLifetimeStatus(pidfd)) return error;
	int candidate;
	int error = NativePidfd::query(pidfd, candidate);
	if (error == -ENOTTY) error = procLifetimePid(pidfd, candidate);
	if (error) return error;
	if (int exited = processLifetimeStatus(pidfd)) return exited;
	pid = candidate;
	return 0;
}

// A procfs mounted by an ancestor namespace can name a different task at
// the same numeric PID. A single NSpid entry verifies the lookup domain.
inline int procNamespace(std::string_view status, int self) noexcept {
	int caller;
	return field(status, "NSpid:", caller) || caller != self ? -ESTALE : 0;
}

inline int inspect(int pidfd, int expectedProcess = 0, int expectedParent = 0) noexcept {
	int pid;
	if (int error = lifetimePid(pidfd, pid)) return error;
	char path[64], buffer[8192];
	std::string_view record;
	if (expectedProcess && pid != expectedProcess) return -ESTALE;
	if (int error = readRecord("/proc/self/status", buffer, sizeof(buffer), record)) return error;
	if (int error = procNamespace(record, getpid())) return error;
	std::snprintf(path, sizeof(path), "/proc/%d/status", pid);
	if (int error = readRecord(path, buffer, sizeof(buffer), record)) return error;
	int parent;
	if (expectedParent && (field(record, "PPid:", parent) || parent != expectedParent)) return -ESTALE;
	if (int error = checkStatus(record, pid)) return error;
	return processLifetimeStatus(pidfd);
}
}
