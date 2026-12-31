// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/native-proc-record.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/utility.hpp>
#include <algorithm>
#include <charconv>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <new>
#include <optional>
#include <string_view>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::ExecNativeObservers {
// Only negative evidence. A tracer outside the procfs PID namespace can be
// invisible and a clean status cannot revoke a previously acquired handle.
inline int fieldText(std::string_view input, std::string_view key, std::string_view& value) noexcept {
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
		value = row.substr(first);
	}
	return seen ? 0 : -EPROTO;
}

inline int field(std::string_view input, std::string_view key, int& value, int base = 10) noexcept {
	if (base < 2 || base > 36) return -EINVAL;
	std::string_view row;
	if (fieldText(input, key, row) || row.front() == '-') return -EPROTO;
	auto parsed = std::from_chars(row.data(), row.data() + row.size(), value, base);
	return parsed.ec == std::errc{} && parsed.ptr == row.data() + row.size() && value >= 0 ? 0 : -EPROTO;
}

// inspectTask checks that procfs starts at our PID namespace. The waiting
// init must occupy PID 1 exactly one level below it, before any enrollment.
inline int namespaceInit(std::string_view status, int pid) noexcept {
	std::string_view ids;
	if (fieldText(status, "NSpid:", ids)) return -EPROTO;
	char expected[32];
	std::snprintf(expected, sizeof(expected), "%d\t1", pid);
	return pid > 0 && ids == expected ? 0 : -ESTALE;
}

enum class ThreadPolicy { Single, Server, NamespaceInit };

inline int checkStatus(std::string_view status, int pid, ThreadPolicy policy = ThreadPolicy::Single,
	int* observedThreads = nullptr, pid_t expectedTracer = 0) noexcept {
	int subject, tracer, threads;
	if (field(status, "Pid:", subject) || field(status, "TracerPid:", tracer) ||
		field(status, "Threads:", threads)) return -EPROTO;
	if (subject != pid || pid <= 0) return -ESTALE;
	// Supervised birth requires one exact tracer on a single-threaded task.
	if (expectedTracer && (expectedTracer <= 1 || policy == ThreadPolicy::Server)) return -EINVAL;
	if (tracer != expectedTracer) return -EPERM;
	if (threads < 1) return -ESTALE;
	if (policy != ThreadPolicy::Server && threads != 1) return -EBUSY;
	if (policy == ThreadPolicy::NamespaceInit) {
		if (int error = namespaceInit(status, pid)) return error;
	}
	if (observedThreads) *observedThreads = threads;
	return 0;
}

// Compatibility for legacy kernels. fdinfo reports PIDs relative to the
// procfs mount, while PIDFD_GET_INFO uses the caller's PID namespace.
inline int procLifetimePid(int pidfd, int& pid) noexcept {
	char path[64], buffer[8192];
	std::string_view record;
	std::snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", pidfd);
	if (int error = NativeProc::readRecord(path, buffer, sizeof(buffer), record)) return error;
	if (field(record, "Pid:", pid) || pid <= 0) return -ESTALE;
	return 0;
}

// Publish only a live PID. A policy refusal or malformed ioctl result must
// never be downgraded to an unsupported-kernel fallback.
inline int lifetimePid(int pidfd, int& pid, int expectedParent = 0) noexcept {
	if (int error = processLifetimeStatus(pidfd)) return error;
	int candidate;
	int error = NativePidfd::query(pidfd, candidate, expectedParent);
	if (error == -ENOTTY) error = procLifetimePid(pidfd, candidate);
	if (error) return error;
	if (int exited = processLifetimeStatus(pidfd)) return exited;
	pid = candidate;
	return 0;
}

// The launch pin and registration pin can be independent pidfd_open calls.
// Compare their kernel identities while the original subject is still live.
inline int matchProcessPins(int original, int registered, pid_t expected) noexcept {
	if (expected <= 0) return -EINVAL;
	for (int fd : {original, registered}) {
		int pid;
		if (int error = lifetimePid(fd, pid)) return error;
		if (pid != expected) return -ESTALE;
	}
	struct stat pinned{}, offered{};
	if (fstat(original, &pinned) || fstat(registered, &offered)) return -errno;
	if (pinned.st_dev != offered.st_dev || pinned.st_ino != offered.st_ino) return -ESTALE;
	return processLifetimeStatus(original);
}

// A procfs mounted by an ancestor namespace can name a different task at
// the same numeric PID. A single NSpid entry verifies the lookup domain.
inline int procNamespace(std::string_view status, int self) noexcept {
	int caller;
	return field(status, "NSpid:", caller) || caller != self ? -ESTALE : 0;
}

namespace Detail {
inline int threadStatus(std::string_view record, int process, int thread, int count) noexcept {
	int tgid, threads;
	if (field(record, "Tgid:", tgid)) return -EPROTO;
	if (tgid != process) return -ESTALE;
	if (int error = checkStatus(record, thread, ThreadPolicy::Server, &threads)) return error;
	return threads == count ? 0 : -ESTALE;
}

// One slot per thread reported by the kernel. An open proc task directory
// continues to refer to the original thread, even if its TID is reused.
struct LauncherThreads {
	struct Member {
		int tid;
		FD directory;
	};
	std::unique_ptr<Member[]> members;
	int count = 0;

	int recheck(int pid, char (&buffer)[8192]) const noexcept {
		for (int i = 0; i < count; ++i) {
			std::string_view record;
			int error = NativeProc::readRecord("status", buffer, sizeof(buffer), record, members[i].directory.fd());
			if (error == -ENOENT || error == -ESRCH) return -ESTALE;
			if (error) return error;
			if (int status = threadStatus(record, pid, members[i].tid, count)) return status;
		}
		return 0;
	}
};

// TracerPid is per thread. Use the leader's thread count as an upper bound,
// refuse churn or repeated TIDs, and anchor all reads to one task directory.
inline int inspectThreads(int pid, int count, char (&buffer)[8192], LauncherThreads* retained = nullptr) noexcept {
	if (count < 2) return -EINVAL;
	char path[64];
	std::snprintf(path, sizeof(path), "/proc/%d/task", pid);
	FD tasks(open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
	if (tasks.fd() < 0) return -errno;
	struct statfs fs{};
	if (fstatfs(tasks.fd(), &fs)) return -errno;
	if (fs.f_type != PROC_SUPER_MAGIC) return -EPROTO;
	std::unique_ptr<DIR, int(*)(DIR*)> entries(fdopendir(tasks.fd()), closedir);
	if (!entries) return -errno;
	tasks.extract(); // owned by entries
	using Member = LauncherThreads::Member;
	std::unique_ptr<Member[]> seen(new (std::nothrow) Member[count]);
	if (!seen) return -ENOMEM;
	int used = 0;
	bool leader = false;
	for (;;) {
		errno = 0;
		auto* entry = readdir(entries.get());
		if (!entry) {
			if (errno) return -errno;
			break;
		}
		const std::string_view name(entry->d_name);
		if (name == "." || name == "..") continue;
		if (used == count) return -ESTALE;
		int tid;
		auto parsed = std::from_chars(name.data(), name.data() + name.size(), tid);
		if (parsed.ec != std::errc{} || parsed.ptr != name.data() + name.size() || tid <= 0) return -EPROTO;
		int directory = dirfd(entries.get());
		if (retained) {
			seen[used].directory = FD(openat(directory, entry->d_name, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
			if (seen[used].directory.fd() < 0) return -errno;
			directory = seen[used].directory.fd();
		} else {
			std::snprintf(path, sizeof(path), "%d/status", tid);
		}
		std::string_view record;
		if (int error = NativeProc::readRecord(retained ? "status" : path, buffer, sizeof(buffer), record, directory)) return error;
		if (int error = threadStatus(record, pid, tid, count)) return error;
		seen[used++].tid = tid;
		if (tid == pid) leader = true;
	}
	if (!leader || used != count) return -ESTALE;
	std::sort(seen.get(), seen.get() + used, [](const Member& a, const Member& b) { return a.tid < b.tid; });
	for (int i = 1; i < count; ++i) if (seen[i - 1].tid == seen[i].tid) return -ESTALE;
	if (retained) retained->members = std::move(seen);
	return 0;
}

inline int inspectTask(int pidfd, int expectedProcess, int expectedParent, ThreadPolicy policy,
	LauncherThreads* retained = nullptr, int* observedProcess = nullptr, pid_t expectedTracer = 0) noexcept {
	int pid;
	if (int error = lifetimePid(pidfd, pid, expectedParent)) return error;
	char path[64], buffer[8192];
	std::string_view record;
	if (expectedProcess && pid != expectedProcess) return -ESTALE;
	if (int error = NativeProc::readRecord("/proc/self/status", buffer, sizeof(buffer), record)) return error;
	if (int error = procNamespace(record, getpid())) return error;
	std::snprintf(path, sizeof(path), "/proc/%d/status", pid);
	if (int error = NativeProc::readRecord(path, buffer, sizeof(buffer), record)) return error;
	int parent;
	if (expectedParent && (field(record, "PPid:", parent) || parent != expectedParent)) return -ESTALE;
	int threads;
	if (int error = checkStatus(record, pid, policy, &threads, expectedTracer)) return error;
	if (retained && retained->count && retained->count != threads) return -ESTALE;
	if (threads > 1) {
		int error = retained && retained->members ? retained->recheck(pid, buffer)
			: inspectThreads(pid, threads, buffer, retained);
		if (error) return error;
	}
	if (int error = processLifetimeStatus(pidfd)) return error;
	if (retained) retained->count = threads;
	if (observedProcess) *observedProcess = pid;
	return 0;
}

// Check both independent process pins and require the expected parent-child
// relation. Keep the launcher alive through the child's status read. These
// are rejection checks, never proof of exclusive access between observations.
inline int inspectPair(int launcherFd, pid_t launcher, int childFd, pid_t child,
	ThreadPolicy launcherPolicy, LauncherThreads* retained = nullptr,
	ThreadPolicy childPolicy = ThreadPolicy::Single, pid_t expectedTracer = 0) noexcept {
	if (launcher <= 0 || child <= 0 || launcher == child) return -EINVAL;
	if (int error = inspectTask(launcherFd, launcher, 0, launcherPolicy, retained)) return error;
	if (int error = inspectTask(childFd, child, launcher, childPolicy, nullptr, nullptr, expectedTracer)) return error;
	return processLifetimeStatus(launcherFd);
}
}

// Keep both process identities and the launcher's observed membership for
// one transaction. Matching endpoints cannot prove continuous exclusion.
class PairObservation {
	struct Evidence {
		FD launcherFd, childFd;
		pid_t launcher, child;
		ThreadPolicy policy;
		pid_t expectedTracer;
		Detail::LauncherThreads threads;

		int inspect() noexcept {
			return Detail::inspectPair(launcherFd.fd(), launcher, childFd.fd(), child, policy, &threads, ThreadPolicy::Single, expectedTracer);
		}
	};
	std::optional<Evidence> pending;

public:
	PairObservation() = default;
	PairObservation(const PairObservation&) = delete;
	PairObservation& operator=(const PairObservation&) = delete;

	int begin(int launcherFd, pid_t launcher, int childFd, pid_t child,
		ThreadPolicy policy = ThreadPolicy::Server, pid_t expectedTracer = 0) noexcept {
		if (pending) return -EBUSY;
		Evidence candidate{FD(), FD(), launcher, child, policy, expectedTracer, {}};
		candidate.launcherFd = FD(fcntl(launcherFd, F_DUPFD_CLOEXEC, 3));
		if (candidate.launcherFd.fd() < 0) return -errno;
		candidate.childFd = FD(fcntl(childFd, F_DUPFD_CLOEXEC, 3));
		if (candidate.childFd.fd() < 0) return -errno;
		if (int error = candidate.inspect()) return error;
		pending.emplace(std::move(candidate));
		return 0;
	}

	// Keep the original membership through a multi-phase exchange. A
	// failed check consumes the evidence even if the caller retries.
	int recheck() noexcept {
		if (!pending) return -ESTALE;
		int result = pending->inspect();
		if (result) pending.reset();
		return result;
	}

	int finish() noexcept {
		if (int error = recheck()) return error; // failure already consumed the evidence
		pending.reset();
		return 0;
	}
};

inline int inspect(int pidfd, int expectedProcess = 0, int expectedParent = 0,
	int* observedProcess = nullptr, pid_t expectedTracer = 0) noexcept {
	return Detail::inspectTask(pidfd, expectedProcess, expectedParent, ThreadPolicy::Single, nullptr, observedProcess, expectedTracer);
}

inline int inspectNamespaceInit(int pidfd, pid_t child, pid_t parent = getpid(), pid_t expectedTracer = 0) noexcept {
	if (child <= 0 || parent <= 0) return -EINVAL;
	return Detail::inspectTask(pidfd, child, parent, ThreadPolicy::NamespaceInit, nullptr, nullptr, expectedTracer);
}

inline int inspectLaunch(int launcherFd, pid_t launcher, int childFd, pid_t child, pid_t expectedTracer = 0) noexcept {
	return Detail::inspectPair(launcherFd, launcher, childFd, child, ThreadPolicy::Single, nullptr, ThreadPolicy::Single, expectedTracer);
}

// A running launchd can have workers of its own. Inspect every visible
// thread on both sides for monitoring only. No transaction evidence is kept.
inline int inspectRuntime(int launcherFd, pid_t launcher, int childFd, pid_t child) noexcept {
	return Detail::inspectPair(launcherFd, launcher, childFd, child, ThreadPolicy::Server,
		nullptr, ThreadPolicy::Server);
}

// Once the server starts workers, require a consistent, untraced task set
// on this pass. The child retains its single-thread enrollment restriction.
inline int inspectSession(int launcherFd, pid_t launcher, int childFd, pid_t child, pid_t expectedTracer = 0) noexcept {
	return Detail::inspectPair(launcherFd, launcher, childFd, child, ThreadPolicy::Server, nullptr, ThreadPolicy::Single, expectedTracer);
}
}
