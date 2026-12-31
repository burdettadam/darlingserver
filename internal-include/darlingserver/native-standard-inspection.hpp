// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/exec-startup.h>
#include <darlingserver/native-proc-record.hpp>
#include <darlingserver/native-standard-snapshot.hpp>
#include <darlingserver/native-exec-generation.hpp>
#include <cstdio>
#include <string_view>
#include <sys/syscall.h>

namespace DarlingServer::NativeStandardInspection {
// pidfd_getfd gives the duplicate its own CLOEXEC bit. Read the original
// slot's bit from the kernel and cross-check its open-description flags.
inline int remoteFlags(pid_t child, unsigned slot, int status, uint32_t& alias, int task = AT_FDCWD) noexcept {
	char path[64], data[8192];
	if (task == AT_FDCWD) std::snprintf(path, sizeof(path), "/proc/%d/fdinfo/%u", child, slot);
	else std::snprintf(path, sizeof(path), "fdinfo/%u", slot);
	std::string_view record;
	if (int error = NativeProc::readRecord(path, data, sizeof(data), record, task)) return error;
	int flags;
	if (int error = ExecNativeObservers::field(record, "flags:", flags, 8)) return error;
	if ((flags & ~O_CLOEXEC) != status) return -ESTALE;
	alias = (flags & O_CLOEXEC) ? DSERVER_EXEC_STANDARD_CLOEXEC : 0;
	return 0;
}

namespace Detail {
// Shared acquisition only. Each caller must validate its exact process pin
// before and after this operation; this helper grants no observer exception.
inline int samplePinned(int pidfd, int child, NativeStandardSnapshot& output) noexcept {
	NativeStandardSnapshot snapshot;
	for (unsigned i = 0; i < snapshot.slots.size(); ++i) {
		int fd;
		do {
#if defined(SYS_pidfd_getfd)
			fd = syscall(SYS_pidfd_getfd, pidfd, i, 0);
#else
			return -EOPNOTSUPP;
#endif
		} while (fd < 0 && errno == EINTR);
		if (fd < 0) {
			if (errno == EBADF) continue;
			return -errno;
		}
		if (int error = snapshot.record(i, FD(fd))) return error;
		if (int error = remoteFlags(child, i, snapshot.flags[i], snapshot.descriptorFlags[i])) return error;
	}
	output = std::move(snapshot);
	return 0;
}
}

// The pidfd selects every right. Only the slot flags come from procfs,
// using the PID checked against this pin and the caller's PID namespace.
inline int sample(int pidfd, NativeStandardSnapshot& output, int expectedProcess = 0) noexcept {
	int child;
	if (int error = ExecNativeObservers::inspect(pidfd, expectedProcess, 0, &child)) return error;
	NativeStandardSnapshot snapshot;
	if (int error = Detail::samplePinned(pidfd, child, snapshot)) return error;
	if (int error = ExecNativeObservers::inspect(pidfd, child)) return error;
	output = std::move(snapshot);
	return 0;
}

// Only the named observer can validate its opaque held generation against
// this independent launch binding. No sampled tracer PID authorizes access.
inline int sampleHeld(const NativeExecGenerationObserver& observer,
	const NativeExecGenerationObserver::Generation& generation,
	const NativeExecGenerationObserver::LaunchBinding& launch, NativeStandardSnapshot& output) noexcept {
	if (int error = observer.validateHeldForLaunch(generation, launch)) return error;
	NativeStandardSnapshot snapshot;
	if (int error = Detail::samplePinned(launch.childPin, launch.child, snapshot)) return error;
	if (int error = observer.validateHeldForLaunch(generation, launch)) return error;
	output = std::move(snapshot);
	return 0;
}
}
