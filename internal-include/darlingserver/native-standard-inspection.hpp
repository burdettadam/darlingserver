// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-standard-snapshot.hpp>
#include <sys/syscall.h>

namespace DarlingServer::NativeStandardInspection {
// Inspect only the three fixed slots on the retained process. Never switch
// to a numeric PID or accept an RPC-supplied descriptor on permission failure.
inline int sample(int pidfd, NativeStandardSnapshot& output) noexcept {
	if (int error = ExecNativeObservers::inspect(pidfd)) return error;
	NativeStandardSnapshot snapshot;
	for (unsigned i = 0; i < snapshot.slots.size(); ++i) {
		int fd;
		do {
#if __has_include(<sys/pidfd.h>)
			fd = pidfd_getfd(pidfd, i, 0);
#elif defined(SYS_pidfd_getfd)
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
	}
	if (int error = ExecNativeObservers::inspect(pidfd)) return error;
	output = std::move(snapshot);
	return 0;
}
}
