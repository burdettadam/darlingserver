// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/capture-policy.hpp>
#include <darlingserver/native-proc-record.hpp>
#include <memory>
#include <sys/stat.h>

namespace DarlingServer::NativeImageMemory {
// Both the issuer and receiver check descriptor shape independently. This
// does not establish which image an acquired procfs descriptor retains.
inline int validate(int descriptor, int access) noexcept {
    if (descriptor < 0) return -EBADF;
    if (access != O_RDONLY && access != O_WRONLY) return -EINVAL;
    struct stat state{};
    struct statfs filesystem{};
    if (fstat(descriptor, &state) || fstatfs(descriptor, &filesystem)) return -errno;
    const int flags = fcntl(descriptor, F_GETFL), privateFlags = fcntl(descriptor, F_GETFD);
    if (flags < 0 || privateFlags < 0) return -errno;
    if (!S_ISREG(state.st_mode) || filesystem.f_type != PROC_SUPER_MAGIC ||
            (flags & O_ACCMODE) != access || (flags & (O_PATH | O_APPEND | O_NONBLOCK)) ||
            !(privateFlags & FD_CLOEXEC)) return -EINVAL;
    return 0;
}

// A successful memory probe cannot replace the required boot policy.
inline int nonforcingPolicy() {
    constexpr size_t capacity = captureCommandLineLimit + 1;
    std::unique_ptr<char[]> buffer(new char[capacity]);
    std::string_view line;
    if (int error = NativeProc::readRecord("/proc/cmdline", buffer.get(), capacity, line))
        return error == -EOVERFLOW ? -E2BIG : error;
    return nonforcingCaptureStatus(line);
}
}
