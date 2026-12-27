// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/capture-policy.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <limits>
#include <linux/magic.h>
#include <memory>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace DarlingServer {
class RetainedImageReadMemoryFixture;
// A separate read capability for one retained native address space.
// Imported only as part of the private paired capture bundle. Descriptor shape
// is not proof of image provenance; the trusted issuer must hold that image.
class RetainedImageReadMemory final {
    friend class RetainedImageReadMemoryFixture;
    friend class RetainedImageMemory;
    FD _memory, _supervisor;
    const SupervisorCaptureBinding _binding;
    RetainedImageReadMemory(FD memory, FD supervisor, SupervisorCaptureBinding binding):
        _memory(std::move(memory)), _supervisor(std::move(supervisor)), _binding(binding) {}
    static int prepare(FD memory, FD supervisor, SupervisorCaptureBinding binding,
            std::shared_ptr<const RetainedImageReadMemory>& output) {
        if (!binding.initialFor(binding.nativeProcess) &&
                !binding.replacementFor(binding.nativeProcess, binding.processIdentity)) return -EINVAL;
        if (int error = validate(memory.fd())) return error;
        if (int error = moveAboveStdio(memory)) return error;
        if (int error = moveAboveStdio(supervisor)) return error;
        if (int error = SupervisorTransport::supervisorStatus(supervisor.fd())) return error;
        auto owned = std::shared_ptr<const RetainedImageReadMemory>(
            new RetainedImageReadMemory(std::move(memory), std::move(supervisor), binding));
        output = std::move(owned);
        return 0;
    }
    static int validate(int descriptor) noexcept {
        if (descriptor < 0) return -EBADF;
        struct stat state{};
        struct statfs filesystem{};
        if (fstat(descriptor, &state) || fstatfs(descriptor, &filesystem)) return -errno;
        const int flags = fcntl(descriptor, F_GETFL), privateFlags = fcntl(descriptor, F_GETFD);
        if (flags < 0 || privateFlags < 0) return -errno;
        if (!S_ISREG(state.st_mode) || filesystem.f_type != PROC_SUPER_MAGIC ||
                (flags & O_ACCMODE) != O_RDONLY || (flags & (O_PATH | O_APPEND | O_NONBLOCK)) ||
                !(privateFlags & FD_CLOEXEC)) return -EINVAL;
        return 0;
    }
public:
    RetainedImageReadMemory(const RetainedImageReadMemory&) = delete;
    RetainedImageReadMemory& operator=(const RetainedImageReadMemory&) = delete;
    bool matches(const SupervisorCaptureBinding& binding) const noexcept {
        return _binding.format == binding.format && _binding.nativeProcess == binding.nativeProcess &&
            _binding.processIdentity == binding.processIdentity && _binding.imageSequence == binding.imageSequence &&
            SupervisorTransport::supervisorStatus(_supervisor.fd()) == 0;
    }
    // The caller must retain this owner with its exact image cancellation seal.
    // A failed transfer can have copied a prefix into the destination.
    int read(uintptr_t address, void* destination, size_t length) const noexcept {
        if (!length) return 0;
        constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
        if (address > maximum || length > maximum - address ||
                length > static_cast<size_t>(std::numeric_limits<ssize_t>::max())) return -EOVERFLOW;
        if (int error = SupervisorTransport::supervisorStatus(_supervisor.fd())) return error;
        const ssize_t count = pread(_memory.fd(), destination, length, static_cast<off_t>(address));
        if (count < 0) return errno == EIO ? -EFAULT : -errno;
        if (!count) return -ESRCH;
        return static_cast<size_t>(count) == length ? 0 : -EFAULT;
    }
};
}
