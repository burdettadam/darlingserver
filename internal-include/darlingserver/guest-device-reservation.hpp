#ifndef DARLINGSERVER_GUEST_DEVICE_RESERVATION_HPP
#define DARLINGSERVER_GUEST_DEVICE_RESERVATION_HPP

#include <darlingserver/utility.hpp>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <libmount/libmount.h>
#include <cstdint>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <linux/magic.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::Filesystem {
namespace GuestDeviceDetail {
constexpr size_t maxMountInfoBytes = 4 * 1024 * 1024;
constexpr size_t maxMountInfoEntries = 8192;

// Parse the kernel snapshot with util-linux rather than implementing the
// mountinfo grammar. Bound input before passing it to libmount; reject a
// partial/malformed table instead of treating omitted devices as available.
inline int mountTableDeviceCollision(std::string& contents, int32_t device) {
    if (device <= 0 || contents.empty() || contents.back() != '\n' ||
        contents.find('\0') != std::string::npos) return -EINVAL;
    if (contents.size() > maxMountInfoBytes) return -E2BIG;
    const auto expected = static_cast<size_t>(std::count(contents.begin(), contents.end(), '\n'));
    if (expected > maxMountInfoEntries) return -E2BIG;

    auto closeStream = [](FILE* stream) { fclose(stream); };
    std::unique_ptr<FILE, decltype(closeStream)> input(
        fmemopen(contents.data(), contents.size(), "r"), closeStream);
    if (!input) return -errno;
    std::unique_ptr<libmnt_table, decltype(&mnt_free_table)> table(mnt_new_table(), &mnt_free_table);
    if (!table) return -ENOMEM;
    int ret = mnt_table_set_parser_errcb(table.get(), [](libmnt_table*, const char*, int) { return -EINVAL; });
    if (ret) return ret < 0 ? ret : -EINVAL;
    ret = mnt_table_parse_stream(table.get(), input.get(), "/proc/self/mountinfo");
    if (ret) return ret < 0 ? ret : -EINVAL;
    if (ferror(input.get()) || mnt_table_get_nents(table.get()) != static_cast<int>(expected)) return -EINVAL;
    std::unique_ptr<libmnt_iter, decltype(&mnt_free_iter)> iterator(mnt_new_iter(MNT_ITER_FORWARD), &mnt_free_iter);
    if (!iterator) return -ENOMEM;
    bool collision = false;
    size_t seen = 0;
    libmnt_fs* fs = nullptr;
    while ((ret = mnt_table_next_fs(table.get(), iterator.get(), &fs)) == 0) {
        if (!fs || mnt_fs_get_id(fs) <= 0 || !mnt_fs_get_root(fs) ||
            !mnt_fs_get_target(fs) || !mnt_fs_get_fstype(fs)) return -EINVAL;
        // Preserve the guest transport's existing 32-bit encoded dev_t.
        if (static_cast<uint32_t>(mnt_fs_get_devno(fs)) == static_cast<uint32_t>(device)) collision = true;
        if (++seen > expected) return -EINVAL;
    }
    if (ret != 1 || seen != expected) return ret < 0 ? ret : -EINVAL;
    return collision ? -EADDRINUSE : 0;
}

inline int nativeMountDeviceCollision(int32_t device) {
    if (device <= 0) return -EINVAL;
    FD input(open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (input.fd() < 0) return -errno;
    std::string contents;
    char buffer[8192];
    for (;;) {
        ssize_t count = read(input.fd(), buffer, sizeof(buffer));
        if (count < 0) { if (errno == EINTR) continue; return -errno; }
        if (!count) break;
        if (contents.size() > maxMountInfoBytes - static_cast<size_t>(count)) return -E2BIG;
        contents.append(buffer, static_cast<size_t>(count));
    }
    return mountTableDeviceCollision(contents, device);
}

// Linux retains the namespace-wide exclusive lease. Its owner can hold
// distinct device leases, but another process cannot allocate any while
// the namespace owner is alive. No on-disk or PID-only lock is trusted.
struct Namespace {
    FD descriptor;
    std::mutex mutex;
    std::set<int32_t> devices;
    explicit Namespace(FD fd): descriptor(std::move(fd)) {}
};
struct Registry {
    const pid_t process = getpid();
    std::mutex mutex;
    std::map<std::pair<dev_t, ino_t>, std::weak_ptr<Namespace>> namespaces;
};
inline Registry& registry() {
    static Registry instance;
    return instance;
}
}

// A claim is released only when the last owner drops it. The namespace
// lock lasts until the last claim, including claims held by retained
// authorities. An inherited registry is not reusable in a fork child.
class GuestDeviceReservation {
    std::shared_ptr<GuestDeviceDetail::Namespace> _namespace;
    int32_t _device = 0;
    const pid_t _process = getpid();
    explicit GuestDeviceReservation(std::shared_ptr<GuestDeviceDetail::Namespace> owner):
        _namespace(std::move(owner)) {}
public:
    GuestDeviceReservation(const GuestDeviceReservation&) = delete;
    GuestDeviceReservation& operator=(const GuestDeviceReservation&) = delete;
    ~GuestDeviceReservation() {
        if (_device && _process == getpid()) {
            std::lock_guard<std::mutex> lock(_namespace->mutex);
            _namespace->devices.erase(_device);
        }
    }
    static int acquire(int32_t device, std::shared_ptr<GuestDeviceReservation>& output) {
        using namespace GuestDeviceDetail;
        if (device <= 0) return -EINVAL;
        if (output) return -EBUSY;
        auto& registry = GuestDeviceDetail::registry();
        if (registry.process != getpid()) return -EBUSY;
        try {
            FD descriptor(open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC));
            if (descriptor.fd() < 0) return -errno;
            struct stat identity{};
            struct statfs filesystem{};
            if (fstat(descriptor.fd(), &identity) < 0 ||
                fstatfs(descriptor.fd(), &filesystem) < 0) return -errno;
            if (!S_ISREG(identity.st_mode) || filesystem.f_type != NSFS_MAGIC) return -ENOTSUP;

            std::lock_guard<std::mutex> lock(registry.mutex);
            for (auto it = registry.namespaces.begin(); it != registry.namespaces.end();) {
                if (it->second.expired()) it = registry.namespaces.erase(it);
                else ++it;
            }
            const auto key = std::make_pair(identity.st_dev, identity.st_ino);
            auto existing = registry.namespaces.find(key);
            auto owner = existing == registry.namespaces.end() ? nullptr : existing->second.lock();
            if (!owner) {
                if (flock(descriptor.fd(), LOCK_EX | LOCK_NB) < 0)
                    return errno == EWOULDBLOCK || errno == EAGAIN ? -EBUSY : -errno;
                owner = std::make_shared<Namespace>(std::move(descriptor));
                registry.namespaces[key] = owner;
            }

            // Serialize namespace-local claims; a duplicate remains EBUSY.
            std::lock_guard<std::mutex> names(owner->mutex);
            if (owner->devices.count(device)) return -EBUSY;
            int error = nativeMountDeviceCollision(device);
            if (error) return error;
            auto claim = std::shared_ptr<GuestDeviceReservation>(new GuestDeviceReservation(owner));
            owner->devices.insert(device);
            claim->_device = device;
            output = std::move(claim);
            return 0;
        } catch (const std::bad_alloc&) {
            return -ENOMEM;
        }
    }
};
}
#endif
