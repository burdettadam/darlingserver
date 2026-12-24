#ifndef DARLINGSERVER_GUEST_DEVICE_RESERVATION_HPP
#define DARLINGSERVER_GUEST_DEVICE_RESERVATION_HPP

#include <darlingserver/utility.hpp>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <linux/magic.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::Filesystem {
namespace GuestDeviceDetail {
constexpr size_t maxMountInfoBytes = 4 * 1024 * 1024;
constexpr size_t maxMountInfoEntries = 8192;

// mountinfo's third field is the major:minor pair used for st_dev on every
// mount point. Compare the same Linux dev_t encoding that the guest mount
// adapter exposes; do not reserve a value already visible as a native volume.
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
	size_t position = 0, entries = 0;
	while (position < contents.size()) {
		size_t end = contents.find('\n', position);
		if (end == std::string::npos) end = contents.size();
		std::string_view line(contents.data() + position, end - position);
		if (!line.empty()) {
			size_t cursor = 0;
			auto token = [&]() -> std::string_view {
				while (cursor < line.size() && line[cursor] == ' ') ++cursor;
				size_t start = cursor;
				while (cursor < line.size() && line[cursor] != ' ') ++cursor;
				return line.substr(start, cursor - start);
			};
			(void)token(); (void)token();
			auto field = token();
			auto separator = field.find(':');
			if (separator == std::string_view::npos || separator == 0 || separator + 1 == field.size())
				return -EINVAL;
			unsigned int major = 0, minor = 0;
			auto majorResult = std::from_chars(field.data(), field.data() + separator, major);
			auto minorResult = std::from_chars(field.data() + separator + 1, field.data() + field.size(), minor);
			if (majorResult.ec != std::errc{} || majorResult.ptr != field.data() + separator ||
				minorResult.ec != std::errc{} || minorResult.ptr != field.data() + field.size()) return -EINVAL;
			if (static_cast<uint32_t>(makedev(major, minor)) == static_cast<uint32_t>(device))
				return -EADDRINUSE;
			if (++entries > maxMountInfoEntries) return -E2BIG;
		}
		position = end + 1;
	}
	return entries ? 0 : -EINVAL;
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
