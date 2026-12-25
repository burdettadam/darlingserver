#ifndef DARLINGSERVER_HELD_OWNERSHIP_HPP
#define DARLINGSERVER_HELD_OWNERSHIP_HPP

#include <darlingserver/filesystem-object.hpp>
#include <cerrno>
#include <map>
#include <memory>
#include <sys/stat.h>
#include <tuple>

namespace DarlingServer::Filesystem {

struct GuestOwner { uint32_t uid, gid; uint32_t permissions = 0; };

// Reporting only. A live pin prevents inode reuse. Never serialize this key
// or use this table to authorize operations or construct an exec plan.
class HeldOwnership {
	using Key = std::tuple<uint64_t, dev_t, ino_t>;
	struct Entry {
		std::shared_ptr<const Object> pin;
		struct stat observed;
		GuestOwner owner;
	};
	std::map<Key, Entry> _entries;
public:
	static bool unchanged(const struct stat& a, const struct stat& b) {
		return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_mode == b.st_mode && a.st_uid == b.st_uid &&
			a.st_gid == b.st_gid && a.st_nlink == b.st_nlink && a.st_size == b.st_size &&
			a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
			a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
	}
	int add(const std::shared_ptr<const Object>& pin, uint64_t mount, const struct stat& observed, GuestOwner owner) {
		if (!pin || owner.uid == UINT32_MAX || owner.gid == UINT32_MAX || owner.permissions > 07777) return -EINVAL;
		NativeMetadata native{};
		if (int error = pin->metadata(native)) return error;
		struct stat current{};
		if (fstat(pin->descriptor(), &current)) return -errno;
		if (native.mountId != mount || !unchanged(observed, current)) return -ESTALE;
		auto result = _entries.emplace(Key{mount, observed.st_dev, observed.st_ino}, Entry{pin, observed, owner});
		const auto& entry = result.first->second;
		if (entry.owner.uid != owner.uid || entry.owner.gid != owner.gid ||
			entry.owner.permissions != owner.permissions ||
			!unchanged(entry.observed, observed)) return -ESTALE;
		return 0;
	}
	int lookup(const Object& held, GuestOwner& output) const {
		NativeMetadata native{};
		if (int error = held.metadata(native)) return error;
		struct stat current{};
		if (fstat(held.descriptor(), &current)) return -errno;
		auto it = _entries.find({native.mountId, current.st_dev, current.st_ino});
		if (it == _entries.end()) return -ENODATA;
		if (!unchanged(it->second.observed, current)) return -ESTALE;
		output = it->second.owner;
		return 0;
	}
};
}
#endif
