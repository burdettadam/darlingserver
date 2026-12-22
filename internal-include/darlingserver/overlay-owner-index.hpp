// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/filesystem-records.hpp>
#include <cerrno>
#include <map>
#include <tuple>
#include <sys/stat.h>

namespace DarlingServer::Filesystem {

// Reporting only. Compare complete kernel-produced overlay identifiers for
// one installation, never decode their private format or reopen by handle.
// Only the live, pinned overlay may supply query objects. Copy-up can keep
// origin identity without preserving bytes, mode or execution eligibility.
class OverlayOwnerIndex {
	struct Entry {
		std::shared_ptr<const Object> lower;
		uint16_t type;
	};
	std::map<Records::Key, Entry> _entries;
	using LowerIdentity = std::tuple<uint64_t, uint32_t, uint32_t, uint64_t>;
	std::map<LowerIdentity, Records::Key> _aliases;
	uint64_t _mount;
public:
	explicit OverlayOwnerIndex(uint64_t mount): _mount(mount) {}
	bool containsMount(uint64_t mount) const noexcept { return _mount && mount == _mount; }
	int add(const Records::Key& key, const std::shared_ptr<const Object>& lower) {
		if (!lower || !Records::validKey(key) ||
			key.handleProfile != Records::NativeHandleProfile::IdentityOnly) return -EINVAL;
		NativeMetadata native{};
		if (int error = lower->metadata(native)) return error;
		LowerIdentity identity{native.mountId, native.deviceMajor, native.deviceMinor, native.inode};
		auto alias = _aliases.find(identity);
		if (alias != _aliases.end() && alias->second != key) return -ESTALE;
		auto result = _entries.emplace(key, Entry{lower, static_cast<uint16_t>(native.mode & S_IFMT)});
		if (result.second) {
			_aliases.emplace(identity, key);
			return 0;
		}
		NativeMetadata existing{};
		if (int error = result.first->second.lower->metadata(existing)) return error;
		return sameNativeIdentity(existing, native) ? 0 : -ESTALE;
	}
	int find(const Records::Key& key, uint64_t mount, const NativeMetadata& current,
		const Object*& output) const {
		if (!containsMount(mount) || current.mountId != mount) return -EXDEV;
		auto item = _entries.find(key);
		if (item == _entries.end()) return -ENODATA;
		if (item->second.type != (current.mode & S_IFMT)) return -ESTALE;
		output = item->second.lower.get();
		return 0;
	}
};
}
