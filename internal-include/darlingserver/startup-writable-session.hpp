// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/startup-record-writer.hpp>
#include <darlingserver/startup-writable-roots.hpp>
#include <variant>

namespace DarlingServer::Filesystem {

// Single-threaded native startup parent only, after cloning the waiting guest.
// The host selects the inventory and volume before the irreversible drop.
// No guest path, store descriptor or replacement seed is accepted at join.
class StartupWritableSession final {
public:
	using Seed = std::vector<ExplicitSeed>;
	using Resume = std::vector<std::string>;
	struct Plan {
		ComponentVolume volume;
		std::variant<Seed, Resume> inventory;
	};
private:
	std::shared_ptr<const StartupWritableRoots> _roots;
	Records::StartupRecordWriter _writer;
	std::optional<Plan> _plan;
public:
	bool pending() const noexcept { return _writer.pending(); }

	int prepare(const char* privateParent, const char* storeParent, const std::string& store,
			uid_t writerUid, gid_t writerGid, uid_t serverUid, gid_t serverGid, Plan plan);

	friend class FilesystemAuthority;
};
}
