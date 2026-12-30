// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/startup-record-writer.hpp>
#include <darlingserver/startup-writable-roots.hpp>
#include <darlingserver/filesystem-path-context.hpp>
#include <variant>

namespace DarlingServer::Filesystem {

// Single-threaded native startup parent only, after cloning the waiting guest.
// The host selects the inventory and volume before the irreversible drop.
// No guest path, store descriptor or replacement seed is accepted at join.
class StartupWritableSession final {
public:
	using Seed = std::vector<ExplicitSeed>;
	using Resume = std::vector<std::string>;
	struct Destination {
		PathContext::Installation::Domain image;
		std::vector<std::string> components;
		OperationCredentials search;
	};
	struct Plan {
		ComponentVolume volume;
		std::variant<Seed, Resume> inventory;
		std::optional<Destination> destination = std::nullopt;
	};
private:
	std::shared_ptr<const StartupWritableRoots> _roots;
	Records::StartupRecordWriter _writer;
	std::optional<Plan> _plan;
public:
	bool pending() const noexcept { return _writer.pending(); }

	int prepare(const char* privateParent, const char* storeParent, const std::string& store,
			uid_t writerUid, gid_t writerGid, uid_t serverUid, gid_t serverGid, Plan plan);

	// Only the parent that prepared the writer may finish after its drop.
	// There are no post-drop path, identity or volume parameters.
	int finish(std::unique_ptr<const PathContext::Installation>& output);
	friend class FilesystemAuthority;
};
}
