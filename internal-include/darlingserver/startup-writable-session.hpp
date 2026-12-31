// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/startup-record-writer.hpp>
#include <darlingserver/startup-writable-roots.hpp>
#include <darlingserver/filesystem-path-context.hpp>
#include <darlingserver/guest-metadata.hpp>
#include <variant>

namespace DarlingServer { class StartupComposefsRequest; }
namespace DarlingServer::Filesystem {

// Single-threaded native startup parent only, after cloning the waiting guest.
// The host selects the inventory and volume before the irreversible drop.
// No guest path, store descriptor or replacement seed is accepted at join.
class StartupWritableSession final {
public:
	using Seed = std::vector<ExplicitSeed>;
	using Resume = std::vector<std::string>;
	// Explicitly selected by the trusted inventory, never a fallback for a
	// stale list. Recover all names from the writer's clean snapshot.
	struct Committed {};
	struct Destination {
		PathContext::Installation::Domain image;
		std::vector<std::string> components;
		OperationCredentials search;
	};
	struct Plan {
		ComponentVolume volume;
		std::variant<Seed, Resume, Committed> inventory;
		std::optional<Destination> destination = std::nullopt;
	};
private:
	std::shared_ptr<const StartupWritableRoots> _roots;
	Records::StartupRecordWriter _writer;
	std::optional<Plan> _plan;
public:
	// Only the trusted native caller supplies this binding. The expected
	// digest must be pinned independently of the installation directory.
	struct Host {
		DeclarationGeneration inventoryDigest;
		OperationCredentials search;
		const char* privateParent;
		const char* storeParent;
		std::string store;
		uid_t writerUid;
		gid_t writerGid;
	};
	int prepareInstalled(const char* installation, uid_t launcherUid, gid_t launcherGid,
		const std::vector<gid_t>& groups, const Host& host, StartupComposefsRequest& request);

	int verifyStartupChildren(pid_t init, int initPin, pid_t expectedTracer = 0) const {
		return _writer.verifyStartupChildren(init, initPin, expectedTracer);
	}
	int reportStartupChildren(FD channel, pid_t init, int initPin, pid_t expectedTracer = 0) const {
		return _writer.reportStartupChildren(std::move(channel), init, initPin, expectedTracer);
	}
	int retainWriter(Records::StartupRecordWriter::Reaper& output) const { return _writer.retain(output); }
	bool pending() const noexcept { return _writer.pending(); }
	int cancelPending() {
		const int result = _writer.cancelPending();
		if (!_writer.pending()) {
			_plan.reset();
			_roots.reset();
		}
		return result;
	}

	int prepare(const char* privateParent, const char* storeParent, const std::string& store,
			uid_t writerUid, gid_t writerGid, uid_t serverUid, gid_t serverGid, Plan plan);

	// Only the parent that prepared the writer may finish after its drop.
	// There are no post-drop path, identity or volume parameters.
	int finish(std::unique_ptr<const PathContext::Installation>& output);
	friend class FilesystemAuthority;
};
}
