// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/startup-writer-ids.hpp>
#include <darlingserver/startup-writable-session.hpp>
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <new>

namespace DarlingServer::Filesystem {
namespace {
using Session = StartupWritableSession;

// Only directory metadata may be seeded. Files and links created later
// derive their metadata exclusively from the protected writer on resume.
class InventoryReader final : private MetadataParsing::Reader {
	template<size_t N>
	bool id(std::array<uint8_t, N>& output) {
		std::string value;
		return string(value, 2*N) && MetadataParsing::decodeHex(value, output) &&
			output != std::array<uint8_t, N>{};
	}

	static bool path(const std::string& value, std::vector<std::string>* components = nullptr) {
		if (!MetadataParsing::pathValid(value)) return false;
		for (size_t start = 0;;) {
			auto end = value.find('/', start);
			auto name = value.substr(start, end - start);
			if (!Records::validName(name)) return false;
			if (components) components->push_back(std::move(name));
			if (end == std::string::npos) return true;
			start = end + 1;
		}
	}

	bool inventory(Session::Plan& plan, bool fresh) {
		if (!fresh && word("\"committed\"")) {
			plan.inventory.emplace<Session::Committed>();
			return true;
		}
		if (!take('[')) return false;
		if (!fresh) plan.inventory.emplace<Session::Resume>();
		size_t count = 0;
		do {
			if (++count > Records::maxEdges + 1) return false;
			if (fresh) {
				GuestMetadataDeclaration item;
				if (!entry(item) || item.kind != GuestMetadataDeclaration::Kind::Directory ||
						(item.mode & 06000) || !path(item.path)) return false;
				std::get<Session::Seed>(plan.inventory).push_back({std::move(item.path),
					{Records::Kind::Directory, item.uid, item.gid, item.mode, 1}});
			} else {
				std::string name;
				if (!string(name) || !path(name)) return false;
				std::get<Session::Resume>(plan.inventory).push_back(std::move(name));
			}
			if (take(']')) return true;
		} while (take(','));
		return false;
	}

public:
	explicit InventoryReader(std::string_view bytes): Reader(bytes) {}

	int parse(const DeclarationGeneration& selector, Session::Plan& plan) {
		std::set<std::string> keys;
		DeclarationGeneration binding{};
		std::string mount;
		uint32_t device = 0, flags = 0, generation = 0;
		auto& volume = plan.volume;
		auto& target = *plan.destination;
		if (!object([&](const std::string& key) {
			if (key == "format") return word("1");
			if (key == "kind") return word("\"darling-writable-inventory\"");
			if (key == "selection_sha256") return id(binding);
			if (key == "guest_activation") return word("false");
			if (key == "volume_id") return id(volume.volume);
			if (key == "generation") return id(volume.generation);
			if (key == "guest_device") return number(device) && device && device <= INT32_MAX;
			if (key == "guest_stat_source") return word("\"backing-observation\"");
			if (key == "guest_stat_flags") return number(flags);
			if (key == "guest_stat_generation") return number(generation);
			if (key == "mount") return string(mount) && path(mount, &target.components);
			if (key == "seed" || key == "resume")
				return !keys.count(key == "seed" ? "resume" : "seed") && inventory(plan, key == "seed");
			return false;
		}, keys) || !finished() || keys.size() != 12) return -EINVAL;
		if (binding != selector) return -ESTALE;
		if (volume.volume == target.image.volume) return -EINVAL;
		volume.writableFileNumbers = true;
		volume.writableReporting = GuestReportingSelection{static_cast<int32_t>(device),
			{GuestStatSource::BackingObservation, flags, generation}};

		if (std::holds_alternative<Session::Committed>(plan.inventory)) return 0;
		// Require the full tree, including its declared root, in parent-first
		// order. Convert to writer-relative names only after checking the prefix.
		std::set<std::string> names;
		auto relative = [&](std::string& name) {
			if (names.empty()) {
				if (name != mount) return false;
				name.clear();
			} else {
				if (name.size() <= mount.size() || name.compare(0, mount.size(), mount) ||
						name[mount.size()] != '/') return false;
				name.erase(0, mount.size()+1);
				const auto slash = name.rfind('/');
				if (slash != std::string::npos && !names.count(name.substr(0, slash))) return false;
			}
			return names.insert(name).second;
		};
		if (auto* seed = std::get_if<Session::Seed>(&plan.inventory)) {
			for (auto& item : *seed) if (!relative(item.path)) return -EINVAL;
		} else {
			for (auto& name : std::get<Session::Resume>(plan.inventory)) if (!relative(name)) return -EINVAL;
		}
		return 0;
	}
};
}

int StartupWritableSession::prepareInstalled(const char* installation, uid_t launcherUid, gid_t launcherGid,
		const std::vector<gid_t>& groups, const Host& host, StartupComposefsRequest& request) {
	if (request || pending()) return -EBUSY;
	const StartupWriterIds writer{host.writerUid, host.writerGid};
	if (!writer.separateFrom(launcherUid, launcherGid) || writer.inGroups(groups)) return -EINVAL;
	if (host.inventoryDigest == DeclarationGeneration{} || host.search.realUid == UINT32_MAX ||
			host.search.realGid == UINT32_MAX) return -EINVAL;
	try {
		StartupComposefsRequest candidate;
		StartupComposefsRequest::Inventory input{host.inventoryDigest, {}, {}};
		if (int error = StartupComposefsRequest::selectInstalled(installation, launcherUid, launcherGid,
				groups, candidate, &input)) return error;
		Plan plan{{}, Seed{}, Destination{{}, {}, host.search}};
		if (int error = candidate.installedImageDomain(plan.destination->image)) return error;
		if (int error = InventoryReader(input.bytes).parse(input.selector, plan)) return error;
		if (plan.volume.writableReporting->device == input.imageDevice) return -EBUSY;
		if (int error = prepare(host.privateParent, host.storeParent, host.store,
				host.writerUid, host.writerGid, launcherUid, launcherGid, std::move(plan))) return error;
		request = std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
}

int DarlingServer::StartupComposefsChild::verifyWritableStartup(
		const Filesystem::StartupWritableSession& session) const {
	return session.verifyStartupChildren(_process, _pidfd, _expectedTracer);
}
