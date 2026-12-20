#ifndef DARLINGSERVER_DEVELOPMENT_DECLARATIONS_HPP
#define DARLINGSERVER_DEVELOPMENT_DECLARATIONS_HPP

#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/guest-metadata.hpp>
#include <cerrno>
#include <set>

namespace DarlingServer::Filesystem {

// A quiescent private development tree with its original installation contents.
// After guest edits, resume against a separate current inventory instead.
// The installation snapshot can veto independently supplied seeds,
// never provide ownership or access.
// Regular pins must already be readable. No path reopen or lower/upper match.
struct DevelopmentDeclarations {
	std::string subtree;
	DeclarationGeneration generation, payloadGeneration;
	std::vector<ExplicitSeed> seeds;
	// Sorted, subtree-relative names. Unlisted files must be singletons.
	std::vector<std::vector<std::string>> regularAliases;
};

inline int checkDevelopmentDeclarations(const ComponentVolume& volume,
	const DevelopmentDeclarations& expected, const InstallationDeclarations& input,
	const WritableObjectPins& pins) {
	if (!volume.writableReporting || !volume.writableFileNumbers || volume.readOnly ||
		expected.subtree.empty() || input.state() != InstallationDeclarations::State::Snapshot ||
		!input.generation() || !input.payloadGeneration()) return -EINVAL;
	if (*input.generation() != expected.generation || *input.payloadGeneration() != expected.payloadGeneration)
		return -ESTALE;
	if (!pins.count("") || pins.size() != input.size() || expected.seeds.size() != pins.size()) return -ENODATA;
	try {
		const auto snapshot = input.snapshot();
		std::map<std::string, const std::vector<std::string>*> aliases;
		for (const auto& group : expected.regularAliases) {
			if (group.size() < 2 || group.size() > pins.size()) return -EINVAL;
			for (size_t i = 0; i < group.size(); ++i) {
				if ((i && group[i - 1] >= group[i]) || !pins.count(group[i]) ||
					!aliases.emplace(group[i], &group).second) return -EINVAL;
			}
		}
		std::set<std::string> seen;
		const auto prefix = expected.subtree + "/";
		for (const auto& seed : expected.seeds) {
			const auto pin = pins.find(seed.path);
			if (pin == pins.end() || !pin->second || !seen.insert(seed.path).second) return -EINVAL;
			const auto path = seed.path.empty() ? expected.subtree : prefix + seed.path;
			DeclaredObject bound;
			if (int error = input.bind(path, bound)) return error;
			const int fd = pin->second->descriptor();
			bool matches = false;
			if (int error = bound.matches(fd, matches)) return error;
			if (!matches) return -ESTALE;
			const auto& value = bound.declaration();
			if (value.kind == GuestMetadataDeclaration::Kind::Symlink) return -EOPNOTSUPP;
			const bool file = value.kind == GuestMetadataDeclaration::Kind::File;
			const Records::Metadata declared{file ? Records::Kind::Regular : Records::Kind::Directory,
				value.uid, value.gid, value.mode, 1};
			if (!(declared == seed.metadata)) return -ESTALE;
			const auto alias = aliases.find(seed.path);
			if (!file) {
				if (alias != aliases.end()) return -EINVAL;
				continue;
			}
			CapturedPayload payload;
			if (int error = input.capturePayload(fd, snapshot, payload)) return error;
			// The eager reader indexes the first declaration in path order.
			const auto* group = alias == aliases.end() ? nullptr : alias->second;
			if (payload.source().declaration().path != (group ? prefix + group->front() : path)) return -ESTALE;
			NativeMetadata native{};
			if (int error = pin->second->metadata(native)) return error;
			if (native.links != (group ? group->size() : 1)) return -ESTALE;
		}
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

// The authority independently checks the complete namespace, mount and
// opaque keys against these same pins before publishing records.
inline int seedDeclaredDevelopment(int root, int stage, int store, const ComponentVolume& volume,
	const DevelopmentDeclarations& expected, const InstallationDeclarations& input,
	const WritableObjectPins& pins, FilesystemAuthority& output) {
	if (int error = checkDevelopmentDeclarations(volume, expected, input, pins)) return error;
	return FilesystemAuthority::seedDevelopment(root, stage, store, volume, expected.seeds, {}, output, &pins);
}

inline int resumeDeclaredDevelopment(int root, int stage, int store, const ComponentVolume& volume,
	const DevelopmentDeclarations& expected, const InstallationDeclarations& input,
	const WritableObjectPins& pins, FilesystemAuthority& output) {
	if (int error = checkDevelopmentDeclarations(volume, expected, input, pins)) return error;
	return FilesystemAuthority::resumeDevelopment(root, stage, store, volume, {}, output, &pins, &expected.seeds);
}
}
#endif
