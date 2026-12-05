#ifndef _DARLINGSERVER_STARTUP_COMPOSEFS_SELECTION_HPP_
#define _DARLINGSERVER_STARTUP_COMPOSEFS_SELECTION_HPP_

#include <darlingserver/image-generation.hpp>
#include <string_view>

namespace DarlingServer {

// Installer-authored binding for one protected installation and native user.
// Parsing is not admission: StartupComposefsRequest must authenticate the held
// record and backing, then compare these IDs with the current launcher. Disk
// values never select the native identities or supplementary groups to enter.
struct StartupComposefsSelection {
	Filesystem::ProtectedGenerationSelection generation;
	Filesystem::DeclarationGeneration imageVerityDigest{}, helperDigest{};
	Filesystem::Records::VolumeId volume{};
	uid_t launcherUid = 0;
	gid_t launcherGid = 0;

	static constexpr size_t maxBytes = 4096;
	// Exact format-1 schema, bounded ASCII JSON, no unknown/duplicate fields or
	// implicit conversions. Refusal preserves output. This format cannot enable
	// guest authority; guest_activation must be false.
	static int parse(std::string_view bytes, StartupComposefsSelection& output);
};

}
#endif
