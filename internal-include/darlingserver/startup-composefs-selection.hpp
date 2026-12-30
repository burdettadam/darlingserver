#ifndef _DARLINGSERVER_STARTUP_COMPOSEFS_SELECTION_HPP_
#define _DARLINGSERVER_STARTUP_COMPOSEFS_SELECTION_HPP_

#include <darlingserver/image-generation.hpp>
#include <darlingserver/readonly-guest-stat-policy.hpp>
#include <algorithm>
#include <vector>
#include <string>
#include <string_view>
#include <optional>
#include <sys/stat.h>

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
	static constexpr bool validInvokingIds(uid_t uid, gid_t gid) noexcept {
		return uid && gid && uid != static_cast<uid_t>(-1) && gid != static_cast<gid_t>(-1);
	}
	static constexpr int maxGroups = 65536;
	static bool validGroups(const std::vector<gid_t>& groups) noexcept {
		return groups.size() <= maxGroups && std::is_sorted(groups.begin(), groups.end()) &&
			std::adjacent_find(groups.begin(), groups.end()) == groups.end() &&
			std::find(groups.begin(), groups.end(), static_cast<gid_t>(-1)) == groups.end();
	}
	// Compare independently observed IDs. A match is not a launch grant.
	bool matchesLauncher(uid_t uid, gid_t gid) const noexcept {
		return validInvokingIds(uid, gid) && uid == launcherUid && gid == launcherGid;
	}
	// Format 1 supplies no reporting policy. Format 2 supplies all four
	// explicitly authored reporting fields; no device is allocated here.
	std::optional<Filesystem::ReadonlyGuestReportingSelection> reporting;

	static constexpr size_t maxBytes = 4096;
	static std::string imageDigestText(const Filesystem::DeclarationGeneration& digest) {
		static constexpr char digits[] = "0123456789abcdef";
		std::string text; text.reserve(2 * digest.size());
		for (uint8_t byte : digest) { text.push_back(digits[byte >> 4]); text.push_back(digits[byte & 15]); }
		return text;
	}

	// Exact format-1 or complete format-2 schema, bounded ASCII JSON,
	// no unknown/duplicate fields or
	// implicit conversions. Refusal preserves output. This format cannot enable
	// guest authority; guest_activation must be false.
	static int parse(std::string_view bytes, StartupComposefsSelection& output);
	// Caller authenticates the directory walk, owner and permissions. The
	// supervisor also has an independent systemd snapshot to match exactly.
	static int readInstalled(int fd, const struct stat& observed, StartupComposefsSelection& output,
		std::optional<std::string_view> snapshot = std::nullopt);
};

}
#endif
