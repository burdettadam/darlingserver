// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/startup-composefs-selection.hpp>
#include <darlingserver/metadata-parser.hpp>

#include <algorithm>
#include <new>
#include <unistd.h>

namespace DarlingServer {
namespace {

class SelectionParser : private Filesystem::MetadataParsing::Reader {
	template<size_t Size>
	bool hex(std::array<uint8_t, Size>& value) {
		std::string text;
		return string(text, Size * 2) && Filesystem::MetadataParsing::decodeHex(text, value) &&
			std::any_of(value.begin(), value.end(), [](uint8_t byte) { return byte != 0; });
	}
public:
	explicit SelectionParser(std::string_view bytes): Reader(bytes) {}
	int parse(StartupComposefsSelection& output) {
		StartupComposefsSelection candidate;
		uint32_t version = 0, device = 0, flags = 0, generation = 0;
		std::set<std::string> keys;
		if (!object([&](const std::string& key) {
			if (key == "format") return number(version) && (version == 1 || version == 2);
			if (key == "guest_device") return number(device) && device != 0 && device <= INT32_MAX;
			if (key == "guest_stat_source") {
				std::string source;
				return string(source, 19) && source == "backing-observation";
			}
			if (key == "guest_stat_flags") return number(flags);
			if (key == "guest_stat_generation") return number(generation);
			if (key == "kind") {
				std::string value;
				return string(value, 35) && value == "darling-composefs-startup-selection";
			}
			if (key == "generation_id") {
				if (!string(candidate.generation.identifier, 32) || candidate.generation.identifier.size() != 32) return false;
				return std::all_of(candidate.generation.identifier.begin(), candidate.generation.identifier.end(), [](char byte) {
					return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
				});
			}
			if (key == "manifest_sha256") return hex(candidate.generation.manifestDigest);
			if (key == "image_fsverity_sha256") return hex(candidate.imageVerityDigest);
			if (key == "helper_sha256") return hex(candidate.helperDigest);
			if (key == "volume_id") return hex(candidate.volume);
			if (key == "guest_activation") return word("false");
			if (key == "launcher_uid" || key == "launcher_gid") {
				uint32_t value;
				if (!number(value) || !value || value == UINT32_MAX) return false;
				if (key == "launcher_uid") candidate.launcherUid = value;
				else candidate.launcherGid = value;
				return true;
			}
			return false;
		}, keys) || !finished()) return -EINVAL;
		std::set<std::string> required{"format", "kind", "generation_id",
			"manifest_sha256", "image_fsverity_sha256", "helper_sha256", "volume_id", "guest_activation",
			"launcher_uid", "launcher_gid"};
		if (version == 2) {
			required.insert({"guest_device", "guest_stat_source", "guest_stat_flags", "guest_stat_generation"});
			candidate.reporting = Filesystem::ReadonlyGuestReportingSelection{static_cast<int32_t>(device),
				{Filesystem::ReadonlyGuestStatSource::BackingObservation, flags, generation}};
		}
		if (keys != required || (candidate.reporting && !candidate.reporting->valid())) return -EINVAL;
		output = std::move(candidate);
		return 0;
	}
};

}

int StartupComposefsSelection::readInstalled(int fd, const struct stat& observed,
	StartupComposefsSelection& output, std::optional<std::string_view> snapshot) {
	if (!S_ISREG(observed.st_mode) || observed.st_nlink != 1 ||
		(observed.st_mode & (S_ISUID | S_ISGID | S_ISVTX | 0111))) return -EPERM;
	if (observed.st_size <= 0) return -EINVAL;
	if (observed.st_size > static_cast<off_t>(maxBytes)) return -E2BIG;
	char buffer[maxBytes + 1];
	size_t used = 0;
	while (used < sizeof(buffer)) {
		ssize_t count = pread(fd, buffer + used, sizeof(buffer) - used, used);
		if (count < 0 && errno == EINTR) continue;
		if (count < 0) return -errno;
		if (!count) break;
		used += count;
	}
	const std::string_view bytes(buffer, used);
	if (used != static_cast<size_t>(observed.st_size) || (snapshot && bytes != *snapshot)) return -ESTALE;
	return parse(bytes, output);
}

int StartupComposefsSelection::parse(std::string_view bytes, StartupComposefsSelection& output) {
	if (bytes.size() > maxBytes) return -E2BIG;
	try { return SelectionParser(bytes).parse(output); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

}
