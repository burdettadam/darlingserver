// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-installation.hpp>
#include <darlingserver/supervisor-record.hpp>
#include <darlingserver/composefs-image.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <darlingserver/file-digest.hpp>
#include <darlingserver/sealed-payload.hpp>
#include "initial_image.h"
#include <chrono>
#include <fcntl.h>
#include <map>
#include <set>
#include <unistd.h>
#include <sys/syscall.h>

using namespace DarlingServer;
using namespace DarlingServer::SupervisorRecord;

namespace {
// Keep independent reference files for the lifetime of the listener. The
// client never chooses the images used for live executable comparisons.
// A pin identifies a file, not the process executing it.
int loadExecutables(FD& caller, FD& server, FD& loader) {
	struct stat cli{}, daemon{}, mldr{};
	if (int error = pinCaller(caller, cli)) return error;
	if (int error = pinServer(server, daemon)) return error;
	// Match Config::defaultMldrPath() for the installed server. The binfmt
	// copy in bin/mldr has the same bytes but a different executable inode.
	if (int error = pinInstalledLoader(loader, mldr)) return error;
	auto same = [](const struct stat& a, const struct stat& b) {
		return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
	};
	if (same(cli, daemon) || same(cli, mldr) || same(daemon, mldr)) return -ESTALE;
	return 0;
}
}

namespace DarlingServer::Filesystem {
#include "guest-metadata-schema.inc"
namespace {
#include "generation-schema.inc"

// Read only the fixed generation records needed to select the startup bytes.
// Verify each record against its parent before interpreting any of its fields.
int readSelected(std::initializer_list<const char*> parents, const char* name,
	const Hash& expected, std::string& bytes) {
	FD file;
	struct stat info{};
	if (int error = openRecord(parents, name, file, info)) return error;
	if (info.st_gid || (info.st_mode & 07777) != 0600) return -EPERM;
	if (info.st_size <= 0 || uint64_t(info.st_size) > InstallationDeclarations::maxBytes) return -EINVAL;
	bytes.resize(info.st_size);
	size_t used = 0;
	while (used < bytes.size()) {
		ssize_t count = read(file.fd(), bytes.data() + used, bytes.size() - used);
		if (count < 0 && errno == EINTR) continue;
		if (count < 0) return -errno;
		if (!count) return -ESTALE;
		used += count;
	}
	struct stat after{};
	if (fstat(file.fd(), &after)) return -errno;
	if (!SealedPayload::sameSealedSourceObservation(info, after)) return -ESTALE;
	Hash digest{};
	if (int error = MetadataParsing::digest(bytes, digest)) return error;
	return digest == expected ? 0 : -ESTALE;
}

// CMake installs one loader twice. Match the server's O_PATH pin to
// the selected build before starting a caller. Never pass the readable
// description to a child.
int verifyLoader(int pin, const std::vector<InstallationDeclarations::PayloadDigest>& files) {
	auto lookup = [&](const char* path) {
		return std::find_if(files.begin(), files.end(), [&](const auto& file) { return file.path == path; });
	};
	auto loader = lookup("usr/libexec/darling/mldr");
	auto binfmt = lookup("bin/mldr");
	if (loader == files.end() || binfmt == files.end()) return -ENODATA;
	if (loader->size != binfmt->size || loader->digest != binfmt->digest) return -ESTALE;

	FD file;
	struct stat before{}, after{};
	if (int error = openRecord({"usr", "libexec", "darling", "usr", "libexec", "darling"},
		"mldr", file, before, RecordUse::Executable)) return error;
	if (before.st_gid || (before.st_mode & 07777) != 0755) return -EPERM;
	if (uint64_t(before.st_size) != loader->size) return -ESTALE;
	ReadableObject source;
	if (int error = ReadableObject::pin(file.fd(), source)) return error;
	bool matches = false;
	if (int error = source.matches(pin, matches)) return error;
	if (!matches) return -ESTALE;
	Hash actual{};
	if (int error = fileDigest(source.descriptor(), loader->size, actual)) return error;
	if (fstat(source.descriptor(), &after)) return -errno;
	if (!SealedPayload::sameSealedSourceObservation(before, after)) return -ESTALE;
	return actual == loader->digest ? 0 : -ESTALE;
}

// Retain bytes only. A matching generation does not register a process or
// authorize execution. The server still verifies the complete installation.
int prepareInitialImage(const ProtectedGenerationSelection& selected, int loader, FD& output,
		std::optional<SupervisorStandardProtocol::Command>& privateCommand) {
	const auto root = {"var", "lib", "darling", "composefs", "generation"};
	std::string bytes;
	if (int error = readSelected(root, "generation.json", selected.manifestDigest, bytes)) return error;
	Manifest manifest;
	if (int error = GenerationParser(bytes).manifest(manifest)) return error;
	if (manifest.developmentKind || manifest.development || !manifest.observed ||
		manifest.nativeUid || manifest.nativeGid) return -EPERM;
	if (manifest.generation != selected.identifier) return -ESTALE;
	if (int error = readSelected(root, "input.json", manifest.input, bytes)) return error;
	Envelope envelope;
	if (int error = GenerationParser(bytes).envelope(envelope)) return error;
	if (manifest.staging != envelope.staging || !sameDeclaration(manifest.root, envelope.root) ||
		manifest.aliases != envelope.aliases) return -ESTALE;
	auto payloads = manifest.metadata.find("payloads.manifest");
	if (payloads == manifest.metadata.end() || payloads->second != envelope.payloads) return -ESTALE;
	if (int error = readSelected({"var", "lib", "darling", "composefs", "generation", "metadata"},
		"payloads.manifest", envelope.payloads, bytes)) return error;
	Hash declarations{};
	std::vector<InstallationDeclarations::PayloadDigest> files;
	if (int error = readPayloadManifest(bytes, declarations, files)) return error;
	if (declarations != envelope.declarations) return -ESTALE;
	if (int error = verifyLoader(loader, files)) return error;
	privateCommand.reset();
#ifdef DSERVER_OBSERVED_COMMAND_PATH
	// Resolve the fixed command in the very same generation as vchroot.
	// The service never accepts a path or a mode from the requesting task.
	constexpr std::string_view command = DSERVER_OBSERVED_COMMAND_PATH;
	static_assert(command.size() > 1 && command.front() == '/');
	auto target = [path = command.substr(1)](const auto& item) { return item.path == path; };
	auto record = std::find_if(manifest.entries.begin(), manifest.entries.end(), target);
	auto executable = std::find_if(files.begin(), files.end(), target);
	if (record == manifest.entries.end() || executable == files.end() || !executable->size) return -ENODATA;
	if (record->kind != Declaration::Kind::File || !(record->mode & 0111) ||
			(record->mode & ~07777u) || record->uid == UINT32_MAX || record->gid == UINT32_MAX) return -EPERM;
	if (record->mode & 06000)
		privateCommand = SupervisorStandardProtocol::Command{executable->size, executable->digest,
			record->uid, record->gid, record->mode};
#endif
	auto initial = [](const auto& entry) { return entry.path == "usr/libexec/darling/vchroot"; };
	auto entry = std::find_if(manifest.entries.begin(), manifest.entries.end(), initial);
	auto payload = std::find_if(files.begin(), files.end(), initial);
	if (entry == manifest.entries.end() || payload == files.end()) return -ENODATA;
	if (payload->size <= 32) return -EINVAL;
	if (payload->size > MLDR_INITIAL_IMAGE_MAX) return -EFBIG;
	if (entry->kind != Declaration::Kind::File || entry->uid || entry->gid || entry->mode != 0755) return -EPERM;
	FD file;
	struct stat info{};
	// The installed runtime is the launch source. A publisher's private
	// tree is not required to survive installation.
	if (int error = openRecord({"usr", "libexec", "darling", "usr", "libexec", "darling"},
		"vchroot", file, info, RecordUse::Executable)) return error;
	if (info.st_gid || (info.st_mode & 07777) != entry->mode) return -EPERM;
	ReadableObject source;
	if (int error = ReadableObject::pin(file.fd(), source)) return error;
	ReadableObject sealed;
	if (int error = SealedPayload::capture(source, payload->size, payload->digest, MLDR_INITIAL_IMAGE_MAX, sealed))
		return error;
	FD retained(fcntl(sealed.descriptor(), F_DUPFD_CLOEXEC, 3));
	if (retained.fd() < 0) return -errno;
	if (int error = mldr_initial_image_validate(retained.fd())) return error;
	output = std::move(retained);
	return 0;
}
}
}

namespace {
int openMeasuredObject(const Filesystem::DeclarationGeneration& expected, FD& object, struct stat& info) {
	const auto digest = StartupComposefsSelection::imageDigestText(expected);
	const auto prefix = digest.substr(0, 2);
	if (int error = openRecord({"var", "lib", "darling", "composefs", "repo", "objects", prefix.c_str()},
		digest.c_str() + 2, object, info)) return error;
	Filesystem::DeclarationGeneration measured{};
	if (int error = Filesystem::ComposefsImage::measure(object.fd(), info, measured)) return error;
	return measured == expected ? 0 : -ESTALE;
}

#ifdef DSERVER_COMPOSEFS_PREFLIGHT
extern "C" int darling_composefs_objects(int, unsigned char (*)[64], size_t);

// Read only objects referenced by the measured image. Linux verifies each
// page against fs-verity. Retain no object handles or authorization decisions.
int verifyBackingObjects(int image) {
	using Limits = Filesystem::InstallationDeclarations;
	using Clock = std::chrono::steady_clock;
	const auto deadline = Clock::now() + std::chrono::seconds(60);
	auto slots = std::make_unique<unsigned char[][64]>(Limits::maxEntries);
	int count = darling_composefs_objects(image, slots.get(), Limits::maxEntries);
	if (count < 0) return count;
	if (static_cast<size_t>(count) > Limits::maxEntries) return -E2BIG;
	uint64_t remaining = 16 * Limits::maxPayloadBytes;
	char buffer[65536];
	for (int i = 0; i < count; ++i) {
		if (Clock::now() >= deadline) return -ETIMEDOUT;
		Filesystem::DeclarationGeneration expected{};
		if (!Filesystem::MetadataParsing::decodeDigest(
				{reinterpret_cast<const char*>(slots[i]), 64}, expected)) return -EINVAL;
		FD object;
		struct stat info{};
		if (int error = openMeasuredObject(expected, object, info)) return error;
		if (info.st_size < 0 || static_cast<uint64_t>(info.st_size) > std::min(remaining, Limits::maxPayloadBytes))
			return -E2BIG;
		remaining -= info.st_size;
		for (off_t offset = 0; offset < info.st_size;) {
			if (Clock::now() >= deadline) return -ETIMEDOUT;
			ssize_t n = pread(object.fd(), buffer, std::min<off_t>(sizeof(buffer), info.st_size - offset), offset);
			if (n < 0 && errno == EINTR) continue;
			if (n < 0) return -errno;
			if (!n) return -ESTALE;
			offset += n;
		}
	}
	return Clock::now() < deadline ? 0 : -ETIMEDOUT;
}
#endif

// Configuration and image identity alone cannot authorize a launch or
// replace installedSelection's checks of the complete installation.
int loadSelection(StartupComposefsSelection& selection, FD& image) {
	FD input;
	struct stat info{};
	if (int error = openRecord({"run", "credentials", "darling-exec-supervisor.service"},
		"selection.json", input, info)) return error;
	char buffer[StartupComposefsSelection::maxBytes + 1];
	if (info.st_size <= 0 || info.st_size >= static_cast<off_t>(sizeof(buffer))) return -EINVAL;
	size_t used = 0;
	while (used < sizeof(buffer)) {
		ssize_t count = read(input.fd(), buffer + used, sizeof(buffer) - used);
		if (count < 0 && errno == EINTR) continue;
		if (count < 0) return -errno;
		if (!count) break;
		used += count;
	}
	if (used != static_cast<size_t>(info.st_size)) return -ESTALE;
	FD installed;
	if (int error = openRecord({"var", "lib", "darling", "composefs"}, "selection.json",
		installed, info)) return error;
	if (int error = StartupComposefsSelection::readInstalled(installed.fd(), info, selection,
		std::string_view(buffer, used))) return error;
	return openMeasuredObject(selection.imageVerityDigest, image, info);
}

}

int DarlingServer::loadSupervisorInstallation(std::unique_ptr<const SupervisorSelection>& output) {
	if (output) return -EBUSY;
	auto candidate = std::make_unique<SupervisorSelection>();
	if (int error = loadSelection(candidate->selection, candidate->image)) return error;
#if DSERVER_DELIVER_INITIAL_IMAGE
	candidate->deliverInitialImage = true;
#endif
#ifdef DSERVER_WRITER_UID
	candidate->writer = StartupWriterIds{DSERVER_WRITER_UID, DSERVER_WRITER_GID};
	if (!candidate->writer->separateFrom(candidate->selection.launcherUid,
			candidate->selection.launcherGid)) return -EINVAL;
#endif
	if (int error = loadExecutables(candidate->caller, candidate->server, candidate->loader)) return error;
#ifdef DSERVER_FIXED_COMMAND
	candidate->commandLine = DSERVER_FIXED_COMMAND;
#ifdef DSERVER_REQUIRE_SELECTED_COMMAND
	candidate->requiresSelectedCommand = true;
#endif
#elif defined(DSERVER_OBSERVED_COMMAND_PATH)
	candidate->commandLine = DSERVER_OBSERVED_COMMAND_PATH;
#endif
	if (int error = Filesystem::prepareInitialImage(candidate->selection.generation, candidate->loader.fd(),
		candidate->initialImage.emplace(), candidate->privateCommand))
		return error;
#ifdef DSERVER_QUALIFY_UID_OUTPUT
	if (candidate->privateCommand) return -EPERM;
#endif
#ifdef DSERVER_COMPOSEFS_PREFLIGHT
	if (int error = verifyBackingObjects(candidate->image.fd())) return error;
#endif
	output = std::move(candidate);
	return 0;
}
