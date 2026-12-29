// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-installation.hpp>
#include <darlingserver/composefs-image.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <darlingserver/sealed-payload.hpp>
#include "initial_image.h"
#include <fcntl.h>
#include <map>
#include <set>
#include <unistd.h>
#include <sys/syscall.h>

using namespace DarlingServer;

namespace {
// Only literal components or hex encoded digest bytes, never supplied paths.
enum class RecordUse { Read, Executable, Caller, Loader };
int openRecord(std::initializer_list<const char*> parents, const char* leaf, FD& file, struct stat& record,
	RecordUse use = RecordUse::Read) {
	FD directory(open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
	if (directory.fd() < 0) return -errno;
	for (const char* name : parents) {
		FD next(openat(directory.fd(), name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (next.fd() < 0) return -errno;
		struct stat info{};
		if (fstat(next.fd(), &info)) return -errno;
		if (info.st_uid || (info.st_mode & 0022)) return -EPERM;
		directory = std::move(next);
	}
	// Neither executable handed to a child needs supervisor read access
	// in that child. Check CLI readability separately on its exact pin.
	const bool pin = use == RecordUse::Caller || use == RecordUse::Loader;
	const int access = pin ? O_PATH : O_RDONLY | O_NONBLOCK | O_NOCTTY;
	FD input(openat(directory.fd(), leaf, access | O_NOFOLLOW | O_CLOEXEC));
	if (input.fd() < 0) return -errno;
	struct stat info{};
	if (fstat(input.fd(), &info)) return -errno;
	if (!S_ISREG(info.st_mode) || info.st_uid || (info.st_mode & 0022)) return -EPERM;
	if (use != RecordUse::Read && (!(info.st_mode & S_IXUSR) || !info.st_size)) return -ENOEXEC;
	if (use == RecordUse::Caller) {
#if defined(SYS_faccessat2) && defined(AT_EMPTY_PATH)
		if (syscall(SYS_faccessat2, input.fd(), "", R_OK, AT_EMPTY_PATH | AT_EACCESS)) return -errno;
#else
		return -ENOSYS;
#endif
	}
	file = std::move(input);
	record = info;
	return 0;
}

// Keep independent reference files for the lifetime of the listener. The
// client never chooses the images used for live executable comparisons.
// A pin identifies a file, not the process executing it.
int loadExecutables(FD& caller, FD& server, FD& loader) {
	struct stat cli{}, daemon{}, mldr{};
	constexpr auto executable = RecordUse::Executable;
	if (int error = openRecord({"usr", "bin"}, "darling", caller, cli, RecordUse::Caller)) return error;
	if (int error = openRecord({"usr", "bin"}, "darlingserver", server, daemon, executable)) return error;
	// Match Config::defaultMldrPath() for the installed server. The binfmt
	// copy in bin/mldr has the same bytes but a different executable inode.
	if (int error = openRecord({"usr", "libexec", "darling", "usr", "libexec", "darling"},
		"mldr", loader, mldr, RecordUse::Loader))
		return error;
	if (mldr.st_mode & (S_ISUID | S_ISGID)) return -EPERM;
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

// Retain bytes only. A matching generation does not register a process or
// authorize execution. The server still verifies the complete installation.
int prepareInitialImage(const ProtectedGenerationSelection& selected, FD& output) {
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
	if (int error = InstallationDeclarations::parsePayloadManifest(bytes, declarations, files)) return error;
	if (declarations != envelope.declarations) return -ESTALE;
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
	const auto digest = StartupComposefsSelection::imageDigestText(selection.imageVerityDigest);
	const auto prefix = digest.substr(0, 2);
	if (int error = openRecord({"var", "lib", "darling", "composefs", "repo", "objects", prefix.c_str()},
		digest.c_str() + 2, image, info)) return error;
	Filesystem::DeclarationGeneration measured{};
	if (int error = Filesystem::ComposefsImage::measure(image.fd(), info, measured)) return error;
	return measured == selection.imageVerityDigest ? 0 : -ESTALE;
}

}

int DarlingServer::loadSupervisorInstallation(std::unique_ptr<const SupervisorSelection>& output) {
	if (output) return -EBUSY;
	auto candidate = std::make_unique<SupervisorSelection>();
	if (int error = loadSelection(candidate->selection, candidate->image)) return error;
	if (int error = Filesystem::prepareInitialImage(candidate->selection.generation, candidate->initialImage.emplace()))
		return error;
	if (int error = loadExecutables(candidate->caller, candidate->server, candidate->loader)) return error;
	output = std::move(candidate);
	return 0;
}
