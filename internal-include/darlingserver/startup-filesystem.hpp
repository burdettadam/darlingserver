#ifndef _DARLINGSERVER_STARTUP_FILESYSTEM_HPP_
#define _DARLINGSERVER_STARTUP_FILESYSTEM_HPP_

#include <optional>
#include <darlingserver/startup-composefs-generation.hpp>
#include <darlingserver/exec-routing.hpp>
#include <darlingserver/startup-protected-generation.hpp>
#include <darlingserver/guest-metadata.hpp>
#include <darlingserver/filesystem-path-context.hpp>
#include <darlingserver/native-pipe.hpp>
#include <array>

namespace DarlingServer {
class Process;
class Server;
class StartupComposefsChild;
class StartupFilesystemIdentity;
class InitialImageMemoryCapture;
class ReplacementImageMemoryCapture;
class NativeNull;

// Server-owned interpretation of the completed parent startup handoff. The
// legacy lower/prefix references remain distinct from the selected private
// image. A selected image already contains its authored policy and object
// binding; it must never acquire declarations from the legacy catalog path.
// Construction completes before Server starts workers or opens its socket.
//
// This owner provides an internal context to an authenticated Process adapter.
// It does not expose a native descriptor, adopt arbitrary roots, mount the
// image as the guest's filesystem, or enable public guest descriptor routing.
class StartupFilesystem {
public:
	using Source = ExecRouting::Source;

private:
	Source _source = Source::Empty;
	StartupProtectedGeneration _protectedGeneration;
	Filesystem::StartupDirectories _directories;
	Filesystem::InstallationDeclarations _legacyDeclarations;
	Filesystem::FilesystemAuthority _composefsAuthority;
	Filesystem::PathContext _composefsContext;
	std::shared_ptr<const StartupFilesystemIdentity> _identity;
	pid_t _initialProcess = -1;
	FD _initialProcessFD;
	// Pending initial inventory only. First Process publication consumes this
	// reference, so Process retirement also retires the channel pins.
	mutable std::shared_ptr<const std::array<std::shared_ptr<NativePipe>, 3>> _initialPipes;
	// A private, checked startup resource, separate from the bounded pipe
	// table. Only the accepted initial Process attachment retains this grant.
	mutable std::shared_ptr<const NativeNull> _initialNullDevice;
	mutable std::shared_ptr<InitialImageMemoryCapture> _initialImageMemory;
	mutable std::shared_ptr<ReplacementImageMemoryCapture> _replacementImageMemory;

	// A retained copy of this exact selected image, never a caller-chosen root.
	// Recheck confinement through the shared authority before publishing it.
	// Legacy/moved-from owners return ENOENT and errors preserve output.
	int selectForProcess(Filesystem::PathContext& output) const;
	// Admission of the initial process is tied to the already-owned waiting
	// child's pidfd. This is separate from retained image confinement: a child
	// exit does not invalidate another retained image reference globally.
	int initialProcessStatus(pid_t nativeProcess) const;
	friend class Process;
	friend class Server;

public:
	StartupFilesystem(Filesystem::StartupDirectories directories,
		StartupProtectedGeneration&& protectedGeneration,
		StartupComposefsGeneration&& composefsGeneration,
		const char* legacyCatalogDirectory,
		const StartupComposefsChild* startupChild = nullptr);
	StartupFilesystem(const StartupFilesystem&) = delete;
	StartupFilesystem& operator=(const StartupFilesystem&) = delete;
	StartupFilesystem(StartupFilesystem&& other) noexcept;
	StartupFilesystem& operator=(StartupFilesystem&& other) noexcept;

	// Readiness is independent of managed Process attachment and image rights.
	int releaseChild(StartupComposefsChild& child) const;
	Source source() const noexcept { return _source; }
	const Filesystem::StartupDirectories& directories() const noexcept { return _directories; }
	// In selected-image mode this is Empty: no legacy catalog was opened and
	// none of its native identities are attributed to the private image.
	const Filesystem::InstallationDeclarations& legacyDeclarations() const noexcept { return _legacyDeclarations; }
	int execPublication(int descriptor, std::shared_ptr<const ExecPublication>& output) const {
		if (_source != Source::Legacy) return -ENXIO;
		return _protectedGeneration.execPublication(descriptor, output);
	}
	int legacyOwnerOf(const Filesystem::Object& held, std::optional<Filesystem::GuestOwner>& output) const;
	int protectedGeneration(const Filesystem::ProtectedGeneration*& output) const;
	// Current retained-state validation. It never repairs native confinement.
	int status() const;
};
}
#endif
