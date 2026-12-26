#ifndef _DARLINGSERVER_IMAGE_GENERATION_HPP_
#define _DARLINGSERVER_IMAGE_GENERATION_HPP_

#include <darlingserver/guest-metadata.hpp>
#include <darlingserver/held-ownership.hpp>
#include <darlingserver/filesystem-records.hpp>
#include <initializer_list>
#include <string_view>
#include <sys/types.h>

namespace DarlingServer { class StartupProtectedGeneration; }

namespace DarlingServer::Filesystem {
class FilesystemAuthority;
class LegacyProjectionRoot;
struct ProjectionExecutable;

// The publisher's explicit random 128-bit identifier, in its canonical textual
// representation. Development and plain-EROFS records retain these 32 ASCII
// bytes directly. Composefs additionally scopes its internal key domain to the
// selected image and policy; neither digest supplies this publisher identifier.
using PublishedGenerationId = std::string;

// Complete bounded input, never a native protection or production admission
// token. Only the ordinary development publication kind can be loaded here.
// Every descriptor retained by this type is read-only or O_PATH. No descriptor
// is exposed, and the typed authority constructor uses this exact retained tree.
// The native caller can still change its own files: revalidation is a bounded
// observation, not kernel-enforced immutability or concurrent-writer exclusion.
class PublishedGeneration {
	struct Contents;
	std::shared_ptr<const Contents> _contents;
	friend class FilesystemAuthority;
public:
	PublishedGeneration() = default;
	static int readDevelopmentAt(int borrowedGenerationDirectory,
		const PublishedGenerationId& expectedGeneration, PublishedGeneration& output);
	explicit operator bool() const noexcept { return bool(_contents); }
	PublishedGenerationId identifier() const;
	DeclarationGeneration manifestDigest() const noexcept;
	size_t entryCount() const noexcept;
	// Recheck every retained name, object observation, input byte, symlink text
	// and payload digest. Failure does not mutate the source or this snapshot.
	int revalidate() const;
};

// Trusted startup must supply both values independently of the selected
// directory. A matching publication marker alone is never an admission token.
struct ProtectedGenerationSelection {
	PublishedGenerationId identifier;
	DeclarationGeneration manifestDigest{};
};

// A native-root startup capture, distinct from development input and from a
// runtime filesystem authority. Capture validates the complete published graph
// while its private native backing is accessible; the capsule retains only
// read-only/O_PATH references and never exports a descriptor. It is move-only
// and cannot be promoted from PublishedGeneration or passed to its authority
// constructors. No guest process, RPC or production activation is enabled here.
//
// Call captureAt in the single-threaded parent AFTER cloning the guest and
// BEFORE dropping native privilege, with PR_GET_DUMPABLE == 0. The caller must
// not fork or make the process dumpable while a populated capsule is retained.
// Root protection is an observed supported-source constraint, not a claim of
// kernel immutability or attestation of an arbitrary mount namespace.
class ProtectedGeneration {
	struct Contents;
	std::shared_ptr<const Contents> _contents;
	// The only transitional-identity capture path belongs to the startup
	// factory. It owns preparation, capture, permanent drop and retirement;
	// a caller cannot construct or export an intermediate capture permit.
	static int captureWithNativeTransition(const char* absolutePath,
		const ProtectedGenerationSelection& expected, uid_t uid, gid_t gid,
		const std::vector<gid_t>& groups, ProtectedGeneration& output);
	friend class ::DarlingServer::StartupProtectedGeneration;
public:
	static constexpr size_t maxReadBytes = 64 * 1024;
	ProtectedGeneration() = default;
	ProtectedGeneration(ProtectedGeneration&&) noexcept = default;
	ProtectedGeneration& operator=(ProtectedGeneration&&) noexcept = default;
	ProtectedGeneration(const ProtectedGeneration&) = delete;
	ProtectedGeneration& operator=(const ProtectedGeneration&) = delete;

	// Failure leaves output unchanged. Root identity and the nondumpable state
	// are checked before any caller-selected directory is observed or opened.
	static int captureAt(int borrowedGenerationDirectory,
		const ProtectedGenerationSelection& expected, ProtectedGeneration& output);
	explicit operator bool() const noexcept { return bool(_contents); }
	PublishedGenerationId identifier() const;
	DeclarationGeneration manifestDigest() const noexcept;
	size_t entryCount() const noexcept;

	// Same capture process and namespaces, final ordinary real/effective/saved
	// and filesystem IDs, no effective/permitted/inheritable native capability,
	// and PR_GET_DUMPABLE == 0. Startup also binds the intended final UID/GID.
	// These are current observations, not proof of uninterrupted confinement
	// since an arbitrary captureAt call. The separate dormant startup factory
	// owns its complete native transition; direct callers still owe that proof.
	int confinementStatus() const;
	// Post-drop held-object evidence only: fstat/statx, content hashes, and
	// literal symlink text. No parent, child name or directory membership is
	// reopened, so this is deliberately different from revalidate().
	int observeRetained() const;
	// Compare the disposable public copy after dropping privileges. Never
	// registers a lower, installs ownership records or grants execution.
	int verifyPublicCopy(const Object& lower, const LegacyProjectionRoot& proof, size_t& count,
		std::initializer_list<ProjectionExecutable> executables = {}) const;
	// Reporting for the same retained object only. No path or executable rights.
	int ownerOf(const Object& held, GuestOwner& output) const;
	// Bounded internal read of an exact captured regular path under tree/.
	// This is not guest pathname resolution or a guest authorization decision.
	// The selected object's captured content/observations and confinement must
	// still match. No output bytes are published on failure.
	int readRegular(std::string_view relativePath, uint64_t offset, size_t count,
		std::vector<uint8_t>& output) const;
};

// Independent investigation inputs, never values inferred from the mounted
// image's native ownership or mode. The selected publisher manifest supplies
// guest policy; imageDigest selects the separately constructed EROFS bytes.
struct ErofsGenerationSelection {
	ProtectedGenerationSelection generation;
	DeclarationGeneration imageDigest{};
	Records::VolumeId volume{};
	uid_t finalUid = 0;
	gid_t finalGid = 0;
	std::vector<gid_t> finalGroups;
};

// Dormant, read-only EROFS investigation binding. Capture validates the exact
// publisher policy, payloads and alias partition against newly captured EROFS
// objects. Publisher inode identities never become image object identities.
// Only one mounted-root capability remains; metadata, image and namespace
// descriptors are temporary, and later object opens are operation-local.
//
// The trusted investigation caller must own mounting from the selected image
// FD and the mount's lifetime, private pathname ancestry and protection of the
// image against later writers. Two borrowed FDs do not attest that kernel
// source relationship or exclude another mount exposing the same backing.
// Capture observes a protected source and EROFS with readonly/nosuid/nodev;
// it is not authenticated delivery, continuous image integrity, a production
// selector, writable-upper qualification or a guest syscall attachment.
class ErofsGeneration {
	struct Contents;
	std::shared_ptr<const Contents> _contents;
	friend class FilesystemAuthority;
public:
	ErofsGeneration() = default;
	ErofsGeneration(ErofsGeneration&&) noexcept = default;
	ErofsGeneration& operator=(ErofsGeneration&&) noexcept = default;
	ErofsGeneration(const ErofsGeneration&) = delete;
	ErofsGeneration& operator=(const ErofsGeneration&) = delete;

	// Capture in the single-threaded native-root actor with dumpability zero,
	// before its permanent ordinary-ID transition. Failure preserves output.
	// The private publisher directory is read only for its selected manifest
	// and metadata; its native tree is not reused or retained.
	static int captureInvestigationAt(int borrowedMountedRoot, int borrowedProtectedImage,
		int borrowedProtectedGenerationDirectory, const ErofsGenerationSelection& expected,
		ErofsGeneration& output);
	explicit operator bool() const noexcept { return bool(_contents); }
	PublishedGenerationId identifier() const;
	DeclarationGeneration manifestDigest() const noexcept;
	DeclarationGeneration imageDigest() const noexcept;
	size_t entryCount() const noexcept;
	static int activationStatus() noexcept;

	// Observe the same capture process and namespaces, exactly selected final
	// real/effective/saved/filesystem IDs and groups, no active/ambient native
	// capabilities, no_new_privileges=1 and dumpability zero. The caller owns
	// the uninterrupted transition; these observations do not establish it.
	int confinementStatus() const;
};

// The digest is the kernel fs-verity SHA-256 file digest, not a raw image hash.
// The supported descriptor has version 1, 4096-byte blocks and no salt. All
// selection inputs come from the trusted investigation owner, independently
// of the native projected UID/GID/mode and repository pathname.
struct ComposefsGenerationSelection {
	ProtectedGenerationSelection generation;
	DeclarationGeneration imageVerityDigest{};
	Records::VolumeId volume{};
	uid_t finalUid = 0;
	gid_t finalGid = 0;
	std::vector<gid_t> finalGroups;
};

// Distinct dormant Composefs binding. It shares policy/object capture with the
// plain-EROFS reader without accepting OverlayFS through ErofsGeneration.
// The image must be a protected, unmapped native ext4 fs-verity file; the view
// must be unmapped OverlayFS with readonly/nosuid/nodev, redirect_dir=on,
// metacopy=on and verity=require. Only one root FD remains after capture.
//
// Native FIDs are image-local. Keys bind the explicit volume and a SHA-256
// namespace over the publisher ID, manifest digest, selected image digest and
// volume.
// This internal namespace has no new persistent record format.
//
// The trusted caller owns upstream image-format verification, source-FD mount
// composition, private exposure and attached-mount/GC lifetime. The borrowed
// image/root FDs do not attest their kernel source relationship. The caller
// also owns uninterrupted capture/drop confinement for the borrowed-FD factory.
// The separate path-based factory completes that native transition while mount
// ownership stays external. Neither factory supplies production startup or a
// guest syscall route.
class ComposefsGeneration {
	struct Contents;
	std::shared_ptr<const Contents> _contents;
	friend class FilesystemAuthority;
public:
	ComposefsGeneration() = default;
	ComposefsGeneration(ComposefsGeneration&&) noexcept = default;
	ComposefsGeneration& operator=(ComposefsGeneration&&) noexcept = default;
	ComposefsGeneration(const ComposefsGeneration&) = delete;
	ComposefsGeneration& operator=(const ComposefsGeneration&) = delete;

	static int captureInvestigationAt(int borrowedMountedRoot, int borrowedProtectedImage,
		int borrowedProtectedGenerationDirectory, const ComposefsGenerationSelection& expected,
		ComposefsGeneration& output);

	// Dormant native capture/drop component with an externally owned attached
	// mount. The trusted caller owns upstream source-FD mounting, private path
	// exposure and attached-mount/GC lifetime; these paths do not attest that
	// relationship. No production selector or startup mount owner is supplied.
	//
	// No source is opened before all effective/filesystem ID changes finish
	// and the empty process is non-dumpable. Preflight errors preserve native
	// state; every failure after a native mutation attempt retires the candidate
	// and terminates the process. Call only in trusted single-threaded native-root
	// startup, after any guest clone and before workers or protected inputs exist.
	static int captureAndDrop(const char* absoluteGenerationPath,
		const char* absoluteImagePath, const char* absoluteMountedRootPath,
		const ComposefsGenerationSelection& expected, ComposefsGeneration& output);
	explicit operator bool() const noexcept { return bool(_contents); }
	PublishedGenerationId identifier() const;
	DeclarationGeneration manifestDigest() const noexcept;
	DeclarationGeneration imageVerityDigest() const noexcept;
	size_t entryCount() const noexcept;
	static int activationStatus() noexcept;
	int confinementStatus() const;
};
}
#endif
