#ifndef _DARLINGSERVER_STARTUP_PROTECTED_GENERATION_HPP_
#define _DARLINGSERVER_STARTUP_PROTECTED_GENERATION_HPP_

#include <optional>
#include <darlingserver/image-generation.hpp>
#include <darlingserver/overlay-owner-index.hpp>
#include <cerrno>
#include <sys/types.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace DarlingServer::Filesystem { class LegacyProjectionRoot; }

namespace DarlingServer {
class Server;
struct ExecPublication;

// Captured installation input, separate from the mounted legacy lower and
// from filesystem authority. A populated handoff is bound to the intended
// final ordinary native IDs and the capturing process's confinement.
class StartupProtectedGeneration {
	struct PublishedImages;
	std::shared_ptr<const PublishedImages> _publishedImages;
	Filesystem::ProtectedGeneration _generation;
	std::shared_ptr<const Filesystem::OverlayOwnerIndex> _origins;
	std::shared_ptr<const Filesystem::Object> _projectedLower;
	uid_t _nativeUid = static_cast<uid_t>(-1);
	gid_t _nativeGid = static_cast<gid_t>(-1);

	static int validate(const Filesystem::ProtectedGeneration& generation, uid_t uid, gid_t gid) {
		if (!generation) return 0;
		if (!uid || !gid || uid == static_cast<uid_t>(-1) || gid == static_cast<gid_t>(-1)) return -EINVAL;
		uid_t real, effective, saved;
		gid_t realGroup, effectiveGroup, savedGroup;
		if (getresuid(&real, &effective, &saved) < 0 || getresgid(&realGroup, &effectiveGroup, &savedGroup) < 0) return -errno;
		if (real != uid || effective != uid || saved != uid ||
			realGroup != gid || effectiveGroup != gid || savedGroup != gid) return -EPERM;
		// Same capture PID/namespaces, matching fs IDs, no effective/permitted/
		// inheritable capabilities, and non-dumpability are checked by the owner.
		return generation.confinementStatus();
	}

	static StartupProtectedGeneration checkedForServer(StartupProtectedGeneration&& prepared) {
		const Filesystem::ProtectedGeneration* generation = nullptr;
		int error = prepared.get(generation);
		if (error) throw std::system_error(-error, std::generic_category(),
			"Protected generation confinement changed before server startup");
		return std::move(prepared);
	}
	friend class Server;

public:
	StartupProtectedGeneration() = default;
	StartupProtectedGeneration(const StartupProtectedGeneration&) = delete;
	StartupProtectedGeneration& operator=(const StartupProtectedGeneration&) = delete;
	StartupProtectedGeneration(StartupProtectedGeneration&&) noexcept = default;
	StartupProtectedGeneration& operator=(StartupProtectedGeneration&&) noexcept = default;

	// Native-root bootstrap for a pinned legacy installation.
	// Trusted startup supplies an absolute native source path and independently
	// bound generation identity/digest. No source descriptor is opened until
	// all effective/filesystem ID changes are complete and the still-empty
	// process is non-dumpable. Capture is private to this complete transaction.
	//
	// Preflight failure returns a negative errno without native ID changes.
	// Any failure after the first attempted native mutation retires captured
	// input and terminates the process; it cannot fall back to legacy startup.
	// Call only in the parent after the guest clone, before workers exist.
	static int captureAndDrop(const char* absolutePath,
		const Filesystem::ProtectedGenerationSelection& expected, uid_t uid, gid_t gid,
		const std::vector<gid_t>& groups, StartupProtectedGeneration& output);

	// Call after the permanent native privilege drop and before workers exist.
	// Require existing confinement; never repair a dumpable process, which
	// could conceal earlier exposure. This current-state check does not prove
	// uninterrupted confinement across the native credential transition.
	// Failure preserves both owners. No case changes process dumpability.
	static int prepare(Filesystem::ProtectedGeneration&& captured, uid_t uid, gid_t gid,
		StartupProtectedGeneration& output) {
		if (output) return -EBUSY;
		int error = validate(captured, uid, gid);
		if (error) return error;
		output._nativeUid = uid;
		output._nativeGid = gid;
		output._generation = std::move(captured);
		return 0;
	}

	// Compare against the actual retained kernel overlay lower before ready.
	int verifyLower(const Filesystem::Object& lower) const;
	int bindOverlay(const Filesystem::Object& lower, const Filesystem::Object& merged,
		const Filesystem::MountDomain& reference, const Filesystem::LegacyProjectionRoot* publicProjection = nullptr);
	int lowerOwner(const Filesystem::Object& held, Filesystem::GuestOwner& output) const;
	int execPublication(int descriptor, std::shared_ptr<const ExecPublication>& output) const;
	int overlayOwner(const Filesystem::Object& held, std::optional<Filesystem::GuestOwner>& output) const;

	explicit operator bool() const noexcept { return static_cast<bool>(_generation); }

	// No raw descriptor escapes. The capsule checks confinement again for
	// every retained observation/read, including after this lookup succeeds.
	int get(const Filesystem::ProtectedGeneration*& output) const {
		output = nullptr;
		int error = validate(_generation, _nativeUid, _nativeGid);
		if (error) return error;
		if (_generation) output = &_generation;
		return 0;
	}
};

}
#endif
