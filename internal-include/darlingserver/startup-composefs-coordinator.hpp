#ifndef _DARLINGSERVER_STARTUP_COMPOSEFS_COORDINATOR_HPP_
#define _DARLINGSERVER_STARTUP_COMPOSEFS_COORDINATOR_HPP_

#include <darlingserver/startup-composefs-generation.hpp>
#include <memory>
#include <sys/types.h>

namespace DarlingServer {

// A single-use, process-bound installation request. A protected authored
// selector binds the generation/manifest/image/volume and permitted launcher;
// the component factory accepts an independently supplied selection instead.
// Root protection alone is not selection authority. This is internal startup
// state, not IPC or a guest-facing API.
class StartupComposefsRequest {
	struct Contents;
	std::unique_ptr<Contents> _contents;
	friend class StartupComposefsCoordinator;
public:
	StartupComposefsRequest() noexcept;
	~StartupComposefsRequest();
	StartupComposefsRequest(StartupComposefsRequest&&) noexcept;
	StartupComposefsRequest& operator=(StartupComposefsRequest&&) noexcept;
	StartupComposefsRequest(const StartupComposefsRequest&) = delete;
	StartupComposefsRequest& operator=(const StartupComposefsRequest&) = delete;

	// Native-root, non-dumpable, single-threaded parent only, after the guest
	// clone. Fixed layout: code/darling-composefs-mount, repo, generation, mount.
	// The helper must be a protected static x86-64 ELF. Every lexical ancestor
	// and every opened backing object is root-owned, non-writable by others,
	// and on supported unmapped ext-family backing. No caller helper/runtime,
	// command, callback or borrowed source descriptor can enter this request.
	static int protectedInstallation(const char* absoluteInstallationRoot,
		const Filesystem::ComposefsGenerationSelection& selected,
		StartupComposefsRequest& output);

	// Read required selection.json in the configured installation, with the
	// same protected ancestry and fixed layout as above. The record explicitly
	// authorizes one native UID/GID and the helper/policy/image/volume binding.
	// IDs must equal the independently captured current launcher; final native
	// identities and groups come only from the arguments, never from the record.
	// The configured record is required: even ENOENT is a startup failure, not
	// a request for legacy fallback. Its protected descriptor retires with every
	// other request input immediately before the complete capture/drop transition.
	static int installedSelection(const char* configuredInstallationRoot,
		uid_t launcherUid, gid_t launcherGid, const std::vector<gid_t>& launcherGroups,
		StartupComposefsRequest& output);
	explicit operator bool() const noexcept;
	bool matchesNativeIdentity(uid_t uid, gid_t gid) const noexcept;
};

// Own the already-ready, direct startup child until the server's fixed ready
// byte is successfully sent. The socket is borrowed; the pidfd is owned. Keep
// this guard alive through Server construction. Explicitly retire it before
// exit(), which does not unwind automatic C++ objects.
class StartupComposefsChild {
	pid_t _process = -1;
	int _readiness = -1;
	int _pidfd = -1;
	friend class StartupComposefsCoordinator;
	friend class StartupFilesystem;
public:
	StartupComposefsChild() noexcept = default;
	~StartupComposefsChild();
	StartupComposefsChild(const StartupComposefsChild&) = delete;
	StartupComposefsChild& operator=(const StartupComposefsChild&) = delete;
	static int adopt(pid_t process, int borrowedReadinessFd, StartupComposefsChild& output);
	int allowReady();
	void retire() noexcept;
	explicit operator bool() const noexcept { return _pidfd >= 0; }
};

class StartupComposefsCoordinator {
public:
	// Empty request is a no-op. A selected request owns helper execution,
	// deadline, receipt and retirement, then uses the existing complete native
	// capture/drop transaction. All root-granted request FDs retire before any
	// effective/filesystem ID change. Protected ancestry remains the path
	// replacement boundary until capture independently reopens the fixed paths.
	// Preflight refusal returns a negative errno and retires an adopted child.
	// Once a helper starts, every failure is terminal (EX_OSERR): mounted state
	// may already have changed and must never fall back to legacy startup.
	static int prepare(StartupComposefsRequest&& request, StartupComposefsChild& child,
		StartupComposefsGeneration& output);
};

}
#endif
