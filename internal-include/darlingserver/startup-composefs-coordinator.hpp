#ifndef _DARLINGSERVER_STARTUP_COMPOSEFS_COORDINATOR_HPP_
#define _DARLINGSERVER_STARTUP_COMPOSEFS_COORDINATOR_HPP_

#include <darlingserver/startup-composefs-generation.hpp>
#include <memory>
#include <sys/types.h>

namespace DarlingServer {

// A single-use, process-bound installation request. The caller independently
// selects the generation/manifest/image/volume and final native identity. Root
// protection of a pathname is a backing constraint, not selection authority.
// This is an internal startup seam, not a selector, IPC or guest-facing API.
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
