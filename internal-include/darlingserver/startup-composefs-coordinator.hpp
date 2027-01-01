#ifndef _DARLINGSERVER_STARTUP_COMPOSEFS_COORDINATOR_HPP_
#define _DARLINGSERVER_STARTUP_COMPOSEFS_COORDINATOR_HPP_

#include <darlingserver/startup-composefs-generation.hpp>
#include <darlingserver/startup-composefs-selection.hpp>
#include <darlingserver/native-pipe.hpp>
#include <darlingserver/native-child.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <array>
#include <memory>
#include <optional>
#include <sys/types.h>

namespace DarlingServer {
namespace Filesystem { class StartupWritableSession; }
struct StartupBirthReport;
class NativeNull;
class StartupProtectedGeneration;

// A single-use, process-bound installation request. A protected authored
// selector binds the generation/manifest/image/volume and permitted launcher;
// the component factory accepts an independently supplied selection instead.
// Root protection alone is not selection authority. This is internal startup
// state, not IPC or a guest-facing API.
class StartupComposefsRequest {
	friend class Filesystem::StartupWritableSession;
	struct Inventory {
		Filesystem::DeclarationGeneration expected, selector{};
		std::string bytes;
		int32_t imageDevice = 0;
	};
	static int selectInstalled(const char*, uid_t, gid_t, const std::vector<gid_t>&,
		StartupComposefsRequest&, Inventory*);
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

	// A necessary precondition only. The installed record must still match.
	static constexpr bool validInvokingIds(uid_t uid, gid_t gid) noexcept {
		return StartupComposefsSelection::validInvokingIds(uid, gid);
	}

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
	// For a pre-drop mount plan only. Supplies neither a writable selection
	// nor authorization. The image walk independently verifies this domain.
	int installedImageDomain(Filesystem::Records::Domain& output) const;
};

// Own the already-ready, direct startup child until the server's fixed ready
// byte is successfully sent. The socket is borrowed; the pidfd is owned. Keep
// this guard alive through Server construction. Explicitly retire it before
// exit(), which does not unwind automatic C++ objects.
struct StartupPipePeers {
	// Supervisor endpoints: write stdin, read stdout, read stderr.
	FD input, output, error;
};

class StartupComposefsChild {
	pid_t _process = -1;
	int _readiness = -1;
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
	StartupPipePeers _pendingPeers;
	FD _sessionMaster;
#endif
    std::shared_ptr<const std::pair<FD,unsigned>> _terminalPin;
	FD _releaseControl;
	int _pidfd = -1;
	pid_t _expectedTracer = 0;
	FD _tracerPin;
	int inspectWaitingChild(bool namespaceInit = false) const;
	int startupResourceStatus(bool namespaceInit = false) const;
	std::shared_ptr<const std::array<std::shared_ptr<NativePipe>, 3>> _pipeStreams;
	std::shared_ptr<const NativeNull> _nullDevice;
	std::shared_ptr<InitialImageMemoryCapture> _imageMemoryCapture;
	std::shared_ptr<ReplacementImageMemoryCapture> _replacementImageMemoryCapture;
	std::optional<Filesystem::DeclarationGeneration> _legacyEnrollment;
	int legacyHandoffStatus(const Filesystem::ProtectedGeneration* image) const noexcept;
	static int legacyChannelStatus(pid_t process, InitialImageMemoryCapture& initial,
		ReplacementImageMemoryCapture& replacement);
	int enrollSupervisor(const Filesystem::DeclarationGeneration& manifest,
		SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly, bool escrowStandardPlans = false,
		StartupBirthReport* report = nullptr, const Filesystem::StartupWritableSession* writable = nullptr);
	friend class StartupComposefsCoordinator;
	friend class StartupFilesystem;
public:
	StartupComposefsChild() noexcept = default;
	~StartupComposefsChild();
	StartupComposefsChild(const StartupComposefsChild&) = delete;
	StartupComposefsChild& operator=(const StartupComposefsChild&) = delete;
	static int adopt(pid_t process, int borrowedReadinessFd, StartupComposefsChild& output);
	// Protected startup only. Returns the host PID to the parent, zero in
	// the new PID namespace, or a negative errno. Only the parent owns the pin.
	int cloneInit(int borrowedReadinessFd, NativeChild::Birth birth = NativeChild::Birth::Inherit,
		const StartupBirthReport* report = nullptr);
	// Optional initial nonterminal streams, prepared after the native identity
	// drop and before Server construction. All channels originate here; no
	// inherited or caller-supplied descriptor becomes a startup grant. Success
	// follows the exact waiting child's installation acknowledgment. Failure
	// retires that child and leaves output untouched. The guard retains only
	// O_PATH pins; real endpoint lifetime belongs to child and supervisor.
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
	int prepareObservedStreams() { return preparePipeStreams(_pendingPeers); }
#endif
	int preparePipeStreams(StartupPipePeers& output);
	// Optional selected-startup null resource, captured only after the native
	// identity drop. No input descriptor or path is accepted. The Server's
	// exact initial Process consumes its own reference during attachment;
	// this does not install slots or authorize restricted startup.
	int prepareNullDevice();
	// Connect only to the fixed protected native endpoint after dropping
	// native IDs. Missing or invalid supervision retires the waiting child.
	int verifyWritableStartup(const Filesystem::StartupWritableSession& session) const;
	// A supplied birth report belongs to this attempt, including on failure.
	int prepareExecutionSupervisor(const StartupComposefsGeneration& generation,
		SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly, bool escrowStandardPlans = false,
		StartupBirthReport* report = nullptr, const Filesystem::StartupWritableSession* writable = nullptr);
	int prepareExecutionSupervisor(const StartupProtectedGeneration& generation,
		SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly, bool escrowStandardPlans = false);
	// Configure one post-loader capture by the already trusted native startup
	// supervisor. The channel is consumed on every path. This neither accepts
	// a memory descriptor nor captures the child's pre-exec address space.
	int prepareImageMemory(FD channel, const struct ucred& supervisor,
		SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly);
	// Optional separate channel for subsequent images of this exact child.
	// Initial capture must already be configured with the same supervisor.
	// The initial one-shot channel and its retirement contract are unchanged.
	// Metadata observation is an immutable trusted-startup opt-in. The default
	// retains the existing memory-only protocol without a capability probe.
	// Ordinary disposition additionally requires a separately observed Confirm
	// phase. It grants no restricted credential or native-exec-event authority.
	int prepareReplacementImageMemory(FD channel, const struct ucred& supervisor,
		bool observeStandardDescriptors = false, bool disposeStandardDescriptors = false,
		bool escrowStandardPlans = false);
	// Native child half, before its first loader exec. The private readiness
	// socket must be above the standard slots. Receive atomically CLOEXEC,
	// remap all three endpoints collision-safely, and acknowledge installation.
	// A failure shuts down the handoff and is terminal for this startup child.
	static int receivePipeStreams(int readinessFd);
	// Receive the service-selected image instead of a bare release byte.
	static int receiveInitialImage(int readinessFd, FD& output);
	int allowReady(bool requireImage = false);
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
