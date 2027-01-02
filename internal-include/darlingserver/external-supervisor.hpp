// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-work.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <darlingserver/startup-birth-report.hpp>
#include <darlingserver/capture-policy.hpp>
#include <optional>
#include <darlingserver/native-standard-snapshot.hpp>
#include <darlingserver/native-pipe.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <darlingserver/supervisor-request-lifetime.hpp>
#include <darlingserver/supervisor-installation.hpp>
#include <darlingserver/supervisor-issued-standards.hpp>
#include <darlingserver/supervisor-fork-protocol.hpp>
#include <darlingserver/native-exec-generation.hpp>
#include <darlingserver/supervisor-memory-protocol.hpp>

namespace DarlingServer {
class NativeNull;
namespace SupervisorEvent { class StartWatch; }
// A point-in-time observation for comparing with independent launch records.
// Never derive authorization, credentials or a manifest from this snapshot.
struct SupervisorDescendants {
	pid_t server = -1, child = -1;
	FD serverPin, childPin;
	static int observe(int callerPin, pid_t caller, int callerImage, int serverImage,
		SupervisorDescendants& output);
	// Compare both edges and executable pins with the service's independent
	// record. Owned handles can move above stdio even on failure. This does
	// not choose an installation, authorize a launcher or issue channels.
	static int verifyLaunch(pid_t caller, int callerPin, int callerImage,
		pid_t server, FD& launcherPin, pid_t child, FD& childPin, FD& serverImage,
		const StartupWriterPin* writer = nullptr, int imageRoot = AT_FDCWD, pid_t expectedTracer = 0);
};

// Construct only from the supervisor's independent, single-use launch record.
// Never derive these fields from a request. The launcher and child lifetimes
// remain pinned for the entire session. Enrollment confers no guest authority.
class ExternalSupervisor final {
public:
	struct LaunchCaller { pid_t pid; FD lifetime, image; };
	// Only the event owner can issue this after all required policy replies.
	// One attempt owns it through the held exchange. It is never serialized
	// or accepted from the launcher, and is not guest activation authority.
	class RestrictedPreparation final {
		friend class SupervisorEvent::StartWatch;
		SupervisorTransport::RequestLifetime requester;
		const decltype(SupervisorEnrollment::manifest) manifest;
		const char* const invocation;
		friend class ExternalSupervisor;
		enum class Purpose { Prepare, Held, Execution, ExecutionSpent };
		Purpose purpose;

		// The immutable command and manifest belong to this one launch.
		// A consumed or cancelled decision cannot be retried.
		int consumeExecution(const decltype(manifest)& generation, const char* line, uid_t uid, gid_t gid) noexcept {
			if (purpose != Purpose::Execution) return -EPERM;
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
			// The isolated fork verifier requires the held qualification state.
			purpose = Purpose::Held;
#else
			purpose = Purpose::ExecutionSpent;
#endif
			return status(generation, line, uid, gid);
		}
		RestrictedPreparation(const SupervisorTransport::RequestLifetime& request,
				const SupervisorSelection& installed, Purpose decision) noexcept :
			requester(request), manifest(installed.selection.generation.manifestDigest),
			invocation(installed.commandLine), purpose(decision), command(*installed.privateCommand),
			qualifyHeld(decision != Purpose::Prepare) {}
	public:
		const SupervisorStandardProtocol::Command command;
		const bool qualifyHeld;
		RestrictedPreparation(const RestrictedPreparation&) = delete;
		RestrictedPreparation& operator=(const RestrictedPreparation&) = delete;

		bool matches(const SupervisorTransport::RequestLifetime& other) const noexcept {
			return requester.sameRequest(other);
		}
		void retire() noexcept { purpose = Purpose::Prepare; requester = {}; }

		int status(const decltype(manifest)& generation, const char* line, uid_t uid, gid_t gid) const noexcept {
			if (!invocation || invocation != line || manifest != generation) return -ESTALE;
			return requester.acceptedOrdinary(uid, gid) ? 0 : -ECANCELED;
		}
	};
	using Preparation = std::unique_ptr<RestrictedPreparation>;
	// Distinct from both success and errno. Only a terminal VM test may
	// return this result, after publication checks and observer retirement.
	static constexpr int heldCredentialsVerified = 0x4454;
	static constexpr int emptyInputRefused = 0x4455;
    static constexpr int installedForkHeld = 0x4456;
    static constexpr int commandReplacementHeld = 0x4457;
    static constexpr int commandExitVerified = 0x4458;
    static constexpr int passwordDenialVerified = 0x4459;
    static constexpr int policyDenialVerified = 0x445a;
    static constexpr int forkRestorationVerified = 0x445d;
	struct MemoryLaunch {
		NativeExecGenerationObserver::CaptureIdentity identity;
		FD verifiedInitialImage;
		// Fixed service-supplied descriptor validator, e.g. the existing
		// mldr_initial_image_validate. Bounded, nonthrowing, negative errno.
		// It validates shape only. The launch owner selects authorized bytes
		// before launch and delivers an alias of this same snapshot to mldr.
		int (*validateInitialImage)(int) = nullptr;
		// Immutable launch selection. Repair additionally requires a
		// separately retained issue and ownership of the Confirm stop.
		bool escrowStandardPlans = false;
		bool deliverInitialImage = false;
		// The gated child closes its inherited copy with the attempt.
		FD policyRevision{}, scopeChanges{};
		Preparation restricted{};
		// DirectCaller owns and drains the observer from the first seize.
		std::shared_ptr<const void> birthSession{};
		pid_t enrollmentTracer() const noexcept { return birthSession ? getpid() : 0; }
		const char* commandLine = nullptr; // Static selection retained across both loader execs.
	};
	// Only process lifetimes are learned after launch. This is a native
	// ownership transfer, never a request format or a source of credentials.
	struct ProcessPins {
		pid_t launcher, child;
		FD launcherPin, childPin;
	};
	// Single worker, dedicated listener. Once bound, every enrollment attempt
	// except a busy output consumes the record, including cancellation.
	class LaunchAuthority final {
		// Retry consumes only per-attempt duplicates. No requester can
		// replace the installation selected when the owner was constructed.
		std::unique_ptr<const SupervisorSelection> _selection;
		struct Attempt {
			FD callerImage, serverImage, initialLoader;
			FD serverReport, childReport;
			std::optional<FD> verifiedInitialImage;
			SupervisorTransport::RequestLifetime requester;
			std::optional<MemoryLaunch> memory;
			Preparation restricted;
			std::optional<LaunchCaller> caller;
			std::optional<ProcessPins> processes;
			std::optional<StartupWriterPin> writer;
			NativeWorkContext::Clock::time_point deadline, enrollmentDeadline;
		};
		// The event loop watches this descriptor across single-use records.
		FD _listener;
		// Callbacks may inspect the child pin but cannot advance the attempt.
		bool _busy = false;
		struct Operation {
			bool& busy;
			explicit Operation(bool& flag) : busy(flag) { busy = true; }
			~Operation() { busy = false; }
		};
		// A retry keeps the listener and selection, never part of a prior launch.
		std::optional<Attempt> _attempt;
		int retainCallerPin(pid_t pid, FD& lifetime);
		using Request = SupervisorTransport::RequestLifetime;
		using Clock = NativeWorkContext::Clock;
		int checkRequest(const Request& requester, Clock::time_point deadline) const;
		int prepareInputs(Request requester, Clock::time_point deadline,
			Clock::time_point dispatchLimit = Clock::time_point::max(), Preparation restricted = {});
	public:
		LaunchAuthority(FD listener, std::unique_ptr<const SupervisorSelection> selection)
			: _selection(std::move(selection)), _listener(std::move(listener)) {}
		LaunchAuthority(const LaunchAuthority&) = delete;
		LaunchAuthority& operator=(const LaunchAuthority&) = delete;
		explicit operator bool() const { return _attempt && _attempt->processes.has_value(); }
		int listener() const { return _listener.fd(); }
		bool hasInputs() const { return _attempt.has_value(); }
		const StartupComposefsSelection* initialSelection() const {
			return _selection && _selection->initialImage ? &_selection->selection : nullptr;
		}
		int checkPreparedGroups(const std::vector<gid_t>& expected) const;
		// A job driver can keep watching the original requester after
		// policy processing. Never reconstruct its pins from a PID or
		// accept another marker. Observation does not authorize dispatch.
		int observePrepared(Request& peer) const {
			if (_busy || peer.channel() >= 0) return -EBUSY;
			if (!_attempt || !_attempt->verifiedInitialImage || _attempt->caller ||
					_attempt->memory || _attempt->processes) return -ENODATA;
			if (int error = _attempt->requester.status()) return error;
			if (Clock::now() >= _attempt->deadline) return -ETIMEDOUT;
			peer = _attempt->requester;
			return 0;
		}
		// Only the parent attaching the gated caller watch may transfer
		// cancellation monitoring. Preserve the original request deadline.
		int observeCallerRequest(Request& peer, Clock::time_point& deadline) const {
			if (!_busy || peer.channel() >= 0) return -EBUSY;
			if (!_attempt || !_attempt->caller || !_attempt->memory || _attempt->processes)
				return -ENODATA;
			if (int error = _attempt->requester.status()) return error;
			if (Clock::now() >= _attempt->deadline) return -ETIMEDOUT;
			peer = _attempt->requester;
			deadline = _attempt->enrollmentDeadline;
			return 0;
		}
		// Only a prepared initial launch with no child can be withdrawn
		// here. Launched callers must go through their existing reaper.
		int withdrawPrepared() {
			if (_busy) return -EBUSY;
			if (!_attempt) return -ENODATA;
			if (!_attempt->verifiedInitialImage || _attempt->caller ||
					_attempt->memory || _attempt->processes) return -EBUSY;
			_attempt.reset();
			return 0;
		}
		// A single packet, bound to this installation and requester. This
		// records intent only. No attempt exists while policy is pending.
		class StartIntent final {
			LaunchAuthority& owner;
			Request retained;
			Clock::time_point deadline{};
			friend class SupervisorEvent::StartWatch;
			const SupervisorSelection* installation() const noexcept { return owner._selection.get(); }
			// Only the live policy reply for this retained intent can start
			// an installed observed launch. No caller-supplied authorization bit.
			int beginAuthorized(Clock::time_point dispatchLimit, Preparation restricted = {});
			int receiveMarker(const Request& requester, Clock::time_point limit, char marker, bool command = false);
		public:
			explicit StartIntent(LaunchAuthority& authority) : owner(authority) {}
			StartIntent(const StartIntent&) = delete;
			StartIntent& operator=(const StartIntent&) = delete;
			int receive(const Request& requester, Clock::time_point limit = Clock::time_point::max());
			const StartupComposefsSelection* selection() const {
				return owner.initialSelection();
			}
			const Request& request() const { return retained; }
			void discard() { retained = {}; }
			// Direct, independent producers cannot consume an installed
			// observed request. They retain their original enrollment deadline.
			int begin();
		};
		// Start the enrollment budget when the request is retained. Waiting for
		// the caller or descendant pins must not extend it.
		int begin(SupervisorTransport::RequestLifetime requester,
			NativeWorkContext::Clock::time_point limit = NativeWorkContext::Clock::time_point::max());
		// The parent may register a reaper while the child is still gated.
		// Do not dispatch until createCaller returns. A failed attach must
		// leave no source. Rollback detaches without reaping the child.
		struct CallerWatch {
			virtual int attach(const LaunchAuthority&) noexcept = 0;
			virtual void rollback() noexcept = 0;
		protected:
			~CallerWatch() = default;
		};
		using BirthReport = StartupBirthReport;
		// Only the gated child receives these close-on-exec handles.
		// The native CLI is an O_PATH pin for execveat, never a readable
		// supervisor descriptor. The guest image has a separate lifetime.
		struct CallerDelivery {
			FD executable, initialImage, serverExecutable;
			BirthReport server, child;
			std::optional<NativeExecGenerationObserver::CaptureIdentity> profile = std::nullopt;
			// Single-threaded setup before the ordinary identity transition.
			// Parent gets the release endpoint, creation pin and readiness reader.
			// Only the released child returns zero with the readiness writer
			// and init report, retaining only the selected native server pin.
			// On failed CLI exec close the release
			// endpoint before reaping, even after dropping IDs.
			struct ServerStart { FD pin, readiness, release; };
			pid_t precloneServer(ServerStart& start);
			// Single-threaded setup only. The service manager supplies the
			// account and has already initialized supplementary groups.
			// Neither the installation nor the request may select native IDs.
			[[noreturn]] void execWaitingOwner(uid_t uid, gid_t gid, int stateDirectory,
				pid_t serverPid, ServerStart start) && noexcept;
			// Single-use after the host establishes the selected ordinary IDs.
			// Does not set credentials, install a guest image or grant enrollment.
			// A pre-cloned direct child keeps its birth pidfd and readiness
			// reader across the ordinary CLI exec. Its own report channel
			// must already have been transferred to that child.
			int execOrdinaryOwner(int stateDirectory, FD serverPin = {}, FD readiness = {},
				FD release = {}) &&;
			int recoverReports(FD first, FD second);
			explicit operator bool() const { return executable.fd() >= 0 || initialImage.fd() >= 0 ||
				serverExecutable.fd() >= 0 || server.channel.fd() >= 0 || child.channel.fd() >= 0; }
		};
		// Single-threaded owner only. Return a retained child PID to the
		// supervisor, zero with the private delivery to the child, or -errno.
		// The supervisor remains responsible for reaping a successful child.
		// Cancellation before preparation leaves the selection available.
		// Once cloned, cancellation retires the child and consumes the record.
		pid_t createCaller(NativeExecGenerationObserver::CaptureIdentity identity,
			int (*validate)(int), CallerDelivery& delivery, bool escrowStandardPlans = false,
			const NativeWorkContext& context = {}, CallerWatch* watch = nullptr);
		// The native owner retains its own child before accepting the two
		// descendant pins. This alone never authorizes enrollment.
		int retainCaller(pid_t pid, FD lifetime);
		// An event source outlives the consumed launch record. Duplicate
		// the retained handle, never reopen a caller by numeric PID.
		int copyCallerLifetime(FD& output) const;
		// Service-created callers deliver both birth pins before enrollment.
		// On failed transfer the pre-armed caller reaper still owns cleanup.
		int bindReported(pid_t& launcher, pid_t& child, const NativeWorkContext& context = {},
			std::unique_ptr<NativeExecGenerationObserver>* observer = nullptr);
		int bind(ProcessPins processes, NativeWorkContext::Clock::time_point limit =
			NativeWorkContext::Clock::time_point::max());
		// A quiet listener can still lose the requester or a process pin.
		// A terminal observation consumes the record without accepting a peer.
		int retireIfStopped();
		int pollTimeoutMilliseconds() const {
			return hasInputs() ? NativeWorkContext{}.withDeadline(_attempt->deadline).pollTimeoutMilliseconds() : 0;
		}
		int rejectUnregistered(int fd) const;
		int enroll(std::optional<ExternalSupervisor>& session, const NativeWorkContext& context = {});
	};
private:
	bool _requireChildRelease = false;
	FD _releaseControl;
	SupervisorTransport::RequestLifetime _releaseRequester;
	NativeWorkContext::Clock::time_point _releaseDeadline{};
	int releaseObservedChild(const NativeWorkContext& context);
	std::optional<LaunchCaller> _caller;
	std::optional<StartupWriterPin> _writer;
	int waitForPeer(int fd, short events, const NativeWorkContext& budget, int paired = -1,
        SupervisorTransport::WaitActivity activity = {}) const;
	int writerFd() const { return _writer ? _writer->lifetime.fd() : -1; }
	int callerFd() const { return _caller ? _caller->lifetime.fd() : -1; }
	int writerStatus() const;
	int checkCaller() const;
	int enrollOnce(FD connection, const NativeWorkContext& context);
	const ucred _launcher;
	const SupervisorEnrollment _expected;
	FD _parent, _child, _serverImage, _initialLoader, _initial, _replacement;
	static int pinLoader(FD source, FD& target);
	const int _loaderStatus;
	struct DetachedStandards {
		std::shared_ptr<const NativeNull> device;
		NativeStandardSnapshot original;
	};
	std::optional<DetachedStandards> _detached;
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
	std::array<FD, 3> _streamPeers;
	FD _sessionMaster;
	std::optional<NativeStandardSnapshot> _launchStreams;
#endif
	bool hasRestrictedStreams() const noexcept {
#ifdef DSERVER_QUALIFY_HELD_STREAMS
		return _launchStreams && !_detached && _streamPeers[0].fd() >= 3 &&
			_streamPeers[1].fd() >= 3 && _streamPeers[2].fd() >= 3;
#else
		return _detached.has_value();
#endif
	}
	// Immutable after construction; retained through terminal response cleanup.
	std::optional<MemoryLaunch> _memoryLaunch;
	const int _memoryLaunchStatus;
	std::shared_ptr<const void> _memoryObserverSession;
	uint64_t _memorySequence = 0, _nativeMemoryEvent = 0;
	static int prepareMemoryLaunch(std::optional<MemoryLaunch>& launch);
	int memorySourceStatus() const;
	int observerStatus() const;
	int checkLauncher(ExecNativeObservers::Detail::LauncherThreads& threads) const;
	int resumeLoader(NativeExecGenerationObserver& observer,
		const NativeExecGenerationObserver::Generation& held, const NativeWorkContext& budget) const;
	NativeExecGenerationObserver::LaunchBinding memoryBinding() const;
	int holdLoader(NativeExecGenerationObserver& observer,
		const NativeExecGenerationObserver::Generation* resumed,
		NativeExecGenerationObserver::Generation& output, const NativeWorkContext& context);
	int respondMemory(bool initial, NativeExecGenerationObserver& observer,
		const NativeExecGenerationObserver::Generation& held, SupervisorCaptureBinding& output,
		const NativeWorkContext& context);
	bool _spent = false;
	std::optional<uint64_t> _initialIdentity;
	SupervisorStandardProtocol::Binding _last{};
	struct ChildReplacementScope;
	ChildReplacementScope* _childScope = nullptr;
	pid_t observedProcess() const noexcept;
	bool restrictedImage() const noexcept { return !_childScope && _memoryLaunch && _memoryLaunch->restricted; }
	int retire(int error);
	int validateLaunch() const;
	int checkServerImages() const;
	template<class Read>
	int awaitInput(int fd, const NativeWorkContext& budget, Read read, int paired = -1,
        SupervisorTransport::WaitActivity activity = {}) const;
	template<class Validate, class Send>
	int sendReply(int fd, const NativeWorkContext& budget, Validate validate, Send send) const;
public:
	// Service side only. Use the manifest independently verified for this
	// launch, never one supplied by an enrollment packet or a guest. The
	// caller owns installation selection and must keep its launch pins alive.
	// An empty initialLoader permits enrollment only, never initial capture.
	static int prepareLaunch(const decltype(SupervisorEnrollment::manifest)& verifiedManifest,
		pid_t caller, int callerPin, int callerImage, ucred launcher, FD launcherPin,
		pid_t child, FD childPin, FD serverImage, std::optional<ExternalSupervisor>& session,
		FD initialLoader, std::optional<MemoryLaunch> memoryLaunch = {},
		std::optional<StartupWriterPin> writer = {});
	ExternalSupervisor(ucred launcher, SupervisorEnrollment expected, FD parent, FD child, FD serverImage,
		std::optional<LaunchCaller> caller = std::nullopt, FD initialLoader = {},
		std::optional<MemoryLaunch> memoryLaunch = {}):
		_caller(std::move(caller)), _launcher(launcher), _expected(expected), _parent(std::move(parent)), _child(std::move(child)),
		_serverImage(std::move(serverImage)), _loaderStatus(pinLoader(std::move(initialLoader), _initialLoader)),
		_memoryLaunch(std::move(memoryLaunch)), _memoryLaunchStatus(prepareMemoryLaunch(_memoryLaunch)) {}
	ExternalSupervisor(const ExternalSupervisor&) = delete;
	ExternalSupervisor& operator=(const ExternalSupervisor&) = delete;
	int status() const;
	// Post-launch monitoring only. Never use this to admit a transaction.
	int runtimeStatus() const;
	bool awaitingObserver() const noexcept { return _releaseControl.fd() >= 0; }
	// Serialized by the service. A dedicated listener and an already accepted
	// connection share one enrollment implementation and bounded wait.
	int acceptEnrollment(int listener, const NativeWorkContext& context = {});
	int enroll(FD connection, const NativeWorkContext& context = {});
	// Supply the independently pinned installed loader at construction for
	// this operation. Enrollment-only sessions may omit it.
	// Consume one initial request on a readable channel. The returned binding
	// correlates messages only. The service must separately validate the image
	// and authorize any reply, or destroy the session without replying.
	int receiveInitialRequest(SupervisorCaptureBinding& output, const NativeWorkContext& context = {});
	// For a service worker starting immediately after enrollment. Await
	// readiness and receive under one deadline, with the same reply rules.
	int awaitInitialRequest(SupervisorCaptureBinding& output, const NativeWorkContext& context = {});
	// Ordinary paired capture only. The independent launch owner supplies the
	// complete MemoryLaunch before enrollment. After the launcher has finished
	// enrollment and startup resource validation, the sole worker creates this
	// observer. Reported escrow launches use the server's original child
	// gate. Other launches still require an independent private pre-exec gate.
	// Failure after seize retains the existing explicit drain/worker-exit duty.
	int prepareMemoryObserver(std::unique_ptr<NativeExecGenerationObserver>& output,
		const NativeWorkContext& context = {});
	// Stop at the measured loader, then reacquire the same generation
	// when the server requests memory. Only the owner decides to resume.
	// Service selection for the first held loader only. A later observation
	// or an incoming request cannot establish this launch record.
	enum class LaunchStdio { Unspecified, Detached };
	int waitLoaderExec(NativeExecGenerationObserver& observer,
		NativeExecGenerationObserver::Generation& output, const NativeWorkContext& context,
		LaunchStdio stdio = LaunchStdio::Unspecified);
	int holdForMemoryRequest(NativeExecGenerationObserver& observer,
		const NativeExecGenerationObserver::Generation& resumed,
		NativeExecGenerationObserver::Generation& output, const NativeWorkContext& context);
	// These operations keep the exact native reservation held through sending.
	// They never resume, select an image, or activate guest credentials.
	int respondInitialMemory(NativeExecGenerationObserver& observer,
		const NativeExecGenerationObserver::Generation& held, SupervisorCaptureBinding& output,
		const NativeWorkContext& context = {});
	int respondReplacementMemory(NativeExecGenerationObserver& observer,
		const NativeExecGenerationObserver::Generation& held, SupervisorCaptureBinding& output,
		const NativeWorkContext& context = {});
	// The launch record selects this mode before the first request. An
	// observation never retains endpoints beyond its reply. Preservation
	// pairs Admit and Confirm on one bounded service worker.
	enum class StandardMode { ObserveOnly, PreserveExisting, RepairClosed, IssueStartupStreams };
	// Service-owned, nonblocking lookup of the exact issued descriptions.
	// Never populate this from the child, its Confirm packet or a new sample.
	// The owner must discard pending rights on terminal return, including
	// cancellation before take(). Only retry while the session remains open.
	class IssuedStandards final {
		friend class ExternalSupervisor;
		std::optional<NativeExecGenerationObserver::Generation> _confirmed, _completion;
		SupervisorIssuedStandards::Endpoints _endpoints{};
		using Protocol = SupervisorStandardProtocol;
		// Copied from the trusted launch record. A child cannot supply
		// pipe identities or choose which slots may use them.
		const std::array<std::shared_ptr<NativePipe>, 3> _pipes{};
		Protocol::Binding _expected{};
		NativeStandardSnapshot _descriptions;
		ExecNativeObservers::Detail::LauncherThreads _launcherThreads;
		uint32_t _preservedMask = 0;
		enum class State { Empty, Pending, Taken, Preserved, Discarded };
		State _state = State::Empty;
	public:
		IssuedStandards() = default;
		explicit IssuedStandards(const std::array<std::shared_ptr<NativePipe>, 3>& pipes): _pipes(pipes) {}
		IssuedStandards(const IssuedStandards&) = delete;
		IssuedStandards& operator=(const IssuedStandards&) = delete;
		// Retain the producer's descriptions once. This record neither
		// opens replacements nor selects which sources are authorized.
		int retain(const Protocol::Binding& admit, NativeStandardSnapshot&& issued) noexcept {
			if (_state != State::Empty) return -EALREADY;
			if (!Protocol::validBinding(admit) || admit.phase != dserver_exec_startup_admit)
				return -EINVAL;
			_expected = admit;
			_descriptions = std::move(issued);
			_state = State::Pending;
			return 0;
		}
		int take(const Protocol::Binding& admit, NativeStandardSnapshot& output) noexcept {
			if (_state == State::Empty) {
				discard();
				return -ENODATA;
			}
			if (!pending()) return -EALREADY;
			if (!Protocol::sameBinding(admit, _expected)) {
				discard();
				return -ESTALE;
			}
			_state = State::Taken;
			output = std::move(_descriptions);
			return 0;
		}
		bool pending() const noexcept { return _state == State::Pending; }
		bool taken() const noexcept { return _state == State::Taken; }
		void discard() noexcept {
			if (_state == State::Empty || pending() || _confirmed) {
				_confirmed.reset();
				_completion.reset();
				_endpoints = {};
				_launcherThreads = {};
				_descriptions = {};
				_state = State::Discarded;
			}
		}
	};
	// Recheck the issued descriptions while the Confirm or completion stop is
	// still held. This neither approves the sources nor grants activation.
	int verifyHeldRepair(const NativeExecGenerationObserver& observer,
		const SupervisorStandardProtocol::Binding& admit, const IssuedStandards& authority) const;
	// After the loader resumes from Confirm, only that exact continuation
	// may reach the completion stop. Authenticate the server on the
	// replacement channel. Return the stop only after publication.
    struct InstalledFork {
        NativeExecGenerationObserver::Generation creator;
        NativeExecGenerationObserver::ForkMemoryPair memory;
        FD initial, replacement;
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
        FD commandFollower, terminalReservation;
        std::array<int,3> terminalSlots{-1,-1,-1};
        SupervisorStandardProtocol::Binding terminalParent{};
        int followerFlags=-1;
#endif
        uint64_t issuer = 0, operation = 0, childIdentity = 0;
    };
    uint64_t _lastForkOperation = 0;
    template<class Frame, class Encode, class Receive, class Current, class Held, class CheckInstalled>
    int completeForkCheckin(NativeExecGenerationObserver& observer, InstalledFork& output,
        uint64_t parentIdentity, const NativeWorkContext& budget, Frame& response, Encode encode,
        Receive receive, Current current, Held pairHeld, CheckInstalled checkInstalled);
    int runInstalledCommand(NativeExecGenerationObserver& command, InstalledFork& installed,
        IssuedStandards& creatorAuthority, ChildReplacementScope& scope, const NativeWorkContext& budget);
    int holdInstalledFork(NativeExecGenerationObserver& observer, const SupervisorStandardProtocol::Binding& admit,
        IssuedStandards& authority,
        InstalledFork& output, const NativeWorkContext& context
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        , NativeExecGenerationObserver::TerminalSnapshot* prompt=nullptr
#endif
        );
	int holdRepairForCompletion(NativeExecGenerationObserver& observer,
		const SupervisorStandardProtocol::Binding& admit, IssuedStandards& authority,
		NativeExecGenerationObserver::Generation& completion, const NativeWorkContext& context = {},
		std::optional<uint8_t>* reapedExit = nullptr);
	int respondStandards(SupervisorStandardProtocol::Binding admit, StandardMode mode,
		const NativeWorkContext& context = {}, IssuedStandards* authority = nullptr);
	// The sole observer worker drives separate holds around Admit and Confirm.
	// It resumes after each successful phase so the loader can install slots
	// between them. Input/output is the exact last successfully resumed ticket.
	// A nonnull heldConfirmation requests ownership of the successful Confirm
	// hold instead: lastResumed remains at Admit and the caller must resume or
	// explicitly transfer the hold after ending this response session. This
	// output must not alias lastResumed and is invalid for ObserveOnly.
	int respondStandardsWithObserver(NativeExecGenerationObserver& observer,
		NativeExecGenerationObserver::Generation& lastResumed, SupervisorStandardProtocol::Binding admit,
		StandardMode mode, const NativeWorkContext& context = {}, IssuedStandards* authority = nullptr,
		NativeExecGenerationObserver::Generation* heldConfirmation = nullptr);
	// Startup probes require success. Only an explicit ordinary command
	// can return a verified nonzero exit from the same generation.
	enum class OrdinaryCompletion { Confirm, SuccessfulExit, CommandExit };
	int bootstrapOrdinary(NativeExecGenerationObserver& observer,
		SupervisorCaptureBinding& replacement, const NativeWorkContext& context,
		OrdinaryCompletion completion, std::optional<uint8_t>& commandExit);
	int initial() const { return _initial.fd(); }
	int replacement() const { return _replacement.fd(); }
private:
	int captureLoaderImage(NativeExecGenerationObserver& observer, bool initial, LaunchStdio stdio,
		SupervisorCaptureBinding& binding, NativeExecGenerationObserver::Generation& held,
		const NativeWorkContext& budget);
	int serviceOrdinaryFork(NativeExecGenerationObserver& observer, const SupervisorStandardProtocol::Binding& admit,
		IssuedStandards& standards, const NativeWorkContext& budget);
	int holdCommandReplacement(NativeExecGenerationObserver& creator, InstalledFork& installed,
		IssuedStandards& creatorAuthority, const NativeWorkContext& context);
	int respondStandardsOwned(SupervisorStandardProtocol::Binding admit, StandardMode mode,
		const NativeWorkContext& context, IssuedStandards* authority,
		NativeExecGenerationObserver* observer, NativeExecGenerationObserver::Generation* lastResumed,
		NativeExecGenerationObserver::Generation* heldConfirmation = nullptr);
};
}
