#ifndef _DARLINGSERVER_RETAINED_IMAGE_MEMORY_HPP_
#define _DARLINGSERVER_RETAINED_IMAGE_MEMORY_HPP_

#include <darlingserver/utility.hpp>
#include <atomic>
#include <darlingserver/capture-policy.hpp>
#include <darlingserver/supervisor-memory-protocol.hpp>
#include <darlingserver/retained-image-read-memory.hpp>
#include <darlingserver/native-work.hpp>
#include <darlingserver/supervisor-issued-standards.hpp>
#include <darlingserver/supervisor-standard-observation.hpp>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <sys/socket.h>
#include <utility>
#include <vector>

namespace DarlingServer {
class Process;
class ExecStandardPlan;
class NativeNull;
namespace Filesystem { class ExecStandardDescriptors; }
class RetainedImageMemoryFixture;
class StartupComposefsChild;
class InitialImageMemoryCapture;
class ReplacementImageMemoryCapture;
class RetainedImageMemory;
class SupervisedForkLease {
    friend class ReplacementImageMemoryCapture;
    const FD _channel;
    const SupervisorStandardProtocol::Binding _parent;
    const uint64_t _issuer, _operation;
    const std::shared_ptr<const RetainedImageMemory> _image;
    FD _initial, _replacement, _child;
    std::atomic<bool> _boundRequested{false};
    enum class Outcome { Unarmed, Pending, ChannelsTaken, Installed, Cancelled };
    std::atomic<Outcome> _outcome{Outcome::Unarmed};
    SupervisedForkLease(FD channel, const SupervisorStandardProtocol::Binding& parent,
        uint64_t issuer, uint64_t operation, std::shared_ptr<const RetainedImageMemory> image):
        _channel(std::move(channel)), _parent(parent), _issuer(issuer), _operation(operation), _image(std::move(image)) {}
public:
    SupervisedForkLease(const SupervisedForkLease&) = delete;
    SupervisedForkLease& operator=(const SupervisedForkLease&) = delete;
    bool active() const noexcept {
        const auto state = _outcome.load(std::memory_order_acquire);
        return state == Outcome::Pending || state == Outcome::ChannelsTaken;
    }
    bool channelsTaken() const noexcept { return _outcome.load(std::memory_order_acquire) == Outcome::ChannelsTaken; }
    bool installed() const noexcept { return _outcome.load(std::memory_order_acquire) == Outcome::Installed; }
    void cancel() noexcept {
        auto state = _outcome.load(std::memory_order_acquire);
        while (state == Outcome::Pending || state == Outcome::ChannelsTaken) {
            if (_outcome.compare_exchange_weak(state, Outcome::Cancelled, std::memory_order_acq_rel)) {
                shutdown(_channel.fd(), SHUT_RDWR);
                return;
            }
        }
    }
    ~SupervisedForkLease() { cancel(); }
};

// One kernel-retained native address space. Initial startup admission uses the
// explicitly configured, one-shot native capture below. Neither a guest address
// nor an incoming RPC descriptor creates or replaces this owner.
class RetainedImageMemory {
public:
	using CaptureBinding = SupervisorCaptureBinding;
private:
	friend class Process;
	friend class RetainedImageMemoryFixture;
	friend class InitialImageMemoryCapture;
	friend class ReplacementImageMemoryCapture;
	struct Delivery {
		size_t transferred = 0;
		int error = 0;
	};
	// The memory right and the authenticating socket peer have different
	// lifetimes. Closing a channel does not revoke a live peer's receipt.
	FD _memory;
	const SupervisorMemoryMode _mode;
	const std::shared_ptr<const RetainedImageReadMemory> _read;
	const FD _supervisorLifetime;
	const uint64_t _processIdentity;
	const uint64_t _imageSequence;
	RetainedImageMemory(FD memory, FD peer, uint64_t processIdentity, uint64_t imageSequence,
		SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly,
		std::shared_ptr<const RetainedImageReadMemory> read = {}):
		_memory(std::move(memory)), _mode(mode), _read(std::move(read)), _supervisorLifetime(std::move(peer)),
		_processIdentity(processIdentity), _imageSequence(imageSequence) {}
	int supervisorStatus() const noexcept;
	bool matches(uint64_t processIdentity, uint64_t imageSequence) const noexcept {
		return _memory.fd() >= 0 && _processIdentity == processIdentity && _imageSequence == imageSequence &&
			(_mode == SupervisorMemoryMode::WriteOnly || _read) && supervisorStatus() == 0;
	}
	// The caller retains this immutable, private source until the single native
	// transfer returns. No automatic retry or numeric-PID reopening is allowed.
	Delivery deliver(uintptr_t address, const std::vector<uint8_t>& bytes) const noexcept;
	Delivery deliver(uintptr_t address, const uint8_t* bytes, size_t length) const noexcept;
	static int validateMemory(int descriptor);
	using Image = std::shared_ptr<const RetainedImageMemory>;
	static NativeWorkOutcome exchangeCaptureOnChannel(const NativeWorkContext& context,
		int channel, const struct ucred& supervisor, const CaptureBinding& selected,
		int lifetimeDescriptor, Image& output, bool& exchangeStarted,
		SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly);

	// Used only under the capture owner's timed mutex. Both kinds of capture
	// share the same attempt, cancellation, replay and channel retirement rules.
	struct CaptureState {
		std::optional<SupervisorMemoryMode> configuredMode;
		std::optional<CaptureBinding> binding;
		std::weak_ptr<const RetainedImageMemory> image;
		int error = 0;
		// A failed metadata operation retires the channel independently
		// of the already completed memory capture.
		int channelError = 0;
		NativeWorkOutcome capture(const NativeWorkContext& budget, FD& channel,
			const struct ucred& supervisor, const CaptureBinding& selected,
			int lifetimeDescriptor, Image& output,
			SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly);
	};
	static NativeWorkOutcome exchangeStandardsOnChannel(const NativeWorkContext& context,
		int channel, const struct ucred& supervisor,
		const SupervisorStandardObservation::Binding& selected, int lifetimeDescriptor,
		SupervisorStandardObservation::Slots& output, bool& exchangeStarted, FD& supervisorLifetime,
		std::array<FD, 3>* startupSources = nullptr, const SupervisorStandardProtocol::Command* command = nullptr);

public:
	~RetainedImageMemory() = default;
	RetainedImageMemory(const RetainedImageMemory&) = delete;
	RetainedImageMemory& operator=(const RetainedImageMemory&) = delete;
};

// Optional native startup authority for one original child after its loader
// exec. The source-bound supervisor independently holds that child and its
// expected loader. This is not a guest-facing capture service or FD importer.
class InitialImageMemoryCapture {
	friend class StartupComposefsChild;
	friend class Process;
	std::timed_mutex _mutex;
	const pid_t _nativeProcess;
	const SupervisorMemoryMode _mode;
	FD _channel;
	const struct ucred _supervisor;
	RetainedImageMemory::CaptureState _capture;
	InitialImageMemoryCapture(pid_t process, FD channel, const struct ucred& supervisor,
		SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly):
		_nativeProcess(process), _mode(mode), _channel(std::move(channel)), _supervisor(supervisor) {}
	static int prepare(pid_t process, FD channel, const struct ucred& supervisor,
		std::shared_ptr<InitialImageMemoryCapture>& output, SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly);
	int capture(const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
		std::shared_ptr<const RetainedImageMemory>& output);
	NativeWorkOutcome capture(const NativeWorkContext& context,
		const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
		std::shared_ptr<const RetainedImageMemory>& output);
public:
	InitialImageMemoryCapture(const InitialImageMemoryCapture&) = delete;
	InitialImageMemoryCapture& operator=(const InitialImageMemoryCapture&) = delete;
};

// A separately configured startup channel for later images of the same child.
// It is bound to the accepted initial owner before Process publication. Each
// successful replacement obtains a fresh kernel owner; an old owner is never
// relabelled, and no guest request can supply this channel or a memory FD.
class ReplacementImageMemoryCapture: public std::enable_shared_from_this<ReplacementImageMemoryCapture> {
	friend class StartupComposefsChild;
	friend class Process;
	friend class RetainedImageMemoryFixture;
	std::timed_mutex _mutex;
	const pid_t _nativeProcess;
	const SupervisorMemoryMode _mode;
	FD _channel;
	const struct ucred _supervisor;
	const bool _standardObservationEnabled;
	const bool _standardDispositionEnabled;
	const bool _standardPlanEscrowEnabled;
	// Set once by the authenticated release exchange, before child entry.
	std::atomic<bool> _holdCompletion{false};
	uint64_t _processIdentity = 0;
	RetainedImageMemory::CaptureState _capture;
	struct StandardPhase {
		bool attempted = false;
		SupervisorStandardObservation::Binding binding;
		std::weak_ptr<const SupervisorStandardObservation> observation;
		std::optional<SupervisorStandardProtocol::Command> command;
	};
	// Admit and Confirm each consume one exact tuple. Neither phase may
	// resample after its receipt expires or replace the other phase's cache.
	std::array<StandardPhase, 2> _standardPhases;
	bool currentStandardImage(const SupervisorStandardObservation::Binding& selected,
		const std::shared_ptr<const RetainedImageMemory>& image) const;
	struct IssuedPhase {
		bool attempted = false, accepted = false;
		SupervisorStandardObservation::Binding binding{};
		std::weak_ptr<const ExecStandardPlan> plan;
		enum class Stop { Ready, Held, Spent } stop = Stop::Ready;
	} _issuedPhase;
	ReplacementImageMemoryCapture(pid_t process, FD channel, const struct ucred& supervisor,
		bool observeStandardDescriptors = false, bool disposeStandardDescriptors = false,
		SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly, bool escrowStandardPlans = false):
		_nativeProcess(process), _mode(mode), _channel(std::move(channel)), _supervisor(supervisor),
		_standardObservationEnabled(observeStandardDescriptors),
		_standardDispositionEnabled(disposeStandardDescriptors), _standardPlanEscrowEnabled(escrowStandardPlans) {}
	static int prepare(pid_t process, FD channel, const struct ucred& supervisor,
		std::shared_ptr<ReplacementImageMemoryCapture>& output, bool observeStandardDescriptors = false,
		bool disposeStandardDescriptors = false, SupervisorMemoryMode mode = SupervisorMemoryMode::WriteOnly,
		bool escrowStandardPlans = false);
	int prepareForkChannels(pid_t process, uint64_t identity, int initial, int replacement);
    struct SupervisedFork {
        SupervisorStandardProtocol::Binding parent{};
        uint64_t issuer = 0, operation = 0;
        bool birthObserved = false, childBound = false;
        std::weak_ptr<SupervisedForkLease> lease;

    };
    std::optional<SupervisedFork> _supervisedFork;
    uint64_t _lastSupervisedFork = 0;
    std::atomic<uint64_t> _forkReadySequence{0};
    int checkForkParent(const std::shared_ptr<const RetainedImageMemory>& image, int parentPin) const;
    int prepareSupervisedChildChannels(pid_t child, uint64_t issuer, uint64_t operation,
        int initial, int replacement, int childPin, const std::shared_ptr<SupervisedForkLease>& proof);
    NativeWorkOutcome prepareSupervisedFork(const NativeWorkContext& context, uint64_t issuer,
        uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image, int parentPin,
        FD& initial, FD& replacement, std::shared_ptr<SupervisedForkLease>& lease);
    NativeWorkOutcome observeSupervisedFork(const NativeWorkContext& context, uint64_t issuer,
        uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image, int parentPin, FD& child);
    NativeWorkOutcome acknowledgeSupervisedFork(const NativeWorkContext& context, uint64_t issuer,
        uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image, int parentPin);
    NativeWorkOutcome completeSupervisedFork(const NativeWorkContext& context, uint64_t issuer,
        uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image, int parentPin);

	int bindInitial(const std::shared_ptr<const RetainedImageMemory>& image);
	int capture(const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
		std::shared_ptr<const RetainedImageMemory>& output);
	NativeWorkOutcome capture(const NativeWorkContext& context,
		const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
		std::shared_ptr<const RetainedImageMemory>& output);
public:
	bool standardObservationEnabled() const noexcept { return _standardObservationEnabled; }
	bool standardDispositionEnabled() const noexcept { return _standardDispositionEnabled; }
	bool holdsCompletion() const noexcept { return _holdCompletion.load(); }
	bool standardPlanEscrowEnabled() const noexcept { return _standardPlanEscrowEnabled; }
	// Selected by trusted startup, never by RPC. Retain this exact plan owner;
	// its existing aliases are escrowed before the loader receives its reply.
	NativeWorkOutcome escrowStandards(const NativeWorkContext& context,
		const SupervisorStandardObservation::Binding& selected,
		const std::shared_ptr<const RetainedImageMemory>& image, const std::shared_ptr<FD>& lifetime,
		const std::shared_ptr<const ExecStandardPlan>& plan, const std::array<FD, 3>& descriptors,
		const Filesystem::ExecStandardDescriptors* bound = nullptr,
		const std::shared_ptr<const NativeNull>& startupNull = {});
private:
	template<class, class, class> friend class ExecTransaction;
	// A failed callback must wake the waiting service even if a receipt
	// still owns this capture. Only the final acknowledgement disarms it.
	struct RepairScope {
		SupervisorIssuedStandards::Endpoints endpoints{};
		std::optional<SupervisorIssuedStandards::CredentialReply> heldCredentials;
		std::optional<SupervisorStandardProtocol::Command> command;
		uint32_t uid = 0, gid = 0;
		FD channel;
		~RepairScope() { if (channel.fd() >= 0) shutdown(channel.fd(), SHUT_RDWR); }
	};
	// Blocking lane only. Request the one post-Confirm stop for this exact
	// escrow. A successful response is not permission to publish credentials.
	NativeWorkOutcome exchangeRepairStop(RepairScope& scope, bool published, const NativeWorkContext& context,
		const SupervisorStandardObservation::Binding& selected,
		const std::shared_ptr<const RetainedImageMemory>& image, const std::shared_ptr<FD>& lifetime,
		const std::shared_ptr<const ExecStandardPlan>& plan,
		const std::shared_ptr<const SupervisorStandardObservation>& receipt);
public:
	// Blocking-lane only. A local preflight refusal sends nothing; uncertain
	// exchanges retire this shared channel for memory and metadata operations.
	int observeStandards(const SupervisorStandardObservation::Binding& selected,
		const std::shared_ptr<const RetainedImageMemory>& image, int lifetimeDescriptor,
		std::shared_ptr<const SupervisorStandardObservation>& output);
	NativeWorkOutcome observeStandards(const NativeWorkContext& context,
		const SupervisorStandardObservation::Binding& selected,
		const std::shared_ptr<const RetainedImageMemory>& image, int lifetimeDescriptor,
		std::shared_ptr<const SupervisorStandardObservation>& output, bool startupIssue = false,
		std::optional<SupervisorStandardProtocol::Command> command = std::nullopt);
	ReplacementImageMemoryCapture(const ReplacementImageMemoryCapture&) = delete;
	ReplacementImageMemoryCapture& operator=(const ReplacementImageMemoryCapture&) = delete;
};
}
#endif
