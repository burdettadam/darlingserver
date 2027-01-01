#ifndef _DARLINGSERVER_RETAINED_IMAGE_MEMORY_HPP_
#define _DARLINGSERVER_RETAINED_IMAGE_MEMORY_HPP_

#include <darlingserver/utility.hpp>
#include <atomic>
#include <darlingserver/capture-policy.hpp>
#include <darlingserver/supervisor-fork-protocol.hpp>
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
class SupervisedForkReplyReceipt;
class SupervisedForkFinalization;
class SupervisedForkLease {
    friend class SupervisedForkReplyReceipt;
    friend class SupervisedForkFinalization;
    friend class SupervisedForkReceiptFixture;
    friend class ReplacementImageMemoryCapture;
    const FD _channel;
    const SupervisorStandardProtocol::Binding _parent;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    // A separate discriminator keeps the inherited birth out of exec metadata.
    const std::optional<SupervisorForkProtocol::InheritedParent> _inherited;
    const std::weak_ptr<const SupervisedForkFinalization> _birth;
    std::shared_ptr<const SupervisedForkFinalization> completedBirth() const noexcept;
#endif
    const uint64_t _issuer, _operation;
    const std::shared_ptr<const RetainedImageMemory> _image;
    FD _initial, _replacement, _child;
    // Set once before the matching lease is published. No descriptor authority.
    std::optional<SupervisorForkProtocol::TerminalNumbers> _parentTerminals;
    // Chosen before publication. A receiver RPC cannot attest direct restoration.
    enum class TerminalMode { Receiver, Restoration };
    const TerminalMode _terminalMode;
    std::atomic<bool> _boundRequested{false};
    enum class Outcome { Unarmed, Pending, ChannelsTaken, Installed, Finalizing, Finalized, Cancelled };
    std::atomic<unsigned> _claimedReplies{0}, _sentReplies{0};
    SupervisorForkProtocol::Frame _finalized{};
    int _finalizedEncoding = -EINVAL;
    const std::shared_ptr<std::atomic<Outcome>> _outcome = std::make_shared<std::atomic<Outcome>>(Outcome::Unarmed);
    using ForkWire = SupervisorForkProtocol;
    int encodeFrame(ForkWire::Phase phase, ForkWire::Frame& output) const noexcept {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        if (_inherited) {
            ForkWire::InheritedFrame frame{};
            if (int error = ForkWire::encodeInherited(*_inherited, _inherited->initial.nativeProcess,
                    _issuer, _operation, phase, frame)) return error;
            std::memcpy(&output, &frame, sizeof(frame));
            return 0;
        }
#endif
        return ForkWire::encode(_parent, _issuer, _operation, phase, output);
    }
    int matchFrame(const ForkWire::Frame& reply, ForkWire::Phase phase) const noexcept {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        if (_inherited) {
            ForkWire::InheritedFrame frame{};
            std::memcpy(&frame, &reply, sizeof(frame));
            return ForkWire::matchInherited(frame, *_inherited, _inherited->initial.nativeProcess,
                _issuer, _operation, phase);
        }
#endif
        return ForkWire::match(reply, _parent, _issuer, _operation, phase);
    }
    SupervisedForkLease(FD channel, const SupervisorStandardProtocol::Binding& parent,
        uint64_t issuer, uint64_t operation, std::shared_ptr<const RetainedImageMemory> image,
        TerminalMode mode = TerminalMode::Receiver):
        _channel(std::move(channel)), _parent(parent), _issuer(issuer), _operation(operation), _image(std::move(image)), _terminalMode(mode) {
        _finalizedEncoding = encodeFrame(ForkWire::Phase::Finalized, _finalized);
    }
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    SupervisedForkLease(FD channel, const SupervisorForkProtocol::InheritedParent& parent,
        const std::weak_ptr<const SupervisedForkFinalization>& birth,
        uint64_t issuer, uint64_t operation, std::shared_ptr<const RetainedImageMemory> image):
        _channel(std::move(channel)), _parent{}, _inherited(parent), _birth(birth), _issuer(issuer),
        _operation(operation), _image(std::move(image)), _terminalMode(TerminalMode::Receiver) {
        _finalizedEncoding = encodeFrame(ForkWire::Phase::Finalized, _finalized);
    }
#endif
    bool validTerminalPlan() const noexcept {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        if (_inherited) return completedBirth() && !_finalizedEncoding && !_parentTerminals && _terminalMode==TerminalMode::Receiver;
#endif
        return _parentTerminals ? SupervisorForkProtocol::validNumbers(*_parentTerminals) :
            _terminalMode != TerminalMode::Restoration;
    }
    void replySent(unsigned role) noexcept {
        const unsigned sent = _sentReplies.fetch_or(role, std::memory_order_acq_rel) | role;
        // Ordinary forks require both original replies. Terminal forks also
        // require successful delivery of the selected terminal RPC reply.
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        // Keep the observation alive across final delivery, never a parent channel.
        const auto birth = completedBirth();
        if (_inherited && !birth) { cancel(); return; }
#endif
        if (!validTerminalPlan()) { cancel(); return; }
        const unsigned terminal = _terminalMode == TerminalMode::Restoration ? 8u : 4u;
        if (sent != (3u | (_parentTerminals ? terminal : 0u))) return;
        auto installed = Outcome::Installed;
        // This CAS is the commitment boundary before publication. If it wins,
        // cancellation through the old lease cannot revoke the receipt while
        // its atomic seqpacket is being sent. Transport failure still closes
        // the transaction explicitly; no failed send can publish Finalized.
        if (!_outcome->compare_exchange_strong(installed, Outcome::Finalizing, std::memory_order_acq_rel)) return;
        if (_finalizedEncoding || send(_channel.fd(), &_finalized, sizeof(_finalized), MSG_DONTWAIT | MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof(_finalized))) {
            _outcome->store(Outcome::Cancelled, std::memory_order_release);
            shutdown(_channel.fd(), SHUT_RDWR);
            return;
        }
        _outcome->store(Outcome::Finalized, std::memory_order_release);
    }
public:
    int preparedTerminals(uint64_t issuer, uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image,
            SupervisorForkProtocol::TerminalNumbers* output) const noexcept {
        if (_outcome->load(std::memory_order_acquire) != Outcome::Pending ||
                _issuer != issuer || _operation != operation || _image != image) return -ESTALE;
        if (!validTerminalPlan() || bool(output) != _parentTerminals.has_value()) return -EPROTO;
        if (output) *output = *_parentTerminals;
        return 0;
    }
    SupervisedForkLease(const SupervisedForkLease&) = delete;
    SupervisedForkLease& operator=(const SupervisedForkLease&) = delete;
    bool active() const noexcept {
        const auto state = _outcome->load(std::memory_order_acquire);
        return state == Outcome::Pending || state == Outcome::ChannelsTaken;
    }
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    bool inheritedMonitor() const noexcept { return _inherited.has_value(); }
    bool matchesMonitor(const std::shared_ptr<const SupervisedForkFinalization>& birth,
            const std::shared_ptr<const RetainedImageMemory>& image) const noexcept {
        return birth && completedBirth() == birth && image && _image == image &&
            !_image.owner_before(image) && !image.owner_before(_image);
    }
    int installedCommandTerminal(uint64_t issuer,uint64_t operation,
            const std::shared_ptr<const RetainedImageMemory>& image,
            SupervisorStandardProtocol::Binding& parent,int& slot) const {
        if (!_parentTerminals || _terminalMode!=TerminalMode::Restoration) return -EOPNOTSUPP;
        if (!installed() || _issuer!=issuer || _operation!=operation || _image!=image ||
                !validTerminalPlan()) return -ESTALE;
        parent=_parent;
        slot=(*_parentTerminals)[2];
        return 0;
    }
#endif
    bool channelsTaken() const noexcept { return _outcome->load(std::memory_order_acquire) == Outcome::ChannelsTaken; }
    bool installed() const noexcept {
        const auto state = _outcome->load(std::memory_order_acquire);
        return state == Outcome::Installed || state == Outcome::Finalizing || state == Outcome::Finalized;
    }
    bool finalized() const noexcept { return _outcome->load(std::memory_order_acquire) == Outcome::Finalized; }
    std::shared_ptr<const SupervisedForkFinalization> finalization() const;
    void cancel() noexcept {
        auto state = _outcome->load(std::memory_order_acquire);
        while (state == Outcome::Pending || state == Outcome::ChannelsTaken || state == Outcome::Installed) {
            if (_outcome->compare_exchange_weak(state, Outcome::Cancelled, std::memory_order_acq_rel)) {
                shutdown(_channel.fd(), SHUT_RDWR);
                return;
            }
        }
    }
    ~SupervisedForkLease() { cancel(); }
};

// An observation-only view of the existing outcome cell. It retains none of
// the lease's socket, channels, image or owner rights and cannot change state.
class SupervisedForkFinalization {
    friend class SupervisedForkLease;
    const std::shared_ptr<const std::atomic<SupervisedForkLease::Outcome>> _outcome;
    const uint64_t _issuer, _operation;
    SupervisedForkFinalization(std::shared_ptr<const std::atomic<SupervisedForkLease::Outcome>> outcome,
            uint64_t issuer, uint64_t operation): _outcome(std::move(outcome)), _issuer(issuer), _operation(operation) {}
public:
    bool completed(uint64_t operation) const noexcept {
        return operation == _operation &&
            _outcome->load(std::memory_order_acquire) == SupervisedForkLease::Outcome::Finalized;
    }
    bool completedBy(uint64_t issuer, uint64_t operation) const noexcept {
        return issuer == _issuer && completed(operation);
    }
    // The Finalizing CAS irrevocably commits all required reply sends before
    // the packet becomes visible. Its observer may run before the sender's
    // final store; send failure still invalidates this proof at every recheck.
    bool committed() const noexcept {
        const auto state = _outcome->load(std::memory_order_acquire);
        return state == SupervisedForkLease::Outcome::Finalizing || state == SupervisedForkLease::Outcome::Finalized;
    }
};
inline std::shared_ptr<const SupervisedForkFinalization> SupervisedForkLease::finalization() const {
    return std::shared_ptr<const SupervisedForkFinalization>(new SupervisedForkFinalization(_outcome, _issuer, _operation));
}

#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
inline std::shared_ptr<const SupervisedForkFinalization> SupervisedForkLease::completedBirth() const noexcept {
    auto birth = _birth.lock();
    if (!_inherited || !birth || !birth->completed(_inherited->birthOperation)) return {};
    return birth;
}
#endif

// Owns one actual RPC reply, including deferred and silently abandoned
// Messages. Callbacks may run under the queue lock: no Process/capture owners,
// allocation, waits or locks are used after construction.
class SupervisedForkReplyReceipt {
public:
    enum class Role : unsigned { ParentReady = 1, Checkin = 2, TerminalReceiver = 4, TerminalRestored = 8 };
private:
    const std::shared_ptr<SupervisedForkLease> _lease;
    const unsigned _role;
    std::atomic<bool> _resolved{false};
    SupervisedForkReplyReceipt(std::shared_ptr<SupervisedForkLease> lease, Role role):
        _lease(std::move(lease)), _role(static_cast<unsigned>(role)) {}
public:
    static int create(const std::shared_ptr<SupervisedForkLease>& lease, Role role,
            std::shared_ptr<SupervisedForkReplyReceipt>& output) {
        const unsigned bit = static_cast<unsigned>(role);
        if (output || !lease || (bit != 1 && bit != 2 && bit != 4)) return -EINVAL;
        if (role == Role::TerminalReceiver && (!lease->_parentTerminals ||
                lease->_terminalMode != SupervisedForkLease::TerminalMode::Receiver ||
                lease->_outcome->load(std::memory_order_acquire) != SupervisedForkLease::Outcome::Pending)) {
            lease->cancel(); return -ESTALE;
        }
        if ((!lease->active() && !lease->installed()) || (role == Role::Checkin && !lease->installed())) {
            lease->cancel(); return -ESTALE;
        }
        return claim(lease, role, output);
    }
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
private:
    friend class ReplacementImageMemoryCapture;
    friend class SupervisedForkReceiptFixture;
    // Called only after an authenticated supervisor exchange. Claiming a
    // receipt never counts as sending the corresponding guest RPC reply.
    static int restored(const std::shared_ptr<SupervisedForkLease>& lease,
            const SupervisorForkProtocol::RestorationReceipt& proof,
            std::shared_ptr<SupervisedForkReplyReceipt>& output) {
        if (!lease || output) return -EINVAL;
        if (lease->_terminalMode != SupervisedForkLease::TerminalMode::Restoration ||
                !lease->_parentTerminals ||
                lease->_outcome->load(std::memory_order_acquire) != SupervisedForkLease::Outcome::Pending ||
                SupervisorForkProtocol::matchRestoration(proof, lease->_parent, lease->_issuer,
                    lease->_operation, *lease->_parentTerminals)) {
            lease->cancel();
            return -ESTALE;
        }
        return claim(lease, Role::TerminalRestored, output);
    }
#endif
private:
    static int claim(const std::shared_ptr<SupervisedForkLease>& lease, Role role,
            std::shared_ptr<SupervisedForkReplyReceipt>& output) {
        const unsigned bit = static_cast<unsigned>(role);
        if (lease->_claimedReplies.fetch_or(bit, std::memory_order_acq_rel) & bit) {
            lease->cancel(); return -EALREADY;
        }
        try { output.reset(new SupervisedForkReplyReceipt(lease, role)); }
        catch (const std::bad_alloc&) { lease->cancel(); return -ENOMEM; }
        return 0;
    }
public:
    void sent() noexcept {
        if (!_resolved.exchange(true, std::memory_order_acq_rel)) _lease->replySent(_role);
    }
    void failed() noexcept {
        if (!_resolved.exchange(true, std::memory_order_acq_rel)) _lease->cancel();
    }
    ~SupervisedForkReplyReceipt() { failed(); }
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
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    bool _commandTerminalAttempted = false;
    std::weak_ptr<const RetainedImageMemory> _initialCommandImage;
    struct InstalledOrigin {
        SupervisorForkProtocol::InheritedParent parent;
        std::weak_ptr<const SupervisedForkFinalization> finalization;
    };
    std::optional<InstalledOrigin> _installedOrigin;
    // The capture is single-use. Only the process owner publishes completion
    // after rechecking credentials and retirement under all three owner locks.
    std::atomic<uint64_t> _confirmedTerminalBirth{0};
    bool currentInstalledOrigin(const std::shared_ptr<const RetainedImageMemory>& image,
        const std::shared_ptr<const SupervisedForkFinalization>& birth) const noexcept;
#endif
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
        std::shared_ptr<const std::atomic<SupervisedForkLease::Outcome>> outcome;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        std::optional<SupervisedForkLease::TerminalMode> terminalDelivered;
#endif

    };
    std::optional<SupervisedFork> _supervisedFork;
    bool currentForkLease(const SupervisedForkLease& lease,
        const std::shared_ptr<const RetainedImageMemory>& image) const;
    uint64_t _lastSupervisedFork = 0;
    std::atomic<uint64_t> _forkReadySequence{0};
    std::atomic<uint64_t> _ordinaryForkReadySequence{0};
    int checkForkParent(const std::shared_ptr<const RetainedImageMemory>& image, int parentPin) const;
    int prepareSupervisedChildChannels(pid_t child, uint64_t issuer, uint64_t operation,
        int initial, int replacement, int childPin, const std::shared_ptr<SupervisedForkLease>& proof);
    NativeWorkOutcome prepareSupervisedFork(const NativeWorkContext& context, uint64_t issuer,
        uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image, int parentPin, bool invokingIdentity,
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        const std::shared_ptr<const SupervisedForkFinalization>& monitorBirth,
#endif
        FD& initial, FD& replacement, std::shared_ptr<SupervisedForkLease>& lease);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    NativeWorkOutcome receiveInstalledCommandTerminal(const NativeWorkContext& context,
        const SupervisorStandardProtocol::Binding& parent,uint64_t issuer,uint64_t operation,
        uint64_t childIdentity,int slot,const std::shared_ptr<const RetainedImageMemory>& image,
        int childPin,int commandIdentity,const std::shared_ptr<const SupervisedForkFinalization>& finalization,
        FD& output);
    NativeWorkOutcome confirmParentRestoration(const NativeWorkContext& context, uint64_t issuer,
        uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image, int parentPin,
        const std::shared_ptr<SupervisedForkLease>& lease, std::shared_ptr<SupervisedForkReplyReceipt>& receipt);
    NativeWorkOutcome relayParentReceiver(const NativeWorkContext& context, uint64_t issuer,
        uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image, int parentPin,
        FD sender, FD receiver);
#endif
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
