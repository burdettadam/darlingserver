#include <darlingserver/capture-policy.hpp>
#include <darlingserver/native-proc-record.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/supervisor-fork-protocol.hpp>
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/exec-startup.h>
#include <darlingserver/exec-standard-plan.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <linux/magic.h>
#include <new>
#include <poll.h>
#include <memory>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

using namespace DarlingServer;

int RetainedImageMemory::supervisorStatus() const noexcept {
	return SupervisorTransport::supervisorStatus(_supervisorLifetime.fd());
}

DarlingServer::RetainedImageMemory::Delivery DarlingServer::RetainedImageMemory::deliver(
	uintptr_t address, const std::vector<uint8_t>& bytes) const noexcept {
	return deliver(address, bytes.data(), bytes.size());
}

RetainedImageMemory::Delivery RetainedImageMemory::deliver(
	uintptr_t address, const uint8_t* bytes, size_t length) const noexcept {
	if (!length) return {};
	constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
	if (address > maximum || length > maximum - address ||
		length > static_cast<size_t>(std::numeric_limits<ssize_t>::max()))
		return {0, -EOVERFLOW};
	if (int error = supervisorStatus()) return {0, error};
	const ssize_t count = pwrite(_memory.fd(), bytes, length, static_cast<off_t>(address));
	if (count < 0) {
		const int error = errno;
		// This descriptor names memory, not file data. An unavailable first
		// destination is EIO on this native interface and a guest memory fault.
		return {0, error == EIO ? -EFAULT : -error};
	}
	// A nonempty transfer into a retained address space with no remaining
	// users returns zero. It is not source-file EOF and must not be accepted.
	if (count == 0) return {0, -ESRCH};
	if (static_cast<size_t>(count) > length) return {0, -EIO};
	return {static_cast<size_t>(count), 0};
}

int RetainedImageMemory::validateMemory(int descriptor) {
	return NativeImageMemory::validate(descriptor, O_WRONLY);
}

namespace {
using Clock = std::chrono::steady_clock;
constexpr auto captureTimeout = SupervisorTransport::timeout;

// The old integer entry points have no cancellation predicate. Keep their
// existing timeout errno while the new entry points preserve a typed stop.
int uncancelledTransportStatus(const NativeWorkOutcome& outcome) noexcept {
	return outcome.stop == NativeWorkStop::TimedOut ? -ETIMEDOUT : outcome.error;
}

// This describes an unusable transport for a later call, not the cancellation
// result returned to the stopped caller. No canceled exchange is cached as 0.
int retiredTransportStatus(const NativeWorkOutcome& outcome) noexcept {
	if (outcome.error) return outcome.error;
	if (outcome.stop == NativeWorkStop::TimedOut) return -ETIMEDOUT;
	return outcome.stop == NativeWorkStop::Cancelled ? -EPIPE : 0;
}

}

NativeWorkOutcome RetainedImageMemory::exchangeCaptureOnChannel(const NativeWorkContext& context,
	int channel, const struct ucred& supervisor, const CaptureBinding& selected,
	int lifetimeDescriptor, Image& output, bool& exchangeStarted, SupervisorMemoryMode mode) {
	exchangeStarted = false;
	if (mode != SupervisorMemoryMode::WriteOnly && mode != SupervisorMemoryMode::IndependentReadWrite)
		return {-EINVAL};
	const bool paired = mode == SupervisorMemoryMode::IndependentReadWrite;
	CaptureBinding received{};
	SupervisorMemoryProtocol::Pair requestPair{}, responsePair{};
	if (paired) {
		if (int error = SupervisorMemoryProtocol::encode(selected, requestPair)) return {error};
	}
	SupervisorTransport::Reply reply;
	if (auto outcome = SupervisorTransport::exchange(context, channel, supervisor,
		paired ? static_cast<const void*>(&requestPair) : &selected, paired ? sizeof(requestPair) : sizeof(selected),
		paired ? static_cast<void*>(&responsePair) : &received, paired ? sizeof(responsePair) : sizeof(received),
		paired ? 2 : 1, lifetimeDescriptor, reply, exchangeStarted,
		paired ? SupervisorTransport::ReplyKind::IndependentMemoryPair :
			SupervisorTransport::ReplyKind::ExistingProtocol); !outcome.succeeded())
		return outcome;
	if (paired) {
		if (int error = SupervisorMemoryProtocol::decode(responsePair, requestPair)) return {error};
	} else if (std::memcmp(&received, &selected, sizeof(selected))) return {-EPROTO};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (int error = validateMemory(reply.first.fd())) return {error};
	Image candidate;
	try {
		std::shared_ptr<const RetainedImageReadMemory> read;
		if (paired) {
			struct stat writeState{}, readState{};
			if (fstat(reply.first.fd(), &writeState) || fstat(reply.second.fd(), &readState)) return {-errno};
			// Necessary descriptor correlation only. Same-mm provenance still
			// requires the issuer's continuously held generation reservation.
			if (writeState.st_dev != readState.st_dev || writeState.st_ino != readState.st_ino) return {-ESTALE};
			int duplicate;
			do { duplicate = fcntl(reply.peer.fd(), F_DUPFD_CLOEXEC, 3); } while (duplicate < 0 && errno == EINTR);
			if (duplicate < 0) return {-errno};
			if (int error = RetainedImageReadMemory::prepare(std::move(reply.second), FD(duplicate), selected, read))
				return {error};
		}
		candidate.reset(new RetainedImageMemory(std::move(reply.first), std::move(reply.peer),
			selected.processIdentity, selected.imageSequence, mode, std::move(read)));
	} catch (const std::bad_alloc&) { return {-ENOMEM}; }
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (lifetimeDescriptor >= 0) {
		if (int error = processLifetimeStatus(lifetimeDescriptor)) return {error};
	}
	if (int error = candidate->supervisorStatus()) return {error};
	output = std::move(candidate);
	return {};
}

NativeWorkOutcome RetainedImageMemory::CaptureState::capture(const NativeWorkContext& budget,
	FD& channel, const struct ucred& supervisor, const CaptureBinding& selected,
	int lifetimeDescriptor, Image& output, SupervisorMemoryMode mode) {
	if (mode != SupervisorMemoryMode::WriteOnly && mode != SupervisorMemoryMode::IndependentReadWrite)
		return {-EINVAL};
	if (configuredMode && *configuredMode != mode) return {-ESTALE};
	if (!configuredMode) configuredMode = mode;
	if (binding && selected.imageSequence <= binding->imageSequence) {
		if (std::memcmp(&*binding, &selected, sizeof(selected))) return {-ESTALE};
		if (error) return {error};
		auto retained = image.lock();
		if (!retained) return {-ESTALE};
		if (retained->_mode != mode ||
			(mode == SupervisorMemoryMode::IndependentReadWrite && !retained->_read)) return {-ESTALE};
		if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
		if (int failure = processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor))
			return {failure};
		if (int failure = retained->supervisorStatus()) return {failure};
		if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
		output = std::move(retained);
		return {};
	}
	if (error) return {error};
	if (channelError) return {channelError};
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
	NativeWorkOutcome outcome{processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor)};
	Image candidate;
	bool started = false;
	if (outcome.succeeded())
		outcome = exchangeCaptureOnChannel(budget, channel.fd(), supervisor, selected,
			lifetimeDescriptor, candidate, started, mode);
	// A stop before any send preserves the channel and the preceding receipt.
	// After an uncertain send a late reply cannot be reused for another image.
	if (outcome.stop != NativeWorkStop::None && !started) return outcome;
	binding = selected;
	error = retiredTransportStatus(outcome);
	image = candidate;
	if (selected.format == 1 || error) channel = FD();
	if (outcome.succeeded()) output = std::move(candidate);
	return outcome;
}

NativeWorkOutcome RetainedImageMemory::exchangeStandardsOnChannel(const NativeWorkContext& context,
	int channel, const struct ucred& supervisor,
	const SupervisorStandardObservation::Binding& selected, int lifetimeDescriptor,
	SupervisorStandardObservation::Slots& output, bool& exchangeStarted, FD& supervisorLifetime,
	std::array<FD, 3>* startupSources, const SupervisorStandardProtocol::Command* command) {
	exchangeStarted = false;
	if (startupSources && selected.phase != dserver_exec_startup_admit) return {-EINVAL};
	using Protocol = SupervisorStandardProtocol;
	Protocol::CommandRequest request{};
	if (command) {
		if (!startupSources) return {-EINVAL};
		if (int error = Protocol::encodeCommand(selected, *command, request)) return {error};
	} else if (int error = Protocol::encode(selected, request.header, startupSources != nullptr)) return {error};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	Protocol::Response response{};
	SupervisorTransport::Reply reply;
	if (auto outcome = SupervisorTransport::exchange(context, channel, supervisor, &request,
		command ? sizeof(request) : sizeof(request.header), &response, sizeof(response), startupSources ? 3 : 0, lifetimeDescriptor, reply, exchangeStarted,
		startupSources ? SupervisorTransport::ReplyKind::StartupStandards :
			SupervisorTransport::ReplyKind::ExistingProtocol); !outcome.succeeded())
		return outcome;
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	Protocol::Slots candidate{};
	if (int error = Protocol::decode(request.header, response, candidate)) return {error};
	if (int error = processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor)) return {error};
	if (int error = SupervisorTransport::supervisorStatus(reply.peer.fd())) return {error};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (startupSources) {
		*startupSources = std::move(reply.streams);
	}
	supervisorLifetime = std::move(reply.peer);
	output = candidate;
	return {};
}

int InitialImageMemoryCapture::prepare(pid_t process, FD channel, const struct ucred& supervisor,
	std::shared_ptr<InitialImageMemoryCapture>& output, SupervisorMemoryMode mode) {
	if (process <= 0) return -EINVAL;
	if (mode != SupervisorMemoryMode::WriteOnly && mode != SupervisorMemoryMode::IndependentReadWrite) return -EINVAL;
	if (int error = SupervisorTransport::prepareChannel(channel.fd(), supervisor)) return error;
	try {
		if (int error = NativeImageMemory::nonforcingPolicy()) return error;
		auto candidate = std::shared_ptr<InitialImageMemoryCapture>(
			new InitialImageMemoryCapture(process, std::move(channel), supervisor, mode));
		output = std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int InitialImageMemoryCapture::capture(const RetainedImageMemory::CaptureBinding& selected,
	int lifetimeDescriptor, std::shared_ptr<const RetainedImageMemory>& output) {
	return uncancelledTransportStatus(capture(NativeWorkContext{}, selected, lifetimeDescriptor, output));
}

NativeWorkOutcome InitialImageMemoryCapture::capture(const NativeWorkContext& context,
	const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
	std::shared_ptr<const RetainedImageMemory>& output) {
	const auto budget = context.withDeadline(Clock::now() + captureTimeout);
	if (!selected.initialFor(_nativeProcess)) return {-ESTALE};
	std::unique_lock lock(_mutex, std::defer_lock);
	if (auto outcome = budget.lock(lock); !outcome.succeeded()) return outcome;
	return _capture.capture(budget, _channel, _supervisor, selected, lifetimeDescriptor, output, _mode);
}

int ReplacementImageMemoryCapture::prepare(pid_t process, FD channel, const struct ucred& supervisor,
	std::shared_ptr<ReplacementImageMemoryCapture>& output, bool observeStandardDescriptors,
	bool disposeStandardDescriptors, SupervisorMemoryMode mode, bool escrowStandardPlans) {
	if (process <= 0 || (disposeStandardDescriptors && !observeStandardDescriptors) ||
		(escrowStandardPlans && !disposeStandardDescriptors)) return -EINVAL;
	if (mode != SupervisorMemoryMode::WriteOnly && mode != SupervisorMemoryMode::IndependentReadWrite) return -EINVAL;
	if (int error = SupervisorTransport::prepareChannel(channel.fd(), supervisor)) return error;
	try {
		if (int error = NativeImageMemory::nonforcingPolicy()) return error;
		auto candidate = std::shared_ptr<ReplacementImageMemoryCapture>(
			new ReplacementImageMemoryCapture(process, std::move(channel), supervisor,
				observeStandardDescriptors, disposeStandardDescriptors, mode, escrowStandardPlans));
		output = std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int ReplacementImageMemoryCapture::prepareForkChannels(pid_t process, uint64_t identity,
	int initial, int replacement) {
	// An escrow-enabled child needs its own independently selected launch.
	if (_standardPlanEscrowEnabled) return -EOPNOTSUPP;
	// The caller can hold the parent Process lock. Never wait for an exchange.
	std::unique_lock lock(_mutex, std::try_to_lock);
	if (!lock) return -EAGAIN;
	if (_supervisedFork) return -EBUSY;
	if (_nativeProcess != process || !_processIdentity || _processIdentity != identity ||
		_channel.fd() < 0 || _capture.error || _capture.channelError) return -ESTALE;
	return SupervisorTransport::prepareChannelPair(initial, replacement, _supervisor, _channel.fd());
}

int ReplacementImageMemoryCapture::checkForkParent(
        const std::shared_ptr<const RetainedImageMemory>& image, int parentPin) const {
    if (!image || parentPin < 0) return -EINVAL;
    if (_capture.error) return _capture.error;
    if (_capture.channelError) return _capture.channelError;
    if (int error = image->supervisorStatus()) return error;
    int pid = -1;
    if (int error = NativePidfd::query(parentPin, pid)) return error;
    return pid == _nativeProcess ? 0 : -ESTALE;
}

int ReplacementImageMemoryCapture::prepareSupervisedChildChannels(pid_t child, uint64_t issuer,
        uint64_t operation, int initial, int replacement, int childPin,
        const std::shared_ptr<SupervisedForkLease>& proof) {
    // These pins are written before Bound is sent. The caller holds this
    // immutable receipt, so check-in never waits behind the parent's exchange.
    if (!proof || !proof->_boundRequested.load(std::memory_order_acquire) || !proof->active() ||
            proof->_issuer != issuer || proof->_operation != operation || !proof->_image) return -ESTALE;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    if (proof->_inherited) {
        const auto& initialImage = proof->_inherited->initial;
        if (!proof->validTerminalPlan() || !initialImage.initialFor(_nativeProcess) ||
                !proof->_image->matches(initialImage.processIdentity, 0)) return -ESTALE;
    } else
#endif
    if (proof->_parent.nativeProcess != _nativeProcess ||
            !proof->_image->matches(proof->_parent.processIdentity, proof->_parent.imageSequence))
        return -ESTALE;
    int native = -1;
    if (int error = NativePidfd::query(proof->_child.fd(), native, _nativeProcess)) return error;
    if (native != child) return -ESTALE;
    if (int error = ExecNativeObservers::matchProcessPins(proof->_child.fd(), childPin, child)) return error;
    const int supplied[]{initial, replacement};
    const int original[]{proof->_initial.fd(), proof->_replacement.fd()};
    for (unsigned i = 0; i < 2; ++i) {
        uint64_t expected = 0, actual = 0;
        socklen_t length = sizeof(expected);
        if (getsockopt(original[i], SOL_SOCKET, SO_COOKIE, &expected, &length)) return -errno;
        if (length != sizeof(expected)) return -EPROTO;
        length = sizeof(actual);
        if (getsockopt(supplied[i], SOL_SOCKET, SO_COOKIE, &actual, &length)) return -errno;
        if (length != sizeof(actual) || expected != actual) return -ESTALE;
    }
    if (int error = SupervisorTransport::prepareChannelPair(initial, replacement, _supervisor, proof->_channel.fd()))
        return error;
    if (!proof->active()) return -EPIPE;
    auto available = SupervisedForkLease::Outcome::Pending;
    if (!proof->_outcome->compare_exchange_strong(available, SupervisedForkLease::Outcome::ChannelsTaken,
            std::memory_order_acq_rel))
        return available == SupervisedForkLease::Outcome::Cancelled ? -EPIPE : -EALREADY;
    return proof->active() ? 0 : -EPIPE;
}

#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
// Called with the capture mutex held. A completed birth must belong to the
// same initial image that received the command terminal on this channel.
bool ReplacementImageMemoryCapture::currentInstalledOrigin(
        const std::shared_ptr<const RetainedImageMemory>& image,
        const std::shared_ptr<const SupervisedForkFinalization>& birth) const noexcept {
    if (!_installedOrigin || !image || !birth || _capture.binding || _capture.error || _capture.channelError ||
            !_standardPlanEscrowEnabled || !_standardObservationEnabled || !_standardDispositionEnabled ||
            !_holdCompletion.load(std::memory_order_acquire) || _issuedPhase.accepted) return false;
    const auto original = _initialCommandImage.lock();
    const auto finalized = _installedOrigin->finalization.lock();
    const auto& parent = _installedOrigin->parent;
    return finalized == birth && !birth.owner_before(finalized) && !finalized.owner_before(birth) &&
        _confirmedTerminalBirth.load(std::memory_order_acquire) == parent.birthOperation &&
        birth->completed(parent.birthOperation) && parent.initial.initialFor(_nativeProcess) &&
        _processIdentity == parent.initial.processIdentity && image->matches(_processIdentity, 0) &&
        original == image && !original.owner_before(image) && !image.owner_before(original);
}
#endif

bool ReplacementImageMemoryCapture::currentForkLease(const SupervisedForkLease& lease,
        const std::shared_ptr<const RetainedImageMemory>& image) const {
    if (!_supervisedFork || lease._issuer != _supervisedFork->issuer ||
            lease._operation != _supervisedFork->operation || lease._image != image ||
            lease._image.owner_before(image) || image.owner_before(lease._image)) return false;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    if (lease._inherited) {
        if (!currentInstalledOrigin(image, lease.completedBirth()) || !lease.validTerminalPlan()) return false;
        const auto& parent = *lease._inherited;
        return parent.initial.initialFor(_nativeProcess) && parent.initial.processIdentity == _processIdentity &&
            parent.birthOperation == _installedOrigin->parent.birthOperation && !_supervisedFork->terminalDelivered;
    }
#endif
    return SupervisorStandardProtocol::validBinding(lease._parent) &&
        SupervisorStandardProtocol::sameBinding(lease._parent, _supervisedFork->parent) &&
        currentStandardImage(_supervisedFork->parent, image);
}

NativeWorkOutcome ReplacementImageMemoryCapture::prepareSupervisedFork(const NativeWorkContext& context,
        uint64_t issuer, uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image,
        int parentPin, bool invokingIdentity,
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        const std::shared_ptr<const SupervisedForkFinalization>& monitorBirth,
#endif
        FD& initial, FD& replacement, std::shared_ptr<SupervisedForkLease>& outputLease) {
    if (&initial == &replacement || initial.fd() >= 0 || replacement.fd() >= 0 || parentPin < 0 || outputLease) return {-EINVAL};
    const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + captureTimeout);
    std::unique_lock lock(_mutex, std::defer_lock);
    if (auto result = budget.lock(lock); !result.succeeded()) return result;
    if (int error = checkForkParent(image, parentPin)) return {error};
    using Wire = SupervisorForkProtocol;
    const auto& command = _standardPhases[0];
    const auto& parent = _issuedPhase.binding;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    if (monitorBirth) {
        if (!currentInstalledOrigin(image, monitorBirth) || command.command || _supervisedFork ||
                operation <= _lastSupervisedFork) return {-ESTALE};
    } else
#endif
    {
        if (!_standardPlanEscrowEnabled || !_standardObservationEnabled || !_standardDispositionEnabled ||
                !_holdCompletion.load() || !_issuedPhase.accepted || _issuedPhase.stop != IssuedPhase::Stop::Spent)
            return {-EPERM};
        if (!parent.imageSequence || !SupervisorStandardProtocol::sameBinding(command.binding, parent))
            return {-ESTALE};
        if (command.command) {
            if (_forkReadySequence.load(std::memory_order_acquire) != parent.imageSequence) return {-ESTALE};
            SupervisorStandardProtocol::CommandRequest selectedCommand{};
            if (int error = SupervisorStandardProtocol::encodeCommand(parent, *command.command, selectedCommand))
                return {error};
        } else {
            if (_ordinaryForkReadySequence.load(std::memory_order_acquire) != parent.imageSequence) return {-ESTALE};
            if (!invokingIdentity) return {-EPERM};
        }
        if (_supervisedFork) {
            if (_supervisedFork->outcome && _supervisedFork->outcome->load(std::memory_order_acquire) ==
                    SupervisedForkLease::Outcome::Finalized) _supervisedFork.reset();
        }
        if (!currentStandardImage(parent, image) || _supervisedFork || operation <= _lastSupervisedFork)
            return {-ESTALE};
    }
    Wire::Frame request{}, response{};
    SupervisorTransport::Reply reply;
    bool started = false;
    FD guard(fcntl(_channel.fd(), F_DUPFD_CLOEXEC, 3));
    if (guard.fd() < 0) return {-errno};
    std::shared_ptr<SupervisedForkLease> lease;
    using Mode = SupervisedForkLease::TerminalMode;
    auto mode = Mode::Receiver;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    if (command.command) mode = Mode::Restoration;
#endif
    try {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        if (monitorBirth)
            lease.reset(new SupervisedForkLease(std::move(guard), _installedOrigin->parent, monitorBirth,
                issuer, operation, image));
        else
#endif
            lease.reset(new SupervisedForkLease(std::move(guard), parent, issuer, operation, image, mode));
    }
    catch (const std::bad_alloc&) { return {-ENOMEM}; }
    if (int error = lease->encodeFrame(Wire::Phase::Prepare, request)) return {error};
    _lastSupervisedFork = operation;
    lease->_outcome->store(SupervisedForkLease::Outcome::Pending, std::memory_order_release);
    void* packet = &response;
    size_t packetSize = sizeof(response);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    Wire::RestorationPrepared prepared{};
    if (command.command) {
        packet = &prepared;
        packetSize = sizeof(prepared);
    }
#endif
    auto result = SupervisorTransport::exchange(budget, _channel.fd(), _supervisor,
        &request, sizeof(request), packet, packetSize, 2, parentPin, reply, started);
    if (result.succeeded()) {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        if (command.command) {
            Wire::TerminalNumbers numbers{};
            if (int error = Wire::decodeTerminals(prepared, parent, issuer, operation, numbers)) result = {error};
            else lease->_parentTerminals = numbers;
        } else
#endif
        if (int error = lease->matchFrame(response, Wire::Phase::Prepared)) result = {error};
    }
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    if (result.succeeded() && monitorBirth) {
        result = {checkForkParent(image, parentPin)};
        if (result.succeeded() && !currentInstalledOrigin(image, monitorBirth)) result = {-ESTALE};
    }
#endif
    if (result.succeeded()) result = budget.checkpoint();
    if (!result.succeeded()) {
        if (started) {
            _capture.channelError = retiredTransportStatus(result);
            if (_channel.fd() >= 0) shutdown(_channel.fd(), SHUT_RDWR);
        }
        if (!started) lease->_outcome->store(SupervisedForkLease::Outcome::Unarmed, std::memory_order_release);
        return result;
    }
    SupervisedFork pending{lease->_parent, issuer, operation, false, false, lease, lease->_outcome};
    lease->_initial = FD(fcntl(reply.first.fd(), F_DUPFD_CLOEXEC, 3));
    if (lease->_initial.fd() < 0) { _capture.channelError = -errno; lease->cancel(); return {_capture.channelError}; }
    lease->_replacement = FD(fcntl(reply.second.fd(), F_DUPFD_CLOEXEC, 3));
    if (lease->_replacement.fd() < 0) { _capture.channelError = -errno; lease->cancel(); return {_capture.channelError}; }
    _supervisedFork.emplace(std::move(pending));
    outputLease = std::move(lease);
    initial = std::move(reply.first);
    replacement = std::move(reply.second);
    return {};
}

#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
NativeWorkOutcome ReplacementImageMemoryCapture::receiveInstalledCommandTerminal(
        const NativeWorkContext& context,const SupervisorStandardProtocol::Binding& parent,
        uint64_t issuer,uint64_t operation,uint64_t childIdentity,int slot,
        const std::shared_ptr<const RetainedImageMemory>& image,int childPin,int commandIdentity,
        const std::shared_ptr<const SupervisedForkFinalization>& finalization,FD& output) {
    if (output || !image || !finalization) return {-EINVAL};
    const auto budget=context.withDeadline(NativeWorkContext::Clock::now()+captureTimeout);
    std::unique_lock lock(_mutex,std::defer_lock);
    if (auto result=budget.lock(lock); !result.succeeded()) return result;
    auto current=[&]() -> int {
        if (!finalization->committed() || !childIdentity || !image->matches(childIdentity,0) ||
                _initialCommandImage.lock()!=image || _capture.binding || _processIdentity!=childIdentity ||
                !_standardPlanEscrowEnabled || !_holdCompletion.load(std::memory_order_acquire))
            return -ESTALE;
        return checkForkParent(image,childPin);
    };
    if (_commandTerminalAttempted) return {-EALREADY};
    if (int error=current()) return {error};
    _commandTerminalAttempted=true;
    bool started=false;
    FD pending;
    auto result=SupervisorTransport::receiveCommandTerminal(budget,_channel.fd(),_supervisor,
        parent,issuer,operation,_nativeProcess,childIdentity,slot,childPin,commandIdentity,pending,started);
    if (result.succeeded()) result=budget.checkpoint();
    if (result.succeeded()) result={current()};
    if (!result.succeeded()) {
        if (started) {
            _capture.channelError=retiredTransportStatus(result);
            if (_channel) shutdown(_channel.fd(),SHUT_RDWR);
        }
        return result;
    }
    // Record success only after both the transport and the post-exchange
    // identity checks. An attempted receipt is not an installed origin.
    _installedOrigin=InstalledOrigin{{{1,_nativeProcess,childIdentity,0},operation},finalization};
    output=std::move(pending);
    return {};
}

NativeWorkOutcome ReplacementImageMemoryCapture::confirmParentRestoration(const NativeWorkContext& context,
        uint64_t issuer, uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image,
        int parentPin, const std::shared_ptr<SupervisedForkLease>& lease,
        std::shared_ptr<SupervisedForkReplyReceipt>& receipt) {
    using Mode = SupervisedForkLease::TerminalMode;
    if (!lease || receipt) return {-EINVAL};
    const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + captureTimeout);
    std::unique_lock lock(_mutex, std::defer_lock);
    if (auto result = budget.lock(lock); !result.succeeded()) return result;
    if (int error = checkForkParent(image, parentPin)) return {error};
    if (!_supervisedFork || _supervisedFork->lease.lock() != lease ||
            _supervisedFork->issuer != issuer || _supervisedFork->operation != operation ||
            _supervisedFork->birthObserved || _supervisedFork->terminalDelivered ||
            lease->_terminalMode != Mode::Restoration ||
            !currentStandardImage(_supervisedFork->parent, image)) {
        lease->cancel();
        return {-ESTALE};
    }
    SupervisorForkProtocol::TerminalNumbers slots{};
    if (int error = lease->preparedTerminals(issuer, operation, image, &slots)) {
        lease->cancel();
        return {error};
    }
    bool started = false;
    SupervisorForkProtocol::RestorationReceipt proof{};
    auto result = SupervisorTransport::confirmRestoration(budget, _channel.fd(), _supervisor,
        _supervisedFork->parent, issuer, operation, parentPin, slots, proof, started);
    if (result.succeeded()) result = budget.checkpoint();
    if (result.succeeded()) result = {checkForkParent(image, parentPin)};
    if (result.succeeded()) result = {SupervisedForkReplyReceipt::restored(lease, proof, receipt)};
    if (!result.succeeded()) {
        if (started) {
            _capture.channelError = retiredTransportStatus(result);
            if (_channel.fd() >= 0) shutdown(_channel.fd(), SHUT_RDWR);
        }
        lease->cancel();
        return result;
    }
    _supervisedFork->terminalDelivered = Mode::Restoration;
    return {};
}

NativeWorkOutcome ReplacementImageMemoryCapture::relayParentReceiver(const NativeWorkContext& context,
        uint64_t issuer, uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image,
        int parentPin, FD sender, FD receiver) {
    const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + captureTimeout);
    std::unique_lock lock(_mutex, std::defer_lock);
    if (auto result = budget.lock(lock); !result.succeeded()) return result;
    if (int error = checkForkParent(image, parentPin)) return {error};
    if (!_supervisedFork || _supervisedFork->issuer != issuer || _supervisedFork->operation != operation ||
            _supervisedFork->birthObserved || _supervisedFork->terminalDelivered ||
            !currentStandardImage(_supervisedFork->parent, image)) return {-ESTALE};
    auto lease = _supervisedFork->lease.lock();
    if (!lease) return {-EPIPE};
    if (lease->_terminalMode != SupervisedForkLease::TerminalMode::Receiver) {
        lease->cancel();
        return {-EPROTO};
    }
    using Wire = SupervisorForkProtocol;
    Wire::TerminalNumbers slots{};
    if (int error = lease->preparedTerminals(issuer, operation, image, &slots)) return {error};
    const auto& parent = _supervisedFork->parent;
    bool started = false;
    auto result = SupervisorTransport::exchangeParentReceiver(budget, _channel.fd(), _supervisor,
        parent, issuer, operation, parentPin, std::move(sender), std::move(receiver), started);
    if (result.succeeded()) result = budget.checkpoint();
    if (result.succeeded() && !lease->active()) result = {-EPIPE};
    if (!result.succeeded()) {
        if (started) {
            _capture.channelError = retiredTransportStatus(result);
            if (_channel.fd() >= 0) shutdown(_channel.fd(), SHUT_RDWR);
        }
        lease->cancel();
        return result;
    }
    _supervisedFork->terminalDelivered = SupervisedForkLease::TerminalMode::Receiver;
    return {};
}
#endif

NativeWorkOutcome ReplacementImageMemoryCapture::observeSupervisedFork(const NativeWorkContext& context,
        uint64_t issuer, uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image,
        int parentPin, FD& child) {
    if (child.fd() >= 0 || parentPin < 0) return {-EINVAL};
    const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + captureTimeout);
    std::unique_lock lock(_mutex, std::defer_lock);
    if (auto result = budget.lock(lock); !result.succeeded()) return result;
    if (int error = checkForkParent(image, parentPin)) return {error};
    if (!_supervisedFork || _supervisedFork->issuer != issuer || _supervisedFork->operation != operation ||
            _supervisedFork->birthObserved)
        return {-ESTALE};
    auto lease = _supervisedFork->lease.lock();
    if (!lease || !lease->active()) return {-EPIPE};
    using Wire = SupervisorForkProtocol;
    Wire::Frame request{}, response{};
    if (!currentForkLease(*lease, image)) return {-ESTALE};
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    const auto delivered = _supervisedFork->terminalDelivered;
    if (!lease->validTerminalPlan() || lease->_parentTerminals.has_value() != delivered.has_value() ||
            (delivered && *delivered != lease->_terminalMode)) {
        lease->cancel();
        return {-EPROTO};
    }
#endif
    if (int error = lease->encodeFrame(Wire::Phase::ParentReady, request)) return {error};
    SupervisorTransport::Reply reply;
    bool started = false;
    auto result = SupervisorTransport::exchange(budget, _channel.fd(), _supervisor,
        &request, sizeof(request), &response, sizeof(response), 1, parentPin, reply, started);
    if (result.succeeded()) {
        if (int error = lease->matchFrame(response, Wire::Phase::Birth)) result = {error};
    }
    if (result.succeeded()) {
        int pid = -1;
        // Kernel pidfd information must establish real parentage. A pipe or
        // procfs fallback cannot substitute for this production birth proof.
        if (int error = NativePidfd::query(reply.first.fd(), pid, _nativeProcess)) result = {error};
    }
    FD childPin;
    if (result.succeeded()) {
        childPin = FD(fcntl(reply.first.fd(), F_DUPFD_CLOEXEC, 3));
        if (childPin.fd() < 0) result = {-errno};
    }
    if (result.succeeded() && !currentForkLease(*lease, image)) result = {-ESTALE};
    if (result.succeeded()) result = budget.checkpoint();
    if (!result.succeeded()) {
        if (started) {
            _capture.channelError = retiredTransportStatus(result);
            if (_channel.fd() >= 0) shutdown(_channel.fd(), SHUT_RDWR);
        }
        lease->cancel();
        return result;
    }
    if (!lease->active()) return {-EPIPE};
    lease->_child = std::move(childPin);
    _supervisedFork->birthObserved = true;
    child = std::move(reply.first);
    return {};
}

NativeWorkOutcome ReplacementImageMemoryCapture::acknowledgeSupervisedFork(const NativeWorkContext& context,
        uint64_t issuer, uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image, int parentPin) {
    const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + captureTimeout);
    std::unique_lock lock(_mutex, std::defer_lock);
    if (auto result = budget.lock(lock); !result.succeeded()) return result;
    if (int error = checkForkParent(image, parentPin)) return {error};
    if (!_supervisedFork || _supervisedFork->issuer != issuer || _supervisedFork->operation != operation ||
            !_supervisedFork->birthObserved || _supervisedFork->childBound)
        return {-ESTALE};
    auto lease = _supervisedFork->lease.lock();
    if (!lease || !lease->active()) return {-EPIPE};
    using Wire = SupervisorForkProtocol;
    Wire::Frame request{}, response{};
    if (!currentForkLease(*lease, image)) return {-ESTALE};
    if (int error = lease->encodeFrame(Wire::Phase::Bound, request)) return {error};
    SupervisorTransport::Reply reply;
    bool started = false;
    lease->_boundRequested.store(true, std::memory_order_release);
    auto result = SupervisorTransport::exchange(budget, _channel.fd(), _supervisor,
        &request, sizeof(request), &response, sizeof(response), 0, parentPin, reply, started);
    if (result.succeeded()) {
        if (int error = lease->matchFrame(response, Wire::Phase::BoundAck)) result = {error};
    }
    if (result.succeeded() && !currentForkLease(*lease, image)) result = {-ESTALE};
    if (result.succeeded()) result = budget.checkpoint();
    if (!result.succeeded()) {
        if (started) {
            _capture.channelError = retiredTransportStatus(result);
            if (_channel.fd() >= 0) shutdown(_channel.fd(), SHUT_RDWR);
        }
        lease->cancel();
        return result;
    }
    if (!lease->active()) return {-EPIPE};
    _supervisedFork->childBound = true;
    return {};
}
NativeWorkOutcome ReplacementImageMemoryCapture::completeSupervisedFork(const NativeWorkContext& context,
        uint64_t issuer, uint64_t operation, const std::shared_ptr<const RetainedImageMemory>& image, int parentPin) {
    const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + captureTimeout);
    std::unique_lock lock(_mutex, std::defer_lock);
    if (auto result = budget.lock(lock); !result.succeeded()) return result;
    if (int error = checkForkParent(image, parentPin)) return {error};
    if (!_supervisedFork || _supervisedFork->issuer != issuer || _supervisedFork->operation != operation ||
            !_supervisedFork->birthObserved || !_supervisedFork->childBound)
        return {-ESTALE};
    auto lease = _supervisedFork->lease.lock();
    if (!lease || lease->_outcome->load(std::memory_order_acquire) != SupervisedForkLease::Outcome::ChannelsTaken)
        return {-EPIPE};
    using Wire = SupervisorForkProtocol;
    Wire::Frame request{}, response{};
    if (!currentForkLease(*lease, image)) return {-ESTALE};
    if (int error = lease->encodeFrame(Wire::Phase::Install, request)) return {error};
    SupervisorTransport::Reply reply;
    bool started = false;
    auto result = SupervisorTransport::exchange(budget, _channel.fd(), _supervisor,
        &request, sizeof(request), &response, sizeof(response), 0, parentPin, reply, started);
    if (result.succeeded()) {
        if (int error = lease->matchFrame(response, Wire::Phase::Installed)) result = {error};
    }
    if (result.succeeded() && !currentForkLease(*lease, image)) result = {-ESTALE};
    if (result.succeeded()) result = budget.checkpoint();
    if (!result.succeeded()) {
        if (started) {
            _capture.channelError = retiredTransportStatus(result);
            if (_channel.fd() >= 0) shutdown(_channel.fd(), SHUT_RDWR);
        }
        lease->cancel();
        return result;
    }
    auto pending = SupervisedForkLease::Outcome::ChannelsTaken;
    if (!lease->_outcome->compare_exchange_strong(pending, SupervisedForkLease::Outcome::Installed,
            std::memory_order_acq_rel)) return {-EPIPE};
    // Retain this transaction until both actual RPC reply sends finalize it.
    return {};
}

int ReplacementImageMemoryCapture::bindInitial(const std::shared_ptr<const RetainedImageMemory>& image) {
	if (!image || image->_mode != _mode || !image->_processIdentity || image->_processIdentity == UINT64_MAX ||
		!image->matches(image->_processIdentity, 0)) return -ESTALE;
	// First attachment runs on the Server worker. Do not wait there behind a
	// replacement exchange that is running on the blocking lane.
	std::unique_lock lock(_mutex, std::try_to_lock);
	if (!lock.owns_lock()) return -EBUSY;
	if (_capture.binding || (_processIdentity && _processIdentity != image->_processIdentity)) return -ESTALE;
	_processIdentity = image->_processIdentity;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    _initialCommandImage=image;
#endif
	return 0;
}

int ReplacementImageMemoryCapture::capture(const RetainedImageMemory::CaptureBinding& selected,
	int lifetimeDescriptor, std::shared_ptr<const RetainedImageMemory>& output) {
	return uncancelledTransportStatus(capture(NativeWorkContext{}, selected, lifetimeDescriptor, output));
}

NativeWorkOutcome ReplacementImageMemoryCapture::capture(const NativeWorkContext& context,
	const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
	std::shared_ptr<const RetainedImageMemory>& output) {
	const auto budget = context.withDeadline(Clock::now() + captureTimeout);
	std::unique_lock lock(_mutex, std::defer_lock);
	if (auto outcome = budget.lock(lock); !outcome.succeeded()) return outcome;
	if (_supervisedFork) return {-EBUSY};
	if (!selected.replacementFor(_nativeProcess, _processIdentity)) return {-ESTALE};
	return _capture.capture(budget, _channel, _supervisor, selected, lifetimeDescriptor, output, _mode);
}

int ReplacementImageMemoryCapture::observeStandards(const SupervisorStandardObservation::Binding& selected,
	const std::shared_ptr<const RetainedImageMemory>& image, int lifetimeDescriptor,
	std::shared_ptr<const SupervisorStandardObservation>& output) {
	return uncancelledTransportStatus(observeStandards(NativeWorkContext{}, selected, image, lifetimeDescriptor, output));
}

bool ReplacementImageMemoryCapture::currentStandardImage(const SupervisorStandardObservation::Binding& selected,
	const std::shared_ptr<const RetainedImageMemory>& image) const {
	auto current = _capture.image.lock();
	return selected.nativeProcess == _nativeProcess && _processIdentity && selected.processIdentity == _processIdentity &&
		_capture.binding && _capture.binding->replacementFor(_nativeProcess, _processIdentity) &&
		_capture.binding->imageSequence == selected.imageSequence && current && current == image &&
		!current.owner_before(image) && !image.owner_before(current);
}

NativeWorkOutcome ReplacementImageMemoryCapture::observeStandards(const NativeWorkContext& context,
	const SupervisorStandardObservation::Binding& selected,
	const std::shared_ptr<const RetainedImageMemory>& image, int lifetimeDescriptor,
	std::shared_ptr<const SupervisorStandardObservation>& output, bool startupIssue,
	std::optional<SupervisorStandardProtocol::Command> command) {
	const auto budget = context.withDeadline(Clock::now() + captureTimeout);
	std::unique_lock lock(_mutex, std::defer_lock);
	if (auto outcome = budget.lock(lock); !outcome.succeeded()) return outcome;
	if (_supervisedFork) return {-EBUSY};
	if (!_standardObservationEnabled) return {-EOPNOTSUPP};
	if (!SupervisorStandardProtocol::validBinding(selected)) return {-EINVAL};
	const bool confirm = selected.phase == dserver_exec_startup_confirm;
	if (confirm && !_standardDispositionEnabled) return {-EOPNOTSUPP};
	if (command.has_value() != (startupIssue && holdsCompletion())) return {-EPROTO};
	if (startupIssue && (confirm || !_standardDispositionEnabled || !_standardPlanEscrowEnabled))
		return {-EOPNOTSUPP};
	if (_capture.error) return {_capture.error};
	if (_capture.channelError) return {_capture.channelError};
	if (!currentStandardImage(selected, image)) return {-ESTALE};
	if (int error = image->supervisorStatus()) return {error};
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
	if (int error = processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor)) return {error};
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
	auto self = weak_from_this().lock();
	if (!self) return {-EINVAL};
	// Keep the checked prerequisite alive through the blocking exchange and
	// receipt construction, independently of the caller's retained plan.
	std::shared_ptr<const SupervisorStandardObservation> before;
	std::shared_ptr<const ExecStandardPlan> escrowPlan;
	if (confirm) {
		before = _standardPhases[0].observation.lock();
		auto binding = selected;
		binding.phase = dserver_exec_startup_admit;
		if (!before || !before->matches(self, image, binding)) return {-ESTALE};
		if (_standardPlanEscrowEnabled) {
			escrowPlan = _issuedPhase.plan.lock();
			if (!_issuedPhase.accepted || !escrowPlan ||
				!SupervisorStandardObservation::sameBinding(_issuedPhase.binding, binding)) return {-ESTALE};
		}
	}
	auto& phase = _standardPhases[confirm ? 1 : 0];
	if (phase.attempted && selected.imageSequence <= phase.binding.imageSequence) {
		if (!SupervisorStandardObservation::sameBinding(selected, phase.binding)) return {-ESTALE};
		auto accepted = phase.observation.lock();
		if (!accepted || !accepted->matches(self, image, selected) ||
			accepted->hasStartupSources() != startupIssue || !(phase.command == command)) return {-ESTALE};
		if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
		output = std::move(accepted);
		return {};
	}
	SupervisorStandardObservation::Slots slots{};
	FD supervisorLifetime;
	bool exchangeStarted = false;
	std::array<FD, 3> startupSources;
	auto outcome = RetainedImageMemory::exchangeStandardsOnChannel(budget, _channel.fd(), _supervisor,
		selected, lifetimeDescriptor, slots, exchangeStarted, supervisorLifetime, startupIssue ? &startupSources : nullptr,
		command ? &*command : nullptr);
	if (!outcome.succeeded() && !exchangeStarted) return outcome;
	// Each completed or uncertain transaction consumes this exact phase tuple.
	// A lost receipt must never cause a fresh observation of later slot state.
	phase.attempted = true;
	phase.binding = selected;
	phase.command = command;
	phase.observation.reset();
	if (outcome.succeeded()) {
		try {
			auto accepted = std::shared_ptr<const SupervisorStandardObservation>(
				new SupervisorStandardObservation(selected, std::move(slots), std::move(self), image,
					std::move(supervisorLifetime), std::move(startupSources)));
			outcome = budget.checkpoint();
			if (outcome.succeeded()) {
				phase.observation = accepted;
				output = std::move(accepted);
			}
		} catch (const std::bad_alloc&) { outcome = {-ENOMEM}; }
	}
	if (!outcome.succeeded()) {
		_capture.channelError = retiredTransportStatus(outcome);
		_channel = FD();
	}
	return outcome;
}

NativeWorkOutcome ReplacementImageMemoryCapture::escrowStandards(const NativeWorkContext& context,
	const SupervisorStandardObservation::Binding& selected,
	const std::shared_ptr<const RetainedImageMemory>& image, const std::shared_ptr<FD>& lifetime,
	const std::shared_ptr<const ExecStandardPlan>& plan, const std::array<FD, 3>& descriptors,
	const Filesystem::ExecStandardDescriptors* bound, const std::shared_ptr<const NativeNull>& startupNull) {
	const auto budget = context.withDeadline(Clock::now() + captureTimeout);
	std::unique_lock lock(_mutex, std::defer_lock);
	if (auto outcome = budget.lock(lock); !outcome.succeeded()) return outcome;
	if (_supervisedFork) return {-EBUSY};
	if (!_standardPlanEscrowEnabled || !_standardDispositionEnabled) return {-EOPNOTSUPP};
	if (!SupervisorStandardProtocol::validBinding(selected) || selected.phase != dserver_exec_startup_admit)
		return {-EINVAL};
	if (_capture.error) return {_capture.error};
	if (_capture.channelError) return {_capture.channelError};
	auto self = weak_from_this().lock();
	auto admit = _standardPhases[0].observation.lock();
	if (!currentStandardImage(selected, image) || !self || !admit ||
		!admit->matches(self, image, selected)) return {-ESTALE};
	auto refuse = [&](NativeWorkOutcome error) {
		_capture.channelError = retiredTransportStatus(error);
		_channel = FD();
		return error;
	};
	// An ordinary plan may still await classification. Repair must already
	// match the predecessor and startup resource before sending any rights.
	if (!plan) return refuse({-EOPNOTSUPP});
	const bool repair = plan->mode() == ExecStandardPlan::Mode::RepairClosed;
	if (repair) {
		if (!bound || !startupNull) return refuse({-EOPNOTSUPP});
		if (int error = plan->repairStatus(*bound, startupNull)) return refuse({error});
	} else if (plan->mode() != ExecStandardPlan::Mode::PreserveExisting || bound || startupNull)
		return refuse({-EOPNOTSUPP});
	if (!lifetime || !plan->matches(plan->standards(), admit, lifetime)) return refuse({-ESTALE});
	if (int error = plan->verifyAliases(descriptors)) return refuse({error});
	if (int error = image->supervisorStatus()) return refuse({error});
	if (int error = processLifetimeStatus(lifetime->fd(), MissingLifetime::InvalidDescriptor)) return refuse({error});
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return refuse(outcome);
	if (_issuedPhase.attempted && selected.imageSequence <= _issuedPhase.binding.imageSequence) {
		auto previous = _issuedPhase.plan.lock();
		if (!_issuedPhase.accepted || !SupervisorStandardObservation::sameBinding(selected, _issuedPhase.binding) ||
			!previous || previous != plan || previous.owner_before(plan) || plan.owner_before(previous)) return {-ESTALE};
		return {}; // Same retained plan, never another send or another set of rights.
	}
	std::array<int, 3> compact{};
	unsigned count = 0;
	const uint32_t mask = plan->openMask();
	for (size_t i = 0; i < descriptors.size(); ++i) {
		const int descriptor = descriptors[i].fd();
		if (!(mask & (uint32_t(1) << i))) {
			if (descriptor >= 0) return refuse({-ESTALE});
			continue;
		}
		if (descriptor < 3) return refuse({-EINVAL});
		const int flags = fcntl(descriptor, F_GETFD);
		if (flags < 0) return refuse({-errno});
		if (!(flags & FD_CLOEXEC)) return refuse({-EINVAL});
		for (unsigned prior = 0; prior < count; ++prior)
			if (compact[prior] == descriptor) return refuse({-EINVAL});
		compact[count++] = descriptor;
	}
	SupervisorIssuedStandards::Frame request{}, response{};
	if (int error = repair ? SupervisorIssuedStandards::encodeRepair(selected, request) :
		SupervisorIssuedStandards::encode(selected, dserver_exec_standard_plan_preserve, mask, request))
		return refuse({error});
	_issuedPhase.attempted = true;
	_issuedPhase.accepted = false;
	_issuedPhase.stop = IssuedPhase::Stop::Ready;
	_issuedPhase.binding = selected;
	_issuedPhase.plan = plan;
	SupervisorTransport::Reply reply;
	bool started = false;
	auto outcome = SupervisorTransport::exchange(budget, _channel.fd(), _supervisor,
		&request, sizeof(request), &response, sizeof(response), 0, lifetime->fd(), reply, started,
		SupervisorTransport::ReplyKind::IssuedStandards, compact.data(), count);
	if (!outcome.succeeded()) return refuse(outcome);
	if (int error = repair ? SupervisorIssuedStandards::validateRepair(response, selected) :
		SupervisorIssuedStandards::validate(response, selected, dserver_exec_standard_plan_preserve, mask))
		return refuse({error});
	if (int error = plan->verifyAliases(descriptors)) return refuse({error});
	if (auto stop = budget.checkpoint(); !stop.succeeded()) return refuse(stop);
	_issuedPhase.accepted = true;
	return {};
}

NativeWorkOutcome ReplacementImageMemoryCapture::exchangeRepairStop(RepairScope& scope, bool published, const NativeWorkContext& context,
	const SupervisorStandardObservation::Binding& selected,
	const std::shared_ptr<const RetainedImageMemory>& image, const std::shared_ptr<FD>& lifetime,
	const std::shared_ptr<const ExecStandardPlan>& plan,
	const std::shared_ptr<const SupervisorStandardObservation>& receipt) {
	const auto budget = context.withDeadline(Clock::now() + captureTimeout);
	std::unique_lock lock(_mutex, std::defer_lock);
	if (auto outcome = budget.lock(lock); !outcome.succeeded()) return outcome;
	if (_supervisedFork) return {-EBUSY};
	if (!_standardPlanEscrowEnabled || !_standardDispositionEnabled || !plan) return {-EOPNOTSUPP};
	const bool preserve = plan->mode() == ExecStandardPlan::Mode::PreserveExisting;
	if (preserve ? !holdsCompletion() : plan->mode() != ExecStandardPlan::Mode::RepairClosed) return {-EOPNOTSUPP};
	if (_capture.error) return {_capture.error};
	if (_capture.channelError) return {_capture.channelError};
	auto self = weak_from_this().lock();
	auto admit = _standardPhases[0].observation.lock();
	auto confirm = _standardPhases[1].observation.lock();
	auto issued = _issuedPhase.plan.lock();
	auto binding = selected;
	binding.phase = dserver_exec_startup_confirm;
	if (!currentStandardImage(selected, image) || !_issuedPhase.accepted ||
		!SupervisorStandardObservation::sameBinding(selected, _issuedPhase.binding) ||
		!issued || issued != plan || issued.owner_before(plan) || plan.owner_before(issued) ||
		!self || !image || !admit || !confirm || !lifetime || !admit->matches(self, image, selected) ||
		confirm != receipt || confirm.owner_before(receipt) || receipt.owner_before(confirm) ||
		!confirm->matches(self, image, binding) || !plan->matches(plan->standards(), admit, lifetime))
		return {-ESTALE};
	if (_issuedPhase.stop != (published ? IssuedPhase::Stop::Held : IssuedPhase::Stop::Ready))
		return {-EALREADY};
	const bool installedRepair = !preserve && holdsCompletion();
	if (installedRepair != scope.command.has_value() || !(scope.command == _standardPhases[0].command))
		return {-ESTALE};
	SupervisorIssuedStandards::CredentialReply credentials{}, received{};
	if (installedRepair) {
		if (int error = SupervisorIssuedStandards::credentialReply(selected, *scope.command,
				scope.uid, scope.gid, published, credentials)) return {error};
#ifdef DSERVER_QUALIFY_SUPERVISED_TASK
		credentials.stop.format = htole32(published ? SupervisorIssuedStandards::singleReceipt :
			SupervisorIssuedStandards::singleHold);
#elif defined(DSERVER_QUALIFY_HELD_CREDENTIALS)
		credentials.stop.format = htole32(SupervisorIssuedStandards::terminalHold);
#endif
	}
	SupervisorIssuedStandards::Frame request{}, expected{};
	if (int error = preserve ? SupervisorIssuedStandards::preservedStop(selected, plan->openMask(), published, request, expected) :
		published ? SupervisorIssuedStandards::publication(selected, request, expected) :
		SupervisorIssuedStandards::completion(selected, request, expected)) return {error};
	if (installedRepair && published) request.format = htole32(SupervisorIssuedStandards::installedPublication);
#ifdef DSERVER_QUALIFY_SUPERVISED_TASK
	if (installedRepair) request.format = htole32(published ? SupervisorIssuedStandards::singlePublication :
		SupervisorIssuedStandards::singleRequest);
#elif defined(DSERVER_QUALIFY_HELD_CREDENTIALS)
	if (installedRepair && published) request.format = htole32(SupervisorIssuedStandards::terminalPublication);
#endif
	if (int error = image->supervisorStatus()) return {error};
	if (int error = processLifetimeStatus(lifetime->fd(), MissingLifetime::InvalidDescriptor)) return {error};
	if (published != (scope.channel.fd() >= 0)) return {-ESTALE};
	if (!published) {
		int descriptor = fcntl(_channel.fd(), F_DUPFD_CLOEXEC, 3);
		if (descriptor < 0) return {-errno};
		scope.channel = FD(descriptor);
	}
	_issuedPhase.stop = IssuedPhase::Stop::Spent;
	SupervisorTransport::Reply reply;
	bool started = false;
	const size_t size = installedRepair ? sizeof(credentials) : sizeof(expected);
	const void* expectedReply = installedRepair ? static_cast<const void*>(&credentials) : &expected;
	auto kind = SupervisorTransport::ReplyKind::ExistingProtocol;
	const void* packet = &request;
	size_t packetSize = sizeof(request);
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
	const SupervisorIssuedStandards::TerminalRequest terminal{request, scope.endpoints};
	if (installedRepair) {
		kind = SupervisorTransport::ReplyKind::TerminalCredentials;
		packet = &terminal;
		packetSize = sizeof(terminal);
	}
#endif
	auto outcome = SupervisorTransport::exchange(budget, _channel.fd(), _supervisor,
		packet, packetSize, &received, size, 0, lifetime->fd(), reply, started, kind);
#if defined(DSERVER_QUALIFY_HELD_CREDENTIALS) && !defined(DSERVER_QUALIFY_SUPERVISED_TASK)
	// Even an unexpected valid-looking ACK may never release this attempt.
	if (installedRepair && published && outcome.succeeded()) outcome = {-EPROTO};
#endif
	if (outcome.succeeded() && std::memcmp(&received, expectedReply, size)) outcome = {-ESTALE};
	if (outcome.succeeded()) outcome = budget.checkpoint();
	if (outcome.succeeded()) {
		// Keep the shutdown guard armed through final owner checks.
		if (published && !holdsCompletion()) scope.channel = FD();
		if (!published) {
			if (installedRepair) scope.heldCredentials.emplace(received);
			_issuedPhase.stop = IssuedPhase::Stop::Held;
		}
	}
	if (!outcome.succeeded()) {
		_capture.channelError = retiredTransportStatus(outcome);
		_channel = FD();
	}
	return outcome;
}
