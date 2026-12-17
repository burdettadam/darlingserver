#include <darlingserver/fork-reservation.hpp>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <stdexcept>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>

using namespace DarlingServer;

struct ForkReservation::State {
	const std::weak_ptr<Process> issuer;
	// Written once at consumption. A pending completion must not keep a dead
	// child alive or allow its PID or storage to identify a later Process.
	std::weak_ptr<Process> recipient;
	const std::shared_ptr<FD> notification;
	std::mutex lock;
	CompletionStatus status = {Phase::Pending, 0, 0, 0};
	std::shared_ptr<const ForkCredentials> credentials;

	State(std::shared_ptr<const ForkCredentials> captured, std::shared_ptr<FD> descriptor):
		issuer(captured->parentProcess), notification(std::move(descriptor)), credentials(std::move(captured)) {}

	static bool sameProcess(const std::weak_ptr<Process>& owner, const std::shared_ptr<Process>& candidate) {
		// Compare control blocks first. Any successful lock below shares the
		// caller's pin, so it cannot release an unrelated Process under lock.
		return candidate && !owner.owner_before(candidate) && !candidate.owner_before(owner) &&
			owner.lock().get() == candidate.get();
	}

	bool issuedBy(const std::shared_ptr<Process>& candidate) const {
		return sameProcess(issuer, candidate);
	}

	bool installingFor(pid_t pid, const std::shared_ptr<Process>& candidate) const {
		return pid > 0 && status.child == pid && sameProcess(recipient, candidate);
	}

	// Called only with lock held after terminal publication. This fixed-size
	// write is nonblocking. No RPC, task release or microthread wait occurs here.
	int notifyLocked() noexcept {
		uint64_t value = 1;
		ssize_t written;
		do { written = write(notification->fd(), &value, sizeof(value)); } while (written < 0 && errno == EINTR);
		status.notificationError = written == static_cast<ssize_t>(sizeof(value)) ? 0 : (written < 0 ? -errno : -EIO);
		return status.notificationError;
	}
};

ForkReservation::Completion::Completion(std::shared_ptr<State> state,
	std::shared_ptr<const ForkCredentials> credentials) noexcept:
	_state(std::move(state)), _credentials(std::move(credentials)) {}

ForkReservation::Completion::~Completion() noexcept {
	if (_state) fail(ECANCELED);
}

ForkReservation::Completion::Completion(Completion&& other) noexcept:
	_state(std::move(other._state)), _credentials(std::move(other._credentials)), _stateTaken(other._stateTaken) {}

ForkReservation::Completion& ForkReservation::Completion::operator=(Completion&& other) noexcept {
	if (this != &other) {
		if (_state) fail(ECANCELED);
		_state = std::move(other._state);
		_credentials = std::move(other._credentials);
		_stateTaken = other._stateTaken;
	}
	return *this;
}

int ForkReservation::Completion::finish(Phase phase, int error) noexcept {
	// Credentials and groups require the same exact-child installation even
	// when the captured Process has no filesystem attachment.
	if (phase == Phase::Installed && _state && !_stateTaken) return -EBUSY;
	auto retiredCredentials = std::move(_credentials);
	auto state = std::move(_state);
	if (!state) return -EALREADY;
	std::lock_guard lock(state->lock);
	if (state->status.phase != Phase::Installing) return -EALREADY;
	state->status.phase = phase;
	state->status.error = error;
	return state->notifyLocked();
}

int ForkReservation::Completion::stateForInstallation(pid_t pid, const std::shared_ptr<Process>& child,
	std::shared_ptr<const ForkCredentials>& output) const {
	if (!_state) return -EALREADY;
	std::shared_ptr<const ForkCredentials> captured;
	{
		std::lock_guard lock(_state->lock);
		if (_state->status.phase != Phase::Installing || _stateTaken || !_credentials) return -EALREADY;
		if (!_state->installingFor(pid, child)) return -ESRCH;
		captured = _credentials;
	}
	output = std::move(captured);
	return 0;
}

int ForkReservation::Completion::consumeState(pid_t pid, const std::shared_ptr<Process>& child,
	const std::shared_ptr<const ForkCredentials>& expected) {
	if (!_state) return -EALREADY;
	std::lock_guard lock(_state->lock);
	if (_state->status.phase != Phase::Installing || _stateTaken || !_credentials) return -EALREADY;
	if (!_state->installingFor(pid, child)) return -ESRCH;
	if (!expected || expected.get() != _credentials.get() ||
		expected.owner_before(_credentials) || _credentials.owner_before(expected)) return -ESTALE;
	_stateTaken = true;
	// The installer's exact pin outlives its Process/credential locks. This
	// cannot release the snapshot's final owner while the record is locked.
	_credentials.reset();
	return 0;
}

int ForkReservation::Completion::installed() noexcept {
	return finish(Phase::Installed, 0);
}

int ForkReservation::Completion::fail(int error) noexcept {
	if (error <= 0) return -EINVAL;
	return finish(Phase::Failed, -error);
}

ForkReservation::ForkReservation(std::shared_ptr<State> state, std::shared_ptr<InertPipe> pipe):
	_pipe(std::move(pipe)), _state(std::move(state)) {}

std::shared_ptr<ForkReservation> ForkReservation::create(std::shared_ptr<const ForkCredentials> credentials, FD& client) {
	if (!credentials) throw std::invalid_argument("Missing fork credential snapshot");
	if (!credentials->parentProcess) throw std::invalid_argument("Missing fork issuer Process");
	FD writer;
	auto pipe = InertPipe::create(writer);
	FD notification(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK));
	if (notification.fd() < 0) {
		throw std::system_error(errno, std::generic_category(), "Creating fork completion notification");
	}
	auto pinnedNotification = std::make_shared<FD>(std::move(notification));
	auto state = std::make_shared<State>(std::move(credentials), std::move(pinnedNotification));
	auto reservation = std::shared_ptr<ForkReservation>(new ForkReservation(std::move(state), std::move(pipe)));
	client = std::move(writer);
	return reservation;
}

bool ForkReservation::matches(int descriptor) const {
	return _pipe->matches(descriptor);
}

ForkReservation::Consumption ForkReservation::consume(int descriptor, pid_t pid, bool alreadyRegistered,
	const std::shared_ptr<Process>& child) {
	if (!matches(descriptor)) return {ConsumeResult::InvalidDescriptor, {}, {}};
	if (pid <= 0 || !child || _state->issuedBy(child)) return {ConsumeResult::InvalidProcess, {}, {}};
	if (alreadyRegistered) return {ConsumeResult::AlreadyRegistered, {}, {}};
	std::lock_guard lock(_state->lock);
	if (_state->status.phase == Phase::Abandoned) return {ConsumeResult::Abandoned, {}, {}};
	if (_state->status.phase != Phase::Pending) return {ConsumeResult::AlreadyConsumed, {}, {}};
	if (!_state->credentials->tainted.has_value()) return {ConsumeResult::IncompleteCredentials, {}, {}};
	_state->status.phase = Phase::Installing;
	_state->recipient = child;
	_state->status.child = pid;
	Completion completion(_state, _state->credentials);
	return {ConsumeResult::Success, std::move(_state->credentials), std::move(completion)};
}

std::optional<ForkReservation::CompletionStatus> ForkReservation::completionStatus(const std::shared_ptr<Process>& issuer) const {
	if (!_state->issuedBy(issuer)) return std::nullopt;
	std::lock_guard lock(_state->lock);
	return _state->status;
}

std::shared_ptr<FD> ForkReservation::completionDescriptor(const std::shared_ptr<Process>& issuer) const {
	return _state->issuedBy(issuer) ? _state->notification : nullptr;
}

bool ForkReservation::abandonIfUnreferenced() {
	std::shared_ptr<const ForkCredentials> released;
	{
		std::lock_guard lock(_state->lock);
		if (_state->status.phase != Phase::Pending) return false;
		bool unreferenced = false;
		int result = _pipe->unreferenced(unreferenced);
		if (result < 0) throw std::system_error(-result, std::generic_category(), "Polling fork authority lifetime");
		if (!unreferenced) return false;
		_state->status.phase = Phase::Abandoned;
		_state->status.error = -ECANCELED;
		released = std::move(_state->credentials);
		_state->notifyLocked();
	}
	// Drop the snapshot after releasing the native mutex. Its retained task can
	// schedule kernel work; no server lock spans that scheduling operation.
	return true;
}

std::shared_ptr<FD> ForkReservation::monitorDescriptor() const {
	return _pipe->reader();
}

pid_t ForkReservation::consumedBy() const {
	std::lock_guard lock(_state->lock);
	return _state->status.child;
}
