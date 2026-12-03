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
	const std::shared_ptr<FD> notification;
	std::mutex lock;
	CompletionStatus status = {Phase::Pending, 0, 0, 0};
	std::shared_ptr<const ForkCredentials> credentials;

	State(std::shared_ptr<const ForkCredentials> captured, std::shared_ptr<FD> descriptor):
		issuer(captured->parentProcess), notification(std::move(descriptor)), credentials(std::move(captured)) {}

	bool issuedBy(const std::shared_ptr<Process>& candidate) const {
		auto owner = issuer.lock();
		return owner && candidate && owner.get() == candidate.get() &&
			!owner.owner_before(candidate) && !candidate.owner_before(owner);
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
	std::shared_ptr<const Filesystem::ProcessState> filesystem) noexcept:
	_state(std::move(state)), _filesystem(std::move(filesystem)) {}

ForkReservation::Completion::~Completion() noexcept {
	if (_state) fail(ECANCELED);
}

ForkReservation::Completion::Completion(Completion&& other) noexcept:
	_state(std::move(other._state)), _filesystem(std::move(other._filesystem)), _filesystemTaken(other._filesystemTaken) {}

ForkReservation::Completion& ForkReservation::Completion::operator=(Completion&& other) noexcept {
	if (this != &other) {
		if (_state) fail(ECANCELED);
		_state = std::move(other._state);
		_filesystem = std::move(other._filesystem);
		_filesystemTaken = other._filesystemTaken;
	}
	return *this;
}

int ForkReservation::Completion::finish(Phase phase, int error) noexcept {
	// A caller cannot report complete installation while the captured managed
	// table is still awaiting its Process-bound installation.
	if (phase == Phase::Installed && _filesystem) return -EBUSY;
	auto retiredFilesystem = std::move(_filesystem);
	auto state = std::move(_state);
	if (!state) return -EALREADY;
	std::lock_guard lock(state->lock);
	if (state->status.phase != Phase::Installing) return -EALREADY;
	state->status.phase = phase;
	state->status.error = error;
	return state->notifyLocked();
}

int ForkReservation::Completion::takeFilesystem(pid_t child,
	std::shared_ptr<const Filesystem::ProcessState>& output) {
	if (!_state || _filesystemTaken) return -EALREADY;
	std::lock_guard lock(_state->lock);
	if (_state->status.phase != Phase::Installing) return -EALREADY;
	if (child <= 0 || _state->status.child != child) return -ESRCH;
	_filesystemTaken = true;
	output = std::move(_filesystem);
	return 0;
}

int ForkReservation::Completion::installed() noexcept {
	return finish(Phase::Installed, 0);
}

int ForkReservation::Completion::fail(int error) noexcept {
	if (error <= 0) return -EINVAL;
	return finish(Phase::Failed, -error);
}

ForkReservation::ForkReservation(std::shared_ptr<State> state, std::shared_ptr<FD> reader):
	_reader(std::move(reader)), _state(std::move(state)) {
	struct stat status;
	if (fstat(_reader->fd(), &status) != 0) {
		throw std::system_error(errno, std::generic_category(), "Inspecting fork authority pipe");
	}
	_device = status.st_dev;
	_inode = status.st_ino;
}

std::shared_ptr<ForkReservation> ForkReservation::create(std::shared_ptr<const ForkCredentials> credentials, FD& client) {
	if (!credentials) throw std::invalid_argument("Missing fork credential snapshot");
	if (!credentials->parentProcess) throw std::invalid_argument("Missing fork issuer Process");
	int descriptors[2];
	if (pipe2(descriptors, O_CLOEXEC | O_NONBLOCK) != 0) {
		throw std::system_error(errno, std::generic_category(), "Creating fork authority pipe");
	}
	FD reader(descriptors[0]);
	FD writer(descriptors[1]);
	FD notification(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK));
	if (notification.fd() < 0) {
		throw std::system_error(errno, std::generic_category(), "Creating fork completion notification");
	}
	auto pinnedReader = std::make_shared<FD>(std::move(reader));
	auto pinnedNotification = std::make_shared<FD>(std::move(notification));
	auto state = std::make_shared<State>(std::move(credentials), std::move(pinnedNotification));
	auto reservation = std::shared_ptr<ForkReservation>(new ForkReservation(std::move(state), std::move(pinnedReader)));
	client = std::move(writer);
	return reservation;
}

bool ForkReservation::matches(int descriptor) const {
	struct stat status;
	int flags = fcntl(descriptor, F_GETFL);
	return flags >= 0 && (flags & O_ACCMODE) == O_WRONLY &&
		fstat(descriptor, &status) == 0 && S_ISFIFO(status.st_mode) &&
		status.st_dev == _device && status.st_ino == _inode;
}

ForkReservation::Consumption ForkReservation::consume(int descriptor, pid_t pid, bool alreadyRegistered) {
	if (!matches(descriptor)) return {ConsumeResult::InvalidDescriptor, {}, {}};
	if (pid <= 0) return {ConsumeResult::InvalidProcess, {}, {}};
	if (alreadyRegistered) return {ConsumeResult::AlreadyRegistered, {}, {}};
	std::lock_guard lock(_state->lock);
	if (_state->status.phase == Phase::Abandoned) return {ConsumeResult::Abandoned, {}, {}};
	if (_state->status.phase != Phase::Pending) return {ConsumeResult::AlreadyConsumed, {}, {}};
	if (!_state->credentials->tainted.has_value()) return {ConsumeResult::IncompleteCredentials, {}, {}};
	_state->status.phase = Phase::Installing;
	_state->status.child = pid;
	Completion completion(_state, _state->credentials->filesystem);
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
		struct pollfd event = {_reader->fd(), POLLHUP, 0};
		int result;
		do { result = poll(&event, 1, 0); } while (result < 0 && errno == EINTR);
		if (result < 0) throw std::system_error(errno, std::generic_category(), "Polling fork authority lifetime");
		if (result == 0 || (event.revents & POLLHUP) == 0) return false;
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
	return _reader;
}

pid_t ForkReservation::consumedBy() const {
	std::lock_guard lock(_state->lock);
	return _state->status.child;
}
