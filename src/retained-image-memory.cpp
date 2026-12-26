#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/exec-startup.h>
#include <darlingserver/process-lifetime.hpp>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <linux/magic.h>
#include <new>
#include <poll.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

using namespace DarlingServer;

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
	if (descriptor < 0) return -EBADF;
	struct stat metadata{};
	struct statfs filesystem{};
	if (fstat(descriptor, &metadata) || fstatfs(descriptor, &filesystem)) return -errno;
	const int flags = fcntl(descriptor, F_GETFL), descriptorFlags = fcntl(descriptor, F_GETFD);
	if (flags < 0 || descriptorFlags < 0) return -errno;
	if (!S_ISREG(metadata.st_mode) || filesystem.f_type != PROC_SUPER_MAGIC ||
		(flags & O_ACCMODE) != O_WRONLY || (flags & (O_PATH | O_APPEND | O_NONBLOCK)) ||
		!(descriptorFlags & FD_CLOEXEC)) return -EINVAL;
	return 0;
}

static int validateCaptureChannel(int channel, const struct ucred& supervisor) {
	if (channel < 0 || supervisor.pid <= 0) return -EINVAL;
	int type = 0, domain = 0;
	socklen_t size = sizeof(type);
	if (getsockopt(channel, SOL_SOCKET, SO_TYPE, &type, &size) < 0) return -errno;
	if (size != sizeof(type) || type != SOCK_SEQPACKET) return -EINVAL;
	size = sizeof(domain);
	if (getsockopt(channel, SOL_SOCKET, SO_DOMAIN, &domain, &size) < 0) return -errno;
	if (size != sizeof(domain) || domain != AF_UNIX) return -EINVAL;
	struct ucred peer{};
	size = sizeof(peer);
	if (getsockopt(channel, SOL_SOCKET, SO_PEERCRED, &peer, &size) < 0) return -errno;
	if (size != sizeof(peer) || peer.pid != supervisor.pid ||
		peer.uid != supervisor.uid || peer.gid != supervisor.gid) return -EPERM;
	return 0;
}

int InitialImageMemoryCapture::prepareChannel(int channel, const struct ucred& supervisor) {
	if (int error = validateCaptureChannel(channel, supervisor)) return error;
	const int enabled = 1, flags = fcntl(channel, F_GETFD);
	if (flags < 0) return -errno;
	if (setsockopt(channel, SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) < 0 ||
		fcntl(channel, F_SETFD, flags | FD_CLOEXEC) < 0) return -errno;
	return 0;
}

namespace {
using Clock = std::chrono::steady_clock;
constexpr auto captureTimeout = std::chrono::seconds(15);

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

NativeWorkOutcome waitCapture(const NativeWorkContext& context, int channel,
	int lifetimeDescriptor, int supervisorLifetime, short events) {
	for (;;) {
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		struct pollfd pending[]{{channel, events, 0}, {lifetimeDescriptor, POLLIN | POLLHUP, 0},
			{supervisorLifetime, POLLIN | POLLHUP, 0}};
		const int ready = poll(pending, 3, context.pollTimeoutMilliseconds());
		if (ready < 0) { if (errno == EINTR) continue; return {-errno}; }
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		// A slice timeout is a chance to observe retirement. Only the single
		// entry deadline ends the operation, including across interrupted polls.
		if (!ready) continue;
		if (pending[1].revents) return {-ESRCH};
		if (pending[2].revents) return {-EPIPE};
		if (pending[0].revents & events) return {};
		if (pending[0].revents) return {-EPIPE};
	}
}

// A retained memory descriptor can outlive the process. Apply the same
// kernel lifetime check to both replay paths before publishing a cached image.
NativeWorkOutcome replayCapturedImage(const NativeWorkContext& budget, int lifetimeDescriptor,
	const std::weak_ptr<const RetainedImageMemory>& image,
	std::shared_ptr<const RetainedImageMemory>& output) {
	auto retained = image.lock();
	if (!retained) return {-ESTALE};
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
	if (int error = processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor)) return {error};
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
	output = std::move(retained);
	return {};
}

// SO_PEERCRED and SCM_CREDENTIALS remain mandatory. Pin the actual peer of
// this connected supervisor socket instead of reopening its numeric PID.
int pinCaptureSupervisor(int channel, FD& output) {
#ifdef SO_PEERPIDFD
	int descriptor = -1;
	socklen_t size = sizeof(descriptor);
	if (getsockopt(channel, SOL_SOCKET, SO_PEERPIDFD, &descriptor, &size) < 0)
		return errno == ENOPROTOOPT ? -EOPNOTSUPP : -errno;
	FD peer(descriptor);
	if (size != sizeof(descriptor) || descriptor < 0) return -EPROTO;
	const int flags = fcntl(descriptor, F_GETFD);
	if (flags < 0) return -errno;
	if (!(flags & FD_CLOEXEC)) return -EPROTO;
	output = std::move(peer);
	return 0;
#else
	(void)channel; (void)output;
	return -EOPNOTSUPP;
#endif
}

// The initial profile requires the documented nonforcing kernel policy.
// A successful memory probe is not a substitute for this fixed policy.
int nonforcingMemoryPolicy() {
	FD commandLine(open("/proc/cmdline", O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
	if (commandLine.fd() < 0) return -errno;
	std::string text;
	char buffer[4096];
	for (;;) {
		const ssize_t count = read(commandLine.fd(), buffer, sizeof(buffer));
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) break;
		if (text.size() + static_cast<size_t>(count) > 65536) return -E2BIG;
		text.append(buffer, static_cast<size_t>(count));
	}
	std::istringstream words(text);
	std::string word;
	unsigned matches = 0;
	while (words >> word) {
		if (word.rfind("proc_mem.force_override=", 0) != 0) continue;
		if (word != "proc_mem.force_override=never" || ++matches != 1) return -EOPNOTSUPP;
	}
	return matches == 1 ? 0 : -EOPNOTSUPP;
}
}

int InitialImageMemoryCapture::prepareChannelPair(int initial, int replacement,
	const struct ucred& supervisor, int parent) {
	if (initial < 0 || replacement < 0 || parent < -1 || initial == replacement) return -EINVAL;
	// All SO_PEERCRED observations must name the same live process. Hold
	// the kernel peers until every identity has been checked so a reused
	// numeric PID cannot join an earlier supervisor's channel to a new one.
	const int endpoints[] = {initial, replacement, parent};
	const unsigned count = parent < 0 ? 2 : 3;
	FD peers[3];
	struct stat sockets[3]{};
	for (unsigned i = 0; i < count; ++i) {
		if (int error = validateCaptureChannel(endpoints[i], supervisor)) return error;
		if (int error = pinCaptureSupervisor(endpoints[i], peers[i])) return error;
		if (fstat(endpoints[i], &sockets[i])) return -errno;
		for (unsigned j = 0; j < i; ++j)
			if (sockets[i].st_dev == sockets[j].st_dev && sockets[i].st_ino == sockets[j].st_ino)
				return -EINVAL;
	}
	for (unsigned i = 0; i < count; ++i)
		if (int error = processLifetimeStatus(peers[i].fd())) return error == -ESRCH ? -EPIPE : error;
	if (int error = prepareChannel(initial, supervisor)) return error;
	return prepareChannel(replacement, supervisor);
}

int RetainedImageMemory::exchangeCapture(FD channel, const struct ucred& supervisor,
	const CaptureBinding& selected, int lifetimeDescriptor, FD& output) {
	// The initial protocol consumes this owner on every return. Replacement
	// capture borrows its independently configured, serialised channel below.
	return exchangeCaptureOnChannel(channel.fd(), supervisor, selected, lifetimeDescriptor, output);
}

namespace {
// Enrollment exchanges the waiting child pidfd for two transport endpoints.
// Memory returns one right. Metadata retains only the kernel peer pidfd.
NativeWorkOutcome exchangeSupervisorPacket(const NativeWorkContext& context,
	int channel, const struct ucred& supervisor,
	const void* request, size_t requestSize, void* response, size_t responseSize,
	unsigned expectedDescriptors, int lifetimeDescriptor, FD& output, bool& exchangeStarted,
	FD* replacement = nullptr) {
	exchangeStarted = false;
	if (!request || !response || !requestSize || !responseSize ||
		requestSize > SupervisorStandardObservation::requestSize ||
		responseSize > SupervisorStandardObservation::responseSize || expectedDescriptors > 2 ||
		(expectedDescriptors == 2) != bool(replacement) || (replacement && lifetimeDescriptor < 0)) return {-EINVAL};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (int error = InitialImageMemoryCapture::prepareChannel(channel, supervisor)) return {error};
	FD peer;
	// An inherited socket can remain writable after its supervisor exits.
	// Watch the kernel peer during both memory and standard-slot exchanges.
	if (int error = pinCaptureSupervisor(channel, peer)) return {error};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	for (;;) {
		if (auto outcome = waitCapture(context, channel, lifetimeDescriptor, peer.fd(), POLLOUT); !outcome.succeeded())
			return outcome;
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		// Once a send is attempted, any failure is conservatively uncertain.
		// Never retry the higher-level operation on this channel after refusal.
		exchangeStarted = true;
		struct iovec payload{const_cast<void*>(request), requestSize};
		struct msghdr packet{};
		packet.msg_iov = &payload;
		packet.msg_iovlen = 1;
		alignas(cmsghdr) char rights[CMSG_SPACE(sizeof(int))]{};
		if (replacement) {
			packet.msg_control = rights;
			packet.msg_controllen = sizeof(rights);
			auto* header = CMSG_FIRSTHDR(&packet);
			header->cmsg_level = SOL_SOCKET;
			header->cmsg_type = SCM_RIGHTS;
			header->cmsg_len = CMSG_LEN(sizeof(int));
			std::memcpy(CMSG_DATA(header), &lifetimeDescriptor, sizeof(int));
		}
		const ssize_t sent = sendmsg(channel, &packet, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (sent < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; return {-errno}; }
		if (sent != static_cast<ssize_t>(requestSize)) return {-EPROTO};
		break;
	}
	struct iovec payload{response, responseSize};
	alignas(cmsghdr) char ancillary[CMSG_SPACE(2 * sizeof(int)) + CMSG_SPACE(sizeof(struct ucred))]{};
	struct msghdr message{};
	ssize_t count;
	for (;;) {
		if (auto outcome = waitCapture(context, channel, lifetimeDescriptor, peer.fd(), POLLIN); !outcome.succeeded())
			return outcome;
		message = {};
		message.msg_iov = &payload; message.msg_iovlen = 1;
		message.msg_control = ancillary; message.msg_controllen = sizeof(ancillary);
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		count = recvmsg(channel, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
		if (count < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; return {-errno}; }
		break;
	}
	// recvmsg has installed any received rights in this process. Own and close
	// all of them before a stop checkpoint can return from the packet exchange.
	FD first, second;
	unsigned descriptors = 0, credentials = 0, rightsRecords = 0;
	bool shape = true;
	struct ucred sender{};
	for (auto* header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
		if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
			header->cmsg_len >= CMSG_LEN(0)) {
			++rightsRecords;
			const size_t bytes = header->cmsg_len - CMSG_LEN(0);
			if (bytes % sizeof(int)) shape = false;
			for (size_t index = 0; index < bytes / sizeof(int); ++index) {
				int descriptor = -1;
				std::memcpy(&descriptor, CMSG_DATA(header) + index * sizeof(int), sizeof(descriptor));
				FD owner(descriptor);
				if (++descriptors == 1) first = std::move(owner);
				else if (descriptors == 2) second = std::move(owner);
			}
		} else if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_CREDENTIALS &&
			header->cmsg_len == CMSG_LEN(sizeof(sender))) {
			++credentials;
			std::memcpy(&sender, CMSG_DATA(header), sizeof(sender));
		} else shape = false;
	}
	if (count != static_cast<ssize_t>(responseSize) || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
		!shape || descriptors != expectedDescriptors || rightsRecords != unsigned(expectedDescriptors != 0) || credentials != 1 ||
		sender.pid != supervisor.pid || sender.uid != supervisor.uid || sender.gid != supervisor.gid) return {-EPROTO};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (replacement) {
		if (int error = InitialImageMemoryCapture::prepareChannelPair(
			first.fd(), second.fd(), supervisor, channel)) return {error};
		if (int error = processLifetimeStatus(lifetimeDescriptor)) return {error};
		if (int error = processLifetimeStatus(peer.fd())) return {error == -ESRCH ? -EPIPE : error};
		*replacement = std::move(second);
	}
	output = expectedDescriptors ? std::move(first) : std::move(peer);
	return {};
}

bool validStandardBinding(const SupervisorStandardObservation::Binding& selected) noexcept {
	return selected.format == 3 && selected.nativeProcess > 0 && selected.processIdentity &&
		selected.processIdentity != UINT64_MAX && selected.imageSequence && selected.imageSequence == selected.attempt &&
		(selected.phase == dserver_exec_startup_admit || selected.phase == dserver_exec_startup_confirm) &&
		!selected.reserved;
}

uint32_t load32(const uint8_t* bytes) noexcept {
	uint32_t value = 0;
	for (unsigned index = 0; index < 4; ++index) value |= uint32_t(bytes[index]) << (index * 8);
	return value;
}

uint64_t load64(const uint8_t* bytes) noexcept {
	uint64_t value = 0;
	for (unsigned index = 0; index < 8; ++index) value |= uint64_t(bytes[index]) << (index * 8);
	return value;
}

void store32(uint8_t* bytes, uint32_t value) noexcept {
	for (unsigned index = 0; index < 4; ++index) bytes[index] = uint8_t(value >> (index * 8));
}

void store64(uint8_t* bytes, uint64_t value) noexcept {
	for (unsigned index = 0; index < 8; ++index) bytes[index] = uint8_t(value >> (index * 8));
}

bool validStandardSlot(const SupervisorStandardObservation::Slot& slot) noexcept {
	if (slot.present > 1) return false;
	if (!slot.present) return !slot.descriptorFlags && !slot.statusFlags && !slot.mode &&
		!slot.device && !slot.inode && !slot.specialDevice;
	// Preserve every bounded native object/status observation, including O_PATH
	// and unknown object kinds. Only the alias CLOEXEC bit is encoded separately.
	return !(slot.descriptorFlags & ~DSERVER_EXEC_STANDARD_CLOEXEC) &&
		slot.statusFlags <= static_cast<uint32_t>(std::numeric_limits<int>::max()) &&
		!(slot.statusFlags & O_CLOEXEC) &&
		slot.mode <= std::numeric_limits<mode_t>::max() &&
		slot.device <= std::numeric_limits<dev_t>::max() &&
		slot.inode <= std::numeric_limits<ino_t>::max() &&
		slot.specialDevice <= std::numeric_limits<dev_t>::max();
}
}

int RetainedImageMemory::exchangeCaptureOnChannel(int channel, const struct ucred& supervisor,
	const CaptureBinding& selected, int lifetimeDescriptor, FD& output) {
	bool exchangeStarted = false;
	return uncancelledTransportStatus(exchangeCaptureOnChannel(
		NativeWorkContext{}.withDeadline(Clock::now() + captureTimeout), channel, supervisor,
		selected, lifetimeDescriptor, output, exchangeStarted));
}

NativeWorkOutcome RetainedImageMemory::exchangeCaptureOnChannel(const NativeWorkContext& context,
	int channel, const struct ucred& supervisor, const CaptureBinding& selected,
	int lifetimeDescriptor, FD& output, bool& exchangeStarted) {
	exchangeStarted = false;
	CaptureBinding received{};
	FD memory;
	if (auto outcome = exchangeSupervisorPacket(context, channel, supervisor, &selected, sizeof(selected),
		&received, sizeof(received), 1, lifetimeDescriptor, memory, exchangeStarted); !outcome.succeeded())
		return outcome;
	if (std::memcmp(&received, &selected, sizeof(selected))) return {-EPROTO};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (int error = validateMemory(memory.fd())) return {error};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	if (lifetimeDescriptor >= 0) if (int error = processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor)) return {error};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	output = std::move(memory);
	return {};
}

int RetainedImageMemory::exchangeStandardsOnChannel(int channel, const struct ucred& supervisor,
	const SupervisorStandardObservation::Binding& selected, int lifetimeDescriptor,
	SupervisorStandardObservation::Slots& output, bool& exchangeStarted) {
	FD supervisorLifetime;
	return uncancelledTransportStatus(exchangeStandardsOnChannel(
		NativeWorkContext{}.withDeadline(Clock::now() + captureTimeout), channel, supervisor,
		selected, lifetimeDescriptor, output, exchangeStarted, supervisorLifetime));
}

NativeWorkOutcome RetainedImageMemory::exchangeStandardsOnChannel(const NativeWorkContext& context,
	int channel, const struct ucred& supervisor,
	const SupervisorStandardObservation::Binding& selected, int lifetimeDescriptor,
	SupervisorStandardObservation::Slots& output, bool& exchangeStarted, FD& supervisorLifetime) {
	exchangeStarted = false;
	if (!validStandardBinding(selected)) return {-EINVAL};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	std::array<uint8_t, SupervisorStandardObservation::requestSize> request{};
	store32(request.data(), selected.format);
	store32(request.data() + 4, static_cast<uint32_t>(selected.nativeProcess));
	store64(request.data() + 8, selected.processIdentity);
	store64(request.data() + 16, selected.imageSequence);
	store64(request.data() + 24, selected.attempt);
	store32(request.data() + 32, selected.phase);
	store32(request.data() + 36, selected.reserved);
	std::array<uint8_t, SupervisorStandardObservation::responseSize> response{};
	FD peer;
	if (auto outcome = exchangeSupervisorPacket(context, channel, supervisor, request.data(), request.size(),
		response.data(), response.size(), 0, lifetimeDescriptor, peer, exchangeStarted); !outcome.succeeded())
		return outcome;
	if (std::memcmp(request.data(), response.data(), request.size())) return {-EPROTO};
	SupervisorStandardObservation::Slots candidate{};
	for (size_t index = 0; index < candidate.size(); ++index) {
		if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
		const uint8_t* row = response.data() + request.size() + index * 40;
		auto& slot = candidate[index];
		slot.present = load32(row);
		slot.descriptorFlags = load32(row + 4);
		slot.statusFlags = load32(row + 8);
		slot.mode = load32(row + 12);
		slot.device = load64(row + 16);
		slot.inode = load64(row + 24);
		slot.specialDevice = load64(row + 32);
		if (!validStandardSlot(slot)) return {-EPROTO};
	}
	if (int error = processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor)) return {error};
	if (int error = processLifetimeStatus(peer.fd())) return {error == -ESRCH ? -EPIPE : error};
	if (auto outcome = context.checkpoint(); !outcome.succeeded()) return outcome;
	supervisorLifetime = std::move(peer);
	output = candidate;
	return {};
}

int InitialImageMemoryCapture::enroll(int control, const struct ucred& supervisor, const Enrollment& request,
	int childLifetime, FD& initial, FD& replacement) {
	if (&initial == &replacement || initial.fd() >= 0 || replacement.fd() >= 0) return -EBUSY;
	if (request.format != 4 || request.nativeProcess <= 0 || request.nativeProcess == supervisor.pid ||
		request.manifest == decltype(request.manifest){} || childLifetime < 0) return -EINVAL;
	if (int error = ExecNativeObservers::inspect(childLifetime, request.nativeProcess)) return error;
	Enrollment echoed{};
	FD first, second;
	bool started = false;
	auto outcome = exchangeSupervisorPacket(NativeWorkContext{}.withDeadline(Clock::now() + captureTimeout),
		control, supervisor, &request, sizeof(request), &echoed, sizeof(echoed), 2,
		childLifetime, first, started, &second);
	if (!outcome.succeeded()) return uncancelledTransportStatus(outcome);
	if (std::memcmp(&echoed, &request, sizeof(request))) return -EPROTO;
	if (int error = ExecNativeObservers::inspect(childLifetime, request.nativeProcess)) return error;
	initial = std::move(first);
	replacement = std::move(second);
	return 0;
}

int InitialImageMemoryCapture::prepare(pid_t process, FD channel, const struct ucred& supervisor,
	std::shared_ptr<InitialImageMemoryCapture>& output) {
	if (process <= 0) return -EINVAL;
	if (int error = prepareChannel(channel.fd(), supervisor)) return error;
	try {
		if (int error = nonforcingMemoryPolicy()) return error;
		auto candidate = std::shared_ptr<InitialImageMemoryCapture>(
			new InitialImageMemoryCapture(process, std::move(channel), supervisor));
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
	if (selected.format != 1 || selected.nativeProcess != _nativeProcess ||
		!selected.processIdentity || selected.processIdentity == UINT64_MAX || selected.imageSequence) return {-ESTALE};
	std::unique_lock lock(_mutex, std::defer_lock);
	if (auto outcome = budget.lock(lock); !outcome.succeeded()) return outcome;
	if (_attempted) {
		if (std::memcmp(&_binding, &selected, sizeof(selected))) return {-ESTALE};
		if (_error) return {_error};
		return replayCapturedImage(budget, lifetimeDescriptor, _image, output);
	}
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
	NativeWorkOutcome outcome{processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor)};
	FD memory;
	bool exchangeStarted = false;
	if (outcome.succeeded())
		outcome = RetainedImageMemory::exchangeCaptureOnChannel(budget, _channel.fd(), _supervisor,
			selected, lifetimeDescriptor, memory, exchangeStarted);
	// A caller that stopped before sending did not consume the one-shot
	// transaction. Keep its exact channel available for a later admitted call.
	if (!outcome.succeeded() && outcome.stop != NativeWorkStop::None && !exchangeStarted) return outcome;
	_attempted = true;
	_binding = selected;
	_error = retiredTransportStatus(outcome);
	_channel = FD();
	if (!outcome.succeeded()) return outcome;
	try {
		auto image = std::shared_ptr<const RetainedImageMemory>(
			new RetainedImageMemory(std::move(memory), selected.processIdentity, selected.imageSequence));
		if (auto stopped = budget.checkpoint(); !stopped.succeeded()) {
			_error = retiredTransportStatus(stopped);
			return stopped;
		}
		_image = image;
		output = std::move(image);
	} catch (const std::bad_alloc&) { return {_error = -ENOMEM}; }
	return {};
}

int ReplacementImageMemoryCapture::prepare(pid_t process, FD channel, const struct ucred& supervisor,
	std::shared_ptr<ReplacementImageMemoryCapture>& output, bool observeStandardDescriptors,
	bool disposeStandardDescriptors) {
	if (process <= 0 || (disposeStandardDescriptors && !observeStandardDescriptors)) return -EINVAL;
	if (int error = InitialImageMemoryCapture::prepareChannel(channel.fd(), supervisor)) return error;
	try {
		if (int error = nonforcingMemoryPolicy()) return error;
		auto candidate = std::shared_ptr<ReplacementImageMemoryCapture>(
			new ReplacementImageMemoryCapture(process, std::move(channel), supervisor,
				observeStandardDescriptors, disposeStandardDescriptors));
		output = std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int ReplacementImageMemoryCapture::bindInitial(const std::shared_ptr<const RetainedImageMemory>& image) {
	if (!image || !image->_processIdentity || image->_processIdentity == UINT64_MAX ||
		!image->matches(image->_processIdentity, 0)) return -ESTALE;
	// First attachment runs on the Server worker. Do not wait there behind a
	// replacement exchange that is running on the blocking lane.
	std::unique_lock lock(_mutex, std::try_to_lock);
	if (!lock.owns_lock()) return -EBUSY;
	if (_attempted || (_processIdentity && _processIdentity != image->_processIdentity)) return -ESTALE;
	_processIdentity = image->_processIdentity;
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
	if (selected.format != 2 || selected.nativeProcess != _nativeProcess ||
		!_processIdentity || selected.processIdentity != _processIdentity || !selected.imageSequence)
		return {-ESTALE};
	if (_attempted && selected.imageSequence <= _binding.imageSequence) {
		if (std::memcmp(&_binding, &selected, sizeof(selected))) return {-ESTALE};
		if (_error) return {_error};
		return replayCapturedImage(budget, lifetimeDescriptor, _image, output);
	}
	// A failed exchange can leave an unread reply. Retire the channel instead
	// of retrying it or attributing that reply to another replacement image.
	if (_error) return {_error};
	if (_channelError) return {_channelError};
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
	NativeWorkOutcome outcome{processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor)};
	FD memory;
	bool exchangeStarted = false;
	if (outcome.succeeded())
		outcome = RetainedImageMemory::exchangeCaptureOnChannel(budget, _channel.fd(), _supervisor,
			selected, lifetimeDescriptor, memory, exchangeStarted);
	if (!outcome.succeeded() && outcome.stop != NativeWorkStop::None && !exchangeStarted) return outcome;
	_attempted = true;
	_binding = selected;
	_image.reset();
	if (outcome.succeeded()) {
		try {
			auto image = std::shared_ptr<const RetainedImageMemory>(
				new RetainedImageMemory(std::move(memory), selected.processIdentity, selected.imageSequence));
			outcome = budget.checkpoint();
			if (outcome.succeeded()) {
				_image = image;
				output = std::move(image);
			}
		} catch (const std::bad_alloc&) { outcome = {-ENOMEM}; }
	}
	_error = retiredTransportStatus(outcome);
	if (_error) {
		_channelError = _error;
		_channel = FD();
	}
	return outcome;
}

int ReplacementImageMemoryCapture::observeStandards(const SupervisorStandardObservation::Binding& selected,
	const std::shared_ptr<const RetainedImageMemory>& image, int lifetimeDescriptor,
	std::shared_ptr<const SupervisorStandardObservation>& output) {
	return uncancelledTransportStatus(observeStandards(NativeWorkContext{}, selected, image, lifetimeDescriptor, output));
}

NativeWorkOutcome ReplacementImageMemoryCapture::observeStandards(const NativeWorkContext& context,
	const SupervisorStandardObservation::Binding& selected,
	const std::shared_ptr<const RetainedImageMemory>& image, int lifetimeDescriptor,
	std::shared_ptr<const SupervisorStandardObservation>& output) {
	const auto budget = context.withDeadline(Clock::now() + captureTimeout);
	std::unique_lock lock(_mutex, std::defer_lock);
	if (auto outcome = budget.lock(lock); !outcome.succeeded()) return outcome;
	if (!_standardObservationEnabled) return {-EOPNOTSUPP};
	if (!validStandardBinding(selected)) return {-EINVAL};
	const bool confirm = selected.phase == dserver_exec_startup_confirm;
	if (confirm && !_standardDispositionEnabled) return {-EOPNOTSUPP};
	if (selected.nativeProcess != _nativeProcess || !_processIdentity || selected.processIdentity != _processIdentity ||
		!_attempted || _binding.format != 2 || _binding.nativeProcess != selected.nativeProcess ||
		_binding.processIdentity != selected.processIdentity || _binding.imageSequence != selected.imageSequence)
		return {-ESTALE};
	if (_error) return {_error};
	if (_channelError) return {_channelError};
	auto current = _image.lock();
	if (!current || !image || current != image || current.owner_before(image) || image.owner_before(current))
		return {-ESTALE};
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
	if (int error = processLifetimeStatus(lifetimeDescriptor, MissingLifetime::InvalidDescriptor)) return {error};
	if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
	auto self = weak_from_this().lock();
	if (!self) return {-EINVAL};
	// Keep the checked prerequisite alive through the blocking exchange and
	// receipt construction, independently of the caller's retained plan.
	std::shared_ptr<const SupervisorStandardObservation> before;
	if (confirm) {
		before = _standardPhases[0].observation.lock();
		auto binding = selected;
		binding.phase = dserver_exec_startup_admit;
		if (!before || !before->matches(self, image, binding)) return {-ESTALE};
	}
	auto& phase = _standardPhases[confirm ? 1 : 0];
	if (phase.attempted && selected.imageSequence <= phase.binding.imageSequence) {
		if (!SupervisorStandardObservation::sameBinding(selected, phase.binding)) return {-ESTALE};
		auto accepted = phase.observation.lock();
		if (!accepted || !accepted->matches(self, image, selected)) return {-ESTALE};
		if (auto outcome = budget.checkpoint(); !outcome.succeeded()) return outcome;
		output = std::move(accepted);
		return {};
	}
	SupervisorStandardObservation::Slots slots{};
	FD supervisorLifetime;
	bool exchangeStarted = false;
	auto outcome = RetainedImageMemory::exchangeStandardsOnChannel(budget, _channel.fd(), _supervisor,
		selected, lifetimeDescriptor, slots, exchangeStarted, supervisorLifetime);
	if (!outcome.succeeded() && !exchangeStarted) return outcome;
	// Each completed or uncertain transaction consumes this exact phase tuple.
	// A lost receipt must never cause a fresh observation of later slot state.
	phase.attempted = true;
	phase.binding = selected;
	phase.observation.reset();
	if (outcome.succeeded()) {
		try {
			auto accepted = std::shared_ptr<const SupervisorStandardObservation>(
				new SupervisorStandardObservation(selected, std::move(slots), std::move(self), image,
					std::move(supervisorLifetime)));
			outcome = budget.checkpoint();
			if (outcome.succeeded()) {
				phase.observation = accepted;
				output = std::move(accepted);
			}
		} catch (const std::bad_alloc&) { outcome = {-ENOMEM}; }
	}
	if (!outcome.succeeded()) {
		_channelError = retiredTransportStatus(outcome);
		_channel = FD();
	}
	return outcome;
}
