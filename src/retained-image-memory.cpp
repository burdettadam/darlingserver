#include <darlingserver/retained-image-memory.hpp>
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

int InitialImageMemoryCapture::prepareChannel(int channel, const struct ucred& supervisor) {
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
	const int enabled = 1, flags = fcntl(channel, F_GETFD);
	if (flags < 0) return -errno;
	if (setsockopt(channel, SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) < 0 ||
		fcntl(channel, F_SETFD, flags | FD_CLOEXEC) < 0) return -errno;
	return 0;
}

namespace {
using Clock = std::chrono::steady_clock;

int waitCapture(int channel, int lifetimeDescriptor, short events, const Clock::time_point& deadline) {
	for (;;) {
		const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
		if (remaining <= 0) return -ETIMEDOUT;
		struct pollfd pending[2]{{channel, events, 0}, {lifetimeDescriptor, POLLIN | POLLHUP, 0}};
		const int ready = poll(pending, 2, static_cast<int>(remaining));
		if (ready < 0) { if (errno == EINTR) continue; return -errno; }
		if (!ready) return -ETIMEDOUT;
		if (pending[1].revents) return -ESRCH;
		if (pending[0].revents & events) return 0;
		if (pending[0].revents) return -EPIPE;
	}
}

int lifetimeStatus(int descriptor) {
	if (descriptor < 0) return -EBADF;
	struct pollfd pending{descriptor, POLLIN | POLLHUP, 0};
	const int ready = poll(&pending, 1, 0);
	if (ready < 0) return -errno;
	return ready || pending.revents ? -ESRCH : 0;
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

int RetainedImageMemory::exchangeCapture(FD channel, const struct ucred& supervisor,
	const CaptureBinding& selected, int lifetimeDescriptor, FD& output) {
	// The initial protocol consumes this owner on every return. Replacement
	// capture borrows its independently configured, serialised channel below.
	return exchangeCaptureOnChannel(channel.fd(), supervisor, selected, lifetimeDescriptor, output);
}

int RetainedImageMemory::exchangeCaptureOnChannel(int channel, const struct ucred& supervisor,
	const CaptureBinding& selected, int lifetimeDescriptor, FD& output) {
	if (int error = InitialImageMemoryCapture::prepareChannel(channel, supervisor)) return error;
	const auto deadline = Clock::now() + std::chrono::seconds(15);
	for (;;) {
		if (int error = waitCapture(channel, lifetimeDescriptor, POLLOUT, deadline)) return error;
		const ssize_t sent = send(channel, &selected, sizeof(selected), MSG_NOSIGNAL | MSG_DONTWAIT);
		if (sent < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; return -errno; }
		if (sent != static_cast<ssize_t>(sizeof(selected))) return -EPROTO;
		break;
	}
	CaptureBinding received{};
	struct iovec payload{&received, sizeof(received)};
	alignas(cmsghdr) char ancillary[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct ucred))]{};
	struct msghdr message{};
	ssize_t count;
	for (;;) {
		if (int error = waitCapture(channel, lifetimeDescriptor, POLLIN, deadline)) return error;
		message = {};
		message.msg_iov = &payload; message.msg_iovlen = 1;
		message.msg_control = ancillary; message.msg_controllen = sizeof(ancillary);
		count = recvmsg(channel, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
		if (count < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; return -errno; }
		break;
	}
	FD memory;
	unsigned descriptors = 0, credentials = 0;
	bool shape = true;
	struct ucred sender{};
	for (auto* header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
		if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
			header->cmsg_len >= CMSG_LEN(0)) {
			const size_t bytes = header->cmsg_len - CMSG_LEN(0);
			if (bytes % sizeof(int)) shape = false;
			for (size_t index = 0; index < bytes / sizeof(int); ++index) {
				int descriptor = -1;
				std::memcpy(&descriptor, CMSG_DATA(header) + index * sizeof(int), sizeof(descriptor));
				FD owner(descriptor);
				if (++descriptors == 1) memory = std::move(owner);
			}
		} else if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_CREDENTIALS &&
			header->cmsg_len == CMSG_LEN(sizeof(sender))) {
			++credentials;
			std::memcpy(&sender, CMSG_DATA(header), sizeof(sender));
		} else shape = false;
	}
	if (count != static_cast<ssize_t>(sizeof(received)) || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
		!shape || descriptors != 1 || credentials != 1 ||
		sender.pid != supervisor.pid || sender.uid != supervisor.uid || sender.gid != supervisor.gid ||
		std::memcmp(&received, &selected, sizeof(selected))) return -EPROTO;
	if (int error = validateMemory(memory.fd())) return error;
	if (lifetimeDescriptor >= 0) if (int error = lifetimeStatus(lifetimeDescriptor)) return error;
	output = std::move(memory);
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
	if (selected.format != 1 || selected.nativeProcess != _nativeProcess ||
		!selected.processIdentity || selected.processIdentity == UINT64_MAX || selected.imageSequence) return -ESTALE;
	std::lock_guard lock(_mutex);
	if (_attempted) {
		if (std::memcmp(&_binding, &selected, sizeof(selected))) return -ESTALE;
		if (!_error) {
			auto retained = _image.lock();
			if (!retained) return -ESTALE;
			output = std::move(retained);
		}
		return _error;
	}
	_attempted = true;
	_binding = selected;
	_error = lifetimeStatus(lifetimeDescriptor);
	FD channel = std::move(_channel), memory;
	if (_error) return _error;
	_error = RetainedImageMemory::exchangeCapture(std::move(channel), _supervisor,
		selected, lifetimeDescriptor, memory);
	if (_error) return _error;
	try {
		auto image = std::shared_ptr<const RetainedImageMemory>(
			new RetainedImageMemory(std::move(memory), selected.processIdentity, selected.imageSequence));
		_image = image;
		output = std::move(image);
	} catch (const std::bad_alloc&) { return _error = -ENOMEM; }
	return 0;
}

int ReplacementImageMemoryCapture::prepare(pid_t process, FD channel, const struct ucred& supervisor,
	std::shared_ptr<ReplacementImageMemoryCapture>& output) {
	if (process <= 0) return -EINVAL;
	if (int error = InitialImageMemoryCapture::prepareChannel(channel.fd(), supervisor)) return error;
	try {
		if (int error = nonforcingMemoryPolicy()) return error;
		auto candidate = std::shared_ptr<ReplacementImageMemoryCapture>(
			new ReplacementImageMemoryCapture(process, std::move(channel), supervisor));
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
	std::lock_guard lock(_mutex);
	if (selected.format != 2 || selected.nativeProcess != _nativeProcess ||
		!_processIdentity || selected.processIdentity != _processIdentity || !selected.imageSequence)
		return -ESTALE;
	if (_attempted && selected.imageSequence <= _binding.imageSequence) {
		if (std::memcmp(&_binding, &selected, sizeof(selected))) return -ESTALE;
		if (_error) return _error;
		auto retained = _image.lock();
		if (!retained) return -ESTALE;
		output = std::move(retained);
		return 0;
	}
	// A failed exchange can leave an unread reply. Retire the channel instead
	// of retrying it or attributing that reply to another replacement image.
	if (_error) return _error;
	_attempted = true;
	_binding = selected;
	_image.reset();
	_error = lifetimeStatus(lifetimeDescriptor);
	FD memory;
	if (!_error) _error = RetainedImageMemory::exchangeCaptureOnChannel(_channel.fd(), _supervisor,
		selected, lifetimeDescriptor, memory);
	if (!_error) {
		try {
			auto image = std::shared_ptr<const RetainedImageMemory>(
				new RetainedImageMemory(std::move(memory), selected.processIdentity, selected.imageSequence));
			_image = image;
			output = std::move(image);
		} catch (const std::bad_alloc&) { _error = -ENOMEM; }
	}
	if (_error) _channel = FD();
	return _error;
}
