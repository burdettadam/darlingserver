// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/filesystem-writer-channel.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/protected-installation.hpp>
#include <array>
#include <cerrno>
#include <cstring>
#include <cstdio>
#include <string_view>
#include <fcntl.h>
#include <limits>
#include <linux/memfd.h>
#include <new>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace DarlingServer::Filesystem::Records {
namespace {
constexpr uint32_t version = 1, readOperation = 1, publishOperation = 2;
constexpr unsigned renamedFlag = 1;
constexpr int responseTimeout = 15000;
constexpr int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
struct Frame {
	uint32_t format = version, operation = 0;
	uint64_t serial = 0;
	int32_t error = 0;
	uint32_t flags = 0;
	uint64_t length = 0;
};
static_assert(sizeof(Frame) == 32 && offsetof(Frame, length) == 24);
int confined() {
	if (int err = ProtectedInstallation::environment()) return err;
	if (!getegid() || prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0 ||
		prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -EPERM;
	return 0;
}
int peerHandle(const WriterPeer& peer, const FD& lifetime) {
	if (peer.pid <= 0 || peer.pid == getpid() || !peer.uid || !peer.gid ||
		peer.uid == geteuid() || peer.gid == getegid() || lifetime.fd() < 0) return -EPERM;
#if defined(SYS_pidfd_send_signal)
	// Verify the caller's retained pidfd, never reopen using a numeric PID.
	// A cross-UID liveness probe can return EPERM; the kernel must still
	// identify the fd as a pidfd and fdinfo must match this native PID.
	if (syscall(SYS_pidfd_send_signal, lifetime.fd(), 0, nullptr, 0) < 0 && errno != EPERM)
		return -errno;
	char path[64], bytes[1024], expected[64];
	std::snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", lifetime.fd());
	FD info(open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
	if (info.fd() < 0) return -errno;
	ssize_t count = read(info.fd(), bytes, sizeof(bytes));
	if (count < 0) return -errno;
	if (!count || count == sizeof(bytes)) return -EPROTO;
	std::snprintf(expected, sizeof(expected), "\nPid:\t%d\n", peer.pid);
	if (std::string_view(bytes, count).find(expected) == std::string_view::npos) return -ESTALE;
	int flags = fcntl(lifetime.fd(), F_GETFD);
	if (flags < 0 || !(flags & FD_CLOEXEC)) return -EPERM;
	return processLifetimeStatus(lifetime.fd());
#else
	return -ENOTSUP;
#endif
}
int endpointStatus(int fd) {
	int value = 0; socklen_t length = sizeof(value);
	if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &value, &length) < 0) return -errno;
	if (value != SOCK_SEQPACKET) return -EPROTOTYPE;
	length = sizeof(value);
	if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &value, &length) < 0) return -errno;
	if (value != AF_UNIX) return -EPROTOTYPE;
	length = sizeof(value);
	if (getsockopt(fd, SOL_SOCKET, SO_PASSCRED, &value, &length) < 0) return -errno;
	if (!value) return -EPERM;
	int flags = fcntl(fd, F_GETFD);
	return flags < 0 ? -errno : ((flags & FD_CLOEXEC) ? 0 : -EPERM);
}
int waitOn(int socket, int lifetime, short events, int timeout) {
	struct pollfd fds[] = {{socket, events, 0}, {lifetime, POLLIN, 0}};
	// EINTR ends an exchange rather than restarting its bounded wait.
	int result = poll(fds, 2, timeout);
	if (result < 0) return -errno;
	if (!result) return -ETIMEDOUT;
	if (fds[1].revents) return -ESRCH;
	if (fds[0].revents & events) return 0;
	return -EPIPE;
}
int makePayload(const Snapshot& snapshot, FD& output, uint64_t& length) {
	std::vector<uint8_t> bytes;
	if (int error = encode(snapshot, bytes)) return error;
	FD fd(syscall(SYS_memfd_create, "darling-record-message", MFD_CLOEXEC | MFD_ALLOW_SEALING));
	if (fd.fd() < 0) return -errno;
	for (size_t offset = 0; offset < bytes.size();) {
		ssize_t count = pwrite(fd.fd(), bytes.data() + offset, bytes.size() - offset, offset);
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) return count < 0 ? -errno : -EIO;
		offset += count;
	}
	if (fcntl(fd.fd(), F_ADD_SEALS, seals) < 0) return -errno;
	length = bytes.size(); output = std::move(fd); return 0;
}
int loadPayload(const FD& fd, uint64_t length, Snapshot& output) {
	if (!length || length > maxBytes || fd.fd() < 0) return -EPROTO;
	struct stat st{};
	if (fstat(fd.fd(), &st) < 0) return -errno;
	if (!S_ISREG(st.st_mode) || st.st_size != static_cast<off_t>(length)) return -EPROTO;
	int actual = fcntl(fd.fd(), F_GET_SEALS);
	if (actual < 0 || (actual & seals) != seals) return -EPROTO;
	try {
		std::vector<uint8_t> bytes(length);
		for (size_t offset = 0; offset < bytes.size();) {
			ssize_t count = pread(fd.fd(), bytes.data() + offset, bytes.size() - offset, offset);
			if (count < 0 && errno == EINTR) continue;
			if (count <= 0) return count < 0 ? -errno : -EIO;
			offset += count;
		}
		return decode(bytes, output);
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
int sendFrame(int socket, const Frame& frame, const FD& payload) {
	struct iovec iov{const_cast<Frame*>(&frame), sizeof(frame)};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
	struct msghdr msg{};
	msg.msg_iov = &iov; msg.msg_iovlen = 1;
	if (payload.fd() >= 0) {
		msg.msg_control = control; msg.msg_controllen = sizeof(control);
		auto* c = CMSG_FIRSTHDR(&msg);
		c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
		int fd = payload.fd(); memcpy(CMSG_DATA(c), &fd, sizeof(fd));
	}
	ssize_t n = sendmsg(socket, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
	return n == sizeof(frame) ? 0 : (n < 0 ? -errno : -EIO);
}
int receiveFrame(int socket, const WriterPeer& peer, Frame& frame, FD& payload) {
	struct iovec iov{&frame, sizeof(frame)};
	// Space for credentials and unexpected rights. Close every installed FD,
	// even for rejected/truncated messages, before returning a protocol error.
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(ucred)) + CMSG_SPACE(16 * sizeof(int))]{};
	struct msghdr msg{}; msg.msg_iov = &iov; msg.msg_iovlen = 1;
	msg.msg_control = control; msg.msg_controllen = sizeof(control);
	ssize_t count = recvmsg(socket, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
	if (count < 0) return -errno;
	if (!count) return -EPIPE;
	bool valid = count == sizeof(Frame) && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC));
	bool seenCredentials = false;
	for (auto* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
		if (c->cmsg_level != SOL_SOCKET) { valid = false; continue; }
		if (c->cmsg_type == SCM_CREDENTIALS && c->cmsg_len == CMSG_LEN(sizeof(ucred))) {
			ucred credentials{}; memcpy(&credentials, CMSG_DATA(c), sizeof(credentials));
			if (seenCredentials || credentials.pid != peer.pid || credentials.uid != peer.uid ||
				credentials.gid != peer.gid) valid = false;
			seenCredentials = true;
		} else if (c->cmsg_type == SCM_RIGHTS && c->cmsg_len >= CMSG_LEN(0)) {
			size_t bytes = c->cmsg_len - CMSG_LEN(0);
			if (bytes != sizeof(int) || payload.fd() >= 0) valid = false;
			for (size_t i = 0; i + sizeof(int) <= bytes; i += sizeof(int)) {
				int received; memcpy(&received, CMSG_DATA(c) + i, sizeof(received));
				FD candidate(received);
				if (payload.fd() < 0) payload = std::move(candidate);
			}
		} else valid = false;
	}
	if (!valid || !seenCredentials || frame.format != version ||
		frame.length > maxBytes || ((frame.length != 0) != (payload.fd() >= 0))) return -EPROTO;
	return 0;
}
bool sameVolume(const Snapshot& a, const Snapshot& b) {
	return a.volume == b.volume && a.generation == b.generation && a.root == b.root &&
		a.readOnly == b.readOnly && a.handleProfile == b.handleProfile &&
		a.developmentGeneration == b.developmentGeneration && a.writableFileNumbers == b.writableFileNumbers;
}
}
int WriterChannel::pair(FD& authority, FD& writer) {
	int sockets[2]; if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) < 0) return -errno;
	FD first(sockets[0]), second(sockets[1]); int on = 1;
	for (int fd : sockets) if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) < 0) return -errno;
	authority = std::move(first); writer = std::move(second); return 0;
}
int WriterChannel::adopt(FD endpoint, FD peerLifetime, const WriterPeer& peer, WriterChannel& output) {
	if (output._self > 0) return -EBUSY;
	if (int error = confined()) return error;
	if (int error = endpointStatus(endpoint.fd())) return error;
	WriterChannel candidate;
	if (int error = peerHandle(peer, peerLifetime)) return error;
	candidate._self = getpid(); candidate._peer = peer; candidate._socket = std::move(endpoint);
	candidate._peerLifetime = std::move(peerLifetime);
	output = std::move(candidate); return 0;
}
// Check the original peer without sending a record operation or consuming
// a response. A disconnected writer cannot support a cached ownership read.
int WriterChannel::status() const {
	if (_self != getpid() || _socket.fd() < 0) return -EPERM;
	if (int error = confined()) return error;
	if (int error = processLifetimeStatus(_peerLifetime.fd())) return error;
	return SupervisorTransport::channelShutdownStatus(_socket.fd());
}
int WriterChannel::exchange(uint32_t operation, const Snapshot* input, Snapshot* output) {
	_renamed = false;
	auto retire = [&](int error) { _socket = FD(); return error; };
	if (int error = status()) return retire(error);
	if (_serial == std::numeric_limits<uint64_t>::max()) return retire(-EOVERFLOW);
	Frame request; request.operation = operation; request.serial = ++_serial;
	FD body;
	if (input) {
		int error = makePayload(*input, body, request.length);
		if (error) return retire(error);
	}
	if (int error = waitOn(_socket.fd(), _peerLifetime.fd(), POLLOUT, responseTimeout)) return retire(error);
	if (int error = sendFrame(_socket.fd(), request, body)) return retire(error);
	// Once a mutation was sent, an absent or invalid receipt is indeterminate.
	_renamed = operation == publishOperation;
	if (int error = waitOn(_socket.fd(), _peerLifetime.fd(), POLLIN, responseTimeout)) return retire(error);
	Frame reply; FD received;
	if (int error = receiveFrame(_socket.fd(), _peer, reply, received)) return retire(error);
	if (int error = processLifetimeStatus(_peerLifetime.fd())) return retire(error);
	if (reply.serial != request.serial || reply.operation != operation || reply.error > 0 || reply.error < -4095 ||
		(reply.flags & ~renamedFlag) || (operation == readOperation && reply.flags) ||
		((!reply.error && operation == readOperation) != (reply.length != 0)) ||
		(!reply.error && operation == publishOperation && !(reply.flags & renamedFlag))) return retire(-EPROTO);
	_renamed = (reply.flags & renamedFlag) != 0;
	if (reply.error) return reply.error;
	if (output) {
		Snapshot candidate;
		if (int error = loadPayload(received, reply.length, candidate)) return retire(error);
		*output = std::move(candidate);
	}
	return 0;
}
int WriterChannel::read(Snapshot& output) { return exchange(readOperation, nullptr, &output); }
int WriterChannel::publish(const Snapshot& snapshot) { return exchange(publishOperation, &snapshot, nullptr); }

int WriterChannel::serve(FD endpoint, FD lifetime, const WriterPeer& peer, ProtectedWriterStore& store, bool fresh, FD* startupReady) {
	if (int error = confined()) return error;
	if (int error = endpointStatus(endpoint.fd())) return error;
	if (int error = peerHandle(peer, lifetime)) return error;
	Snapshot current;
	bool hasCurrent = !fresh;
	if (hasCurrent) { if (int error = store.read(current)) return error; }
	if (startupReady) {
		const int32_t ready = 0;
		if (write(startupReady->fd(), &ready, sizeof(ready)) != sizeof(ready)) return -EIO;
		*startupReady = FD();
	}
	uint64_t serial = 0;
	for (;;) {
		if (int error = waitOn(endpoint.fd(), lifetime.fd(), POLLIN, -1))
			return error == -EPIPE || error == -ESRCH ? 0 : error;
		Frame request; FD body;
		int error = receiveFrame(endpoint.fd(), peer, request, body);
		if (error) return error == -EPIPE ? 0 : error;
		if (int alive = processLifetimeStatus(lifetime.fd())) return alive;
		if (serial == std::numeric_limits<uint64_t>::max() || request.serial != ++serial ||
			request.error || request.flags || (request.operation != readOperation && request.operation != publishOperation) ||
			((request.operation == publishOperation) != (request.length != 0))) return -EPROTO;
		Frame reply; reply.operation = request.operation; reply.serial = serial;
		FD response;
		if (request.operation == readOperation) {
			Snapshot loaded;
			reply.error = hasCurrent ? store.read(loaded) : -ENOENT;
			if (!reply.error) reply.error = makePayload(loaded, response, reply.length);
		} else {
			Snapshot next;
			reply.error = loadPayload(body, request.length, next);
			if (!reply.error && ((!hasCurrent && next.sequence != 1) ||
				(hasCurrent && (current.sequence == std::numeric_limits<uint64_t>::max() ||
					next.sequence != current.sequence + 1 || !sameVolume(current, next))))) reply.error = -ESTALE;
			if (!reply.error) {
				if (int alive = processLifetimeStatus(lifetime.fd())) return alive;
				reply.error = store.publish(next);
				if (store.publicationRenamed()) reply.flags = renamedFlag;
				if (!reply.error) { current = std::move(next); hasCurrent = true; }
			}
		}
		if (int err = waitOn(endpoint.fd(), lifetime.fd(), POLLOUT, responseTimeout)) return err;
		if (int err = sendFrame(endpoint.fd(), reply, response)) return err;
		if (reply.error && reply.flags) return reply.error; // actual indeterminate publication
	}
}
}
