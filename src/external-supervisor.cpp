// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <sys/stat.h>

namespace DarlingServer {
int ExternalSupervisor::status() const {
	if (_expected.format != 4 || _expected.manifest == decltype(_expected.manifest){} ||
		_launcher.pid <= 0 || _expected.nativeProcess <= 0 || _launcher.pid == _expected.nativeProcess ||
		_launcher.pid == getpid() || _expected.nativeProcess == getpid()) return -EINVAL;
	int pid;
	if (int error = ExecNativeObservers::lifetimePid(_parent.fd(), pid)) return error;
	if (pid != _launcher.pid) return -ESTALE;
	if (int error = ExecNativeObservers::inspect(_child.fd(), _expected.nativeProcess, pid)) return error;
	return processLifetimeStatus(_parent.fd());
}

int ExternalSupervisor::enroll(FD connection) {
	if (_spent) return -EALREADY;
	_spent = true;
	if (int error = status()) return error;
	int socket = connection.fd();
	if (int error = validateCaptureChannel(socket, _launcher)) return error;

	Enrollment request{};
	iovec body{&request, sizeof(request)};
	alignas(cmsghdr) char data[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(ucred))]{};
	msghdr message{};
	message.msg_iov = &body;
	message.msg_iovlen = 1;
	message.msg_control = data;
	message.msg_controllen = sizeof(data);
	ssize_t count;
	do { count = recvmsg(socket, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC); }
	while (count < 0 && errno == EINTR);
	if (count < 0) return -errno;
	FD received, extra;
	if (int error = decodeSupervisorPacket(message, count, sizeof(request), 1, _launcher,
		received, extra)) return error;
	if (std::memcmp(&_expected, &request, sizeof(request))) return -ESTALE;
	int pid;
	if (int error = ExecNativeObservers::lifetimePid(received.fd(), pid)) return error;
	struct stat pinned{}, offered{};
	if (fstat(_child.fd(), &pinned) || fstat(received.fd(), &offered)) return -errno;
	if (pid != _expected.nativeProcess || pinned.st_dev != offered.st_dev ||
		pinned.st_ino != offered.st_ino) return -ESTALE;

	FD local[2], remote[2];
	int channels[2];
	for (unsigned i = 0; i < 2; ++i) {
		int pair[2];
		if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return -errno;
		local[i] = FD(pair[0]);
		remote[i] = FD(pair[1]);
		channels[i] = pair[1];
		int enable = 1;
		if (setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable))) return -errno;
	}
	message.msg_flags = 0;
	message.msg_controllen = CMSG_SPACE(sizeof(channels));
	auto* header = CMSG_FIRSTHDR(&message);
	header->cmsg_level = SOL_SOCKET;
	header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(sizeof(channels));
	std::memcpy(CMSG_DATA(header), channels, sizeof(channels));
	if (int error = status()) return error;
	count = sendmsg(socket, &message, MSG_DONTWAIT | MSG_NOSIGNAL);
	if (count < 0) return -errno;
	if (count != sizeof(request)) return -EPROTO;
	_initial = std::move(local[0]);
	_replacement = std::move(local[1]);
	return 0;
}
}
