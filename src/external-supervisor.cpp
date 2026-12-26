// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <sys/stat.h>

namespace DarlingServer {
int ExternalSupervisor::status() const {
	if (!validEnrollment(_expected) ||
		_launcher.pid <= 0 || _launcher.pid == _expected.nativeProcess ||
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

	SupervisorEnrollment request{};
	FD received, extra;
	int error;
	do { error = receiveSupervisorPacket(socket, _launcher, &request, sizeof(request), 1, received, extra); }
	while (error == -EINTR);
	if (error) return error;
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
	if (int error = status()) return error;
	if (int error = sendSupervisorPacket(socket, &request, sizeof(request), channels, 2)) return error;
	_initial = std::move(local[0]);
	_replacement = std::move(local[1]);
	return 0;
}
}
