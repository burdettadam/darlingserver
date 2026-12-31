// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/native-standard-descriptors.h>

namespace DarlingServer {
// Private creation evidence only. This endpoint never grants enrollment.
struct StartupBirthReport {
	FD channel;
	// The service observes the server's next fork before accepting the
	// independent child creation report on this same private endpoint.
	int armStartupFork(pid_t& tracer, FD& lifetime) const;
	int passToExec(pid_t service, FD& output) const;
	int recover(FD input, pid_t service);
	int send(pid_t child, int pin) &&;

	// The server is a grandchild. Do not trust a service PID from argv.
	// Recover only a root endpoint and independently match it against
	// the installed control connection after the permanent identity drop.
	int inherit(FD input) {
		ucred peer{};
		if (int error = readChannelPeer(input.fd(), peer)) return error;
		return recover(std::move(input), peer.pid);
	}
	int matchControl(int control, const ucred& peer) const {
		if (peer.uid || peer.gid || peer.pid <= 1) return -EPERM;
		return SupervisorTransport::channelPairStatus(channel.fd(), control, peer);
	}
};

inline int checkReportPeer(int channel, pid_t service) {
	if (channel < 3 || service <= 1) return -EINVAL;
	FD peer;
	if (int error = SupervisorTransport::pinExpectedChannelPeer(channel, {service, 0, 0}, peer)) return error;
	if (int error = SupervisorTransport::supervisorStatus(peer.fd())) return error;
	return SupervisorTransport::channelShutdownStatus(channel);
}

// Only the single-threaded pre-exec child may create a passing alias.
// Its original endpoint stays private even if exec fails.
inline int StartupBirthReport::passToExec(pid_t service, FD& output) const {
	if (output.fd() >= 0) return -EBUSY;
	if (int error = checkReportPeer(channel.fd(), service)) return error;
	const int flags = fcntl(channel.fd(), F_GETFD);
	if (flags < 0) return -errno;
	if (!(flags & FD_CLOEXEC)) return -EINVAL;
	int copy = fcntl(channel.fd(), F_DUPFD, 3);
	if (copy < 0) return -errno;
	output = FD(copy);
	return 0;
}

inline int StartupBirthReport::recover(FD input, pid_t service) {
	if (channel.fd() >= 0) return -EBUSY;
	if (input.fd() < 3) return -EINVAL;
	const int flags = fcntl(input.fd(), F_GETFD);
	if (flags < 0) return -errno;
	if (flags & FD_CLOEXEC) return -EINVAL;
	if (fcntl(input.fd(), F_SETFD, flags | FD_CLOEXEC)) return -errno;
	// The launcher and server retain standard streams across startup.
	// A private endpoint must never survive there under another number.
	for (int slot = 0; slot < DSERVER_NATIVE_STANDARD_COUNT; ++slot) {
		if (fcntl(slot, F_GETFD) < 0) {
			if (errno == EBADF) continue;
			return -errno;
		}
		const int alias = dserver_native_standard_verify_alias(input.fd(), slot);
		if (alias != -ESTALE) return alias ? alias : -EINVAL;
	}
	if (int error = checkReportPeer(input.fd(), service)) return error;
	channel = std::move(input);
	return 0;
}

// Each direct parent sends one creation pin on its own private socket.
// Neither the public start request nor enrollment supplies these handles.
inline int StartupBirthReport::send(pid_t child, int pin) && {
	FD endpoint(std::move(channel));
	if (endpoint.fd() < 0) return -EBADF;
	if (child <= 1 || pin < 0) return -EINVAL;
	return sendSupervisorPacketN<1>(endpoint.fd(), &child, sizeof(child), &pin, 1);
}

}
