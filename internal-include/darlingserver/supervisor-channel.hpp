// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <fcntl.h>

namespace DarlingServer::SupervisorTransport {
inline int prepareChannel(int channel, const struct ucred& supervisor) {
	if (int error = validateCaptureChannel(channel, supervisor)) return error;
	const int enabled = 1, flags = fcntl(channel, F_GETFD);
	if (flags < 0) return -errno;
	if (setsockopt(channel, SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) < 0 ||
		fcntl(channel, F_SETFD, flags | FD_CLOEXEC) < 0) return -errno;
	return 0;
}

// SO_PEERCRED and SCM_CREDENTIALS remain mandatory. Pin the actual peer of
// this connected supervisor socket instead of reopening its numeric PID.
inline int pinChannelPeer(int channel, FD& output) {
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
	if (int error = moveAboveStdio(peer)) return error;
	output = std::move(peer);
	return 0;
#else
	(void)channel; (void)output;
	return -EOPNOTSUPP;
#endif
}

inline int pinExpectedChannelPeer(int channel, const ucred& expected, FD& output) {
	if (int error = validateCaptureChannel(channel, expected)) return error;
	return pinChannelPeer(channel, output);
}

inline int supervisorStatus(int lifetime) noexcept {
	const int error = processLifetimeStatus(lifetime, MissingLifetime::InvalidDescriptor);
	return error == -ESRCH ? -EPIPE : error;
}

// A live process can retire a stream with a final packet still queued.
// Observe shutdown without consuming that packet or any attached rights.
inline int channelShutdownStatus(int channel, int other = -1) noexcept {
	if (channel < 0 || other < -1) return -EINVAL;
	pollfd channels[]{{channel, POLLRDHUP, 0}, {other, POLLRDHUP, 0}};
	int ready;
	do { ready = poll(channels, other < 0 ? 1 : 2, 0); } while (ready < 0 && errno == EINTR);
	if (ready < 0) return -errno;
	return ready ? -EPIPE : 0;
}

inline int channelPairStatus(int initial, int replacement,
	const struct ucred& supervisor, int parent = -1) {
	if (initial < 0 || replacement < 0 || parent < -1 || initial == replacement) return -EINVAL;
	// All SO_PEERCRED observations must name the same live process. Hold
	// the kernel peers until every identity has been checked so a reused
	// numeric PID cannot join an earlier supervisor's channel to a new one.
	const int endpoints[] = {initial, replacement, parent};
	const unsigned count = parent < 0 ? 2 : 3;
	FD peers[3];
	// SO_COOKIE identifies a socket across dup and SCM_RIGHTS.
	uint64_t sockets[3]{};
	for (unsigned i = 0; i < count; ++i) {
		if (int error = pinExpectedChannelPeer(endpoints[i], supervisor, peers[i])) return error;
		socklen_t length = sizeof(sockets[i]);
		if (getsockopt(endpoints[i], SOL_SOCKET, SO_COOKIE, &sockets[i], &length)) return -errno;
		if (length != sizeof(sockets[i])) return -EPROTO;
		for (unsigned j = 0; j < i; ++j)
			if (sockets[i] == sockets[j])
				return -EINVAL;
	}
	for (unsigned i = 0; i < count; ++i)
		if (int error = supervisorStatus(peers[i].fd())) return error;
	// A live supervisor can retire a session without exiting. Check both
	// reply paths without consuming data. The enrollment control connection
	// itself may already have closed after handing off the two endpoints.
	return channelShutdownStatus(initial, replacement);
}

inline int prepareChannelPair(int initial, int replacement,
	const struct ucred& supervisor, int parent = -1) {
	if (int error = channelPairStatus(initial, replacement, supervisor, parent)) return error;
	if (int error = prepareChannel(initial, supervisor)) return error;
	return prepareChannel(replacement, supervisor);
}
}
