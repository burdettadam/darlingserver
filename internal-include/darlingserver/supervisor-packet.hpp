// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-private-fd.hpp>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <utility>

namespace DarlingServer {
struct SupervisorEnrollment {
	uint32_t format = 4;
	int32_t nativeProcess = -1;
	std::array<uint8_t, 32> manifest{};
};
static_assert(sizeof(SupervisorEnrollment) == 40 && offsetof(SupervisorEnrollment, manifest) == 8);

// Fixed native message for a single launch. Match it to independent
// launch state before issuing channels.
inline bool validEnrollment(const SupervisorEnrollment& request) noexcept {
	return request.format == 4 && request.nativeProcess > 0 &&
		request.manifest != decltype(request.manifest){};
}

// Called only with kernel-produced ancillary data and MSG_CMSG_CLOEXEC.
inline int decodeSupervisorPacket(msghdr& message, ssize_t count, size_t responseSize,
	unsigned expectedDescriptors, const ucred& expected, FD& first, FD& second) {
	// recvmsg has installed any received rights in this process. Own and close
	// all of them before a stop checkpoint can return from the packet exchange.
	FD received[2];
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
				if (descriptors < 2) received[descriptors] = std::move(owner);
				++descriptors;
			}
#ifdef SCM_PIDFD
		} else if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_PIDFD &&
			header->cmsg_len == CMSG_LEN(sizeof(int))) {
			// A kernel-supplied pidfd is never a protocol right.
			int descriptor;
			std::memcpy(&descriptor, CMSG_DATA(header), sizeof(descriptor));
			FD discard(descriptor >= 0 ? descriptor : -1);
			shape = false;
#endif
		} else if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_CREDENTIALS &&
			header->cmsg_len == CMSG_LEN(sizeof(sender))) {
			++credentials;
			std::memcpy(&sender, CMSG_DATA(header), sizeof(sender));
		} else shape = false;
	}
	if (count != static_cast<ssize_t>(responseSize) || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
		!shape || descriptors > 2 || descriptors != expectedDescriptors || rightsRecords != unsigned(expectedDescriptors != 0) || credentials != 1 ||
		sender.pid != expected.pid || sender.uid != expected.uid || sender.gid != expected.gid) return -EPROTO;
	// recvmsg may have used vacant local standard slots. Finish both
	// relocations before publishing either right, even under FD pressure.
	for (unsigned i = 0; i < descriptors; ++i)
		if (int error = moveAboveStdio(received[i])) return error;
	if (descriptors > 0) first = std::move(received[0]);
	if (descriptors > 1) second = std::move(received[1]);
	return 0;
}

// Single nonblocking attempt. Polling, cancellation and retry policy belong
// to the caller. The kernel supplies credentials and close-on-exec rights.
inline int receiveSupervisorPacket(int socket, const ucred& sender, void* body, size_t size,
	unsigned rights, FD& first, FD& second) {
	iovec payload{body, size};
	alignas(cmsghdr) char data[CMSG_SPACE(2 * sizeof(int)) + CMSG_SPACE(sizeof(ucred))]{};
	msghdr packet{};
	packet.msg_iov = &payload;
	packet.msg_iovlen = 1;
	packet.msg_control = data;
	packet.msg_controllen = sizeof(data);
	ssize_t count = recvmsg(socket, &packet, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
	if (count < 0) return -errno;
	return decodeSupervisorPacket(packet, count, size, rights, sender, first, second);
}

inline int sendSupervisorPacket(int socket, const void* body, size_t size,
	const int* descriptors = nullptr, unsigned count = 0) {
	if (count > 2 || (count && !descriptors)) return -EINVAL;
	iovec payload{const_cast<void*>(body), size};
	msghdr packet{};
	packet.msg_iov = &payload;
	packet.msg_iovlen = 1;
	alignas(cmsghdr) char rights[CMSG_SPACE(2 * sizeof(int))]{};
	if (count) {
		const size_t bytes = count * sizeof(int);
		packet.msg_control = rights;
		packet.msg_controllen = CMSG_SPACE(bytes);
		auto* header = CMSG_FIRSTHDR(&packet);
		header->cmsg_level = SOL_SOCKET;
		header->cmsg_type = SCM_RIGHTS;
		header->cmsg_len = CMSG_LEN(bytes);
		std::memcpy(CMSG_DATA(header), descriptors, bytes);
	}
	ssize_t sent = sendmsg(socket, &packet, MSG_NOSIGNAL | MSG_DONTWAIT);
	if (sent < 0) return -errno;
	return static_cast<size_t>(sent) == size ? 0 : -EPROTO;
}

inline int validateCaptureChannel(int channel, const struct ucred& supervisor) {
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
}
