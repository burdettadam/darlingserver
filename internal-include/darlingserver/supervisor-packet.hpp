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
// Reported launches finish on the same control socket. This confirms only
// transmission of the child gate byte, never exec or a credential decision.
inline constexpr uint8_t supervisorChildReleased = 'R';
inline constexpr uint8_t supervisorChildWaiting = 'W';
inline constexpr uint8_t supervisorChildWaitingForImage = 'I';
inline constexpr uint8_t supervisorObserverAttached = 'A';
// The delivered-image session also holds the loader through ExecComplete.
inline constexpr uint8_t supervisorObserverHeldCompletion = 'H';
// Reply only. A launcher cannot select this profile in the request.
inline constexpr uint32_t supervisorEscrowReply = 5;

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
template<size_t Capacity>
inline int decodeSupervisorPacketN(msghdr& message, ssize_t count, size_t responseSize,
	unsigned expectedDescriptors, const ucred& expected, std::array<FD, Capacity>& output,
	FD* kernelSender = nullptr) {
	static_assert(Capacity > 0 && Capacity <= 3, "bounded supervisor rights");
	// recvmsg has installed any received rights in this process. Own and close
	// all of them before a stop checkpoint can return from the packet exchange.
	std::array<FD, Capacity> received;
	FD senderPin;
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
				if (descriptors < Capacity) received[descriptors] = std::move(owner);
				++descriptors;
			}
#ifdef SCM_PIDFD
		} else if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_PIDFD &&
			header->cmsg_len == CMSG_LEN(sizeof(int))) {
			// A kernel-supplied pidfd is never a protocol right.
			int descriptor;
			std::memcpy(&descriptor, CMSG_DATA(header), sizeof(descriptor));
			FD candidate(descriptor >= 0 ? descriptor : -1);
			if (!kernelSender || senderPin.fd() >= 0 || descriptor < 0) shape = false;
			else senderPin = std::move(candidate);
#endif
		} else if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_CREDENTIALS &&
			header->cmsg_len == CMSG_LEN(sizeof(sender))) {
			++credentials;
			std::memcpy(&sender, CMSG_DATA(header), sizeof(sender));
		} else shape = false;
	}
	if (count != static_cast<ssize_t>(responseSize) || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
		!shape || descriptors > Capacity || descriptors != expectedDescriptors || rightsRecords != unsigned(expectedDescriptors != 0) || credentials != 1 ||
		sender.pid != expected.pid || sender.uid != expected.uid || sender.gid != expected.gid) return -EPROTO;
	// recvmsg may have used vacant local standard slots. Finish every
	// relocation before publishing any right, even under FD pressure.
	for (const auto& owner : output) if (owner.fd() >= 0) return -EBUSY;
	for (unsigned i = 0; i < descriptors; ++i) {
		const int flags = fcntl(received[i].fd(), F_GETFD);
		if (flags < 0) return -errno;
		if (!(flags & FD_CLOEXEC)) return -EPROTO;
		if (int error = moveAboveStdio(received[i])) return error;
	}
	if (kernelSender) {
		if (kernelSender->fd() >= 0) return -EBUSY;
		if (senderPin.fd() < 0 || expectedDescriptors) return -EPROTO;
		if (int error = moveAboveStdio(senderPin)) return error;
		*kernelSender = std::move(senderPin);
	}
	output = std::move(received);
	return 0;
}

// Single nonblocking attempt. Polling, cancellation and retry policy belong
// to the caller. The kernel supplies credentials and close-on-exec rights.
template<size_t Capacity, bool Peek = false>
inline int receiveSupervisorPacketN(int socket, const ucred& sender, void* body, size_t size,
	unsigned rights, std::array<FD, Capacity>& output) {
	static_assert(Capacity > 0 && Capacity <= 3, "bounded supervisor rights");
	iovec payload{body, size};
	alignas(cmsghdr) char data[CMSG_SPACE(Capacity * sizeof(int)) + CMSG_SPACE(sizeof(ucred))]{};
	msghdr packet{};
	packet.msg_iov = &payload;
	packet.msg_iovlen = 1;
	packet.msg_control = data;
	packet.msg_controllen = sizeof(data);
	ssize_t count = recvmsg(socket, &packet, MSG_DONTWAIT | MSG_CMSG_CLOEXEC | (Peek ? MSG_PEEK : 0));
	if (count < 0) return -errno;
	return decodeSupervisorPacketN(packet, count, size, rights, sender, output);
}

template<size_t Capacity>
inline int sendSupervisorPacketN(int socket, const void* body, size_t size,
	const int* descriptors, unsigned count) {
	static_assert(Capacity > 0 && Capacity <= 3, "bounded supervisor rights");
	if (count > Capacity || (count && !descriptors)) return -EINVAL;
	iovec payload{const_cast<void*>(body), size};
	msghdr packet{};
	packet.msg_iov = &payload;
	packet.msg_iovlen = 1;
	alignas(cmsghdr) char rights[CMSG_SPACE(Capacity * sizeof(int))]{};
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

// Existing capture/enrollment entry points remain strictly limited to two.
inline int decodeSupervisorPacket(msghdr& message, ssize_t count, size_t responseSize,
	unsigned expectedDescriptors, const ucred& expected, FD& first, FD& second) {
	std::array<FD, 2> output;
	if (int error = decodeSupervisorPacketN(message, count, responseSize, expectedDescriptors, expected, output)) return error;
	if (expectedDescriptors > 0) first = std::move(output[0]);
	if (expectedDescriptors > 1) second = std::move(output[1]);
	return 0;
}
inline int receiveSupervisorPacket(int socket, const ucred& sender, void* body, size_t size,
	unsigned rights, FD& first, FD& second) {
	std::array<FD, 2> output;
	if (int error = receiveSupervisorPacketN(socket, sender, body, size, rights, output)) return error;
	if (rights > 0) first = std::move(output[0]);
	if (rights > 1) second = std::move(output[1]);
	return 0;
}
inline int sendSupervisorPacket(int socket, const void* body, size_t size,
	const int* descriptors = nullptr, unsigned count = 0) {
	return sendSupervisorPacketN<2>(socket, body, size, descriptors, count);
}
// Explicit three-right entry points for the fixed issued-standard escrow.
inline int receiveSupervisorPacket3(int socket, const ucred& sender, void* body, size_t size,
	unsigned rights, std::array<FD, 3>& output) {
	return receiveSupervisorPacketN(socket, sender, body, size, rights, output);
}
inline int sendSupervisorPacket3(int socket, const void* body, size_t size,
	const int* descriptors = nullptr, unsigned count = 0) {
	return sendSupervisorPacketN<3>(socket, body, size, descriptors, count);
}

// Connection-time credentials describe the socket peer only. They cannot
// identify the original invoking user or replace per-packet credentials.
inline int readChannelPeer(int channel, struct ucred& output) {
	if (channel < 0) return -EINVAL;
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
	if (size != sizeof(peer) || peer.pid <= 0) return -EPERM;
	output = peer;
	return 0;
}

inline int validateCaptureChannel(int channel, const struct ucred& supervisor) {
	if (supervisor.pid <= 0) return -EINVAL;
	struct ucred peer{};
	if (int error = readChannelPeer(channel, peer)) return error;
	if (peer.pid != supervisor.pid ||
		peer.uid != supervisor.uid || peer.gid != supervisor.gid) return -EPERM;
	return 0;
}
}
