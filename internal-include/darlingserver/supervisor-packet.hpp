// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <utility>

namespace DarlingServer {
// Called only with kernel-produced ancillary data and MSG_CMSG_CLOEXEC.
inline int decodeSupervisorPacket(msghdr& message, ssize_t count, size_t responseSize,
	unsigned expectedDescriptors, const ucred& expected, FD& first, FD& second) {
	// recvmsg has installed any received rights in this process. Own and close
	// all of them before a stop checkpoint can return from the packet exchange.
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
		sender.pid != expected.pid || sender.uid != expected.uid || sender.gid != expected.gid) return -EPROTO;
	return 0;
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
