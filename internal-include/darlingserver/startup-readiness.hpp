// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef _DARLINGSERVER_STARTUP_READINESS_HPP_
#define _DARLINGSERVER_STARTUP_READINESS_HPP_

#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

namespace DarlingServer {
// The socketpair predates clone, so peer credentials describe its creator.
// Enable per-message credentials on the server end before the child can send.
inline int enableStartupCredentials(int socket) noexcept {
	const int enabled = 1;
	return setsockopt(socket, SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) < 0 ? -errno : 0;
}

// Accept exactly one fixed message from the expected process. This
// authenticates the message only, never its parentage or lifetime.
template<size_t N>
inline int receiveStartupMessage(int socket, const struct ucred& expected,
		const char (&token)[N]) noexcept {
	static_assert(N > 1);
	if (expected.pid <= 0) return -EINVAL;
	char marker[N]{};
	struct iovec payload{marker, sizeof(marker)};
	alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(sizeof(struct ucred))]{};
	struct msghdr message{};
	message.msg_iov = &payload;
	message.msg_iovlen = 1;
	message.msg_control = control;
	ssize_t received;
	do {
		message.msg_controllen = sizeof(control);
		message.msg_flags = 0;
		received = recvmsg(socket, &message, MSG_CMSG_CLOEXEC);
	} while (received < 0 && errno == EINTR);
	if (received < 0) return -errno;

	struct ucred sender{};
	bool credentials = false, unexpected = false;
	for (auto header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
		if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_CREDENTIALS &&
			header->cmsg_len == CMSG_LEN(sizeof(sender)) && !credentials) {
			std::memcpy(&sender, CMSG_DATA(header), sizeof(sender));
			credentials = true;
			continue;
		}
		unexpected = true;
		// Close every delivered descriptor even on malformed or truncated input.
		// The kernel closes excess rights that did not fit in the buffer.
		if (header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS) {
			for (size_t offset = 0; CMSG_LEN(offset + sizeof(int)) <= header->cmsg_len; offset += sizeof(int)) {
				int descriptor;
				std::memcpy(&descriptor, CMSG_DATA(header) + offset, sizeof(descriptor));
				close(descriptor);
			}
		}
	}
	if (!received) return -ECONNRESET;
	if (received != static_cast<ssize_t>(N - 1) || std::memcmp(marker, token, N - 1) || !credentials || unexpected ||
		(message.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) return -EPROTO;
	if (sender.pid != expected.pid || sender.uid != expected.uid || sender.gid != expected.gid) return -EPERM;
	// Restore the socket's original framing before any optional stream handoff.
	const int disabled = 0;
	return setsockopt(socket, SOL_SOCKET, SO_PASSCRED, &disabled, sizeof(disabled)) < 0 ? -errno : 0;
}

// The child sends one byte after checking its permanent ID drop, then blocks
// for the server. Compare IDs in the receiving server's namespaces. This
// authenticates that message only. Parentage and lifetime still require the
// direct-child check and owned pidfd in StartupComposefsChild.
inline int receiveStartupReadiness(int socket, const struct ucred& expected) noexcept {
	return receiveStartupMessage(socket, expected, ".");
}
}

#endif
