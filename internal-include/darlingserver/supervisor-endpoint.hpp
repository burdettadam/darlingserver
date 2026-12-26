// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <utility>
#include <initializer_list>

namespace DarlingServer::SupervisorEndpoint {
// Path ownership and service identity belong to the launcher. Only the pinned
// socket inode crosses this boundary. Never reopen a path under the guest root.
inline int connectPinned(int node, FD& output) {
	if (output.fd() >= 0) return -EBUSY;
	if (node < 0) return -EBADF;
	sockaddr_un address{};
	address.sun_family = AF_UNIX;
	int length = std::snprintf(address.sun_path, sizeof(address.sun_path), "/proc/self/fd/%d", node);
	if (length <= 0 || static_cast<size_t>(length) >= sizeof(address.sun_path)) return -EOVERFLOW;
	FD control(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
	if (control.fd() < 0) return -errno;
	if (connect(control.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address))) return -errno;
	output = std::move(control);
	return 0;
}

// The service owns the listener and its event loop. Require credentials to
// have been enabled before the first request could have been queued.
inline int listenerStatus(int listener) {
	const int flags = fcntl(listener, F_GETFL);
	if (flags < 0) return -errno;
	if (!(flags & O_NONBLOCK)) return -EINVAL;
	for (int option : {SO_ACCEPTCONN, SO_PASSCRED, SO_DOMAIN, SO_TYPE}) {
		int value = 0;
		socklen_t length = sizeof(value);
		if (getsockopt(listener, SOL_SOCKET, option, &value, &length)) return -errno;
		const int expected = option == SO_DOMAIN ? AF_UNIX : option == SO_TYPE ? SOCK_SEQPACKET : 1;
		if (length != sizeof(value) || value != expected) return -EPROTO;
	}
	return 0;
}

inline int acceptReady(int listener, FD& output) {
	if (output.fd() >= 0) return -EBUSY;
	if (int error = listenerStatus(listener)) return error;
	int fd = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (fd < 0) return -errno;
	output = FD(fd);
	return 0;
}
}
