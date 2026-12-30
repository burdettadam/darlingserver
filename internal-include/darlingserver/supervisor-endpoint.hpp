// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-private-fd.hpp>
#include <darlingserver/native-beneath.hpp>
#include <darlingserver/native-work.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <utility>
#include <initializer_list>

namespace DarlingServer::SupervisorEndpoint {
// Path ownership and service identity belong to the launcher. Only the pinned
// socket inode crosses this boundary. Never reopen a path under the guest root.
inline int connectPinned(int node, FD& output, bool identifySender = false) {
	if (output.fd() >= 0) return -EBUSY;
	if (node < 0) return -EBADF;
	sockaddr_un address{};
	address.sun_family = AF_UNIX;
	int length = std::snprintf(address.sun_path, sizeof(address.sun_path), "/proc/self/fd/%d", node);
	if (length <= 0 || static_cast<size_t>(length) >= sizeof(address.sun_path)) return -EOVERFLOW;
	FD control(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
	if (control.fd() < 0) return -errno;
	if (int error = moveAboveStdio(control)) return error;
	if (identifySender) {
#if defined(SO_PASSPIDFD) && defined(SCM_PIDFD)
		const int enabled = 1;
		for (int option : {SO_PASSCRED, SO_PASSPIDFD})
			if (setsockopt(control.fd(), SOL_SOCKET, option, &enabled, sizeof(enabled))) return -errno;
#else
		return -EOPNOTSUPP;
#endif
	}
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

enum class Purpose { Enrollment, Start };
inline constexpr char socketName[] = "exec-supervisor.sock";

inline constexpr const char* nameFor(Purpose purpose) {
	return purpose == Purpose::Start ? "start.sock" : socketName;
}

// Both peers resolve the same fixed native path. /run may be a mount.
inline int runtimeDirectory(FD& output) {
	if (output.fd() >= 0) return -EBUSY;
	FD current(open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
	if (current.fd() < 0) return -errno;
	auto validate = [&]() -> int {
		struct stat directory{};
		if (fstat(current.fd(), &directory)) return -errno;
		if (!S_ISDIR(directory.st_mode) || directory.st_uid || (directory.st_mode & 0022)) return -EPERM;
		return 0;
	};
	if (int error = validate()) return error;
	// RestrictSUIDSGID can make openat2 unavailable. Each literal is a
	// single directory name, so O_NOFOLLOW covers the entire lookup.
	// Never pass variable paths through this fixed directory walk.
	for (const char* part : {"run", "darling"}) {
		int next = openat(current.fd(), part, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (next < 0) return -errno;
		current = FD(next);
		if (int error = validate()) return error;
	}
	output = std::move(current);
	return 0;
}

// Keep the socket inode pinned through enrollment. Only the fixed native
// directory and the kernel's peer identity participate in this lookup.
struct NativeConnection {
	FD node, control;
	struct ucred peer{};
};

inline int connectEndpoint(Purpose purpose, pid_t child, NativeConnection& output) {
	if (output.node.fd() >= 0 || output.control.fd() >= 0) return -EBUSY;
	if (purpose == Purpose::Enrollment && (child <= 0 || child == getpid())) return -EINVAL;
	FD parent;
	if (int error = runtimeDirectory(parent)) return error;
	// Ordinary systemd sessions can filter openat2. As in runtimeDirectory,
	// the start leaf is one fixed component and fstat rejects link inodes.
	int node;
	if (purpose == Purpose::Start) {
		node = openat(parent.fd(), nameFor(purpose), O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (node < 0) return -errno;
	} else {
		node = NativePath::beneath(parent.fd(), socketName, O_PATH, false);
		if (node < 0) return node;
	}
	NativeConnection candidate;
	candidate.node = FD(node);
	struct stat info{};
	if (fstat(node, &info)) return -errno;
	if (!S_ISSOCK(info.st_mode) || info.st_uid || (info.st_mode & 0002)) return -EPERM;
	if (int error = connectPinned(node, candidate.control)) return error;
	auto& peer = candidate.peer;
	if (int error = readChannelPeer(candidate.control.fd(), peer)) return error;
	if (peer.uid || peer.gid ||
		peer.pid == child || peer.pid == getpid()) return -EPERM;
	output = std::move(candidate);
	return 0;
}

inline int connectNative(pid_t child, NativeConnection& output) {
	return connectEndpoint(Purpose::Enrollment, child, output);
}

inline int connectStart(NativeConnection& output) {
	return connectEndpoint(Purpose::Start, 0, output);
}

// Readiness alone conveys no identity. The service must still supply an
// independent launch record to acceptEnrollment.
int listenNative(gid_t group, FD& output);
int waitPending(int listener, int callerPin, NativeWorkContext::Clock::time_point deadline,
	const NativeWorkContext& context = {}, int childPin = -1, int launcherPin = -1, int writerPin = -1);

// The service supplies its pinned native runtime directory and the group
// allowed to connect. Never replace an existing node or change process umask.
inline int listenAt(int directory, gid_t group, FD& output, Purpose purpose = Purpose::Enrollment) {
	if (output.fd() >= 0) return -EBUSY;
	if (group == static_cast<gid_t>(-1)) return -EINVAL;
	struct stat info{};
	if (fstat(directory, &info)) return -errno;
	if (!S_ISDIR(info.st_mode)) return -ENOTDIR;
	if (info.st_uid != geteuid() || (info.st_mode & 0022)) return -EPERM;

	sockaddr_un address{};
	address.sun_family = AF_UNIX;
	int length = std::snprintf(address.sun_path, sizeof(address.sun_path),
		"/proc/self/fd/%d/%s", directory, nameFor(purpose));
	if (length <= 0 || static_cast<size_t>(length) >= sizeof(address.sun_path)) return -EOVERFLOW;
	FD listener(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
	if (listener.fd() < 0) return -errno;
	if (int error = moveAboveStdio(listener)) return error;
	int enable = 1;
	if (setsockopt(listener.fd(), SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable))) return -errno;
	// Linux uses the socket mode when creating the filesystem node. Keep
	// access private until the owner and group have been established.
	if (fchmod(listener.fd(), 0600)) return -errno;
	if (bind(listener.fd(), reinterpret_cast<const sockaddr*>(&address), sizeof(address))) return -errno;
	FD node(openat(directory, nameFor(purpose), O_PATH | O_NOFOLLOW | O_CLOEXEC));
	if (node.fd() < 0) return -errno;
	if (fstat(node.fd(), &info)) return -errno;
	if (!S_ISSOCK(info.st_mode) || info.st_uid != geteuid() || (info.st_mode & 0077)) return -EPERM;
	char pinned[64];
	length = std::snprintf(pinned, sizeof(pinned), "/proc/self/fd/%d", node.fd());
	if (length <= 0 || static_cast<size_t>(length) >= sizeof(pinned)) return -EOVERFLOW;
	// An inherited ACL can grant additional access when chmod expands the mask.
	if (getxattr(pinned, "system.posix_acl_access", nullptr, 0) >= 0) return -EPERM;
	if (errno != ENODATA && errno != EOPNOTSUPP) return -errno;
	if (fchownat(node.fd(), "", static_cast<uid_t>(-1), group, AT_EMPTY_PATH)) return -errno;
	if (chmod(pinned, 0660)) return -errno;
	if (fstat(node.fd(), &info)) return -errno;
	if (info.st_uid != geteuid() || info.st_gid != group || (info.st_mode & 07777) != 0660) return -EPERM;
	if (listen(listener.fd(), 1)) return -errno;
	if (int error = listenerStatus(listener.fd())) return error;
	output = std::move(listener);
	return 0;
}

inline int acceptReady(int listener, FD& output) {
	if (output.fd() >= 0) return -EBUSY;
	if (int error = listenerStatus(listener)) return error;
	int fd = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (fd < 0) return -errno;
	FD connection(fd);
	if (int error = moveAboveStdio(connection)) return error;
	output = std::move(connection);
	return 0;
}
}
