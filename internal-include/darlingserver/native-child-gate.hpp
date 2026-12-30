// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-child.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <sys/socket.h>

namespace DarlingServer::NativeChild {
// This checks only the local parent-child edge. A manager's independent
// observation of a service never makes its process our direct child.
inline int verifyDirect(pid_t pid, FD& lifetime) {
	if (pid <= 1 || pid == getpid()) return -EINVAL;
	if (int error = moveAboveStdio(lifetime)) return error;
	int flags = fcntl(lifetime.fd(), F_GETFD);
	if (flags < 0) return -errno;
	if (!(flags & FD_CLOEXEC)) return -EINVAL;
	// Require a direct, live child even when PIDFD_GET_INFO is unavailable.
	// WNOWAIT leaves exit collection to the native launch owner.
	siginfo_t status{};
	int result;
	do {
		result = waitid(P_PIDFD, lifetime.fd(), &status, WEXITED | WNOHANG | WNOWAIT);
	} while (result < 0 && errno == EINTR);
	if (result < 0) return -errno;
	if (status.si_pid) return -ESRCH;
	int observed;
	if (int error = ExecNativeObservers::lifetimePid(lifetime.fd(), observed, getpid())) return error;
	if (observed != pid) return -ESTALE;
	return 0;
}

// Verify the ordinary CLI after exec, while it is still a direct child.
// Readiness alone is not an image check or a source of identity.
int verifyOrdinaryImage(pid_t pid, FD& lifetime, int executable, uid_t uid, gid_t gid);

// Only the foreground CLI is single-threaded. Its running server can
// already have worker threads and must retain its identity across READY.
class OrdinaryServer {
	FD lifetime;
	pid_t pid = -1;
public:
	int verify(pid_t cli, int executable, uid_t uid, gid_t gid);
	int pin() const { return lifetime.fd(); }
};

// Single-threaded native parent. The owner retains the creation pidfd
// through release or rollback, and is responsible for reaping either way.
class Gate final {
	FD reader, writer;
	bool attempted = false;
public:
	pid_t create(FD& lifetime) {
		if (attempted || reader.fd() >= 0 || writer.fd() >= 0 || lifetime.fd() >= 0) return -EBUSY;
		int ends[2];
		if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ends)) return -errno;
		reader = FD(ends[0]);
		writer = FD(ends[1]);
		int pin = -1;
		const pid_t child = NativeChild::create(PidNamespace::Inherit, pin);
		if (!child) writer = {};
		else {
			reader = {};
			if (child > 0) lifetime = FD(pin);
			else writer = {};
		}
		return child;
	}

	void awaitRelease() {
		char ready;
		ssize_t count;
		do { count = recv(reader.fd(), &ready, 1, 0); } while (count < 0 && errno == EINTR);
		if (count != 1 || ready != '.') _exit(125);
		reader = {};
	}

	template<class Check>
	int release(Check checkpoint) {
		if (attempted || writer.fd() < 0) return -EBADF;
		// Recheck cancellation and the original deadline after EINTR.
		attempted = true;
		for (;;) {
			if (int error = checkpoint()) return error;
			const ssize_t count = send(writer.fd(), ".", 1, MSG_NOSIGNAL);
			if (count == 1) return 0;
			if (count < 0 && errno == EINTR) continue;
			return count < 0 ? -errno : -EPIPE;
		}
	}

	void close() { writer = {}; }
};
}
