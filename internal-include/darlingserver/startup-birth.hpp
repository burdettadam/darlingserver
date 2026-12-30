// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-startup-children.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <optional>

namespace DarlingServer {
// The service selects the expected identities before creating a caller.
// Neither the enrollment request nor the birth report carries these IDs.
struct StartupWriterIds { uid_t uid; gid_t gid; };

struct StartupWriterPin {
	StartupWriterIds ids;
	FD lifetime;
	pid_t pid = -1;

	// Both sides use creation handles. Only the receiving service derives
	// the writer PID, from the kernel rather than the message payload.
	static int check(ucred server, pid_t init, int initPin, StartupWriterIds ids,
			pid_t writer, int writerPin) {
		if (init <= 1 || writer <= 1 || init == writer || server.pid <= 1 ||
				!server.uid || !server.gid || server.uid == ids.uid || server.gid == ids.gid)
			return -EINVAL;
		auto verify = [&]() {
			if (int error = ExecNativeObservers::inspectNamespaceInit(initPin, init, server.pid)) return error;
			if (int error = ExecNativeObservers::inspect(writerPin, writer, server.pid)) return error;
			return NativePidfd::checkDirectIdentity(writerPin, server.pid, writer, ids.uid, ids.gid);
		};
		if (int error = verify()) return error;
		pid_t observed;
		if (int error = NativeProc::readChildren(server.pid, observed, writer)) return error;
		if (observed != init) return -ESTALE;
		return verify();
	}

	int verify(ucred server, pid_t init, int initPin) const {
		return check(server, init, initPin, ids, pid, lifetime.fd());
	}
};

// The CLI always reports one child. A writable server must report both
// original pins in one packet. Publish neither on partial verification.
inline int receiveStartupBirth(int socket, ucred sender, const StartupWriterIds* expected,
		pid_t& child, FD& pin, std::optional<StartupWriterPin>& writer) {
	if (pin.fd() >= 0 || writer) return -EBUSY;
	std::array<FD, 2> handles;
	pid_t pid = -1;
	if (int error = receiveSupervisorPacketN(socket, sender, &pid, sizeof(pid), expected ? 2 : 1, handles))
		return error;
	if (pid <= 1) return -EPROTO;
	if (int error = ExecNativeObservers::inspect(handles[0].fd(), pid, sender.pid)) return error;
	if (expected) {
		StartupWriterPin candidate{*expected, std::move(handles[1])};
		if (int error = ExecNativeObservers::lifetimePid(candidate.lifetime.fd(), candidate.pid, sender.pid))
			return error;
		if (int error = candidate.verify(sender, pid, handles[0].fd())) return error;
		writer.emplace(std::move(candidate));
	}
	child = pid;
	pin = std::move(handles[0]);
	return 0;
}
}
