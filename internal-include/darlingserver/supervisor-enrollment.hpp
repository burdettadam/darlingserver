// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/supervisor-transport.hpp>

namespace DarlingServer::SupervisorTransport {
// The launcher authenticates the installed supervisor and pins its waiting
// child before entry. Neither channel comes from the guest.
inline int enroll(int control, const struct ucred& supervisor, const SupervisorEnrollment& request,
	int childLifetime, FD& initial, FD& replacement, bool expectEscrow = false, pid_t expectedTracer = 0) {
	if (&initial == &replacement || initial.fd() >= 0 || replacement.fd() >= 0) return -EBUSY;
	if (!validEnrollment(request) || request.nativeProcess == supervisor.pid || childLifetime < 0) return -EINVAL;
	if (expectedTracer && (!expectEscrow || expectedTracer <= 1 || expectedTracer != supervisor.pid ||
			supervisor.uid || supervisor.gid)) return -EPERM;
	if (int error = ExecNativeObservers::inspect(childLifetime, request.nativeProcess, 0, nullptr, expectedTracer)) return error;
	SupervisorEnrollment echoed{};
	Reply reply;
	bool started = false;
	auto outcome = exchange(NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + timeout),
		control, supervisor, &request, sizeof(request), &echoed, sizeof(echoed), 2,
		childLifetime, reply, started);
	if (!outcome.succeeded()) return outcome.stop == NativeWorkStop::TimedOut ? -ETIMEDOUT : outcome.error;
	auto expected = request;
	if (expectEscrow) expected.format = supervisorEscrowReply;
	if (std::memcmp(&echoed, &expected, sizeof(request))) return -EPROTO;
	if (int error = ExecNativeObservers::inspect(childLifetime, request.nativeProcess, 0, nullptr, expectedTracer)) return error;
	initial = std::move(reply.first);
	replacement = std::move(reply.second);
	return 0;
}

// Only after the server's final observer inspection, while the original
// readiness gate is still closed. Installed startup requires exactly one
// image right from the pinned service. Other sessions must receive none.
inline int awaitObserver(int control, const ucred& supervisor, int childLifetime, FD* image = nullptr) {
	if (image && *image) return -EBUSY;
	const uint8_t marker = image ? supervisorChildWaitingForImage : supervisorChildWaiting;
	uint8_t response = 0;
	Reply reply;
	bool started = false;
	auto outcome = exchange(NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + timeout),
		control, supervisor, &marker, sizeof(marker),
		&response, sizeof(response), image ? 1 : 0, childLifetime, reply, started);
	if (!outcome.succeeded()) return outcome.stop == NativeWorkStop::TimedOut ? -ETIMEDOUT : outcome.error;
	if (response != (image ? supervisorObserverHeldCompletion : supervisorObserverAttached)) return -EPROTO;
	if (image) *image = std::move(reply.first);
	return 0;
}
}
