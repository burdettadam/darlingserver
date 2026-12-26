// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/supervisor-transport.hpp>

namespace DarlingServer::SupervisorTransport {
// The launcher authenticates the installed supervisor and pins its waiting
// child before entry. Neither channel comes from the guest.
inline int enroll(int control, const struct ucred& supervisor, const SupervisorEnrollment& request,
	int childLifetime, FD& initial, FD& replacement) {
	if (&initial == &replacement || initial.fd() >= 0 || replacement.fd() >= 0) return -EBUSY;
	if (!validEnrollment(request) || request.nativeProcess == supervisor.pid || childLifetime < 0) return -EINVAL;
	if (int error = ExecNativeObservers::inspect(childLifetime, request.nativeProcess)) return error;
	SupervisorEnrollment echoed{};
	FD first, second;
	bool started = false;
	auto outcome = exchange(NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + timeout),
		control, supervisor, &request, sizeof(request), &echoed, sizeof(echoed), 2,
		childLifetime, first, started, &second);
	if (!outcome.succeeded()) return outcome.stop == NativeWorkStop::TimedOut ? -ETIMEDOUT : outcome.error;
	if (std::memcmp(&echoed, &request, sizeof(request))) return -EPROTO;
	if (int error = ExecNativeObservers::inspect(childLifetime, request.nativeProcess)) return error;
	initial = std::move(first);
	replacement = std::move(second);
	return 0;
}
}
