// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <darlingserver/protected-legacy.hpp>
#include <optional>

namespace DarlingServer::ProtectedLegacy {
// For the independent service only. The caller supplies its single-use
// launch record, never identities taken from a request or procfs sample.
// This validates the record against the waiting processes and the same
// installation selection as startup. It makes no authorization decision.
// Keep independent references to the caller until enrollment finishes.
// The CLI can exit normally while the established session remains live.
inline int prepareSupervisor(pid_t caller, int callerPin, int callerImage,
	ucred launcher, FD launcherPin, pid_t child, FD childPin, FD serverImage,
	std::optional<ExternalSupervisor>& session) {
	if (session) return -EBUSY;
	if (!enrollSupervisor) return -EOPNOTSUPP;
	if (caller <= 1 || launcher.pid <= 1 || child <= 1 ||
		caller == launcher.pid || caller == child || launcher.pid == child ||
		caller == getpid() || launcher.pid == getpid() || child == getpid()) return -EINVAL;
	// The service may have started with any of its standard streams closed.
	// Keep the transferred launch record separate from all three slots.
	for (auto* handle : {&launcherPin, &childPin, &serverImage})
		if (int error = moveAboveStdio(*handle)) return error;
	if (int error = ExecNativeObservers::inspectLaunch(callerPin, caller, launcherPin.fd(), launcher.pid))
		return error;
	if (int error = ExecNativeObservers::inspectLaunch(launcherPin.fd(), launcher.pid, childPin.fd(), child))
		return error;

	SupervisorDescendants observed;
	if (int error = SupervisorDescendants::observe(callerPin, caller, callerImage, serverImage.fd(), observed))
		return error;
	if (observed.server != launcher.pid || observed.child != child) return -ESTALE;
	if (int error = ExecNativeObservers::matchProcessPins(launcherPin.fd(), observed.serverPin.fd(), launcher.pid))
		return error;
	if (int error = ExecNativeObservers::matchProcessPins(childPin.fd(), observed.childPin.fd(), child))
		return error;
	if (int error = processLifetimeStatus(callerPin)) return error;

	SupervisorEnrollment expected;
	expected.nativeProcess = child;
	expected.manifest = selection().manifestDigest;
	if (!validEnrollment(expected)) return -EINVAL;
	FD lifetime(fcntl(callerPin, F_DUPFD_CLOEXEC, 3));
	if (lifetime.fd() < 0) return -errno;
	FD image(fcntl(callerImage, F_DUPFD_CLOEXEC, 3));
	if (image.fd() < 0) return -errno;
	session.emplace(launcher, expected, std::move(launcherPin), std::move(childPin), std::move(serverImage),
		ExternalSupervisor::LaunchCaller{caller, std::move(lifetime), std::move(image)});
	return 0;
}
}
