// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/external-supervisor.hpp>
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
	std::optional<ExternalSupervisor>& session, FD initialLoader = {}) {
	if (session) return -EBUSY;
	if (!enrollSupervisor) return -EOPNOTSUPP;
	if (int error = SupervisorDescendants::verifyLaunch(caller, callerPin, callerImage,
		launcher.pid, launcherPin, child, childPin, serverImage)) return error;

	SupervisorEnrollment expected;
	expected.nativeProcess = child;
	expected.manifest = selection().manifestDigest;
	if (!validEnrollment(expected)) return -EINVAL;
	FD lifetime(fcntl(callerPin, F_DUPFD_CLOEXEC, 3));
	if (lifetime.fd() < 0) return -errno;
	FD image(fcntl(callerImage, F_DUPFD_CLOEXEC, 3));
	if (image.fd() < 0) return -errno;
	session.emplace(launcher, expected, std::move(launcherPin), std::move(childPin), std::move(serverImage),
		ExternalSupervisor::LaunchCaller{caller, std::move(lifetime), std::move(image)}, std::move(initialLoader));
	// Pinning the loader can fail even after the launch record was verified.
	// Never publish a failed session or leave the caller stuck at EBUSY.
	if (int error = session->status()) {
		session.reset();
		return error;
	}
	return 0;
}
}
