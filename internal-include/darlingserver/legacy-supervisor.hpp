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
	return ExternalSupervisor::prepareLaunch(selection().manifestDigest, caller, callerPin, callerImage,
		launcher, std::move(launcherPin), child, std::move(childPin), std::move(serverImage),
		session, std::move(initialLoader));
}
}
