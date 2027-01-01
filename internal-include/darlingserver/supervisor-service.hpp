// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/supervisor-event.hpp>
#include <darlingserver/supervisor-dispatch.hpp>
#include <darlingserver/supervisor-installation.hpp>
#include <systemd/sd-daemon.h>
#include <sys/prctl.h>
#include <signal.h>
#include <unistd.h>


namespace DarlingServer::SupervisorService {
using Authority = ExternalSupervisor::LaunchAuthority;
using Clock = NativeWorkContext::Clock;

// Both sockets belong to this installation and the group assigned by
// the unit. A start request cannot supply any of the launch resources.
inline int openInstallation(std::optional<Authority>& owner, gid_t& group) {
	if (owner) return -EBUSY;
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -EPERM;
	// The unit assigns a single non-root supplementary group. Never take
	// ownership or group selection from a client or the guest prefix.
	gid_t groups[2];
	int count = getgroups(2, groups);
	if (count < 0) return -errno;
	group = 0;
	for (int i = 0; i < count; ++i) {
		if (!groups[i]) continue;
		if (group) return -EINVAL;
		group = groups[i];
	}
	if (!group) return -EINVAL;
	std::unique_ptr<const SupervisorSelection> installation;
	if (int error = loadSupervisorInstallation(installation)) return error;
	FD listener;
	if (int error = SupervisorEndpoint::listenNative(group, listener)) return error;
	owner.emplace(std::move(listener), std::move(installation));
	return 0;
}

// Keep the watches scoped to intake. On handoff the authority retains
// the request and installation independently of both event sources.
class Intake final {
	friend class RuntimeIntake;
	Authority& authority;
	std::optional<ExternalSupervisor> session;
	SupervisorEvent::ListenerWatch enrollment;
	SupervisorEvent::StartWatch start;

	// During synchronous report and enrollment waits, observe the service
	// stop signals without consuming them from the owning event loop.
	static bool stopping() noexcept {
		sigset_t pending;
		return sigpending(&pending) != 0 || sigismember(&pending, SIGTERM) != 0 ||
			sigismember(&pending, SIGINT) != 0;
	}
public:
	explicit Intake(Authority& owner, SupervisorPolicy::Interaction mode = SupervisorPolicy::Interaction::None,
			bool command = false) : authority(owner),
		enrollment(owner, session, NativeWorkContext(stopping)), start(owner, mode, command) {}

	int listen(sd_event* event, gid_t group) {
		int result = enrollment.attach(event);
		if (result < 0) return result;
		return start.attach(event, group);
	}

	int attach(sd_event* event, gid_t group) {
		if (int error = listen(event, group)) return error;
		return sd_notify(1, "READY=1") > 0 ? 0 : -ENOTCONN;
	}

	// Only a completed policy handoff can expose a prepared request.
	// Other connectors are refused until its worker connection closes.
	bool probe() { return start.probe(); }

	void claimCaller(std::optional<SupervisorEvent::StartWatch::DispatchScope>& scope) {
		scope.emplace(start);
	}

	// Keep the enrolled session local. This does not release an image,
	// issue credentials or publish a reply to the requester.
	int enrollCaller(pid_t& server, pid_t& init, std::unique_ptr<NativeExecGenerationObserver>* observer) {
		auto result = enrollment.enrollReported(server, init, observer);
		if (result.status < 0) return result.status;
		return result.outcome == SupervisorEvent::ListenerWatch::Outcome::Enrolled ? 0 : -ESHUTDOWN;
	}

	// Observation only. A live runtime cannot authorize a launch or a reply.
	int runtimeStatus() const {
		return session ? session->runtimeStatus() : -ENOTCONN;
	}

	// A bounded startup owns its session until the caller has been
	// reaped. Release the session channels and pins before leaving scope.
	void retireCaller() {
		session.reset();
		if (authority.hasInputs()) authority.retireIfStopped();
	}

	// The listener timer may have retired an unenrolled attempt while the
	// child watch drove the same loop. Consume its result exactly once.
	int collectCaller() {
		if (session || authority) return -EBUSY;
		if (auto result = enrollment.takeResult())
			return !*result || authority.hasInputs() ? -EPROTO : *result;
		return authority.retireIfStopped();
	}

	SupervisorEvent::ListenerWatch::Result next(Clock::time_point until = Clock::time_point::max()) {
		auto result = enrollment.run(until, &start);
		using Outcome = SupervisorEvent::ListenerWatch::Outcome;
		// Enrollment alone never authorizes an initial image or a reply.
		if (result.outcome == Outcome::Enrolled || session) return {Outcome::Failed, -EPERM};
		return result;
	}
};
}
