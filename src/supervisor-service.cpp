// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/supervisor-event.hpp>
#include <darlingserver/supervisor-installation.hpp>
#include <systemd/sd-daemon.h>
#include <sys/prctl.h>
#include <unistd.h>

using namespace DarlingServer;

namespace {
int serve() {
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -EPERM;
	// The unit assigns a single non-root supplementary group. Never take
	// ownership or group selection from a client or the guest prefix.
	gid_t groups[2];
	int count = getgroups(2, groups);
	if (count < 0) return -errno;
	gid_t group = 0;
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
	// Readiness is not a launch request. Leave the owner unarmed and keep
	// installation evidence out of the unsolicited connection handler.
	ExternalSupervisor::LaunchAuthority owner(std::move(listener), std::move(installation));
	sd_event* event = nullptr;
	int result = sd_event_new(&event);
	if (result < 0) return result;
	std::unique_ptr<sd_event, decltype(&sd_event_unref)> loop(event, sd_event_unref);
	// Let the service manager stop the whole launch group. Return through
	// the event loop so no registered source outlives its native owner.
	result = sd_event_set_signal_exit(event, 1);
	if (result < 0) return result;
	std::optional<ExternalSupervisor> session;
	SupervisorEvent::ListenerWatch enrollment(owner, session);
	result = enrollment.attach(event);
	if (result < 0) return result;
	SupervisorEvent::StartWatch start(owner);
	result = start.attach(event, group);
	if (result < 0) return result;
	result = sd_notify(1, "READY=1");
	if (result <= 0) return -ENOTCONN;
	for (;;) {
		const auto handoff = enrollment.run(NativeWorkContext::Clock::time_point::max(), &start);
		using Outcome = SupervisorEvent::ListenerWatch::Outcome;
		if (handoff.outcome == Outcome::Prepared) {
			// The installed unit cannot establish the ordinary caller yet.
			// Release only this unlaunched attempt, without a success reply.
			if (int error = owner.withdrawPrepared()) return error;
			continue;
		}
		if (handoff.outcome != Outcome::Enrolled) return handoff.status;
		// Enrollment alone never authorizes an initial image or a reply.
		return -EPERM;
	}
}
}

int main() {
	return serve() == 0 ? 0 : 1;
}
