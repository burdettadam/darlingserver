// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM observer only. No child creation, enrollment or launch reply.
#include <darlingserver/supervisor-event.hpp>
#include <systemd/sd-daemon.h>
#include <sys/prctl.h>

using namespace DarlingServer;

int main() {
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 1;
	std::unique_ptr<const SupervisorSelection> selection;
	if (loadSupervisorInstallation(selection) || !selection->selection.matchesLauncher(1000, 1000))
		return 2;
	FD listener;
	if (SupervisorEndpoint::listenNative(1000, listener)) return 3;
	ExternalSupervisor::LaunchAuthority owner(std::move(listener), std::move(selection));
	sd_event* event = nullptr;
	if (sd_event_new(&event) < 0) return 4;
	std::unique_ptr<sd_event, decltype(&sd_event_unref)> loop(event, sd_event_unref);
	std::optional<ExternalSupervisor> session;
	SupervisorEvent::ListenerWatch enrollment(owner, session);
	SupervisorEvent::StartWatch start(owner);
	if (enrollment.attach(event) < 0 || start.attach(event, 1000) < 0) return 5;
	if (sd_notify(1, "READY=1") <= 0) return 6;
	const auto until = NativeWorkContext::Clock::now() + std::chrono::seconds(15);
	for (int i = 0; i < 2; ++i) {
		const auto result = enrollment.run(until, &start);
		if (result.outcome != SupervisorEvent::ListenerWatch::Outcome::Prepared ||
				result.status || session || owner || !owner.hasInputs() || owner.retireIfStopped())
			return 7;
		if (owner.withdrawPrepared() || owner.hasInputs() || owner.withdrawPrepared() != -ENODATA)
			return 8;
	}
	return 0;
}
