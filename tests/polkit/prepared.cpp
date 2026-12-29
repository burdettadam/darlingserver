// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM observer only. No child creation, enrollment or launch reply.
#include <darlingserver/supervisor-service.hpp>

using namespace DarlingServer;

int main() {
	std::optional<SupervisorService::Authority> installation;
	gid_t group;
	if (SupervisorService::openInstallation(installation, group) || group != 1000) return 1;
	auto& owner = *installation;
	ExternalSupervisor::LaunchAuthority::StartIntent expected(owner);
	if (!expected.selection() || !expected.selection()->matchesLauncher(1000, 1000)) return 2;
	sd_event* event = nullptr;
	if (sd_event_new(&event) < 0) return 4;
	std::unique_ptr<sd_event, decltype(&sd_event_unref)> loop(event, sd_event_unref);
	SupervisorService::Intake intake(owner);
	if (intake.attach(event, group)) return 5;
	const auto until = NativeWorkContext::Clock::now() + std::chrono::seconds(15);
	for (int i = 0; i < 2; ++i) {
		const auto result = intake.next(until);
		if (result.outcome != SupervisorEvent::ListenerWatch::Outcome::Prepared ||
				result.status || owner || !owner.hasInputs() || owner.retireIfStopped())
			return 7;
		if (owner.withdrawPrepared() || owner.hasInputs() || owner.withdrawPrepared() != -ENODATA)
			return 8;
	}
	return 0;
}
