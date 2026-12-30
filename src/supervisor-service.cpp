// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-service.hpp>

using namespace DarlingServer;

namespace {
int serve(bool ordinaryProbe) {
	std::optional<SupervisorService::Authority> owner;
	gid_t group;
	if (int error = SupervisorService::openInstallation(owner, group)) return error;
	sd_event* event = nullptr;
	int result = sd_event_new(&event);
	if (result < 0) return result;
	std::unique_ptr<sd_event, decltype(&sd_event_unref)> loop(event, sd_event_unref);
	// Let the service manager stop the whole launch group. Return through
	// the event loop so no registered source outlives its native owner.
	result = sd_event_set_signal_exit(event, 1);
	if (result < 0) return result;
	SupervisorService::Intake intake(*owner);
	if (int error = intake.attach(event, group)) return error;
	for (;;) {
		const auto handoff = intake.next();
		using Outcome = SupervisorEvent::ListenerWatch::Outcome;
		if (handoff.outcome == Outcome::Prepared) {
			// The optional ordinary check never establishes protected enrollment.
			if (ordinaryProbe) (void)intake.probe(event, *owner);
			if (owner->hasInputs()) {
				if (int error = owner->withdrawPrepared()) return error;
			}
			continue;
		}
		return handoff.status;
	}
}
}

int main(int argc, char** argv) {
	const bool probe = argc == 2 && !strcmp(argv[1], "--ordinary-probe");
	if (!probe && argc != 1) return 1;
	return serve(probe) == 0 ? 0 : 1;
}
