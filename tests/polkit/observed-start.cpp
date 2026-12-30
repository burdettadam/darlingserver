// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM only. No guest launch, enrollment or privileged reply.
#include <darlingserver/guest-runtime.hpp>

using namespace DarlingServer;
using namespace DarlingServer::SupervisorService;

class StoppedDispatch final : public OrdinaryActivation {
public:
	StoppedDispatch(sd_event* event, const StartupComposefsSelection& selected)
		: OrdinaryActivation(event, selected) {}

	int check(ExternalSupervisor::LaunchAuthority& launch, const std::vector<gid_t>& groups, bool cancel) {
		if (!connectWorker(launch)) return 20;
		const auto limit = request.retainedAt() + SupervisorPolicy::window;
		auto pending = [&] { return live() && quiet() && Clock::now() < limit; };
		if (!waitPacket(limit) || !identify() || !pending()) return 21;
		FD child;
		if (!stoppedCaller(groups, child, false) || launch.withdrawPrepared() || !pending() ||
			sendSupervisorPacket(connection.fd(), "V", 1)) return 22;
		sd_id128_t current{};
		while (!observe(current, true)) {
			if (!pending() || sd_event_run(loop, 10000) < 0) return 23;
		}
		if (!stoppedCaller(groups, child, true) ||
				sendSupervisorPacket(request.channel(), &Request::workerPending, 1)) return 24;
		if (cancel) {
			while (!cancelled && Clock::now() < limit)
				if (sd_event_run(loop, 10000) < 0) return 25;
			if (!cancelled || !request.status() || live()) return 26;
		}
		const bool release = stoppedCaller(groups, child, true);
		if (release == cancel) return 27;
		if (release) {
			if (sendSupervisorPacket(connection.fd(), "C", 1)) return 31;
			char marker;
			std::array<FD, 1> none;
			if (!waitPacket(limit) || receiveSupervisorPacketN(connection.fd(), sender, &marker, 1, 0, none) ||
				marker != 'X' || !pending() || processLifetimeStatus(child.fd()) != -ESRCH) return 28;
		}
		connection = {};
		const auto drain = Clock::now() + std::chrono::seconds(3);
		while (!owner.drained() && Clock::now() < drain)
			if (sd_event_run(loop, 10000) < 0) return 29;
		return owner.drained() && processLifetimeStatus(child.fd()) == -ESRCH ? 0 : 30;
	}
};

class ObservedStart final : public RuntimeIntake {
public:
	int run() {
		gid_t group;
		if (start(group) || group != 1000) return 1;
		const auto* selected = owner->initialSelection();
		if (!selected || !selected->matchesLauncher(1000, 1000)) return 2;
		for (bool cancel : {true, false}) {
			if (prepare(Clock::now() + std::chrono::seconds(10))) return 3;
			std::optional<SupervisorEvent::StartWatch::DispatchScope> scope;
			intake->claimCaller(scope);
			if (!scope || !*scope) return 4;
			if (int error = StoppedDispatch(loop.get(), *selected).check(*owner, expectedGroups, cancel)) return error;
			if (owner->hasInputs() || *owner) return 5;
		}
		return 0;
	}
};

int main() {
	return ObservedStart().run();
}
