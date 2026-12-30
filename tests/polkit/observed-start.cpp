// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM only. No guest launch, enrollment or privileged reply.
#include <darlingserver/guest-runtime.hpp>
#include <darlingserver/startup-readiness.hpp>
#include <darlingserver/startup-birth.hpp>
#include <darlingserver/supervisor-transport.hpp>

using namespace DarlingServer;
using namespace DarlingServer::SupervisorService;

class StoppedDispatch final : public OrdinaryActivation {
public:
	StoppedDispatch(sd_event* event, const StartupComposefsSelection& selected)
		: OrdinaryActivation(event, selected) {}

	int check(ExternalSupervisor::LaunchAuthority& launch, const std::vector<gid_t>& groups, bool cancel, bool birth) {
		if (!connectWorker(launch)) return 20;
		const auto limit = request.retainedAt() + SupervisorPolicy::window;
		auto pending = [&] { return live() && quiet() && Clock::now() < limit; };
		if (!waitPacket(limit) || !identify() || !pending()) return 21;
		FD reports[2];
		if (birth) {
			FD copies[2];
			for (int i = 0; i < 2; ++i) {
				int pair[2];
				if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return 32;
				reports[i] = FD(pair[0]);
				copies[i] = FD(pair[1]);
				if (enableStartupCredentials(pair[0])) return 33;
			}
			int send[] = {copies[0].fd(), copies[1].fd()};
			if (sendSupervisorPacket(connection.fd(), "F", 1, send, 2)) return 34;
		}
		auto worker = [&](char expected) {
			char marker;
			std::array<FD, 1> none;
			return waitPacket(limit) && !receiveSupervisorPacketN(connection.fd(), sender,
				&marker, 1, 0, none) && marker == expected && pending();
		};
		if (birth && !worker('H')) return 35;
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
		if (release && sendSupervisorPacket(connection.fd(), "C", 1)) return 31;
		if (release && birth) {
			int pid;
			if (NativePidfd::query(child.fd(), pid, sender.pid)) return 36;
			const ucred cli{pid, sender.uid, sender.gid};
			auto wait = [&] {
				return SupervisorTransport::waitCapture(request.context(NativeWorkContext{}.withDeadline(limit)),
					reports[0].fd(), child.fd(), -1, POLLIN, -1, reports[1].fd()).succeeded();
			};
			char marker;
			std::array<FD, 1> none;
			if (!wait() || receiveSupervisorPacketN(reports[0].fd(), cli, &marker, 1, 0, none) ||
				marker != 'R' || !pending()) return 37;
			if (sendSupervisorPacket(connection.fd(), "D", 1) || !worker('U')) return 38;
			FD again;
			if (!observe(current, true) || owner.pinChild(unit.get(), sender.pid, current, sender.uid,
				sender.gid, again, [&](sd_id128_t& id) { return observe(id, true); }) ||
				ExecNativeObservers::matchProcessPins(child.fd(), again.fd(), pid) ||
				ExecNativeObservers::inspect(child.fd(), pid, sender.pid) ||
				!observe(current, true) || owner.ready(unit.get(), sender.pid, current, sender.uid, sender.gid) ||
				processLifetimeStatus(child.fd()) || !pending()) return 39;
			int proof[] = {owner.processPin(), child.fd()};
			if (sendSupervisorPacket(reports[0].fd(), "B", 1, proof, 2) || !wait()) return 40;
			pid_t server;
			FD pin;
			std::optional<StartupWriterPin> writer;
			if (receiveStartupBirth(reports[0].fd(), cli, nullptr, server, pin, writer) ||
				NativePidfd::checkDirectIdentity(pin.fd(), pid, server, sender.uid, sender.gid)) return 41;
			if (!pending() || sendSupervisorPacket(reports[0].fd(), "A", 1) || !worker('X') ||
				processLifetimeStatus(child.fd()) != -ESRCH || processLifetimeStatus(pin.fd()) != -ESRCH) return 42;
		}
		if (release && !birth && (!worker('X') || processLifetimeStatus(child.fd()) != -ESRCH)) return 28;
		connection = {};
		const auto drain = Clock::now() + std::chrono::seconds(3);
		while (!owner.drained() && Clock::now() < drain)
			if (sd_event_run(loop, 10000) < 0) return 29;
		return owner.drained() && processLifetimeStatus(child.fd()) == -ESRCH ? 0 : 30;
	}
};

class ObservedStart final : public RuntimeIntake {
public:
	int run(bool birth) {
		gid_t group;
		if (start(group) || group != 1000) return 1;
		const auto* selected = owner->initialSelection();
		if (!selected || !selected->matchesLauncher(1000, 1000)) return 2;
		for (bool cancel : {true, false}) {
			if (prepare(Clock::now() + std::chrono::seconds(10))) return 3;
			std::optional<SupervisorEvent::StartWatch::DispatchScope> scope;
			intake->claimCaller(scope);
			if (!scope || !*scope) return 4;
			if (int error = StoppedDispatch(loop.get(), *selected).check(*owner, expectedGroups, cancel, birth)) return error;
			if (owner->hasInputs() || *owner) return 5;
		}
		return 0;
	}
};

int main(int argc, char** argv) {
	const bool birth = argc == 2 && !strcmp(argv[1], "--birth");
	if (!birth && argc != 1) return 1;
	return ObservedStart().run(birth);
}
