// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM observer. Never execute the supplied image or report births.
#include <sys/wait.h>
#include <sys/prctl.h>
#include "initial_image.h"
#include <darlingserver/native-child-gate.hpp>
#include <darlingserver/guest-runtime.hpp>

using namespace DarlingServer;

class PreparationObserver final : public SupervisorService::RuntimeIntake {
public:
	int run(bool interactive) {
		// Establish the same pre-clone state as ObservedStartup.
		if (prctl(PR_SET_DUMPABLE, 0) || NativeChild::observedBirthStatus()) return 1;
		gid_t group;
		if (start(group, interactive ? SupervisorPolicy::Interaction::UserRequested :
				SupervisorPolicy::Interaction::None) || group != 1000) return 1;
		const auto* selected = owner->initialSelection();
		if (!selected || !selected->matchesLauncher(1000, 1000)) return 2;
		const auto until = NativeWorkContext::Clock::now() + std::chrono::seconds(15) +
			(interactive ? SupervisorPolicy::authenticationWindow : std::chrono::seconds(0));
		// The interactive case consumes exactly one real approval. Its
		// canceled prompt must not reach the prepared state.
		for (int i = 0; !interactive && i < 2; ++i) {
			if (prepare(until) || *owner || !owner->hasInputs() || owner->retireIfStopped())
				return 7;
			// Claim the request on the same loop as production. An unused
			// claim must withdraw exactly once and leave the next request clean.
			{
				DirectCaller claim(*this, DirectCaller::Profile::Observed);
				if (!claim || DirectCaller(*this)) return 9;
			}
			if (owner->hasInputs() || owner->withdrawPrepared() != -ENODATA)
				return 8;
		}
		if (prepare(until)) return 10;
		DirectCaller caller(*this, DirectCaller::Profile::Observed);
		ExternalSupervisor::LaunchAuthority::CallerDelivery delivery;
		pid_t pid = caller.create(mldr_initial_image_validate, delivery);
		if (pid < 0) return 15;
		if (!pid) {
			struct stat actual{}, installed{};
			if (!delivery.profile || delivery.profile->uid != 1000 || delivery.profile->gid != 1000 ||
				!delivery.server.channel || !delivery.child.channel ||
				prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 ||
				fstat(delivery.executable.fd(), &actual) || stat("/usr/bin/darling", &installed) ||
				actual.st_dev != installed.st_dev || actual.st_ino != installed.st_ino ||
				mldr_initial_image_validate(delivery.initialImage.fd())) _exit(11);
			// Exercise the setup split with all standard slots closed.
			// Never launch a server or authorize an image in this fixture.
			if (syscall(SYS_close_range, 0U, 2U, 0)) _exit(17);
			decltype(delivery)::ServerStart start;
			pid_t server = delivery.precloneServer(start);
			if (server < 0) _exit(18);
			if (!server) {
				int flags = fcntl(delivery.serverExecutable.fd(), F_GETFL);
				if (delivery.serverExecutable.fd() < 3 || flags < 0 || !(flags & O_PATH) ||
						fcntl(delivery.serverExecutable.fd(), F_GETFD) != FD_CLOEXEC ||
						fstat(delivery.serverExecutable.fd(), &actual) || stat("/usr/bin/darlingserver", &installed) ||
						actual.st_dev != installed.st_dev || actual.st_ino != installed.st_ino) _exit(22);
				if (delivery.profile || delivery.server.channel || !delivery.child.channel ||
						delivery.executable || delivery.initialImage || start.pin || start.release ||
						start.readiness.fd() < 3 || write(start.readiness.fd(), "R", 1) != 1) _exit(19);
				_exit(0);
			}
			NativeChild::Gate gate;
			if (delivery.serverExecutable || delivery.child.channel || !delivery.server.channel ||
					start.readiness.fd() < 3 ||
					gate.inheritWriter(std::move(start.release)) ||
					gate.release([&] { return NativeChild::verifyDirect(server, start.pin); })) _exit(20);
			gate.close();
			char result;
			siginfo_t ended{};
			if (read(start.readiness.fd(), &result, 1) != 1 || result != 'R' ||
					read(start.readiness.fd(), &result, 1) ||
					waitid(P_PIDFD, start.pin.fd(), &ended, WEXITED) || ended.si_pid != server ||
					ended.si_code != CLD_EXITED || ended.si_status) _exit(21);
			// The selected profile is a requirement, not an identity change.
			// An invalid directory also prevents exec if this check regresses.
			if (getuid() || geteuid() || getgid() || getegid() ||
				std::move(delivery).execOrdinaryOwner(-1) != -EPERM) _exit(16);
			_exit(0);
		}
		// Bound the fixture even if the child never returns. Leave reaping
		// to the production caller watch on failed enrollment.
		alarm(10);
		siginfo_t child{};
		if (delivery || waitid(P_PID, pid, &child, WEXITED | WNOWAIT) ||
			child.si_pid != pid || child.si_code != CLD_EXITED || child.si_status) return 12;
		if (caller.enroll() >= 0 || caller.observedSession() || owner->hasInputs()) return 13;
		if (waitpid(pid, nullptr, WNOHANG) != -1 || errno != ECHILD) return 14;
		alarm(0);
		return 0;
	}
};

int main(int argc, char** argv) {
	const bool interactive = argc == 2 && !strcmp(argv[1], "--interactive");
	if (!interactive && argc != 1) return 1;
	return PreparationObserver().run(interactive);
}
