// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM observer. Never execute the supplied image or report births.
#include <sys/wait.h>
#include <sys/prctl.h>
#include "initial_image.h"
#include <darlingserver/guest-runtime.hpp>

using namespace DarlingServer;

class PreparationObserver final : public SupervisorService::RuntimeIntake {
public:
	int run() {
		gid_t group;
		if (start(group) || group != 1000) return 1;
		const auto* selected = owner->initialSelection();
		if (!selected || !selected->matchesLauncher(1000, 1000)) return 2;
		const auto until = NativeWorkContext::Clock::now() + std::chrono::seconds(15);
		for (int i = 0; i < 2; ++i) {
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

int main() {
	return PreparationObserver().run();
}
