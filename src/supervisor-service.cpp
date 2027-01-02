// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/guest-runtime.hpp>

using DarlingServer::SupervisorService::GuestRuntime;

#ifdef DSERVER_OBSERVED_STARTUP
namespace DarlingServer::SupervisorService {
int observeStartup(const char* account, ExternalSupervisor::OrdinaryCompletion completion);
}
#endif

int main(int argc, char** argv) {
#ifdef DSERVER_OBSERVED_STARTUP
	if (argc == 3) {
		using Completion = DarlingServer::ExternalSupervisor::OrdinaryCompletion;
		using DarlingServer::SupervisorService::observeStartup;
#if defined(DSERVER_RUN_SELECTED) || (defined(DSERVER_QUALIFY_SUDO_EXIT) && !defined(DSERVER_QUALIFY_SUDO_DENIAL))
		if (!strcmp(argv[1], "--run-selected")) return observeStartup(argv[2], Completion::CommandExit) ? 1 : 0;
#endif
		if (!strcmp(argv[1], "--observe-start")) return observeStartup(argv[2], Completion::Confirm) ? 1 : 0;
		if (!strcmp(argv[1], "--observe-exit")) {
			const int result = observeStartup(argv[2], Completion::SuccessfulExit);
#ifdef DSERVER_QUALIFY_SUDO_COMMAND
#ifdef DSERVER_QUALIFY_SUDO_POLICY_DENIAL
            if (result == DarlingServer::ExternalSupervisor::policyDenialVerified) return 82;
#elif defined(DSERVER_QUALIFY_SUDO_DENIAL)
            if (result == DarlingServer::ExternalSupervisor::passwordDenialVerified) return 81;
#elif defined(DSERVER_QUALIFY_SUDO_EXIT)
            if (result == DarlingServer::ExternalSupervisor::commandExitVerified) return 80;
#endif
            if (result == DarlingServer::ExternalSupervisor::commandReplacementHeld) return 79;
            if (result == DarlingServer::ExternalSupervisor::installedForkHeld) return 78;
            if (result == DarlingServer::ExternalSupervisor::forkRestorationVerified) return 85;
            // Keep the existing failure code observable without adding service logs.
            if (result < 0 && result >= -126) return 128 - result;
#elif defined(DSERVER_QUALIFY_SINGLE_TASK)
			if (result == DarlingServer::ExternalSupervisor::emptyInputRefused) return 77;
#elif defined(DSERVER_QUALIFY_HELD_CREDENTIALS)
			if (result == DarlingServer::ExternalSupervisor::heldCredentialsVerified) return 76;
#endif
			return result ? 1 : 0;
		}
	}
#endif
	const bool probe = argc == 2 && !strcmp(argv[1], "--ordinary-probe");
	if (!probe && argc != 1) return 1;
	GuestRuntime runtime(probe ? GuestRuntime::Mode::OrdinaryProbe : GuestRuntime::Mode::Refuse);
	gid_t group;
	if (runtime.start(group)) return 1;
	return runtime.serve() == 0 ? 0 : 1;
}
