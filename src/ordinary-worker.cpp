// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-worker.hpp>

int main(int argc, char**) {
	if (argc != 1) return 1;
	char name[] = "darling", mode[] = "--foreground", separator[] = "--", probe[] = "/usr/bin/true";
	char* arguments[] = {name, mode, separator, probe, nullptr};
	return DarlingServer::SupervisorWorker::run(arguments, [](pid_t, DarlingServer::FD&) { return true; });
}
