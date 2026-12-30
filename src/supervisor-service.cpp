// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/guest-runtime.hpp>

using DarlingServer::SupervisorService::GuestRuntime;

int main(int argc, char** argv) {
	const bool probe = argc == 2 && !strcmp(argv[1], "--ordinary-probe");
	if (!probe && argc != 1) return 1;
	GuestRuntime runtime(probe ? GuestRuntime::Mode::OrdinaryProbe : GuestRuntime::Mode::Refuse);
	gid_t group;
	if (runtime.start(group)) return 1;
	return runtime.serve() == 0 ? 0 : 1;
}
