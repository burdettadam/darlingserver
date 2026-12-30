// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM only. No listener, policy grant, selected image or guest launch.
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/supervisor-record.hpp>
#include <darlingserver/startup-readiness.hpp>
#include <darlingserver/native-child-gate.hpp>
#include <grp.h>

using namespace DarlingServer;
using Delivery = ExternalSupervisor::LaunchAuthority::CallerDelivery;

static int reportPair(FD& input, StartupBirthReport& report) {
	int ends[2];
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends)) return -errno;
	input = FD(ends[0]);
	report.channel = FD(ends[1]);
	return enableStartupCredentials(input.fd());
}

static int attempt(bool cancel) {
	Delivery delivery;
	struct stat cli{};
	struct stat daemon{};
	if (SupervisorRecord::pinCaller(delivery.executable, cli) ||
			SupervisorRecord::pinServer(delivery.serverExecutable, daemon)) return 2;
	FD state(open("/var/lib/ordinary-worker", O_DIRECTORY | O_PATH | O_NOFOLLOW | O_CLOEXEC));
	delivery.initialImage = FD(open("/dev/null", O_RDONLY | O_CLOEXEC));
	FD ns(open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC));
	if (!state || !ns || !delivery.initialImage) return 3;
	delivery.profile = NativeExecGenerationObserver::CaptureIdentity{1000, 1000, {1000}, std::move(ns)};
	FD serverReport, initReport;
	if (reportPair(serverReport, delivery.server) || reportPair(initReport, delivery.child)) return 4;
	pid_t caller = fork();
	if (caller < 0) return 5;
	if (!caller) {
		serverReport = {};
		initReport = {};
		if (initgroups("ordinary", 1000)) _exit(6);
		Delivery::ServerStart start;
		pid_t server = delivery.precloneServer(start);
		if (server < 0) _exit(7);
		// An invalid state directory fails after the drop. The waiting
		// child must exit on gate EOF, before reaching the code below.
		if (server) std::move(delivery).execWaitingOwner(1000, 1000,
			cancel ? -1 : state.fd(), server, std::move(start));
		if (cancel || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(8);
		if (!delivery.child.channel || getuid() != 1000 || getgid() != 1000 ||
				write(start.readiness.fd(), ".", 1) != 1) _exit(9);
		_exit(75);
	}
	delivery = {};
	int status;
	if (waitpid(caller, &status, 0) != caller || !WIFEXITED(status) ||
			WEXITSTATUS(status) != (cancel ? 126 : 75)) return 10;
	// The subreaper would inherit any abandoned server, even a zombie.
	if (waitpid(-1, nullptr, WNOHANG) != -1 || errno != ECHILD || getuid() || getgid()) return 11;
	if (cancel) {
		char byte;
		return recv(serverReport.fd(), &byte, 1, MSG_DONTWAIT) == 0 ? 0 : 12;
	}
	std::array<FD, 1> pin;
	pid_t child = -1;
	if (receiveSupervisorPacketN(serverReport.fd(), {caller, 1000, 1000}, &child, sizeof(child), 1, pin) ||
			child <= 1 || child == caller) return 13;
	return processLifetimeStatus(pin[0].fd()) == -ESRCH ? 0 : 14;
}

int main() {
	alarm(15);
	if (getuid() || getgid() || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
			prctl(PR_SET_CHILD_SUBREAPER, 1)) return 1;
	if (int error = attempt(true)) return error;
	return attempt(false);
}
