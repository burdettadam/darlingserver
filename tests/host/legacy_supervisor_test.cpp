// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/legacy-supervisor.hpp>
#include <cstdlib>
#include <sys/syscall.h>
#include <sys/wait.h>

using namespace DarlingServer;

static void check(bool ok) {
	if (!ok) std::abort();
}

static void reap(pid_t pid) {
	int status;
	check(waitpid(pid, &status, 0) == pid && status == 0);
}

// Record both forks at creation, independently of the supervisor's lookup.
struct Record { pid_t server, child; };
static void launch(int ready, int stop) {
	auto server = fork();
	check(server >= 0);
	if (!server) {
		auto child = fork();
		check(child >= 0);
		if (!child) {
			char byte;
			check(read(stop, &byte, 1) == 0);
			_exit(0);
		}
		Record record{getpid(), child};
		check(write(ready, &record, sizeof(record)) == sizeof(record));
		reap(child);
		_exit(0);
	}
	reap(server);
	_exit(0);
}

int main() {
	alarm(12);
	int ready[2], stop[2];
	check(!pipe2(ready, O_CLOEXEC) && !pipe2(stop, O_CLOEXEC));
	auto caller = fork();
	check(caller >= 0);
	if (!caller) {
		close(stop[1]);
		launch(ready[1], stop[0]);
	}
	close(ready[1]);
	close(stop[0]);
	Record record{};
	check(read(ready[0], &record, sizeof(record)) == sizeof(record));
	close(ready[0]);
	auto pin = [](pid_t pid) { return FD(syscall(SYS_pidfd_open, pid, 0)); };
	auto image = [] { return FD(open("/proc/self/exe", O_PATH | O_CLOEXEC)); };
	auto callerPin = pin(caller), cli = image();
	std::optional<ExternalSupervisor> session;
	auto prepare = [&](pid_t subject) {
		return ProtectedLegacy::prepareSupervisor(caller, callerPin.fd(), cli.fd(),
			{record.server, getuid(), getgid()}, pin(record.server), record.child, pin(subject), image(), session);
	};
	if (ProtectedLegacy::enrollSupervisor) {
		check(prepare(record.server) == -ESTALE && !session);
		check(!prepare(record.child) && session && !session->status());
		check(prepare(record.child) == -EBUSY);
	} else {
		check(prepare(record.child) == -EOPNOTSUPP && !session);
	}
	close(stop[1]);
	reap(caller);
}
