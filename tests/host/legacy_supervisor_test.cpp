// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/legacy-supervisor.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <cstdlib>
#include <darlingserver/supervisor-transport.hpp>
#include <sys/syscall.h>
#include <sys/prctl.h>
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
static void launch(int ready, int stop, int release) {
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
	char byte;
	check(read(release, &byte, 1) == 0);
	_exit(0);
}

int main() {
	alarm(12);
	// Keep the waiting pair alive independently after its CLI exits.
	check(!prctl(PR_SET_CHILD_SUBREAPER, 1));
	// Reserve stdio before creating the fixture's pipes and caller pins.
	for (int fd : {0, 1, 2})
		if (fcntl(fd, F_GETFD) < 0) check(open("/dev/null", O_RDWR | O_CLOEXEC) == fd);
	int ready[2], stop[2], release[2];
	check(!pipe2(release, O_CLOEXEC));
	check(!pipe2(ready, O_CLOEXEC) && !pipe2(stop, O_CLOEXEC));
	auto caller = fork();
	check(caller >= 0);
	if (!caller) {
		close(stop[1]);
		close(release[1]);
		launch(ready[1], stop[0], release[0]);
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
	auto prepare = [&](pid_t subject, FD loader = {}) {
		return ProtectedLegacy::prepareSupervisor(caller, callerPin.fd(), cli.fd(),
			{record.server, getuid(), getgid()}, pin(record.server), record.child, pin(subject), image(), session, std::move(loader));
	};
	for (int fd : {0, 1, 2}) check(!close(fd));
	auto vacant = [] {
		for (int fd : {0, 1, 2}) check(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
	};
	{
		SupervisorDescendants observed;
		check(!SupervisorDescendants::observe(callerPin.fd(), caller, cli.fd(), cli.fd(), observed));
		check(observed.serverPin.fd() >= 3 && observed.childPin.fd() >= 3);
		vacant();
	}
	// The same independent launch record must validate with Legacy disabled.
	auto verify = [&](pid_t subject) {
		auto serverPin = pin(record.server), childPin = pin(subject), executable = image();
		int result = SupervisorDescendants::verifyLaunch(caller, callerPin.fd(), cli.fd(),
			record.server, serverPin, record.child, childPin, executable);
		check(serverPin.fd() >= 3 && childPin.fd() >= 3 && executable.fd() >= 3);
		vacant();
		return result;
	};
	check(verify(record.server) == -ESTALE);
	check(!verify(record.child));
	// The service can use a separately verified installation without
	// selecting Legacy. No packet or process observation supplies the digest.
	decltype(SupervisorEnrollment::manifest) manifest{};
	auto independent = [&](pid_t subject, FD loader) {
		return ExternalSupervisor::prepareLaunch(manifest, caller, callerPin.fd(), cli.fd(),
			{record.server, getuid(), getgid()}, pin(record.server), record.child, pin(subject),
			image(), session, std::move(loader));
	};
	check(independent(record.child, image()) == -EINVAL && !session);
	manifest[0] = 1;
	check(independent(record.server, image()) == -ESTALE && !session);
	check(independent(record.child, FD(open("/proc/self/exe", O_PATH))) == -EINVAL && !session);
	vacant();
	check(!independent(record.child, image()) && session && !session->status());
	check(independent(record.child, image()) == -EBUSY);
	check(prepare(record.child) == -EBUSY);
	session.reset();
	vacant();
	if (ProtectedLegacy::enrollSupervisor) {
		check(prepare(record.server) == -ESTALE && !session);
		FD invalid(open("/proc/self/exe", O_PATH));
		check(invalid.fd() == 0);
		check(prepare(record.child, std::move(invalid)) == -EINVAL && !session);
		vacant();
		check(!prepare(record.child, image()) && session && !session->status());
		check(prepare(record.child) == -EBUSY);
	} else {
		check(prepare(record.child) == -EOPNOTSUPP && !session);
	}
	vacant();
	// Reopen all three slots while the session still owns its launch record.
	for (int fd : {0, 1, 2}) check(open("/dev/null", O_RDWR | O_CLOEXEC) == fd);
	auto exited = pin(caller);
	callerPin = {};
	cli = {};
	if (session) check(!session->status());
	close(release[0]);
	close(release[1]);
	reap(caller);
	// A pending request must not win over the CLI exiting in the same poll.
	int request[2];
	check(!pipe2(request, O_CLOEXEC) && write(request[1], ".", 1) == 1);
	auto budget = NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(1));
	check(SupervisorTransport::waitCapture(budget, request[0], -1, -1, POLLIN, exited.fd()).error == -ESRCH);
	check(SupervisorTransport::waitCapture(budget, request[0], -1, -1, POLLIN).succeeded());
	close(request[0]);
	close(request[1]);
	if (session) {
		check(!ExecNativeObservers::inspectLaunch(pin(record.server).fd(), record.server,
			pin(record.child).fd(), record.child));
		check(session->status() == -ESRCH);
		check(session->enroll(FD()) == -ESRCH);
		check(session->status() == -ENOTCONN && session->enroll(FD()) == -EALREADY);
	}
	close(stop[1]);
	reap(record.server);
}
