// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/legacy-supervisor.hpp>
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/supervisor-enrollment.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <cstdlib>
#include <cstring>
#include <new>
#include <poll.h>
#include <darlingserver/supervisor-transport.hpp>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
#include <darlingserver/supervisor-event.hpp>
#include <darlingserver/supervisor-request-lifetime.hpp>
#endif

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
static void launch(int ready, int stop, int release, int directory, pid_t owner) {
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
		if (directory >= 0) {
			FD node(openat(directory, SupervisorEndpoint::socketName, O_PATH | O_NOFOLLOW | O_CLOEXEC));
			FD control, initial, replacement, subject(syscall(SYS_pidfd_open, child, 0));
			check(!SupervisorEndpoint::connectPinned(node.fd(), control));
			check(!SupervisorTransport::enroll(control.fd(), {owner, getuid(), getgid()},
				{4, child, {1}}, subject.fd(), initial, replacement));
			check(send(initial.fd(), "i", 1, MSG_NOSIGNAL) == 1);
			check(send(replacement.fd(), "r", 1, MSG_NOSIGNAL) == 1);
		}
		reap(child);
		_exit(0);
	}
	char byte;
	check(read(release, &byte, 1) == 0);
	_exit(0);
}

int main(int argc, char** argv) {
	alarm(12);
	// Keep the waiting pair alive independently after its CLI exits.
	check(!prctl(PR_SET_CHILD_SUBREAPER, 1));
	// Reserve stdio before creating the fixture's pipes and caller pins.
	for (int fd : {0, 1, 2})
		if (fcntl(fd, F_GETFD) < 0) check(open("/dev/null", O_RDWR | O_CLOEXEC) == fd);
	int ready[2], stop[2], release[2];
	check(!pipe2(release, O_CLOEXEC));
	check(!pipe2(ready, O_CLOEXEC) && !pipe2(stop, O_CLOEXEC));
	char path[] = "/tmp/dserver-launch-XXXXXX";
	FD directory, listener;
	const auto owner = getpid();
	if (argc == 2 && !strcmp(argv[1], "--enroll")) {
		check(mkdtemp(path));
		directory = FD(open(path, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		check(!SupervisorEndpoint::listenAt(directory.fd(), getgid(), listener));
	}
	auto caller = fork();
	check(caller >= 0);
	if (!caller) {
		close(stop[1]);
		close(release[1]);
		listener = {};
		launch(ready[1], stop[0], release[0], directory.fd(), owner);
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
	if (listener) {
		const int watched = listener.fd();
		auto selection = [&] {
			auto result = std::make_unique<SupervisorSelection>();
			result->selection.generation.manifestDigest = {1};
			result->selection.launcherUid = getuid();
			result->selection.launcherGid = getgid();
			result->caller = image();
			result->server = image();
			return result;
		};
		ExternalSupervisor::LaunchAuthority pending(std::move(listener), selection());
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
		sd_event* event = nullptr;
		check(sd_event_new(&event) >= 0);
		SupervisorEvent::ListenerWatch enrollment(pending, session);
		check(!enrollment.attach(event));
		using Clock = NativeWorkContext::Clock;
		using Outcome = SupervisorEvent::ListenerWatch::Outcome;
		auto drive = [&](const ExternalSupervisor::LaunchAuthority& bound) {
			const auto end = Clock::now() + std::chrono::seconds(2);
			do {
				const auto remaining = std::chrono::duration_cast<std::chrono::microseconds>(end - Clock::now());
				check(remaining.count() > 0 && sd_event_run(event, remaining.count()) > 0);
			} while (bound.hasInputs());
		};
		check(enrollment.attach(event) == -EBUSY);
		check(enrollment.enroll(session) == -ENODATA);
#else
		auto& enrollment = pending;
#endif
		using Lifetime = SupervisorTransport::RequestLifetime;
		auto request = [](FD& client) {
			int pair[2];
			check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
			client = FD(pair[0]);
			FD accepted(pair[1]);
			Lifetime lifetime;
			check(lifetime.context().checkpoint().stop == NativeWorkStop::Cancelled);
			ucred peer{getpid(), geteuid(), getegid()};
			check(!lifetime.retain(accepted.fd(), peer, Lifetime::Check::LifetimeOnly));
			check(lifetime.retain(accepted.fd(), peer, Lifetime::Check::OrdinaryIds) == -EBUSY);
			return lifetime;
		};
		{
			// Same native process and credentials, distinct start requests.
			FD first, second;
			auto original = request(first);
			auto retained = original;
			auto other = request(second);
			check(original.sameRequest(retained) && !original.sameRequest(other));
			original = {};
			check(!original.sameRequest(retained) && !original.sameRequest(Lifetime{}));
			check(!retained.status() && !other.status());
		}
		FD client;
		auto issue = [&] {
			FD next;
			auto result = pending.begin(request(next));
			if (!result) client = std::move(next);
			return result;
		};
		check(pending.begin({}) == -ENODATA);
		check(!pending.hasInputs());
		auto processes = [&](bool wrongChild = false) {
			return ExternalSupervisor::ProcessPins{record.server, record.child,
				pin(record.server), pin(wrongChild ? record.server : record.child)};
		};
		check(!issue());
		check(!pending.retainCaller(caller, pin(caller)));
		check(!pending.bind(processes()));
		check(enrollment.enroll(session, NativeWorkContext([&] {
			check(issue() == -EBUSY && pending.rejectUnregistered(watched) == -EBUSY);
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
			check(sd_event_run(event, 0) == 0);
#endif
			return true;
		})) == -ECANCELED);
		check(!session && !pending);
		check(pending.enroll(session) == -EALREADY);
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
		// The request connection is independent of the queued server connection.
		// Keep the requester alive, but close its write side after the callback
		// has returned and the original socket descriptor has been released.
		check(!issue());
		check(!pending.retainCaller(caller, pin(caller)));
		check(!pending.bind(processes()));
		check(!shutdown(client.fd(), SHUT_WR));
		// No per-call context: the launch itself must retain cancellation.
		check(!enrollment.takeResult());
		drive(pending);
		check(enrollment.enroll(session) == -EBUSY);
		check(enrollment.takeResult() == -ECANCELED);
		check(!enrollment.takeResult());
		check(!session && !pending && !pending.hasInputs() && pending.listener() == watched);
		check(pending.enroll(session) == -EALREADY);
#endif
		// A socket already waiting in the backlog cannot renew the budget.
		check(!issue());
		check(!pending.retainCaller(caller, pin(caller)));
		check(!pending.bind(processes(), NativeWorkContext::Clock::now()));
		check(enrollment.enroll(session) == -ETIMEDOUT);
		check(!session && !pending.hasInputs() && pending.listener() == watched);
		// Interrupt after preparation but before accept. The real connection
		// must still be pending for the fresh launch below.
		for (int expected : {-ENOMEM, -EIO}) {
			check(!issue());
			check(!pending.retainCaller(caller, pin(caller)));
			check(!pending.bind(processes()));
			NativeWorkContext interrupted([&session, expected] {
				if (!session) return false;
				if (expected == -ENOMEM) throw std::bad_alloc{};
				throw expected;
			});
			check(pending.enroll(session, interrupted) == expected);
			check(!session && !pending && !pending.hasInputs() && pending.listener() == watched);
			check(pending.enroll(session) == -EALREADY);
		}
		check(!issue());
		check(!pending.retainCaller(caller, pin(caller)));
		check(!pending.bind(processes(true)));
		check(pending.enroll(session) == -ESTALE && !pending && !session);
		check(!issue());
		check(issue() == -EBUSY);
		check(!pending && pending.enroll(session) == -ENODATA && !session);
		check(pending.bind(processes()) == -ENODATA);
		auto exitedCaller = fork();
		check(exitedCaller >= 0);
		if (!exitedCaller) _exit(0);
		auto exitedPin = pin(exitedCaller);
		pollfd done{exitedPin.fd(), POLLIN, 0};
		check(poll(&done, 1, 2000) == 1 && (done.revents & POLLIN));
		check(pending.retainCaller(exitedCaller, std::move(exitedPin)) == -ESRCH);
		reap(exitedCaller);
		check(pending.retainCaller(record.server, pin(record.server)) == -ECHILD);
		check(pending.retainCaller(record.server, pin(caller)) == -ESTALE);
		check(!pending.retainCaller(caller, pin(caller)));
		check(pending.retainCaller(caller, pin(caller)) == -EALREADY);
		check(!pending.bind(processes()) && pending);
		check(pending.bind(processes(true)) == -EALREADY);
		check(pending.rejectUnregistered(pending.listener()) == -EBUSY);
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
		std::optional<ExternalSupervisor> other;
		check(enrollment.enroll(other) == -EBUSY && !other && pending);
		const auto handoff = enrollment.run(Clock::now() + std::chrono::seconds(2));
		check(handoff.outcome == Outcome::Enrolled && !handoff.status);
		check(!enrollment.takeResult());
		check(enrollment.attach(event) == -EBADF);
#else
		check(!enrollment.enroll(session));
#endif
		check(session && !pending);
		check(pending.enroll(session) == -EBUSY);
		check(!pending.hasInputs() && pending.listener() == -1 && pending.bind(processes()) == -EALREADY);
		check(issue() == -EBADF);
		auto receive = [](int fd, char expected) {
			pollfd event{fd, POLLIN, 0};
			char byte;
			check(poll(&event, 1, 2000) == 1 && recv(fd, &byte, 1, 0) == 1 && byte == expected);
		};
		receive(session->initial(), 'i');
		receive(session->replacement(), 'r');
		check(!unlinkat(directory.fd(), SupervisorEndpoint::socketName, 0));
		check(!SupervisorEndpoint::listenAt(directory.fd(), getgid(), listener));
		const int next = listener.fd();
		ExternalSupervisor::LaunchAuthority stopped(std::move(listener), selection());
		check(!stopped.begin(request(client)));
		check(!stopped.retainCaller(caller, pin(caller)));
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
		sigset_t signals;
		sigemptyset(&signals);
		sigaddset(&signals, SIGCHLD);
		check(!sigprocmask(SIG_BLOCK, &signals, nullptr));
		sd_event_source* watch = nullptr;
		SupervisorEvent::ListenerWatch retry(stopped, session);
		check(!retry.attach(event));
		auto callerExited = [](sd_event_source* source, const siginfo_t* info, void* data) {
			check(info->si_pid == *static_cast<pid_t*>(data));
			check(info->si_code == CLD_EXITED && !info->si_status);
			return sd_event_exit(sd_event_source_get_event(source), 0);
		};
		check(!SupervisorEvent::watchCaller(event, stopped, watch, callerExited, &caller));
		check(SupervisorEvent::watchCaller(event, stopped, watch, callerExited, &caller) == -EBUSY);
		int watchedPin = sd_event_source_get_child_pidfd(watch);
		check(watchedPin >= 3 && fcntl(watchedPin, F_GETFD) == FD_CLOEXEC);
		watch = sd_event_source_unref(watch);
		check(fcntl(watchedPin, F_GETFD) == -1 && errno == EBADF);
		check(!SupervisorEvent::watchCaller(event, stopped, watch, callerExited, &caller));
#endif
		check(!stopped.bind(processes()));
		check(stopped.enroll(session) == -EBUSY && stopped);
		session.reset();
		check(pending.enroll(session) == -EALREADY);
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
		// No connector is queued on the replacement listener. Drive the
		// actual service event loop until the attempt is consumed.
		auto waitStopped = [&](int expected) {
			drive(stopped);
			check(retry.enroll(session) == -EBUSY);
			const auto failure = retry.run(Clock::now() + std::chrono::seconds(2));
			check(failure.outcome == Outcome::Failed && failure.status == expected);
			check(!stopped.hasInputs() && !session && stopped.listener() == next);
			check(!retry.takeResult());
			check(sd_event_run(event, 0) == 0);
		};
		const auto expired = retry.run(Clock::now());
		check(expired.outcome == Outcome::WaitExpired && expired.status == -ETIMEDOUT);
		check(stopped && !session && !retry.takeResult());
		check(!shutdown(client.fd(), SHUT_WR));
		waitStopped(-ECANCELED);
		// The request can disappear before either the caller or its children
		// exist. No connection on the enrollment socket is needed to retry.
		check(stopped.begin(request(client), Clock::now()) == -ETIMEDOUT);
		check(!stopped.hasInputs());
		check(!stopped.begin(request(client)));
		check(!shutdown(client.fd(), SHUT_WR));
		waitStopped(-ECANCELED);
		check(!stopped.begin(request(client), Clock::now() + std::chrono::milliseconds(60)));
		check(!stopped.retainCaller(caller, pin(caller)));
		waitStopped(-ETIMEDOUT);
		check(!stopped.begin(request(client), Clock::now() + std::chrono::milliseconds(60)));
		check(!stopped.retainCaller(caller, pin(caller)));
		check(!stopped.bind(processes()));
		waitStopped(-ETIMEDOUT);
		check(!stopped.begin(request(client)));
		check(!stopped.retainCaller(caller, pin(caller)));
		check(!stopped.bind(processes(), Clock::now() + std::chrono::milliseconds(60)));
		waitStopped(-ETIMEDOUT);
		check(!stopped.begin(request(client)));
		check(!stopped.retainCaller(caller, pin(caller)));
		check(!stopped.bind(processes()));
#endif
		// The CLI stays alive while the waiting child exits without a new
		// connection. Its pidfd must interrupt the otherwise idle listener.
		auto exitPin = pin(record.child);
		close(stop[1]);
		pollfd exited{exitPin.fd(), POLLIN, 0};
		check(poll(&exited, 1, 2000) == 1 && (exited.revents & POLLIN));
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
		waitStopped(-ESRCH);
#else
		auto limit = NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(1));
		check(stopped.enroll(session, limit) == -ESRCH);
#endif
		check(stopped.enroll(session) == -EALREADY);
		check(!stopped && !session);
		check(!stopped.hasInputs() && stopped.listener() == next);
		FD node(openat(directory.fd(), SupervisorEndpoint::socketName, O_PATH | O_NOFOLLOW | O_CLOEXEC));
		FD unsolicited;
		check(!SupervisorEndpoint::connectPinned(node.fd(), unsolicited));
		check(stopped.rejectUnregistered(node.fd()) == -EBADF);
		check(!stopped.rejectUnregistered(next));
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
		FD peer;
		check(!SupervisorEndpoint::connectPinned(node.fd(), peer));
		check(sd_event_run(event, 1000000) > 0);
		char byte;
		check(recv(peer.fd(), &byte, 1, MSG_DONTWAIT) == 0);
		check(!retry.takeResult() && !session);
#endif
		check(!unlinkat(directory.fd(), SupervisorEndpoint::socketName, 0) && !rmdir(path));
		close(release[1]);
#ifdef DSERVER_TEST_SUPERVISOR_EVENT
		// Enrollment has consumed the record. The independent watch still
		// owns the original child handle and reaps exactly once.
		const auto shutdown = retry.run(Clock::now() + std::chrono::seconds(2));
		check(shutdown.outcome == Outcome::Stopped && !shutdown.status);
		check(sd_event_get_state(event) == SD_EVENT_FINISHED);
		check(waitpid(caller, nullptr, WNOHANG) == -1 && errno == ECHILD);
		sd_event_source_unref(watch);
		sd_event_unref(event);
#else
		reap(caller);
#endif
		reap(record.server);
		return 0;
	}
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
