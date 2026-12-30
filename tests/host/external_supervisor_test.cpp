// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/supervisor-enrollment.hpp>
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/native-child-gate.hpp>
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <cstdlib>
#include <cstring>
#include <sys/syscall.h>
#include <darlingserver/supervisor-packet.hpp>
#include <sys/wait.h>

using namespace DarlingServer;

// Inject only in the service child, before the kernel consumes anything.
static bool interruptAccept, retryReceive, receivedPacket;
static unsigned receiveAttempts;
extern "C" int __real_accept4(int, sockaddr*, socklen_t*, int);
extern "C" int __wrap_accept4(int fd, sockaddr* address, socklen_t* length, int flags) {
	if (std::exchange(interruptAccept, false)) {
		errno = EINTR;
		return -1;
	}
	return __real_accept4(fd, address, length, flags);
}
extern "C" ssize_t __real_recvmsg(int, msghdr*, int);
extern "C" ssize_t __wrap_recvmsg(int fd, msghdr* message, int flags) {
	++receiveAttempts;
	if (std::exchange(retryReceive, false)) {
		errno = EAGAIN;
		return -1;
	}
	const auto count = __real_recvmsg(fd, message, flags);
	if (count > 0) receivedPacket = true;
	return count;
}

static void check(bool condition) {
	if (!condition) std::abort();
}
static void reap(pid_t pid) {
	int status;
	check(waitpid(pid, &status, 0) == pid && status == 0);
}
static FD pin(pid_t pid) {
	FD result(syscall(SYS_pidfd_open, pid, 0));
	check(result.fd() >= 0);
	return result;
}
static FD serverImage() {
	return FD(open("/proc/self/exe", O_PATH | O_CLOEXEC));
}
enum class Case { Valid, MissingImage, WrongImage, ChangedImage, WrongManifest, WrongLauncher, WrongChild, WrongLifetime, MissingCredentials,
	Cancelled, CancelBeforeRetry, TimedOut, NotListening };

enum class Initial { None, Valid, ChangedIdentity, MissingLoader, WrongLoader, WrongChild, ExtraRight,
	Cancel, CancelAfterReceive, ReplacementClosed, CloseAfterReceive, Await };
static void exchange(pid_t child, Case mode, int gate = -1, Initial initial = Initial::None) {
	const ucred launcher{getpid(), getuid(), getgid()};
	auto parent = pin(launcher.pid);
	auto subject = pin(child);
	SupervisorEnrollment offer{4, child, {0x49}};
	// The launcher creates the fixture connection so the supervisor sees
	// its real SO_PEERCRED. Authenticate the reply using per-packet credentials.
	int pair[2], enable = 1;
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
	if (mode != Case::MissingCredentials)
		check(!setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
	check(!setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
	int ready[2]{-1, -1};
	if (initial == Initial::ReplacementClosed) check(!pipe2(ready, O_CLOEXEC));
	auto service = fork();
	check(service >= 0);
	if (!service) {
		alarm(5);
		close(pair[1]);
		FD client(pair[0]);
		auto expected = offer;
		auto peer = launcher;
		if (mode == Case::WrongManifest) expected.manifest[0]++;
		if (mode == Case::WrongLauncher) peer.uid++;
		if (mode == Case::WrongChild) subject = pin(launcher.pid);
		FD image = mode == Case::MissingImage ? FD() :
			mode == Case::WrongImage ? FD(open("/bin/sh", O_PATH | O_CLOEXEC)) : serverImage();
		FD loader;
		if (initial != Initial::None && initial != Initial::MissingLoader)
			loader = initial == Initial::WrongLoader ? FD(open("/bin/sh", O_PATH | O_CLOEXEC)) : serverImage();
		if (initial == Initial::Valid) {
			check(dup3(loader.fd(), 0, O_CLOEXEC) == 0);
			loader = FD(0);
		}
		ExternalSupervisor session(peer, expected, std::move(parent), std::move(subject), std::move(image),
			std::nullopt, std::move(loader));
		if (initial == Initial::Valid) check(fcntl(0, F_GETFD) == -1 && errno == EBADF);
		check(session.runtimeStatus() == -ENOTCONN);
		NativeWorkContext context;
		if (mode == Case::TimedOut) context = context.withDeadline(NativeWorkContext::Clock::now());
		if (mode == Case::Cancelled) context = NativeWorkContext([] { return true; });
		bool replaced = false;
		if (mode == Case::ChangedImage) {
			// Change only the child's executable after the request has been
			// received. Its PID, parent, and the transferred pidfd stay valid.
			receiveAttempts = 0;
			context = NativeWorkContext([&] {
				if (!receiveAttempts || replaced) return false;
				char ready;
				check(write(gate, "x", 1) == 1);
				check(read(gate, &ready, 1) == 1 && ready == 'r');
				replaced = true;
				return false;
			});
		}
		if (mode == Case::CancelBeforeRetry) {
			// A queued request remains readable after the injected EAGAIN.
			// Cancellation must win before another receive takes the process pin.
			receiveAttempts = 0;
			retryReceive = true;
			context = NativeWorkContext([] { return receiveAttempts != 0; });
		}
		if (mode == Case::NotListening) check(fcntl(client.fd(), F_SETFL, O_NONBLOCK) == 0);
		int result = mode == Case::NotListening ? session.acceptEnrollment(client.fd(), context) :
			session.enroll(std::move(client), context);
		check(session.enroll(FD()) == -EALREADY);
		check(replaced == (mode == Case::ChangedImage));
		if (mode == Case::CancelBeforeRetry) check(receiveAttempts == 1 && !retryReceive);
		if (mode == Case::Valid) {
			check(!result && !session.status() && !session.runtimeStatus());
			if (initial != Initial::None) {
				SupervisorCaptureBinding binding{};
				retryReceive = true;
				// Distinguish cancellation on injected EAGAIN from cancellation
				// after the kernel has actually handed us the initial packet.
				receivedPacket = false;
				bool disconnected = false;
				auto cancel = [&] {
					// Inject a read-side shutdown at the final stop checkpoint
					// without blocking or signalling cancellation.
					if (initial == Initial::CloseAfterReceive && receivedPacket && !disconnected) {
						check(!shutdown(session.replacement(), SHUT_RD));
						disconnected = true;
					}
					return (initial == Initial::Cancel && !retryReceive) ||
						(initial == Initial::CancelAfterReceive && receivedPacket);
				};
				NativeWorkContext receiveContext(cancel);
				if (initial == Initial::ReplacementClosed) {
					close(ready[0]);
					check(write(ready[1], "r", 1) == 1);
					close(ready[1]);
					receiveContext = receiveContext.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(2));
				}
				const bool await = initial == Initial::Await || initial == Initial::CancelAfterReceive ||
					initial == Initial::ReplacementClosed || initial == Initial::CloseAfterReceive;
				int error = await
					? session.awaitInitialRequest(binding, receiveContext)
					: session.receiveInitialRequest(binding, receiveContext);
				if (initial == Initial::Valid || initial == Initial::Await || initial == Initial::ChangedIdentity) {
					check(!error && binding.initialFor(child) && binding.processIdentity == 42);
					if (initial == Initial::ChangedIdentity) {
						SupervisorStandardProtocol::Binding admit{3, child, 43, 1, 1, dserver_exec_startup_admit, 0};
						check(session.respondStandards(admit, ExternalSupervisor::StandardMode::ObserveOnly) == -ESTALE);
					} else {
						check((await ? session.awaitInitialRequest(binding) :
							session.receiveInitialRequest(binding)) == -EALREADY);
					}
				} else {
					const bool cancelled = initial == Initial::Cancel || initial == Initial::CancelAfterReceive;
					if (cancelled) check(receivedPacket == (initial == Initial::CancelAfterReceive));
					if (initial == Initial::ReplacementClosed) check(!receivedPacket);
					if (initial == Initial::CloseAfterReceive) check(receivedPacket && disconnected);
					check(error == (cancelled ? -ECANCELED :
						(initial == Initial::ReplacementClosed || initial == Initial::CloseAfterReceive) ? -EPIPE :
						initial == Initial::MissingLoader ? -EBADF :
						initial == Initial::WrongLoader ? -ESTALE : -EPROTO));
					check(binding.nativeProcess == -1 && binding.processIdentity == UINT64_MAX);
					check(session.receiveInitialRequest(binding) == -ENOTCONN);
				}
				check(session.initial() < 0 && session.replacement() < 0 && session.status() == -ENOTCONN);
				_exit(0);
			}
			char a, b;
			check(read(session.initial(), &a, 1) == 1 && a == 'a');
			check(read(session.replacement(), &b, 1) == 1 && b == 'b');
		} else {
			check(result == (mode == Case::WrongLauncher ? -EPERM :
				(mode == Case::Cancelled || mode == Case::CancelBeforeRetry) ? -ECANCELED :
				mode == Case::TimedOut ? -ETIMEDOUT :
				mode == Case::MissingImage ? -EBADF :
				(mode == Case::MissingCredentials || mode == Case::NotListening) ? -EPROTO : -ESTALE));
			check(session.status() == -ENOTCONN && session.runtimeStatus() == -ENOTCONN);
			check(session.initial() < 0 && session.replacement() < 0);
		}
		_exit(0);
	}
	close(pair[0]);
	FD control(pair[1]);
	auto expected = offer;
	int descriptor = mode == Case::WrongLifetime ? parent.fd() : subject.fd();
	// Early identity and cancellation refusals can close the socket before a send.
	if (mode == Case::Valid || mode == Case::ChangedImage || mode == Case::WrongManifest || mode == Case::WrongLifetime ||
		mode == Case::MissingCredentials || mode == Case::CancelBeforeRetry)
		check(!sendSupervisorPacket(control.fd(), &offer, sizeof(offer), &descriptor, 1));
	offer = {};
	pollfd input{control.fd(), POLLIN, 0};
	check(poll(&input, 1, 2000) == 1);
	// Keep the peers alive until the service finishes both status checks.
	// Sending the bytes does not mean the service has sampled the channels.
	FD first, second;
	if (mode == Case::Valid) {
		const ucred supervisor{service, getuid(), getgid()};
		check(!receiveSupervisorPacket(control.fd(), supervisor, &offer, sizeof(offer), 2, first, second));
		check(!std::memcmp(&offer, &expected, sizeof(offer)));
		check(!SupervisorTransport::prepareChannelPair(first.fd(), second.fd(), supervisor));
		if (initial == Initial::ReplacementClosed) {
			// Keep the initial channel and both processes alive. The service
			// must notice peer shutdown without waiting for an initial packet.
			close(ready[1]);
			char marker;
			check(read(ready[0], &marker, 1) == 1 && marker == 'r');
			close(ready[0]);
			check(!shutdown(second.fd(), SHUT_WR));
			reap(service);
			return;
		}
		if (initial != Initial::None) {
			SupervisorCaptureBinding request{1, initial == Initial::WrongChild ? launcher.pid : child, 42, 0};
			check(!sendSupervisorPacket(first.fd(), &request, sizeof(request),
				&descriptor, initial == Initial::ExtraRight ? 1 : 0));
			reap(service);
			return;
		}
		check(send(first.fd(), "a", 1, MSG_NOSIGNAL) == 1);
		check(send(second.fd(), "b", 1, MSG_NOSIGNAL) == 1);
	} else {
		char byte;
		const auto count = recv(control.fd(), &byte, 1, 0);
		check(count == 0 || (count < 0 && errno == ECONNRESET));
	}
	reap(service);
}

static void endpointRefusals() {
	int pair[2];
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
	FD socket(pair[0]), peer(pair[1]), output;
	check(SupervisorEndpoint::acceptReady(socket.fd(), output) == -EINVAL);
	check(fcntl(socket.fd(), F_SETFL, O_NONBLOCK) == 0);
	check(SupervisorEndpoint::acceptReady(socket.fd(), output) == -EPROTO);
	check(SupervisorEndpoint::connectPinned(-1, output) == -EBADF && output.fd() < 0);
	check(SupervisorEndpoint::connectPinned(-1, peer) == -EBUSY && peer.fd() == pair[1]);
}

// An optional real filesystem socket. No installed service or root identity
// is needed. Only an unavailable socket capability skips this case.
static int listenerExchange(pid_t child) {
	FD probe(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
	if (probe.fd() < 0 && (errno == EPERM || errno == EACCES || errno == ENOSYS)) return 77;
	check(probe.fd() >= 0);
	probe = FD();
	char path[] = "/tmp/dserver-enroll-XXXXXX";
	check(mkdtemp(path));
	FD directory(open(path, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	check(directory.fd() >= 0);
	FD refused;
	if (geteuid() || getegid()) check(SupervisorEndpoint::listenNative(getgid(), refused) == -EPERM);
	check(SupervisorEndpoint::listenAt(-1, getgid(), refused) == -EBADF);
	check(SupervisorEndpoint::listenAt(directory.fd(), static_cast<gid_t>(-1), refused) == -EINVAL);
	check(!fchmod(directory.fd(), 0770));
	check(SupervisorEndpoint::listenAt(directory.fd(), getgid(), refused) == -EPERM);
	check(refused.fd() < 0 && !fchmod(directory.fd(), 0700));
	const ucred launcher{getpid(), getuid(), getgid()};
	SupervisorEnrollment request{4, child, {0x23}};
	auto parent = pin(launcher.pid);
	auto subject = pin(child);
	int ready[2];
	check(!pipe2(ready, O_CLOEXEC));
	auto service = fork();
	check(service >= 0);
	if (!service) {
		alarm(5);
		close(ready[0]);
		FD listener;
		close(STDERR_FILENO);
		check(!SupervisorEndpoint::listenAt(directory.fd(), getgid(), listener));
		check(listener.fd() >= 3);
		check(SupervisorEndpoint::listenAt(directory.fd(), getgid(), listener) == -EBUSY);
		check(SupervisorEndpoint::listenAt(directory.fd(), getgid(), refused) == -EADDRINUSE);
		check(refused.fd() < 0 && fcntl(listener.fd(), F_GETFD) == FD_CLOEXEC);
		FD connection;
		check(SupervisorEndpoint::acceptReady(listener.fd(), connection) == -EAGAIN);
		ExternalSupervisor timed(launcher, request, pin(launcher.pid), pin(child), serverImage());
		const auto expired = NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now());
		check(timed.acceptEnrollment(listener.fd(), expired) == -ETIMEDOUT);
		check(timed.initial() < 0 && timed.replacement() < 0 && timed.status() == -ENOTCONN);
		const auto until = NativeWorkContext::Clock::now() + std::chrono::seconds(5);
		check(SupervisorEndpoint::waitPending(listener.fd(), -1, until) == -EBADF);
		check(SupervisorEndpoint::waitPending(listener.fd(), parent.fd(), until, expired) == -ETIMEDOUT);
		check(SupervisorEndpoint::waitPending(listener.fd(), parent.fd(), until,
			NativeWorkContext([] { return true; })) == -ECANCELED);
		check(write(ready[1], ".", 1) == 1);
		check(!SupervisorEndpoint::waitPending(listener.fd(), parent.fd(), until));
		// Caller death wins even when a connection is already queued.
		auto departed = fork();
		check(departed >= 0);
		if (!departed) _exit(0);
		auto gone = pin(departed);
		reap(departed);
		check(SupervisorEndpoint::waitPending(listener.fd(), gone.fd(), until) == -ESRCH);
		// Losing the selected writer must also take precedence over readiness.
		check(SupervisorEndpoint::waitPending(listener.fd(), parent.fd(), until, {}, -1, -1, gone.fd()) == -ESRCH);
		// Cancel after an interrupted accept, while the same launcher is
		// still queued. Only a fresh session may accept its connection.
		{
			ExternalSupervisor cancelled(launcher, request, pin(launcher.pid), pin(child), serverImage());
			interruptAccept = true;
			const auto before = receiveAttempts;
			NativeWorkContext stop([] { return !interruptAccept; });
			check(cancelled.acceptEnrollment(listener.fd(), stop) == -ECANCELED);
			check(!interruptAccept && receiveAttempts == before);
			check(cancelled.initial() < 0 && cancelled.replacement() < 0);
			check(cancelled.status() == -ENOTCONN);
			check(cancelled.acceptEnrollment(listener.fd()) == -EALREADY);
		}
		ExternalSupervisor session(launcher, request, std::move(parent), std::move(subject), serverImage());
		close(STDIN_FILENO);
		close(STDOUT_FILENO);
		interruptAccept = retryReceive = true;
		check(!session.acceptEnrollment(listener.fd()));
		check(!interruptAccept && !retryReceive);
		check(SupervisorEndpoint::acceptReady(listener.fd(), connection) == -EAGAIN);
		check(session.initial() >= 3 && session.replacement() >= 3);
		for (int fd : {0, 1}) check(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
		check(session.acceptEnrollment(listener.fd()) == -EALREADY);
		char byte;
		check(read(session.initial(), &byte, 1) == 1 && byte == 'a');
		check(read(session.replacement(), &byte, 1) == 1 && byte == 'b');
		_exit(0);
	}
	close(ready[1]);
	char byte;
	check(read(ready[0], &byte, 1) == 1);
	close(ready[0]);
	FD node(openat(directory.fd(), SupervisorEndpoint::socketName, O_PATH | O_NOFOLLOW | O_CLOEXEC));
	struct stat info{};
	check(!fstat(node.fd(), &info) && S_ISSOCK(info.st_mode) && (info.st_mode & 07777) == 0660 &&
		info.st_uid == getuid() && info.st_gid == getgid());
	FD control, first, second;
	close(STDERR_FILENO);
	check(!SupervisorEndpoint::connectPinned(node.fd(), control));
	check(!unlinkat(directory.fd(), SupervisorEndpoint::socketName, 0) && !rmdir(path));
	check(!SupervisorTransport::enroll(control.fd(), {service, getuid(), getgid()}, request, subject.fd(), first, second));
	check(control.fd() >= 3 && first.fd() >= 3 && second.fd() >= 3);
	check(fcntl(STDERR_FILENO, F_GETFD) == -1 && errno == EBADF);
	check(send(first.fd(), "a", 1, MSG_NOSIGNAL) == 1);
	check(send(second.fd(), "b", 1, MSG_NOSIGNAL) == 1);
	reap(service);
	return 0;
}

static void observeDescendants(bool runtime) {
	auto caller = pin(getpid()), image = serverImage();
	FD root(open("/proc", O_PATH | O_DIRECTORY | O_CLOEXEC)), task;
	check(root.fd() >= 0);
	check(NativeProc::openTask(getpid(), image.fd(), task) == -ENOTDIR && task.fd() < 0);
	check(!NativeProc::openTask(getpid(), root.fd(), task));
	check(!NativeProc::matchExecutable(image.fd(), task.fd()));
	check(NativeProc::matchExecutable(root.fd(), task.fd()) == -EINVAL);
	SupervisorDescendants result;
	auto observe = [&](int cli, int server) {
		return SupervisorDescendants::observe(caller.fd(), getpid(), cli, server, result);
	};
	check(observe(image.fd(), image.fd()) == -ECHILD);
	const StartupWriterIds writer{60000, 60000};
	check(writer.separateFrom(1000, 1000) && !writer.inGroups({}) && !writer.inGroups({1000, 4243}));
	check(!writer.separateFrom(60000, 1000) && !writer.separateFrom(1000, 60000));
	check(writer.inGroups({1000, 60000, 61000}));
	NativeChild::OrdinaryServer ordinary;
	check(ordinary.verifyRuntime(image.fd(), getuid(), getgid()) == -ENODATA);
	check(ordinary.verify(getpid(), image.fd(), getuid(), getgid()) == -ECHILD);
	int ready[2], stop[2];
	check(!pipe2(ready, O_CLOEXEC) && !pipe2(stop, O_CLOEXEC));
	auto server = fork();
	check(server >= 0);
	if (!server) {
		close(stop[1]);
		auto child = fork();
		check(child >= 0);
		if (!child) {
			char byte;
			check(read(stop[0], &byte, 1) == 0);
			_exit(0);
		}
		check(write(ready[1], &child, sizeof(child)) == sizeof(child));
		reap(child);
		_exit(0);
	}
	close(ready[1]);
	close(stop[0]);
	pid_t child;
	check(read(ready[0], &child, sizeof(child)) == sizeof(child));
	close(ready[0]);
	FD wrong(open("/bin/sh", O_PATH | O_CLOEXEC));
	check(observe(wrong.fd(), image.fd()) == -ESTALE);
	check(observe(image.fd(), wrong.fd()) == -ESTALE);
	auto sibling = fork();
	check(sibling >= 0);
	if (!sibling) _exit(0);
	check(observe(image.fd(), image.fd()) == -EPROTO);
	check(ordinary.verify(getpid(), image.fd(), getuid(), getgid()) == -EPROTO);
	reap(sibling);
	check(result.serverPin.fd() < 0 && result.childPin.fd() < 0);
	if (runtime) {
		check(!ordinary.verify(getpid(), image.fd(), getuid(), getgid()));
		check(ordinary.verifyRuntime(wrong.fd(), getuid(), getgid()) == -ESTALE);
		check(!ordinary.verifyRuntime(image.fd(), getuid(), getgid()));
	}
	check(!observe(image.fd(), image.fd()));
	check(result.server == server && result.child == child);
	check(!ExecNativeObservers::matchProcessPins(result.childPin.fd(), pin(child).fd(), child));
	check(observe(image.fd(), image.fd()) == -EBUSY);
	close(stop[1]);
	reap(server);
	if (runtime) check(ordinary.verifyRuntime(image.fd(), getuid(), getgid()) == -ESRCH);
	check(processLifetimeStatus(result.serverPin.fd()) == -ESRCH);
	check(processLifetimeStatus(result.childPin.fd()) == -ESRCH);
}

int main(int argc, char** argv) {
	const bool runtime = argc == 2 && !std::strcmp(argv[1], "--runtime");
	check(argc == 1 || runtime || (argc == 2 && !std::strcmp(argv[1], "--listener")));
	alarm(15);
	if (runtime) {
		// The ordinary worker needs kernel credential snapshots from pidfds.
		if (!getuid() || !getgid()) return 77;
		auto self = pin(getpid());
		int error = NativePidfd::checkDirectIdentity(self.fd(), getppid(), getpid(), getuid(), getgid());
		if (error == -ENOTTY) return 77;
		check(!error);
	}
	if (argc == 1 || runtime) {
		// The test runner itself may be PID 1 or have unrelated children.
		auto fixture = fork();
		check(fixture >= 0);
		if (!fixture) {
			alarm(10);
			observeDescendants(runtime);
			_exit(0);
		}
		reap(fixture);
		if (runtime) return 0;
	}
	// Reserve standard slots before allocating any fixture descriptors.
	for (int fd : {0, 1, 2})
		if (fcntl(fd, F_GETFD) < 0) check(open("/dev/null", O_RDWR | O_CLOEXEC) == fd);
	int gate[2];
	check(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, gate));
	auto child = fork();
	check(child >= 0);
	if (!child) {
		close(gate[1]);
		char byte;
		const auto count = read(gate[0], &byte, 1);
		if (!count) _exit(0);
		check(count == 1 && byte == 'x');
		check(dup2(gate[0], STDIN_FILENO) == STDIN_FILENO);
		check(dup2(gate[0], STDOUT_FILENO) == STDOUT_FILENO);
		execl("/bin/sh", "sh", "-c", "printf r; read -r unused || exit 0", nullptr);
		_exit(1);
	}
	close(gate[0]);
	auto lifetime = pin(child);
	check(ExecNativeObservers::inspect(lifetime.fd(), child, child) == -ESTALE);
	int result = 0;
	if (argc == 2) result = listenerExchange(child);
	else {
		endpointRefusals();
		for (int flags : {O_PATH, O_RDONLY | O_CLOEXEC}) {
			FD invalid(open("/proc/self/exe", flags));
			check(invalid.fd() >= 0);
			ExternalSupervisor refused({getpid(), getuid(), getgid()}, {4, child, {0x49}},
				pin(getpid()), pin(child), serverImage(), std::nullopt, std::move(invalid));
			check(refused.status() == -EINVAL && refused.enroll(FD()) == -EINVAL);
		}
		for (auto mode : {Case::Valid, Case::MissingImage, Case::WrongImage, Case::WrongManifest, Case::WrongLauncher,
			Case::WrongChild, Case::WrongLifetime, Case::MissingCredentials, Case::Cancelled,
			Case::CancelBeforeRetry, Case::TimedOut, Case::NotListening}) exchange(child, mode);
		for (auto initial : {Initial::Valid, Initial::ChangedIdentity, Initial::MissingLoader,
			Initial::WrongLoader, Initial::WrongChild, Initial::ExtraRight, Initial::Cancel,
			Initial::CancelAfterReceive, Initial::ReplacementClosed, Initial::CloseAfterReceive, Initial::Await})
			exchange(child, Case::Valid, -1, initial);
		exchange(child, Case::ChangedImage, gate[1]);
	}
	close(gate[1]);
	reap(child);
	check(ExecNativeObservers::inspect(lifetime.fd(), child, getpid()) == -ESRCH);
	return result;
}
