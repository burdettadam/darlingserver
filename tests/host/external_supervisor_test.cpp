// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/supervisor-enrollment.hpp>
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <cstdlib>
#include <cstring>
#include <sys/syscall.h>
#include <darlingserver/supervisor-packet.hpp>
#include <sys/wait.h>

using namespace DarlingServer;

// Inject only in the service child, before the kernel consumes anything.
static bool interruptAccept, retryReceive;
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
	return __real_recvmsg(fd, message, flags);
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
enum class Case { Valid, WrongManifest, WrongLauncher, WrongChild, WrongLifetime, MissingCredentials,
	Cancelled, CancelBeforeRetry, TimedOut, NotListening };

static void exchange(pid_t child, Case mode) {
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
		ExternalSupervisor session(peer, expected, std::move(parent), std::move(subject));
		check(session.runtimeStatus() == -ENOTCONN);
		NativeWorkContext context;
		if (mode == Case::TimedOut) context = context.withDeadline(NativeWorkContext::Clock::now());
		if (mode == Case::Cancelled) context = NativeWorkContext([] { return true; });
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
		if (mode == Case::CancelBeforeRetry) check(receiveAttempts == 1 && !retryReceive);
		if (mode == Case::Valid) {
			check(!result && !session.status() && !session.runtimeStatus());
			char a, b;
			check(read(session.initial(), &a, 1) == 1 && a == 'a');
			check(read(session.replacement(), &b, 1) == 1 && b == 'b');
		} else {
			check(result == (mode == Case::WrongLauncher ? -EPERM :
				(mode == Case::Cancelled || mode == Case::CancelBeforeRetry) ? -ECANCELED :
				mode == Case::TimedOut ? -ETIMEDOUT :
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
	if (mode == Case::Valid || mode == Case::WrongManifest || mode == Case::WrongLifetime ||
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
		check(!SupervisorEndpoint::listenAt(directory.fd(), getgid(), listener));
		check(SupervisorEndpoint::listenAt(directory.fd(), getgid(), listener) == -EBUSY);
		check(SupervisorEndpoint::listenAt(directory.fd(), getgid(), refused) == -EADDRINUSE);
		check(refused.fd() < 0 && fcntl(listener.fd(), F_GETFD) == FD_CLOEXEC);
		FD connection;
		check(SupervisorEndpoint::acceptReady(listener.fd(), connection) == -EAGAIN);
		ExternalSupervisor timed(launcher, request, pin(launcher.pid), pin(child));
		const auto expired = NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now());
		check(timed.acceptEnrollment(listener.fd(), expired) == -ETIMEDOUT);
		check(timed.initial() < 0 && timed.replacement() < 0 && timed.status() == -ENOTCONN);
		check(write(ready[1], ".", 1) == 1);
		ExternalSupervisor session(launcher, request, std::move(parent), std::move(subject));
		interruptAccept = retryReceive = true;
		check(!session.acceptEnrollment(listener.fd()));
		check(!interruptAccept && !retryReceive);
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
	check(!SupervisorEndpoint::connectPinned(node.fd(), control));
	check(!unlinkat(directory.fd(), SupervisorEndpoint::socketName, 0) && !rmdir(path));
	check(!SupervisorTransport::enroll(control.fd(), {service, getuid(), getgid()}, request, subject.fd(), first, second));
	check(send(first.fd(), "a", 1, MSG_NOSIGNAL) == 1);
	check(send(second.fd(), "b", 1, MSG_NOSIGNAL) == 1);
	reap(service);
	return 0;
}

int main(int argc, char** argv) {
	check(argc == 1 || (argc == 2 && !std::strcmp(argv[1], "--listener")));
	alarm(15);
	int gate[2];
	check(!pipe2(gate, O_CLOEXEC));
	auto child = fork();
	check(child >= 0);
	if (!child) {
		close(gate[1]);
		char byte;
		_exit(read(gate[0], &byte, 1) == 0 ? 0 : 1);
	}
	close(gate[0]);
	auto lifetime = pin(child);
	check(ExecNativeObservers::inspect(lifetime.fd(), child, child) == -ESTALE);
	int result = 0;
	if (argc == 2) result = listenerExchange(child);
	else {
		endpointRefusals();
		for (auto mode : {Case::Valid, Case::WrongManifest, Case::WrongLauncher,
			Case::WrongChild, Case::WrongLifetime, Case::MissingCredentials, Case::Cancelled,
			Case::CancelBeforeRetry, Case::TimedOut, Case::NotListening}) exchange(child, mode);
	}
	close(gate[1]);
	reap(child);
	check(ExecNativeObservers::inspect(lifetime.fd(), child, getpid()) == -ESRCH);
	return result;
}
