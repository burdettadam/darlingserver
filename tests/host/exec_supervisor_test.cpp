// SPDX-License-Identifier: GPL-3.0-or-later
// The parent observes its own unprivileged child through one real pidfd.
#include <darlingserver/exec-supervisor.hpp>
#include <darlingserver/native-null.hpp>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <linux/capability.h>
#include <atomic>
#include <thread>
#include <cstdlib>
using namespace DarlingServer;
#define REQUIRE(expr) do { if (!(expr)) std::abort(); } while (0)

struct Plan {
	int source;
	int verifyHandoff(const std::array<FD,3>&, const std::array<int,3>&, const std::array<FD,3>& observed) const {
		return dserver_native_standard_verify_alias(source, observed[2].fd());
	}
};

static void child(int socket, int source) {
	if (dup2(source, 0) != 0 || dup2(source, 1) != 1) _exit(1);
	close(2);
	char command = 'R';
	while (write(socket, &command, 1) == 1 && read(socket, &command, 1) == 1) {
		switch (command) {
			case 'B': if (dup2(source, 1) != 1) _exit(9); break;
			case 'T':
				if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr)) {
					if (errno != EPERM && errno != ENOSYS) _exit(10);
					command = 'U';
				}
				break;
			case 'P':
				if (prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL)) _exit(8);
				break;
			case 'A': if (dup2(source, 2) != 2) _exit(2); break;
			case 'C': if (close(2)) _exit(3); break;
			case 'F': if (fcntl(source, F_SETFL, O_NONBLOCK)) _exit(4); break;
			case 'S': {
				FD other(open("/dev/null", O_RDWR | O_CLOEXEC));
				if (other.fd() < 0 || dup2(other.fd(), 1) != 1) _exit(5);
				break;
			}
			case 'Q': _exit(0);
			default: _exit(6);
		}
	}
	_exit(7);
}

namespace DarlingServer {
class NativeNullFixture {
public:
	static void isolatedRepairs() {
		std::shared_ptr<const NativeNull> resource;
		REQUIRE(NativeNull::capture(resource) == 0);
		FD first, second, later;
		REQUIRE(resource->duplicate(first) == 0 && resource->duplicate(second) == 0);
		REQUIRE(resource->duplicate(second) == -EBUSY);
		int flags = fcntl(second.fd(), F_GETFL);
		REQUIRE(flags >= 0 && !(flags & O_NONBLOCK));
		REQUIRE(fcntl(first.fd(), F_SETFL, flags | O_NONBLOCK) == 0);
		REQUIRE((fcntl(first.fd(), F_GETFL) & O_NONBLOCK) != 0);
		REQUIRE(fcntl(second.fd(), F_GETFL) == flags);
		REQUIRE(resource->duplicate(later) == 0 && fcntl(later.fd(), F_GETFL) == flags);
		REQUIRE(later.fd() >= 3 && fcntl(later.fd(), F_GETFD) == FD_CLOEXEC);
	}
};
}

static void observerChecks() {
	using ExecNativeObservers::checkStatus;
	REQUIRE(checkStatus("Pid:\t17\nTracerPid:\t0\nThreads:\t1\n", 17) == 0);
	REQUIRE(checkStatus("Pid:\t17\nTracerPid:\t8\nThreads:\t1\n", 17) == -EPERM);
	REQUIRE(checkStatus("Pid:\t17\nTracerPid:\t0\nThreads:\t2\n", 17) == -EBUSY);
	REQUIRE(checkStatus("Pid:\t18\nTracerPid:\t0\nThreads:\t1\n", 17) == -ESTALE);
	REQUIRE(checkStatus("Pid:\t17\nThreads:\t1\n", 17) == -EPROTO);
	REQUIRE(checkStatus("Pid:\t17\nTracerPid:\t0\nTracerPid:\t9\nThreads:\t1\n", 17) == -EPROTO);
	REQUIRE(checkStatus("Pid:\t17\nTracerPid:\t0x\nThreads:\t1\n", 17) == -EPROTO);
	FD self(syscall(SYS_pidfd_open, getpid(), 0));
	std::atomic<bool> stop{false};
	std::thread peer([&] { while (!stop.load()) std::this_thread::yield(); });
	REQUIRE(ExecNativeObservers::inspect(self.fd()) == -EBUSY);
	stop.store(true);
	peer.join();
}

int main(int argc, char** argv) {
	const bool traced = argc == 2 && std::string_view(argv[1]) == "--traced";
	observerChecks();
	NativeNullFixture::isolatedRepairs();
	alarm(15);
	int sockets[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) == 0);
	FD source(open("/dev/null", O_RDWR | O_CLOEXEC));
	REQUIRE(source.fd() > 2 && sockets[0] > 2 && sockets[1] > 2);
	auto pid = fork();
	REQUIRE(pid >= 0);
	if (!pid) { close(sockets[0]); child(sockets[1], source.fd()); }
	close(sockets[1]);
	FD channel(sockets[0]);
	auto exchange = [&](char command) {
		if (command != 'R') REQUIRE(write(channel.fd(), &command, 1) == 1);
		char ack;
		REQUIRE(read(channel.fd(), &ack, 1) == 1 && command == ack);
	};
	exchange('R');
	auto subject = std::make_shared<FD>(syscall(SYS_pidfd_open, pid, 0));
	REQUIRE(subject->fd() >= 0);
	std::shared_ptr<const ExecSupervisor> observation;
	REQUIRE(ExecSupervisor::capture({}, 7, 2, observation) == -ESRCH);
	REQUIRE(ExecSupervisor::capture(subject, 7, 0, observation) == -EINVAL);
	REQUIRE(ExecSupervisor::capture(subject, 7, 2, observation) == 0);
	REQUIRE(ExecSupervisor::capture(subject, 7, 2, observation) == -EBUSY);
	REQUIRE(observation->matches(subject, 7, 2) && !observation->matches(subject, 7, 3) &&
		!observation->matches(subject, 8, 2) &&
		!observation->matches(std::make_shared<FD>(dup(subject->fd())), 7, 2));
	std::shared_ptr<const Plan> none;
	ExecActivation activation;
	auto image = std::make_shared<BlockingCancellationDomain>();
	auto attempt = std::make_shared<BlockingCancellationDomain>();
	REQUIRE(observation->verify(activation, none) == -ESTALE);
	REQUIRE(activation.begin(observation, image, attempt) == 0);
	REQUIRE(observation->verify(activation, none) == 0);
	exchange('A');
	REQUIRE(observation->verify(activation, none) == -ESTALE);
	std::shared_ptr<const Plan> repair = std::make_shared<Plan>(Plan{source.fd()});
	REQUIRE(observation->verify(activation, repair) == 0);
	FD another(open("/dev/null", O_RDWR | O_CLOEXEC));
	repair = std::make_shared<Plan>(Plan{another.fd()});
	REQUIRE(observation->verify(activation, repair) == -ESTALE);
	exchange('C');
	REQUIRE(observation->verify(activation, none) == 0);
	exchange('F');
	REQUIRE(observation->verify(activation, none) == -ESTALE);
	REQUIRE(fcntl(source.fd(), F_SETFL, 0) == 0 && observation->verify(activation, none) == 0);
	exchange('S');
	REQUIRE(observation->verify(activation, none) == -ESTALE);
	exchange('B');
	REQUIRE(observation->verify(activation, none) == 0);
	// A protected child must stay inspectable by an already authorized
	// supervisor. An unprivileged peer cannot fall back to a stale sample.
	struct __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
	struct __user_cap_data_struct caps[2]{};
	REQUIRE(syscall(SYS_capget, &header, caps) == 0);
	const bool authorized = caps[0].effective & (1u << CAP_SYS_PTRACE);
	std::array<FD,3> incoming{FD(dup(source.fd())), FD(dup(source.fd())), FD()};
	REQUIRE(observation->beforeIssue(incoming) == 0);
	incoming[1] = FD(dup(another.fd()));
	REQUIRE(observation->beforeIssue(incoming) == -ESTALE);
	incoming[1] = FD(dup(source.fd()));
	exchange('P');
	REQUIRE(observation->beforeIssue(incoming) == (authorized ? 0 : -EPERM));
	REQUIRE(observation->verify(activation, none) == (authorized ? 0 : -EPERM));
	exchange('S');
	REQUIRE(observation->verify(activation, none) == (authorized ? -ESTALE : -EPERM));
	// Only this test child requests tracing by its own parent. A real
	// TracerPid must veto both the active attempt and fresh capture.
	bool unavailable = false;
	if (traced) {
		REQUIRE(write(channel.fd(), "T", 1) == 1);
		char ack;
		REQUIRE(read(channel.fd(), &ack, 1) == 1 && (ack == 'T' || ack == 'U'));
		unavailable = ack == 'U';
		if (!unavailable) {
			REQUIRE(ExecNativeObservers::inspect(subject->fd()) == -EPERM);
			REQUIRE(observation->verify(activation, none) == -EPERM);
			std::shared_ptr<const ExecSupervisor> refused;
			REQUIRE(ExecSupervisor::capture(subject, 7, 3, refused) == -EPERM && !refused);
		}
	}
	REQUIRE(write(channel.fd(), "Q", 1) == 1);
	int status;
	REQUIRE(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
	REQUIRE(observation->verify(activation, none) == -ESRCH);
	REQUIRE(!observation->matches(subject, 7, 2));
	return unavailable ? 77 : 0;
}
