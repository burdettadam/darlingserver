#include <darlingserver/native-fork-birth.hpp>
#include <darlingserver/ordinary-fork.hpp>
#include <fcntl.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <poll.h>
#include <sys/socket.h>
#include <sched.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace DarlingServer;
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "FAIL %d: %s (errno=%d)\n", __LINE__, #x, errno); std::exit(1); } } while (0)
static void sendInt(int fd, int value) {
	CHECK(send(fd, &value, sizeof(value), MSG_NOSIGNAL) == sizeof(value));
}
static int receive(int fd) {
	pollfd event{fd, POLLIN, 0};
	int ready;
	do { ready = poll(&event, 1, 12000); } while (ready < 0 && errno == EINTR);
	CHECK(ready > 0);
	int value = -1;
	CHECK(read(fd, &value, sizeof(value)) == sizeof(value));
	return value;
}
// Hide a real creator event from the observer. This forces the child
// initial stop to arrive without a matching event. Only the fixture's
// own creator is terminated, via its registered pidfd, after that stop.
static std::atomic<int> loseEvent{-1};
static std::atomic<NativeForkBirth*> cancelAtSignal{nullptr}, cancelAtEvent{nullptr};
static volatile sig_atomic_t signalSocket = -1;
static void acknowledge(int sig) {
	if (write(signalSocket, &sig, sizeof(sig)) != sizeof(sig)) _exit(2);
}
static std::atomic<pid_t> lostCreator{-1}, stoppedChild{-1};
extern "C" pid_t __real_waitpid(pid_t, int*, int);
extern "C" pid_t __wrap_waitpid(pid_t id, int* status, int options) {
	auto actual = __real_waitpid(id, status, options);
	if (id == -1 && actual > 0 && WIFSTOPPED(*status) && WSTOPSIG(*status) == SIGUSR1) {
		if (auto observer = cancelAtSignal.exchange(nullptr)) observer->cancel();
	}
	if (id == -1 && actual > 0 && WIFSTOPPED(*status) && (unsigned(*status) >> 16) == PTRACE_EVENT_FORK) {
		if (auto observer = cancelAtEvent.exchange(nullptr)) observer->cancel();
	}
	if (loseEvent >= 0 && id == -1 && actual > 0 && WIFSTOPPED(*status)) {
		if (actual == lostCreator && (unsigned(*status) >> 16) == PTRACE_EVENT_FORK)
			return 0;
		if (actual != lostCreator && (unsigned(*status) >> 16) == PTRACE_EVENT_STOP) {
			stoppedChild = actual;
			CHECK(!syscall(SYS_pidfd_send_signal, loseEvent.load(), SIGKILL, nullptr, 0));
		}
	}
	return actual;
}

enum class Mode { Normal, Early, CancelBefore, CancelHeld, CreatorExit, Timeout, Race, Signal, SharedFiles, CancelEvent };

struct Case {
	pid_t parent, child = -1;
	int socket, creatorFD, pidfd = -1;
	uint64_t operation = 0;
	std::shared_ptr<NativeForkBirth> observer;
	Mode mode;
	bool unique = false;

	explicit Case(Mode m): mode(m) {
		int sockets[2];
		CHECK(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets));
		parent = fork();
		CHECK(parent >= 0);
		if (!parent) {
			close(sockets[0]);
			const int fd = sockets[1];
			if (mode == Mode::Signal) {
				signalSocket = fd;
				struct sigaction action{};
				action.sa_handler = acknowledge;
				action.sa_flags = SA_RESTART;
				CHECK(!sigaction(SIGUSR1, &action, nullptr));
				sendInt(fd, 42);
			}
			if (!receive(fd)) _exit(0);
			alignas(16) char stack[65536];
			auto pid = mode == Mode::SharedFiles ?
				clone([](void*) { return 1; }, stack + sizeof(stack), CLONE_FILES | SIGCHLD, nullptr) : fork();
			if (!pid) {
				sendInt(fd, 99);
				CHECK(receive(fd) == 123);
				_exit(0);
			}
			CHECK(pid > 0);
			sendInt(fd, pid);
			if (mode == Mode::CreatorExit) _exit(0);
			int status;
			CHECK(waitpid(pid, &status, 0) == pid);
			if (mode == Mode::Normal)
				CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
			else CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
			_exit(0);
		}
		close(sockets[1]);
		socket = sockets[0];
		if (mode == Mode::Signal) CHECK(receive(socket) == 42);
		creatorFD = syscall(SYS_pidfd_open, parent, O_EXCL);
		if (creatorFD < 0 && errno == EINVAL) {
			// Old kernels exercise stop/cleanup only. They must refuse
			// the actual pidfs identity comparison, even for this child.
			creatorFD = syscall(SYS_pidfd_open, parent, 0);
		}
		CHECK(creatorFD >= 0);
		struct stat st{};
		unique = !OrdinaryForks::Witness::identity(creatorFD, st);
	}
	void arm(OrdinaryForks& table) {
		CHECK(!table.prepare(parent, operation));
		CHECK(NativeForkBirth::arm(parent, parent, -1, observer) == -ESRCH);
		int result = NativeForkBirth::arm(parent, parent, creatorFD, observer);
		if (result) std::fprintf(stderr, "arm failed %d\n", result);
		CHECK(result == 0 && observer);
		NativeTraceClaim transient(parent);
		CHECK(!transient);
		CHECK(!table.arm(parent, operation, observer));
		CHECK(!table.observer(parent + 1, operation));
		CHECK(table.observer(parent, operation) == observer);
	}
	void start() {
		sendInt(socket, 1);
		child = receive(socket);
		CHECK(child > 0);
		pidfd = syscall(SYS_pidfd_open, child, 0);
		CHECK(pidfd >= 0);
		CHECK(!observer->matches(child, pidfd));
		if (mode != Mode::CreatorExit) held();
	}
	void held() {
		pollfd event{socket, POLLIN, 0};
		CHECK(poll(&event, 1, 30) == 0);
	}
	void release() {
		CHECK(!observer->parentReady());
		CHECK(observer->parentReady() == -EALREADY);
		CHECK(receive(socket) == 99);
		CHECK(observer->matches(child, pidfd) == unique);
		CHECK(!observer->matches(child, creatorFD));
		CHECK(!observer->matches(parent, pidfd));
		sendInt(socket, 123);
	}
	void retire(OrdinaryForks& table) {
		CHECK(!table.cancel(parent, operation));
		CHECK(!table.observer(parent, operation));
		CHECK(table.cancel(parent, operation) == -ESRCH);
		CHECK(observer->parentReady() == -ECANCELED);
		CHECK(!observer->matches(child, pidfd));
	}
	void finish() {
		CHECK(observer->drained());
		if (child < 0) sendInt(socket, 0);
		else {
			pollfd death{pidfd, POLLIN, 0};
			CHECK(poll(&death, 1, 3000) == 1);
			close(pidfd);
		}
		int status;
		CHECK(waitpid(parent, &status, 0) == parent && WIFEXITED(status) && !WEXITSTATUS(status));
		close(socket);
		close(creatorFD);
		NativeTraceClaim released(parent);
		CHECK(released);
		std::printf("PASS native fork mode %d pidfs=%d claim-released\n", int(mode), unique);
	}
};

static void missingEvent() {
	CHECK(!prctl(PR_SET_CHILD_SUBREAPER, 1));
	OrdinaryForks table;
	Case c(Mode::Normal);
	lostCreator = c.parent;
	loseEvent = c.creatorFD;
	c.arm(table);
	sendInt(c.socket, 1);
	CHECK(c.observer->drained());
	loseEvent = -1;
	CHECK(c.observer->parentReady() == -ESRCH);
	CHECK(stoppedChild > 0);
	CHECK(receive(c.socket) == 99);
	sendInt(c.socket, 123);
	int status;
	// Here the observer and the original parent share a thread group.
	// Its cleanup wait may already have reaped the creator.
	pollfd death{c.creatorFD, POLLIN, 0};
	CHECK(poll(&death, 1, 1000) == 1);
	auto reaped = waitpid(c.parent, &status, 0);
	CHECK((reaped == c.parent && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) ||
		(reaped == -1 && errno == ECHILD));
	CHECK(waitpid(stoppedChild, &status, 0) == stoppedChild && WIFEXITED(status) && !WEXITSTATUS(status));
	c.retire(table);
	close(c.socket);
	close(c.creatorFD);
	std::puts("PASS lost creator event, unmatched child detached");
}

int main() {
	alarm(25);
	CHECK(getuid() && getuid() == geteuid());
	missingEvent();
	OrdinaryForks table;
	Case a(Mode::Normal), b(Mode::Normal);
	a.arm(table);
	b.arm(table);
	a.start();
	b.start();
	b.release();
	a.held();
	a.release();
	for (auto c : {&a, &b}) {
		c->retire(table);
		c->finish();
	}
	for (auto mode : {Mode::Early, Mode::CancelBefore, Mode::CancelHeld, Mode::CreatorExit, Mode::Race, Mode::Signal, Mode::SharedFiles, Mode::CancelEvent, Mode::Timeout}) {
		Case c(mode);
		c.arm(table);
		if (mode == Mode::SharedFiles || mode == Mode::CancelEvent) {
			if (mode == Mode::CancelEvent) cancelAtEvent = c.observer.get();
			sendInt(c.socket, 1);
			CHECK(receive(c.socket) > 0);
			CHECK(c.observer->drained());
			CHECK(!cancelAtEvent.load());
			CHECK(c.observer->parentReady() == (mode == Mode::CancelEvent ? -ECANCELED : -EPROTO));
			// The creator has already resumed and checks the child's death.
			c.retire(table);
			int status;
			CHECK(waitpid(c.parent, &status, 0) == c.parent && WIFEXITED(status) && !WEXITSTATUS(status));
			close(c.socket);
			close(c.creatorFD);
			std::puts(mode == Mode::CancelEvent ? "PASS cancel at fork event" : "PASS clone sharing refused");
			continue;
		}
		if (mode == Mode::Signal) {
			cancelAtSignal = c.observer.get();
			CHECK(!syscall(SYS_pidfd_send_signal, c.creatorFD, SIGUSR1, nullptr, 0));
			CHECK(c.observer->drained());
			CHECK(!cancelAtSignal.load());
			CHECK(receive(c.socket) == SIGUSR1);
		}
		if (mode == Mode::Early) CHECK(c.observer->parentReady() == -EPROTO);
		if (mode == Mode::Timeout) {
			for (int i = 0; i < 5 && !c.observer->drained(); ++i) {}
			CHECK(c.observer->parentReady() == -ETIMEDOUT);
		}
		if (mode == Mode::CancelHeld || mode == Mode::CreatorExit || mode == Mode::Race) c.start();
		if (mode == Mode::CreatorExit) {
			CHECK(c.observer->drained());
			CHECK(c.observer->parentReady() == -ESRCH);
		}
		if (mode == Mode::Race) {
			// Simulate the RPC dropping the Process lock after lookup.
			// Retirement wins before the delayed ready call uses its pin.
			int code = 1;
			auto pin = table.observer(c.parent, c.operation);
			std::mutex gate;
			std::unique_lock hold(gate);
			std::thread t([&] {
				std::lock_guard resumed(gate);
				code = pin->parentReady();
			});
			c.retire(table);
			hold.unlock();
			t.join();
			CHECK(code == -ECANCELED);
		} else c.retire(table);
		c.finish();
	}
}
