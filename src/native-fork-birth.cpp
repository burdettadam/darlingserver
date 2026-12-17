#include <darlingserver/native-fork-birth.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/ordinary-fork.hpp>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <linux/audit.h>
#include <poll.h>
#include <set>
#include <sched.h>
#include <system_error>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace DarlingServer;

namespace {
using Clock = std::chrono::steady_clock;
std::mutex traceLock;
std::set<pid_t> tracing;

bool live(int fd) {
	return fd >= 0 && processLifetimeStatus(fd) == 0;
}

bool creation(const __ptrace_syscall_info& info) {
#if defined(__x86_64__)
	if (info.arch != AUDIT_ARCH_X86_64) return false;
#elif defined(__aarch64__)
	if (info.arch != AUDIT_ARCH_AARCH64) return false;
#else
	return false;
#endif
	switch (info.entry.nr) {
#ifdef SYS_fork
		case SYS_fork: return true;
#endif
		// Only Linux libc fork's optional child TID updates are in scope.
		// clone3's pointer-backed flags cannot be verified at this stop.
		case SYS_clone:
			return (info.entry.args[0] & ~uint64_t(CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID)) == SIGCHLD;
		default: return false;
	}
}

// Only this operation's dedicated native thread calls waitpid. __WNOTHREAD
// excludes every other Server thread's children and temporary tracees.
int nextStop(int& status) {
	return waitpid(-1, &status, __WALL | __WNOTHREAD | WNOHANG);
}
}

NativeTraceClaim::NativeTraceClaim(pid_t tid) {
	std::lock_guard lock(traceLock);
	if (tid > 0 && tracing.insert(tid).second) _tid = tid;
}
NativeTraceClaim::~NativeTraceClaim() { release(); }
void NativeTraceClaim::release() noexcept {
	if (_tid <= 0) return;
	std::lock_guard lock(traceLock);
	tracing.erase(_tid);
	_tid = -1;
}

NativeForkBirth::NativeForkBirth(pid_t creator): _claim(creator), _creator(creator) {}

void NativeForkBirth::cancel() noexcept {
	std::lock_guard guard(_lock);
	_cancel.store(true);
	_changed.notify_all();
}

NativeForkBirth::~NativeForkBirth() {
	if (_creatorFD >= 0) close(_creatorFD);
	if (_childFD >= 0) close(_childFD);
}

int NativeForkBirth::arm(pid_t process, pid_t creator, int registeredCreator, std::shared_ptr<NativeForkBirth>& result) {
	if (result || process <= 0 || creator <= 0 || process == getpid()) return -EINVAL;
	try {
		auto op = std::shared_ptr<NativeForkBirth>(new NativeForkBirth(creator));
		if (!op->_claim) return -EBUSY;
		if (!live(registeredCreator)) return -ESRCH;
		op->_creatorFD = fcntl(registeredCreator, F_DUPFD_CLOEXEC, 3);
		if (op->_creatorFD < 0) return -errno;
		char path[96];
		std::snprintf(path, sizeof(path), "/proc/%d/task/%d", process, creator);
		if (access(path, F_OK) || !live(op->_creatorFD)) return -ESRCH;
		// The operation owner revokes on retirement. The bounded worker holds
		// a separate lifetime pin until trace cleanup, so retiring a Process
		// never joins a worker while holding registry or Process locks.
		std::shared_ptr<NativeForkBirth> owner(op.get(), [op](NativeForkBirth*) { op->cancel(); });
		std::thread([self = op] {
			int code = self->observe();
			self->_claim.release();
			if (self->_creatorFD >= 0) close(self->_creatorFD);
			self->_creatorFD = -1;
			if (code && self->_childFD >= 0) {
				close(self->_childFD);
				self->_childFD = -1;
			}
			std::lock_guard guard(self->_lock);
			self->_status = code;
			self->_done = true;
			self->_finished = true;
			self->_changed.notify_all();
		}).detach();
		std::unique_lock guard(op->_lock);
		if (!op->_changed.wait_for(guard, std::chrono::seconds(2), [&] { return op->_armed || op->_done; }))
			return -ETIMEDOUT;
		if (op->_done) return op->_status;
		result = std::move(owner);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	catch (const std::system_error& e) { return -e.code().value(); }
}

bool NativeForkBirth::drained() {
	std::unique_lock guard(_lock);
	return _changed.wait_for(guard, std::chrono::seconds(2), [&] { return _finished; });
}

int NativeForkBirth::parentReady() {
	std::unique_lock guard(_lock);
	if (_cancel.load()) return -ECANCELED;
	if (_ready) return -EALREADY;
	if (_done) return _status;
	if (!_held) {
		_cancel.store(true);
		_changed.notify_all();
		return -EPROTO;
	}
	_ready = true;
	_changed.notify_all();
	if (!_changed.wait_for(guard, std::chrono::seconds(2), [&] { return _done; })) {
		_cancel.store(true);
		return -ETIMEDOUT;
	}
	return _status;
}

bool NativeForkBirth::matches(pid_t process, int pidfd) {
	std::lock_guard guard(_lock);
	if (_cancel.load() || !_done || _status || !_ready || process != _child || !live(_childFD)) return false;
	struct stat a{}, b{};
	return !OrdinaryForks::Witness::identity(_childFD, a) && !OrdinaryForks::Witness::identity(pidfd, b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

int NativeForkBirth::observe() noexcept {
	if (!live(_creatorFD)) return -ESRCH;
	if (ptrace(PTRACE_SEIZE, _creator, nullptr, PTRACE_O_TRACEFORK | PTRACE_O_TRACESYSGOOD)) return -errno;
	bool attached = true, stopped = false, childStopped = false;
	pid_t eventChild = -1;
	bool entry = false;
	// PTRACE_DETACH resumes the creator too. Only genuine signal-delivery
	// stops carry a signal. Never inject a syscall/event/group-stop trap.
	int pending = 0;
	auto signalToDeliver = [&](int status) {
		if (!WIFSTOPPED(status) || (unsigned(status) >> 16) || WSTOPSIG(status) == (SIGTRAP | 0x80))
			return 0;
		siginfo_t info{};
		if (ptrace(PTRACE_GETSIGINFO, _creator, nullptr, &info)) return 0;
		return info.si_signo == WSTOPSIG(status) ? info.si_signo : 0;
	};
	auto cleanup = [&](int code) {
		if (attached && !stopped) ptrace(PTRACE_INTERRUPT, _creator, nullptr, nullptr);
		auto end = Clock::now() + std::chrono::milliseconds(500);
		// Initial stop and creator event can be reaped in either order.
		// No unrelated stop is ever sufficient evidence to signal a task.
		while (Clock::now() < end) {
			if (stopped && attached && !ptrace(PTRACE_DETACH, _creator, nullptr, pending)) attached = false;
			if (childStopped && (!attached || eventChild > 0)) {
				if (eventChild == _child) {
					// A failed pidfd_open (e.g. EMFILE) must not rely on
					// injecting a signal at a non-signal-delivery stop.
					if (_childFD < 0) {
						if (_creatorFD >= 0) { close(_creatorFD); _creatorFD = -1; }
						_childFD = syscall(SYS_pidfd_open, _child, 0);
					}
					if (_childFD >= 0 && live(_childFD))
						syscall(SYS_pidfd_send_signal, _childFD, SIGKILL, nullptr, 0);
				}
				if (!ptrace(PTRACE_DETACH, _child, nullptr, nullptr) || errno == ESRCH)
					childStopped = false;
			}
			int status = 0;
			auto id = nextStop(status);
			if (id < 0 && errno == ECHILD) break;
			if (id <= 0) { usleep(1000); continue; }
			if (id == _creator) {
				stopped = attached = WIFSTOPPED(status);
				pending = signalToDeliver(status);
				if (stopped && (unsigned(status) >> 16) == PTRACE_EVENT_FORK) {
					unsigned long child = 0;
					if (!ptrace(PTRACE_GETEVENTMSG, id, nullptr, &child) && child && child <= INT32_MAX)
						eventChild = pid_t(child);
				}
			} else if (WIFSTOPPED(status)) {
				if (_child > 0 && _child != id) {
					ptrace(PTRACE_DETACH, id, nullptr, nullptr);
					continue;
				}
				_child = id;
				childStopped = true;
			}
		}
		// A lost creator event never authorizes a signal. Explicitly
		// release unmatched initial stops even on a cleanup timeout.
		if (childStopped) ptrace(PTRACE_DETACH, _child, nullptr, nullptr);
		if (attached && stopped) ptrace(PTRACE_DETACH, _creator, nullptr, pending);
		return code;
	};
	if (!live(_creatorFD)) return cleanup(-ESRCH);
	if (ptrace(PTRACE_INTERRUPT, _creator, nullptr, nullptr)) return cleanup(-errno);
	const auto end = Clock::now() + std::chrono::seconds(8);
	while (Clock::now() < end && !_cancel.load()) {
		if (!live(_creatorFD)) return cleanup(-ESRCH);
		if (childStopped && eventChild > 0 && attached) {
			if (eventChild != _child || !stopped || !live(_childFD)) return cleanup(-ESTALE);
			// Only the creator may now finish libc callbacks. The new child
			// stays at its initial stop until this operation's ready RPC.
			std::unique_lock guard(_lock);
			if (_cancel.load() || !live(_creatorFD)) { guard.unlock(); return cleanup(-ESRCH); }
			if (ptrace(PTRACE_DETACH, _creator, nullptr, nullptr)) { int err = errno; guard.unlock(); return cleanup(-err); }
			attached = false;
			_held = true;
		}
		if (!attached) {
			std::unique_lock guard(_lock);
			_changed.wait_for(guard, std::chrono::milliseconds(5), [&] { return _ready || _cancel.load(); });
			if (!_ready || _cancel.load()) continue;
			if (!live(_creatorFD) || !live(_childFD)) { guard.unlock(); return cleanup(-ESRCH); }
			if (ptrace(PTRACE_DETACH, _child, nullptr, nullptr)) { int err = errno; guard.unlock(); return cleanup(-err); }
			// Child check-in may race the worker's final return.
			_done = true;
			_status = 0;
			_changed.notify_all();
			return 0;
		}
		int status = 0;
		auto pid = nextStop(status);
		if (pid < 0 && errno != EINTR) return cleanup(-errno);
		if (pid <= 0) { usleep(500); continue; }
		if (!WIFSTOPPED(status)) return cleanup(-ESRCH);
		const unsigned event = unsigned(status) >> 16;
		const int signal = WSTOPSIG(status);
		if (pid != _creator) {
			_child = pid; childStopped = true;
			_childFD = syscall(SYS_pidfd_open, pid, 0);
			if (_childFD < 0) return cleanup(-errno);
			if (event != PTRACE_EVENT_STOP) return cleanup(-EPROTO);
			continue;
		}
		stopped = true;
		pending = signalToDeliver(status);
		// A concurrent cancel still needs the kernel event's child ID.
		if (_cancel.load() && event != PTRACE_EVENT_FORK) return cleanup(-ECANCELED);
		if (!_armed) {
			if (event != PTRACE_EVENT_STOP) return cleanup(-EPROTO);
		} else if (event == PTRACE_EVENT_FORK) {
			unsigned long child = 0;
			if (ptrace(PTRACE_GETEVENTMSG, pid, nullptr, &child) || !child || child > INT32_MAX)
				return cleanup(-EPROTO);
			eventChild = pid_t(child);
			if (!entry) return cleanup(-EPROTO);
			continue;
		} else if (signal == (SIGTRAP | 0x80)) {
			__ptrace_syscall_info info{};
			auto len = ptrace(PTRACE_GET_SYSCALL_INFO, pid, sizeof(info), &info);
			if (len < 0) return cleanup(-errno);
			if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
				if (size_t(len) < offsetof(__ptrace_syscall_info, entry.args) + sizeof(info.entry.args[0]))
					return cleanup(-EPROTO);
				entry = creation(info);
			} else if (info.op == PTRACE_SYSCALL_INFO_EXIT) entry = false;
			else return cleanup(-EPROTO);
		} else if (event || !pending) return cleanup(-EPROTO);
		if (ptrace(PTRACE_SYSCALL, pid, nullptr, pending)) return cleanup(-errno);
		stopped = false;
		if (!_armed) {
			std::lock_guard guard(_lock);
			_armed = true;
			_changed.notify_all();
		}
	}
	return cleanup(_cancel.load() ? -ECANCELED : -ETIMEDOUT);
}
