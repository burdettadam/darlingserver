// SPDX-License-Identifier: GPL-3.0-or-later
// Unprivileged identity and observer checks. No supervisor or guest startup.
#include <darlingserver/exec-native-observers.hpp>
#include <cstdlib>
#include <atomic>
#include <thread>
#include <sys/syscall.h>
#include <sys/wait.h>

using namespace DarlingServer;
static void check(bool ok) {
	if (!ok) std::abort();
}

static void records() {
	int pid = -1;
	NativePidfd::Info info{};
	info.tgid = info.pid = 42;
	check(NativePidfd::processId(info, pid) == -EPROTO && pid == -1);
	info.mask = NativePidfd::pidMask;
	info.pid = 43;
	check(NativePidfd::processId(info, pid) == -ESTALE && pid == -1);
	info.tgid = info.pid = 0;
	check(NativePidfd::processId(info, pid) == -ESTALE && pid == -1);
	info.tgid = info.pid = UINT32_MAX;
	check(NativePidfd::processId(info, pid) == -ESTALE && pid == -1);
	info.tgid = info.pid = 42;
	info.ppid = 19;
	check(NativePidfd::processId(info, pid, 20) == -ESTALE && pid == -1);
	check(!NativePidfd::processId(info, pid, 19) && pid == 42);
	using namespace ExecNativeObservers;
	check(procNamespace("NSpid:\t42\n", 42) == 0);
	check(procNamespace("NSpid:\t42\t42\n", 42) == -ESTALE);
	check(procNamespace("NSpid:\t43\n", 42) == -ESTALE);
	check(procNamespace("Pid:\t42\n", 42) == -ESTALE);
	int flags;
	check(!field("pos:\t0\nflags:\t02100002\n", "flags:", flags, 8) && flags == 02100002);
	check(field("flags:\t08\n", "flags:", flags, 8) == -EPROTO);
	check(field("flags:\t0\nflags:\t1\n", "flags:", flags, 8) == -EPROTO);
	check(field("flags:\t-0\n", "flags:", flags, 8) == -EPROTO);
	check(field("flags:\t0\n", "flags:", flags, 1) == -EINVAL);
}

static void observerChecks() {
	using ExecNativeObservers::checkStatus;
	check(checkStatus("Pid:\t17\nTracerPid:\t0\nThreads:\t1\n", 17) == 0);
	check(checkStatus("Pid:\t17\nTracerPid:\t8\nThreads:\t1\n", 17) == -EPERM);
	check(checkStatus("Pid:\t17\nTracerPid:\t0\nThreads:\t2\n", 17) == -EBUSY);
	check(checkStatus("Pid:\t18\nTracerPid:\t0\nThreads:\t1\n", 17) == -ESTALE);
	check(checkStatus("Pid:\t17\nThreads:\t1\n", 17) == -EPROTO);
	check(checkStatus("Pid:\t17\nTracerPid:\t0\nTracerPid:\t9\nThreads:\t1\n", 17) == -EPROTO);
	check(checkStatus("Pid:\t17\nTracerPid:\t0x\nThreads:\t1\n", 17) == -EPROTO);
	using ExecNativeObservers::Detail::threadStatus;
	const auto worker = "Tgid:\t17\nPid:\t18\nTracerPid:\t0\nThreads:\t2\n";
	check(!threadStatus(worker, 17, 18, 2));
	check(threadStatus(worker, 17, 18, 3) == -ESTALE);
	check(threadStatus(worker, 19, 18, 2) == -ESTALE);
	check(threadStatus(worker, 17, 20, 2) == -ESTALE);
	check(threadStatus("Tgid:\t17\nPid:\t18\nTracerPid:\t8\nThreads:\t2\n", 17, 18, 2) == -EPERM);
	check(threadStatus("Pid:\t18\nTracerPid:\t0\nThreads:\t2\n", 17, 18, 2) == -EPROTO);
	const auto server = ExecNativeObservers::ThreadPolicy::Server;
	check(!checkStatus("Pid:\t17\nTracerPid:\t0\nThreads:\t3\n", 17, server));
	check(checkStatus("Pid:\t17\nTracerPid:\t8\nThreads:\t3\n", 17, server) == -EPERM);
	check(checkStatus("Pid:\t17\nTracerPid:\t0\nThreads:\t0\n", 17, server) == -ESTALE);
	check(checkStatus("Pid:\t17\nThreads:\t3\n", 17, server) == -EPROTO);
}

static void launcherChecks(int subject, pid_t child) {
	using namespace ExecNativeObservers;
	FD self(syscall(SYS_pidfd_open, getpid(), 0));
	check(self.fd() >= 0);
	check(!inspectLaunch(self.fd(), getpid(), subject, child));
	check(inspectLaunch(subject, getpid(), subject, child) == -ESTALE);
	check(inspectLaunch(self.fd(), getpid(), self.fd(), child) == -ESTALE);
	check(inspectLaunch(self.fd(), getpid(), subject, getpid()) == -EINVAL);
	check(inspectSession(self.fd(), getpid(), subject, -1) == -EINVAL);
	std::atomic<bool> stop{false};
	std::thread peer([&] { while (!stop.load()) std::this_thread::yield(); });
	check(inspect(self.fd()) == -EBUSY);
	check(inspectLaunch(self.fd(), getpid(), subject, child) == -EBUSY);
	check(!inspectSession(self.fd(), getpid(), subject, child));
	char buffer[8192];
	check(Detail::inspectThreads(getpid(), 3, buffer) == -ESTALE);
	stop.store(true);
	peer.join();
}

int main() {
	alarm(10);
	records();
	observerChecks();
	int gate[2], ready[2];
	check(!pipe2(ready, O_CLOEXEC));
	check(pipe2(gate, O_CLOEXEC) == 0);
	const pid_t child = fork();
	check(child >= 0);
	if (!child) {
		close(gate[1]);
		close(ready[0]);
		char byte;
		if (read(gate[0], &byte, 1) != 1) _exit(1);
		std::thread worker([&] {
			if (write(ready[1], ".", 1) != 1 || read(gate[0], &byte, 1) != 0) _exit(1);
		});
		worker.join();
		_exit(0);
	}
	close(ready[1]);
	FD subject(syscall(SYS_pidfd_open, child, 0));
	check(subject.fd() >= 0);
	int actual = -1;
	int kernel = NativePidfd::query(subject.fd(), actual, getpid());
	check((!kernel && actual == child) || (kernel == -ENOTTY && actual == -1));
	using namespace ExecNativeObservers;
	actual = -1;
	check(!procLifetimePid(subject.fd(), actual) && actual == child);
	actual = -1;
	check(!lifetimePid(subject.fd(), actual) && actual == child);
	check(!inspect(subject.fd(), child, getpid()));
	check(inspect(subject.fd(), getpid(), getpid()) == -ESTALE);
	check(inspect(subject.fd(), child, child) == -ESTALE);
	actual = -1;
	check(lifetimePid(gate[0], actual) == -ESTALE && actual == -1);
	launcherChecks(subject.fd(), child);
	FD self(syscall(SYS_pidfd_open, getpid(), 0));
	char byte;
	close(gate[0]);
	check(write(gate[1], ".", 1) == 1 && read(ready[0], &byte, 1) == 1);
	close(ready[0]);
	check(inspectSession(self.fd(), getpid(), subject.fd(), child) == -EBUSY);
	close(gate[1]);
	int status;
	check(waitpid(child, &status, 0) == child && status == 0);
	check(lifetimePid(subject.fd(), actual) == -ESRCH && actual == -1);
	check(inspect(subject.fd(), child, getpid()) == -ESRCH);
	check(inspectSession(self.fd(), getpid(), subject.fd(), child) == -ESRCH);
	check(inspectSession(subject.fd(), child, self.fd(), getpid()) == -ESRCH);
}
