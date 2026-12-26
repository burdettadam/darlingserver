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
	check(!NativePidfd::processId(info, pid) && pid == 42);
	using namespace ExecNativeObservers;
	check(procNamespace("NSpid:\t42\n", 42) == 0);
	check(procNamespace("NSpid:\t42\t42\n", 42) == -ESTALE);
	check(procNamespace("NSpid:\t43\n", 42) == -ESTALE);
	check(procNamespace("Pid:\t42\n", 42) == -ESTALE);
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
	FD self(syscall(SYS_pidfd_open, getpid(), 0));
	std::atomic<bool> stop{false};
	std::thread peer([&] { while (!stop.load()) std::this_thread::yield(); });
	check(ExecNativeObservers::inspect(self.fd()) == -EBUSY);
	stop.store(true);
	peer.join();
}

int main() {
	alarm(10);
	records();
	observerChecks();
	int gate[2];
	check(pipe2(gate, O_CLOEXEC) == 0);
	const pid_t child = fork();
	check(child >= 0);
	if (!child) {
		close(gate[1]);
		char byte;
		_exit(read(gate[0], &byte, 1) == 0 ? 0 : 1);
	}
	FD subject(syscall(SYS_pidfd_open, child, 0));
	check(subject.fd() >= 0);
	int actual = -1;
	int kernel = NativePidfd::query(subject.fd(), actual);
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
	close(gate[0]);
	close(gate[1]);
	int status;
	check(waitpid(child, &status, 0) == child && status == 0);
	check(lifetimePid(subject.fd(), actual) == -ESRCH && actual == -1);
	check(inspect(subject.fd(), child, getpid()) == -ESRCH);
}
