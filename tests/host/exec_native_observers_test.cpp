// SPDX-License-Identifier: GPL-3.0-or-later
// Unprivileged identity and observer checks. No supervisor or guest startup.
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-proc-record.hpp>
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
	auto consistent = [&] { return NativePidfd::checkOrdinaryIds(info, 42, 1000, 1001); };
	check(consistent() == -EPROTO);
	info.mask |= NativePidfd::credsMask;
	info.ruid = info.euid = info.suid = info.fsuid = 1000;
	info.rgid = info.egid = info.sgid = info.fsgid = 1001;
	check(!consistent());
	check(NativePidfd::checkOrdinaryIds(info, 43, 1000, 1001) == -ESTALE);
	for (auto* id : {&info.ruid, &info.euid, &info.suid, &info.fsuid,
		&info.rgid, &info.egid, &info.sgid, &info.fsgid}) {
		const auto saved = *id;
		*id = 0;
		check(consistent() == -EPERM);
		*id = saved;
	}
	using namespace ExecNativeObservers;
	check(procNamespace("NSpid:\t42\n", 42) == 0);
	check(procNamespace("NSpid:\t42\t42\n", 42) == -ESTALE);
	check(procNamespace("NSpid:\t43\n", 42) == -ESTALE);
	check(procNamespace("Pid:\t42\n", 42) == -ESTALE);
	check(namespaceInit("NSpid:\t42\t1\n", 42) == 0);
	check(namespaceInit("NSpid:\t42\n", 42) == -ESTALE);
	check(namespaceInit("NSpid:\t42\t2\n", 42) == -ESTALE);
	check(namespaceInit("NSpid:\t42\t2\t1\n", 42) == -ESTALE);
	check(namespaceInit("NSpid:\t42\t1\nNSpid:\t42\t1\n", 42) == -EPROTO);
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
	const auto single = ExecNativeObservers::ThreadPolicy::Single;
	check(!checkStatus("Pid:\t17\nTracerPid:\t8\nThreads:\t1\n", 17, single, nullptr, 8));
	check(checkStatus("Pid:\t17\nTracerPid:\t8\nThreads:\t1\n", 17, single, nullptr, 9) == -EPERM);
	check(checkStatus("Pid:\t17\nTracerPid:\t0\nThreads:\t1\n", 17, single, nullptr, 8) == -EPERM);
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

static size_t descriptorCount() {
	DIR* directory = opendir("/proc/self/fd");
	check(directory != nullptr);
	size_t count = 0;
	errno = 0;
	while (dirent* entry = readdir(directory)) {
		if (entry->d_name[0] != '.') ++count;
	}
	check(!errno && !closedir(directory));
	return count;
}

static void launcherChecks(int subject, pid_t child) {
	using namespace ExecNativeObservers;
	FD self(syscall(SYS_pidfd_open, getpid(), 0));
	check(self.fd() >= 0);
	FD registration(syscall(SYS_pidfd_open, child, 0));
	check(!matchProcessPins(subject, registration.fd(), child));
	check(matchProcessPins(subject, self.fd(), child) == -ESTALE);
	check(matchProcessPins(self.fd(), registration.fd(), child) == -ESTALE);
	check(matchProcessPins(subject, -1, child) == -ESRCH);
	check(!inspectLaunch(self.fd(), getpid(), subject, child));
	check(inspectLaunch(subject, getpid(), subject, child) == -ESTALE);
	check(inspectLaunch(self.fd(), getpid(), self.fd(), child) == -ESTALE);
	check(inspectLaunch(self.fd(), getpid(), subject, getpid()) == -EINVAL);
	check(inspectSession(self.fd(), getpid(), subject, -1) == -EINVAL);
	const size_t before = descriptorCount();
	PairObservation pair;
	check(pair.finish() == -ESTALE);
	check(pair.begin(self.fd(), getpid(), -1, child) == -EBADF);
	check(pair.begin(self.fd(), getpid(), subject, getpid()) == -EINVAL);
	check(pair.finish() == -ESTALE);
	check(descriptorCount() == before);
	check(!pair.begin(self.fd(), getpid(), subject, child, ThreadPolicy::Single));
	check(pair.begin(self.fd(), getpid(), subject, child) == -EBUSY);
	check(!pair.recheck());
	check(!pair.finish());
	check(pair.finish() == -ESTALE);
	{
		FD borrowed(fcntl(subject, F_DUPFD_CLOEXEC, 3));
		check(!pair.begin(self.fd(), getpid(), borrowed.fd(), child));
		check(dup3(self.fd(), borrowed.fd(), O_CLOEXEC) == borrowed.fd());
		check(!pair.finish()); // the transaction owns the original process pins
	}
	check(!pair.begin(self.fd(), getpid(), subject, child));
	std::atomic<bool> stop{false};
	auto wait = [&] { while (!stop.load()) std::this_thread::yield(); };
	auto retire = [&](std::thread& worker) {
		stop.store(true);
		worker.join();
		// The kernel may still count the exiting task after pthread_join.
		int error;
		while ((error = inspect(self.fd())) == -EBUSY) std::this_thread::yield();
		check(!error);
	};
	std::thread peer(wait);
	check(pair.finish() == -ESTALE); // worker added
	check(inspect(self.fd()) == -EBUSY);
	check(inspectLaunch(self.fd(), getpid(), subject, child) == -EBUSY);
	check(!inspectSession(self.fd(), getpid(), subject, child));
	char buffer[8192];
	check(Detail::inspectThreads(getpid(), 3, buffer) == -ESTALE);
	check(pair.begin(self.fd(), getpid(), subject, child, ThreadPolicy::Single) == -EBUSY);
	{
		PairObservation abandoned;
		check(!abandoned.begin(self.fd(), getpid(), subject, child));
	}
	check(descriptorCount() == before);
	check(!pair.begin(self.fd(), getpid(), subject, child));
	check(!pair.finish());
	check(!pair.begin(self.fd(), getpid(), subject, child));
	retire(peer);
	stop.store(false);
	std::thread replacement(wait);
	check(!inspectSession(self.fd(), getpid(), subject, child));
	check(pair.recheck() == -ESTALE); // same number of threads, different worker
	check(pair.finish() == -ESTALE);
	check(descriptorCount() == before);
	check(!pair.begin(self.fd(), getpid(), subject, child));
	check(!pair.finish());
	retire(replacement);
	check(descriptorCount() == before);
}

static void nativeRecords() {
	char data[8192];
	std::string_view record = "unchanged";
	check(NativeProc::readRecord("/dev/null", data, sizeof(data), record) == -EPROTO);
	check(record == "unchanged");
	check(NativeProc::readRecord("/proc/self/status", data, 1, record) == -EOVERFLOW);
	check(record == "unchanged");
	FD directory(open("/proc/self", O_PATH | O_DIRECTORY | O_CLOEXEC));
	check(directory.fd() >= 0 && !NativeProc::readRecord("status", data, sizeof(data), record, directory.fd()));
	int process = -1;
	check(!ExecNativeObservers::field(record, "Pid:", process) && process == getpid());
}

int main() {
	alarm(10);
	nativeRecords();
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
	actual = -1;
	check(!inspect(subject.fd(), child, getpid(), &actual) && actual == child);
	check(inspectNamespaceInit(subject.fd(), child) == -ESTALE);
	actual = -1;
	check(inspect(subject.fd(), getpid(), getpid(), &actual) == -ESTALE && actual == -1);
	check(inspect(subject.fd(), child, child) == -ESTALE);
	actual = -1;
	check(lifetimePid(gate[0], actual) == -ESTALE && actual == -1);
	launcherChecks(subject.fd(), child);
	FD self(syscall(SYS_pidfd_open, getpid(), 0));
	PairObservation growth, exit;
	check(!growth.begin(self.fd(), getpid(), subject.fd(), child));
	check(!exit.begin(self.fd(), getpid(), subject.fd(), child));
	char byte;
	close(gate[0]);
	check(write(gate[1], ".", 1) == 1 && read(ready[0], &byte, 1) == 1);
	close(ready[0]);
	check(inspectSession(self.fd(), getpid(), subject.fd(), child) == -EBUSY);
	check(!inspectRuntime(self.fd(), getpid(), subject.fd(), child));
	check(inspectRuntime(self.fd(), getpid(), subject.fd(), getpid()) == -EINVAL);
	check(growth.finish() == -EBUSY);
	close(gate[1]);
	int status;
	check(waitpid(child, &status, 0) == child && status == 0);
	check(inspectRuntime(self.fd(), getpid(), subject.fd(), child) == -ESRCH);
	check(exit.finish() == -ESRCH);
	check(lifetimePid(subject.fd(), actual) == -ESRCH && actual == -1);
	check(inspect(subject.fd(), child, getpid()) == -ESRCH);
	check(inspectSession(self.fd(), getpid(), subject.fd(), child) == -ESRCH);
	check(inspectSession(subject.fd(), child, self.fd(), getpid()) == -ESRCH);
}
