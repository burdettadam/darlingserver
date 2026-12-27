// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-standard-snapshot.hpp>
#include <cstdlib>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
using namespace DarlingServer;
static void check(bool ok) { if (!ok) std::abort(); }

// pidfd_getfd can return a local standard slot when the supervisor
// inherited closed streams. The snapshot must never retain that number.
static void closedStreams() {
	auto child = fork();
	check(child >= 0);
	if (!child) {
		for (int i = 0; i < 3; ++i) close(i);
		NativeStandardSnapshot held;
		FD low[3];
		for (int i = 0; i < 3; ++i) low[i] = FD(open("/dev/null", O_RDWR | O_CLOEXEC));
		for (int i = 0; i < 3; ++i) {
			if (low[i].fd() != i || held.record(i, std::move(low[i]))) _exit(1);
			if (held.slots[i].fd() < 3 || fcntl(held.slots[i].fd(), F_GETFD) != FD_CLOEXEC) _exit(2);
			if (fcntl(i, F_GETFD) != -1 || errno != EBADF) _exit(3);
		}
		struct rlimit limit{3, 3};
		if (setrlimit(RLIMIT_NOFILE, &limit)) _exit(4);
		NativeStandardSnapshot refused;
		FD last(open("/dev/null", O_RDWR | O_CLOEXEC));
		if (last.fd() != 0) _exit(5);
		const int error = refused.record(0, std::move(last));
		if ((error != -EINVAL && error != -EMFILE) || refused.slots[0].fd() >= 0 ||
			fcntl(0, F_GETFD) != -1 || errno != EBADF) _exit(6);
		_exit(0);
	}
	int status;
	check(waitpid(child, &status, 0) == child && status == 0);
}

int main() {
	closedStreams();
	NativeStandardSnapshot original;
	NativeStandardSnapshot::Slots now;
	check(!original.compare(now));
	check(!original.record(0, FD(open("/dev/null", O_RDWR | O_CLOEXEC))));
	int source = original.slots[0].fd();
	check(source >= 0 && original.record(0, FD(dup(source))) == -EBUSY);
	check(original.record(3, FD(dup(source))) == -EINVAL);
	check(original.compare(now) == -ESTALE);
	now[0] = FD(open("/dev/null", O_RDWR | O_CLOEXEC));
	check(now[0].fd() >= 0 && original.compare(now) == -ESTALE);
	now[0] = FD(dup(source));
	check(!original.compare(now));
	check(dserver_native_standard_verify_alias(source, -1) == -EBADF);
	check(dserver_native_standard_verify_alias(-1, source) == -EBADF);
	check(NativeStandardSnapshot::readFlags(-1) == -EBADF);
	check(NativeStandardSnapshot::verifyFlags(-1, 0) == -EBADF);
	NativeStandardSnapshot remote;
	check(!remote.record(0, FD(fcntl(source, F_DUPFD_CLOEXEC, 3))));
	check(!original.compare(remote));
	remote.descriptorFlags[0] = 1;
	check(original.compare(remote) == -ESTALE);
	check(!NativeStandardSnapshot::compareAliases(original.slots, remote.slots));
	now[2] = FD(dup(source));
	check(original.compare(now) == -ESTALE);
	now[2] = FD();
	check(!fcntl(now[0].fd(), F_SETFL, original.flags[0] | O_NONBLOCK));
	check(original.compare(now) == -ESTALE);
	check(original.verifyFlags() == -ESTALE);
	check(!NativeStandardSnapshot::compareAliases(original.slots, now));
	NativeStandardSnapshot changed;
	check(!changed.record(0, FD(dup(source))));
	check(!fcntl(source, F_SETFL, original.flags[0]) && !original.compare(now));
	check(original.compare(changed) == -ESTALE);
}
