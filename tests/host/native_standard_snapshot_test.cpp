// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-standard-snapshot.hpp>
#include <cstdlib>
using namespace DarlingServer;
static void check(bool ok) { if (!ok) std::abort(); }

int main() {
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
