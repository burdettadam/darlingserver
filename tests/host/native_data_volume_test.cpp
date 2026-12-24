// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-data-volume.hpp>
#include <cstdio>
#include <cstdlib>
#include <cstring>
using namespace DarlingServer;
namespace Volume = DarlingServer::NativeDataVolume;
static void check(int result, const char* description) {
	if (result) {
		std::fprintf(stderr, "FAIL: %s (%d)\n", description, result);
		std::exit(1);
	}
}
int main(int argc, char** argv) {
	if (argc != 2) return 2;
	FD prefix(open(argv[1], O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC));
	struct stat st{};
	check(fstat(prefix.fd(), &st), "open fixture");
	FD target;
	if (geteuid()) {
		check(Volume::validLeaf("../other") || Volume::validLeaf(".") || Volume::validLeaf("name/other") ||
			!Volume::validLeaf("darling-test"), "account leaf validation");
		FD policy(openat(prefix.fd(), "policy", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644));
		FD slot(openat(prefix.fd(), "service", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644));
		check(fchmod(slot.fd(), 0644) || write(policy.fd(), "deny", 4) != 4, "service setup");
		check(Volume::serviceSlot(policy.fd(), slot.fd(), geteuid()), "empty service");
		check(write(slot.fd(), "deny", 4) != 4, "install service");
		check(Volume::serviceSlot(policy.fd(), slot.fd(), geteuid()), "identical service");
		check(pwrite(slot.fd(), "diff", 4, 0) != 4, "modify service");
		check(Volume::serviceSlot(policy.fd(), slot.fd(), geteuid()) != -ENOTEMPTY, "different policy");
		check(Volume::serviceSlot(policy.fd(), target.fd(), geteuid()) != -EBADF, "bad descriptor");
		check(Volume::destination(prefix.fd(), target) != -ENOENT, "missing target");
		check(mkdirat(prefix.fd(), "Volumes", 0700), "prepare Volumes");
		check(symlinkat("/", prefix.fd(), "Volumes/DarlingData"), "make link");
		check(Volume::destination(prefix.fd(), target) != -ELOOP, "refuse symlink");
		check(unlinkat(prefix.fd(), "Volumes/DarlingData", 0), "remove link");
		check(mkdirat(prefix.fd(), "Volumes/DarlingData", 0700), "make target");
		check(Volume::destination(prefix.fd(), target), "pin target");
		check(mkdirat(target.fd(), "existing", 0700), "nonempty");
		check(Volume::attach(-1, target.fd()) != -ENOTEMPTY, "refuse covering entries");
		check(Volume::verify(prefix.fd(), target.fd()) != -ESTALE, "wrong inode");
		check(unlinkat(target.fd(), "existing", AT_REMOVEDIR), "remove entry");
		check(Volume::emptyDirectory(target.fd()), "empty target");
		std::puts("PASS: native volume target checks");
		return 0;
	}
	FD source, actual, other;
	check(Volume::destination(prefix.fd(), target), "target lookup");
	check(Volume::select(target.fd(), st.st_uid, st.st_gid, other), "unregistered prefix");
	check(other.fd() >= 0, "cannot reuse another prefix registration");
	check(Volume::select(prefix.fd(), st.st_uid, st.st_gid, source), "select mapped volume");
	check(Volume::attach(source.fd(), target.fd()), "clone and attach");
	check(Volume::destination(prefix.fd(), actual) != -EXDEV, "refuse double mount");
	check(Volume::destination(prefix.fd(), actual, true), "reopen mounted view");
	check(Volume::verify(source.fd(), actual.fd()), "verify mapped root");
	auto lookup = [&](const char* path, int flags, bool mounted, FD& output) {
		return Volume::openBeneath(prefix.fd(), path, flags, mounted, output);
	};
	for (auto tree : {Volume::AccountTree::Homes, Volume::AccountTree::Services, Volume::AccountTree::PublicAccounts})
		check(Volume::attachAccounts(prefix.fd(), st.st_uid, st.st_gid, tree, lookup), "account volume attachment");
	std::puts("PASS: native mapped data volume attached by retained descriptors");
}
