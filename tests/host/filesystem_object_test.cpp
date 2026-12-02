// Public Linux descriptor and constrained-resolution contracts; real OS calls.
// This is an internal component test, not guest filesystem qualification.
#include <darlingserver/filesystem-object.hpp>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

#if defined(SYS_statx) && defined(STATX_TYPE) && defined(STATX_MNT_ID) && \
	defined(STATX_ATTR_MOUNT_ROOT) && defined(AT_EMPTY_PATH) && defined(O_PATH)

using namespace DarlingServer::Filesystem;
static unsigned checks, failures;
#define CHECK(condition, label) do { ++checks; if (!(condition)) { ++failures; \
	std::printf("FAIL: %s (errno=%d)\n", label, errno); } else std::printf("PASS: %s\n", label); } while (0)

static void require(bool condition, const char* label) {
	if (!condition) {
		std::fprintf(stderr, "BLOCKED: %s: %s\n", label, std::strerror(errno));
		std::exit(2);
	}
}

static void requireCall(int result, const char* label) {
	if (result < 0) {
		errno = -result;
		require(false, label);
	}
}

static NativeMetadata readMetadata(const Object& object) {
	NativeMetadata data{};
	requireCall(object.metadata(data), "required statx metadata");
	return data;
}

static bool sameObject(const NativeMetadata& left, const NativeMetadata& right) {
	return left.mountId == right.mountId && left.deviceMajor == right.deviceMajor &&
		left.deviceMinor == right.deviceMinor && left.inode == right.inode;
}

// Discover the fixture's real mount root using the native kernel attribute.
// No pathname or filesystem-selection file is treated as mount evidence.
static int fixtureMountRoot(int directory) {
	int current = openat(directory, ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
	require(current >= 0, "fixture mount discovery");
	for (unsigned depth = 0; depth < 256; ++depth) {
		struct statx data{};
		require(syscall(SYS_statx, current, "", AT_EMPTY_PATH, STATX_TYPE | STATX_MNT_ID, &data) == 0,
			"statx kernel support");
		require((data.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT) != 0,
			"kernel mount-root attribute support");
		if (data.stx_attributes & STATX_ATTR_MOUNT_ROOT) return current;
		int parent = openat(current, "..", O_PATH | O_DIRECTORY | O_CLOEXEC);
		require(parent >= 0, "fixture parent discovery");
		close(current);
		current = parent;
	}
	errno = ELOOP;
	require(false, "bounded fixture mount discovery");
	return -1;
}

static int makeFile(int directory, const char* name, const char* contents, mode_t mode = 0640) {
	int fd = openat(directory, name, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, mode);
	require(fd >= 0, "create fixture file");
	require(write(fd, contents, std::strlen(contents)) == static_cast<ssize_t>(std::strlen(contents)),
		"write fixture contents");
	return fd;
}

int main(int argc, char** argv) {
	require(argc == 2, "private fixture directory argument");
	require(geteuid() != 0, "ordinary native user required for permission controls");
	const uid_t uid = getuid(), euid = geteuid();
	const gid_t gid = getgid(), egid = getegid();
	int fixture = open(argv[1], O_PATH | O_DIRECTORY | O_CLOEXEC);
	require(fixture >= 0, "open fixture directory");
	require(mkdirat(fixture, "managed", 0700) == 0 && mkdirat(fixture, "sibling", 0700) == 0,
		"same-filesystem sibling directories");
	int managed = openat(fixture, "managed", O_PATH | O_DIRECTORY | O_CLOEXEC);
	int sibling = openat(fixture, "sibling", O_PATH | O_DIRECTORY | O_CLOEXEC);
	require(managed >= 0 && sibling >= 0, "open sibling directories");
	int nativeFile = makeFile(managed, "file", "original-data");
	int otherFile = makeFile(sibling, "other", "other-data");
	int mountRoot = fixtureMountRoot(fixture);
	MountDomain domain;
	requireCall(MountDomain::capture(mountRoot, domain), "capture actual fixture mount");
	close(mountRoot);
	Object directory, siblingDirectory, original;
	requireCall(Object::pin(managed, directory), "pin managed directory");
	requireCall(Object::pin(sibling, siblingDirectory), "pin sibling directory");
	requireCall(domain.openAt(directory, "file", FinalSymlink::Follow, original), "required openat2 support");
	NativeMetadata before = readMetadata(original);
	CHECK(S_ISREG(before.mode) && before.size == 13, "metadata describes the opened file");
	CHECK(before.owner == uid && before.group == gid, "metadata remains native ownership");
	CHECK((fcntl(original.descriptor(), F_GETFD) & FD_CLOEXEC) != 0, "object reference is close-on-exec");
	CHECK((fcntl(original.descriptor(), F_GETFL) & O_PATH) != 0, "lookup reference does not open file contents");
	bool member = false;
	CHECK(domain.contains(directory, member) == 0 && member, "directory belongs to pinned mount");
	CHECK(domain.contains(siblingDirectory, member) == 0 && member,
		"same-mount sibling membership alone is not managed-object authority");

	require(linkat(managed, "file", managed, "hard", 0) == 0, "hard link fixture");
	require(symlinkat("file", managed, "alias") == 0, "relative alias fixture");
	Object hard, alias, link;
	CHECK(domain.openAt(directory, "hard", FinalSymlink::Follow, hard) == 0 &&
		sameObject(before, readMetadata(hard)), "hard link resolves to the same pinned object");
	CHECK(domain.openAt(directory, "alias", FinalSymlink::Follow, alias) == 0 &&
		sameObject(before, readMetadata(alias)), "followed alias resolves to the same pinned object");
	CHECK(domain.openAt(directory, "alias", FinalSymlink::NoFollow, link) == 0 &&
		S_ISLNK(readMetadata(link).mode) && !sameObject(before, readMetadata(link)),
		"no-follow retains the symbolic link object");
	char payload[32]{};
	CHECK(pread(nativeFile, payload, sizeof(payload), 0) == 13 && std::strcmp(payload, "original-data") == 0,
		"alias controls retain readable native contents");

	Object result;
	requireCall(Object::pin(nativeFile, result), "seed output reference");
	int outputFd = result.descriptor();
	CHECK(domain.openAt(directory, "../sibling/other", FinalSymlink::Follow, result) == -EXDEV,
		"same-filesystem sibling escape is rejected");
	std::string absolute = std::string(argv[1]) + "/sibling/other";
	CHECK(domain.openAt(directory, absolute.c_str(), FinalSymlink::Follow, result) == -EXDEV,
		"absolute name is rejected");
	require(symlinkat("../sibling/other", managed, "escape") == 0, "escaping symlink fixture");
	CHECK(domain.openAt(directory, "escape", FinalSymlink::Follow, result) == -EXDEV,
		"relative symlink outside supplied directory is rejected");
	require(symlinkat(absolute.c_str(), managed, "absolute") == 0, "absolute symlink fixture");
	CHECK(domain.openAt(directory, "absolute", FinalSymlink::Follow, result) == -EXDEV,
		"absolute symlink is rejected");
	CHECK(result.descriptor() == outputFd && sameObject(before, readMetadata(result)),
		"rejected lookups preserve the previous output reference");
	CHECK(domain.openAt(directory, "missing", FinalSymlink::Follow, result) == -ENOENT,
		"missing target preserves native ENOENT");
	CHECK(domain.openAt(directory, "", FinalSymlink::Follow, result) == -ENOENT,
		"empty path preserves native ENOENT");
	CHECK(domain.openAt(directory, nullptr, FinalSymlink::Follow, result) == -EFAULT,
		"null path returns EFAULT");
	CHECK(domain.openAt(directory, "file", static_cast<FinalSymlink>(7), result) == -EINVAL,
		"unknown final-symlink policy is rejected");
	CHECK(domain.openAt(original, "child", FinalSymlink::Follow, result) == -ENOTDIR,
		"non-directory base preserves native ENOTDIR");
	CHECK(Object::pin(-1, result) == -EBADF && result.descriptor() == outputFd,
		"invalid descriptor does not replace output");
	Object absent;
	NativeMetadata unchanged = before;
	CHECK(absent.metadata(unchanged) == -EBADF && sameObject(before, unchanged),
		"invalid metadata query leaves its output unchanged");
	MountDomain absentDomain;
	member = true;
	CHECK(absentDomain.contains(original, member) == -EBADF && member,
		"unknown domain cannot classify an object");
	CHECK(MountDomain::capture(nativeFile, absentDomain) == -ENOTDIR,
		"file cannot become a mount domain");
	CHECK(MountDomain::capture(managed, absentDomain) == -EINVAL,
		"ordinary subtree cannot stand in for an entire mount");

	require(symlinkat("missing", managed, "dangling") == 0, "dangling symlink fixture");
	CHECK(domain.openAt(directory, "dangling", FinalSymlink::Follow, result) == -ENOENT,
		"followed dangling link fails");
	CHECK(domain.openAt(directory, "dangling", FinalSymlink::NoFollow, result) == 0 &&
		S_ISLNK(readMetadata(result).mode), "unfollowed dangling link is a valid object");
	require(symlinkat("loop", managed, "loop") == 0, "looping symlink fixture");
	CHECK(domain.openAt(directory, "loop", FinalSymlink::Follow, result) == -ELOOP,
		"symlink loop preserves native ELOOP");
	CHECK(domain.openAt(directory, "loop", FinalSymlink::NoFollow, result) == 0,
		"unfollowed loop pins the link itself");

	// Different mounted domains are available without creating a mount.
	int procFd = open("/proc", O_PATH | O_DIRECTORY | O_CLOEXEC);
	int rootFd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
	require(procFd >= 0 && rootFd >= 0, "existing native mount controls");
	MountDomain procDomain, rootDomain;
	requireCall(MountDomain::capture(procFd, procDomain), "proc mount-root control");
	requireCall(MountDomain::capture(rootFd, rootDomain), "native root mount control");
	require(readMetadata(procDomain.root()).mountId != readMetadata(rootDomain.root()).mountId,
		"independent native mounts");
	CHECK(rootDomain.contains(procDomain.root(), member) == 0 && !member,
		"foreign mount is not in the domain");
	CHECK(rootDomain.openAt(procDomain.root(), "self", FinalSymlink::Follow, result) == -EXDEV,
		"foreign mount directory is refused before resolution");
	CHECK(rootDomain.openAt(rootDomain.root(), "proc", FinalSymlink::Follow, result) == -EXDEV,
		"lookup cannot cross an existing mount point");
	std::string magic = "self/fd/" + std::to_string(nativeFile);
	CHECK(procDomain.openAt(procDomain.root(), magic.c_str(), FinalSymlink::Follow, result) == -ELOOP,
		"magic-link following is rejected");
	CHECK(procDomain.openAt(procDomain.root(), magic.c_str(), FinalSymlink::NoFollow, result) == 0 &&
		S_ISLNK(readMetadata(result).mode), "no-follow magic link is inspected without opening its target");
	close(procFd);
	close(rootFd);

	// Native denial is retained; O_PATH itself is not a read permission check.
	require(mkdirat(managed, "closed", 0700) == 0, "native permission fixture");
	int closedDirectory = openat(managed, "closed", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	require(closedDirectory >= 0, "permission fixture directory descriptor");
	int secret = makeFile(closedDirectory, "secret", "secret");
	require(fchmod(closedDirectory, 0) == 0, "remove native search permission");
	CHECK(domain.openAt(directory, "closed/secret", FinalSymlink::Follow, result) == -EACCES,
		"native directory search denial remains EACCES");
	require(fchmod(closedDirectory, 0700) == 0, "restore fixture search permission");
	close(secret);
	close(closedDirectory);

	Object borrowed;
	requireCall(Object::pin(nativeFile, borrowed), "pin borrowed descriptor");
	CHECK(borrowed.descriptor() != nativeFile, "borrowed descriptor is duplicated");
	CHECK((fcntl(borrowed.descriptor(), F_GETFD) & FD_CLOEXEC) != 0,
		"duplicated descriptor is close-on-exec");
	close(nativeFile);
	require(dup2(otherFile, nativeFile) == nativeFile, "reuse caller descriptor number");
	CHECK(sameObject(before, readMetadata(borrowed)), "caller descriptor reuse cannot retarget a pin");
	require(renameat(managed, "file", managed, "renamed") == 0, "rename pinned file");
	CHECK(sameObject(before, readMetadata(original)), "rename does not retarget the reference");
	require(unlinkat(managed, "renamed", 0) == 0 && unlinkat(managed, "hard", 0) == 0,
		"unlink last hard links");
	CHECK(sameObject(before, readMetadata(original)) && readMetadata(original).links == 0,
		"last unlink preserves held object metadata");
	CHECK(domain.contains(original, member) == 0 && member,
		"unlinked held object retains its mount domain");
	Object moved = std::move(borrowed);
	CHECK(borrowed.descriptor() == -1 && sameObject(before, readMetadata(moved)),
		"move transfers one reference without duplicating ownership");
	int destroyed;
	{
		Object local;
		requireCall(Object::pin(otherFile, local), "destructor control");
		destroyed = local.descriptor();
	}
	CHECK(fcntl(destroyed, F_GETFD) == -1 && errno == EBADF,
		"destructor closes the owned reference");
	CHECK(fcntl(otherFile, F_GETFD) >= 0, "destructor retains caller's borrowed descriptor");
	NativeMetadata after = readMetadata(original);
	CHECK(after.owner == before.owner && after.group == before.group && after.mode == before.mode,
		"object operations preserve native ownership and mode");
	CHECK(getuid() == uid && geteuid() == euid && getgid() == gid && getegid() == egid,
		"native invoking identity is unchanged");
	close(nativeFile);
	close(otherFile);
	close(managed);
	close(sibling);
	close(fixture);
	std::printf("FILESYSTEM_OBJECT_RESULT checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}

#else
int main() {
	std::fputs("BLOCKED: native headers lack required descriptor/mount declarations\n", stderr);
	return 2;
}
#endif
