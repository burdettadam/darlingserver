// Real Linux descriptor contracts; no guest ownership or exec qualification.
#include <darlingserver/readable-object.hpp>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <vector>

using DarlingServer::Filesystem::NativeMetadata;
using DarlingServer::Filesystem::ReadableObject;
static_assert(std::is_nothrow_move_constructible_v<ReadableObject>);
static_assert(std::is_nothrow_move_assignable_v<ReadableObject>);
static unsigned checks, failures;
#define CHECK(condition, label) do { ++checks; if (!(condition)) { ++failures; \
	std::printf("FAIL: %s (errno=%d)\n", label, errno); } else std::printf("PASS: %s\n", label); } while (0)

static void require(bool condition, const char* label) {
	if (!condition) {
		std::fprintf(stderr, "BLOCKED: %s: %s\n", label, std::strerror(errno));
		std::exit(2);
	}
}

static void requireCall(int code, const char* label) {
	if (code < 0) { errno = -code; require(false, label); }
}

// The actual production readAt body receives a single injected native error.
// All other reads use the real system interface, including concurrent readers.
static bool failRead;
extern "C" ssize_t __real_pread(int, void*, size_t, off_t);
extern "C" ssize_t __wrap_pread(int fd, void* buffer, size_t size, off_t offset) {
	if (failRead) { failRead = false; errno = EIO; return -1; }
	return __real_pread(fd, buffer, size, offset);
}

static int makeFile(int directory, const char* name, const char* data) {
	int fd = openat(directory, name, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0640);
	require(fd >= 0, "create private file");
	require(write(fd, data, std::strlen(data)) == static_cast<ssize_t>(std::strlen(data)),
		"initialize private contents");
	return fd;
}

static NativeMetadata metadata(const ReadableObject& object) {
	NativeMetadata result{};
	requireCall(object.nativeMetadata(result), "required held-file statx metadata");
	return result;
}

static bool sameIdentity(const NativeMetadata& left, const NativeMetadata& right) {
	return left.mountId == right.mountId && left.deviceMajor == right.deviceMajor &&
		left.deviceMinor == right.deviceMinor && left.inode == right.inode;
}

static bool contents(const ReadableObject& object, const char* expected) {
	char buffer[64]{};
	size_t amount = 999;
	return object.readAt(buffer, sizeof(buffer), 0, amount) == 0 &&
		amount == std::strlen(expected) && !std::memcmp(buffer, expected, amount);
}

static int waitFor(pid_t child) {
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	require(waited == child, "reap private child");
	return WIFEXITED(status) ? WEXITSTATUS(status) : 255;
}

int main(int argc, char** argv) {
	if (argc == 3 && !std::strcmp(argv[1], "--closed")) {
		int fd = std::atoi(argv[2]);
		return fcntl(fd, F_GETFD) == -1 && errno == EBADF ? 0 : 1;
	}
	require(argc == 2, "private fixture argument");
	require(getuid() != 0 && geteuid() != 0, "ordinary native identity for access controls");
	const uid_t uid = getuid(), euid = geteuid();
	const gid_t gid = getgid(), egid = getegid();
	int directory = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	require(directory >= 0, "open private directory");
	int writer = makeFile(directory, "first", "original-payload");
	int secondWriter = makeFile(directory, "second", "different-data");
	int original = openat(directory, "first", O_RDONLY | O_CLOEXEC);
	int second = openat(directory, "second", O_RDONLY | O_CLOEXEC);
	require(original >= 0 && second >= 0, "open read-only fixtures");
	const int originalFlags = fcntl(original, F_GETFL);
	ReadableObject object;
	requireCall(ReadableObject::pin(original, object), "required readable-object and mount metadata support");
	const NativeMetadata first = metadata(object);
	CHECK(object.descriptor() != original && object.descriptor() >= 0, "pin owns an independent descriptor");
	CHECK((fcntl(object.descriptor(), F_GETFD) & FD_CLOEXEC) != 0, "pin sets close-on-exec atomically");
	CHECK((fcntl(object.descriptor(), F_GETFL) & O_ACCMODE) == O_RDONLY, "pin retains native read-only access");
	CHECK(fcntl(original, F_GETFL) == originalFlags, "pin leaves borrowed flags unchanged");
	CHECK(S_ISREG(first.mode) && first.size == 16, "metadata describes the actual regular file");
	CHECK(first.owner == uid && first.group == gid, "native owner and group are not projected");
	CHECK(contents(object, "original-payload"), "positioned read returns the held file contents");
	errno = 0;
	CHECK(pwrite(object.descriptor(), "x", 1, 0) == -1 && errno == EBADF, "held descriptor grants no native write access");
	CHECK(contents(object, "original-payload"), "rejected native write leaves contents unchanged");

	int previousFd = object.descriptor();
	CHECK(ReadableObject::pin(-1, object) == -EBADF && object.descriptor() == previousFd,
		"invalid input preserves the existing reference");
	CHECK(ReadableObject::pin(writer, object) == -EINVAL && object.descriptor() == previousFd,
		"read-write input is rejected without replacing output");
	int writeOnly = openat(directory, "first", O_WRONLY | O_CLOEXEC);
	require(writeOnly >= 0, "write-only control descriptor");
	CHECK(ReadableObject::pin(writeOnly, object) == -EINVAL && fcntl(writeOnly, F_GETFD) >= 0,
		"write-only input is rejected and remains caller-owned");
	close(writeOnly);
	int pathOnly = openat(directory, "first", O_PATH | O_CLOEXEC);
	require(pathOnly >= 0, "O_PATH control descriptor");
	CHECK(ReadableObject::pin(pathOnly, object) == -EINVAL && object.descriptor() == previousFd,
		"O_PATH cannot be upgraded to a readable reference");
	CHECK(ReadableObject::pin(directory, object) == -EINVAL && object.descriptor() == previousFd,
		"directory is rejected without replacing output");
	CHECK(contents(object, "original-payload") && sameIdentity(first, metadata(object)),
		"rejected inputs preserve object identity and data");

	bool equal = false;
	CHECK(object.matches(original, equal) == 0 && equal, "original descriptor matches while both are held");
	CHECK(object.matches(pathOnly, equal) == 0 && equal, "identity comparison does not grant readability");
	equal = true;
	CHECK(object.matches(second, equal) == 0 && !equal, "different regular file does not match");
	equal = true;
	CHECK(object.matches(-1, equal) == -EBADF && equal, "failed identity query preserves its output");
	close(pathOnly);
	require(linkat(directory, "first", directory, "hard", 0) == 0, "hard-link fixture");
	require(symlinkat("first", directory, "alias") == 0, "symlink fixture");
	int hard = openat(directory, "hard", O_RDONLY | O_CLOEXEC);
	int alias = openat(directory, "alias", O_RDONLY | O_CLOEXEC);
	require(hard >= 0 && alias >= 0, "readable aliases");
	CHECK(object.matches(hard, equal) == 0 && equal, "hard-link name matches the same held object");
	CHECK(object.matches(alias, equal) == 0 && equal, "followed symlink name matches the same held object");
	CHECK(metadata(object).links == 2, "fresh metadata observes the added native hard link");

	char buffer[64]{};
	size_t amount = 999;
	require(lseek(original, 7, SEEK_SET) == 7, "shared file offset control");
	CHECK(object.readAt(buffer, 7, 9, amount) == 0 && amount == 7 && !std::memcmp(buffer, "payload", 7),
		"positioned read honors its explicit offset");
	CHECK(lseek(original, 0, SEEK_CUR) == 7, "positioned read preserves the shared offset");
	CHECK(object.readAt(buffer, sizeof(buffer), 14, amount) == 0 && amount == 2 && !std::memcmp(buffer, "ad", 2),
		"short read reports the actual byte count");
	CHECK(object.readAt(buffer, sizeof(buffer), 100, amount) == 0 && amount == 0, "EOF is successful with zero bytes");
	CHECK(object.readAt(nullptr, 0, 0, amount) == 0 && amount == 0, "zero-capacity read accepts a null buffer");
	amount = 999;
	CHECK(object.readAt(nullptr, 1, 0, amount) == -EFAULT && amount == 999, "nonempty null buffer is rejected without count publication");
	CHECK(object.readAt(buffer, sizeof(buffer), UINT64_MAX, amount) == -EOVERFLOW && amount == 999,
		"unrepresentable native offset is rejected before I/O");
	CHECK(object.readAt(buffer, static_cast<size_t>(std::numeric_limits<ssize_t>::max()) + 1, 0, amount) == -EOVERFLOW && amount == 999,
		"unrepresentable native count is rejected before I/O");
	std::memset(buffer, 0x5a, sizeof(buffer));
	failRead = true;
	CHECK(object.readAt(buffer, sizeof(buffer), 0, amount) == -EIO && amount == 999 && !failRead && buffer[0] == 0x5a,
		"native positioned-read failure is preserved without retry or count publication");
	CHECK(contents(object, "original-payload"), "a later read succeeds after native I/O failure");

	ReadableObject empty;
	NativeMetadata untouched{};
	untouched.inode = 1234;
	CHECK(empty.nativeMetadata(untouched) == -EBADF && untouched.inode == 1234, "empty-object metadata preserves output");
	CHECK(empty.readAt(buffer, sizeof(buffer), 0, amount) == -EBADF && amount == 999, "empty-object read preserves output");
	equal = true;
	CHECK(empty.matches(original, equal) == -EBADF && equal, "empty-object comparison preserves output");

	// A real kernel EMFILE, isolated in a child so limits never change here.
	std::fflush(nullptr);
	pid_t child = fork();
	require(child >= 0, "fork descriptor-exhaustion control");
	if (child == 0) {
		struct rlimit limit{};
		if (getrlimit(RLIMIT_NOFILE, &limit) < 0) _exit(2);
		// Keep the duplicate's minimum (zero) inside the limit while its one
		// available slot is occupied. A zero limit would instead reject the
		// minimum argument with EINVAL before testing descriptor exhaustion.
		if (fcntl(0, F_GETFD) < 0 && dup2(original, 0) != 0) _exit(2);
		limit.rlim_cur = 1;
		if (setrlimit(RLIMIT_NOFILE, &limit) < 0) _exit(2);
		int oldFd = object.descriptor();
		bool result = true;
		bool passed = ReadableObject::pin(original, object) == -EMFILE && object.descriptor() == oldFd &&
			object.matches(original, result) == -EMFILE && result && fcntl(original, F_GETFD) >= 0 &&
			contents(object, "original-payload");
		_exit(passed ? 0 : 1);
	}
	int childResult = waitFor(child);
	require(childResult != 2, "native descriptor limit control");
	CHECK(childResult == 0, "native duplicate exhaustion preserves output, input and readable contents");

	// The owned reference must remain on the original object after caller reuse.
	require(close(original) == 0 && dup2(second, original) == original, "reuse the borrowed descriptor number");
	CHECK(contents(object, "original-payload"), "caller descriptor reuse cannot retarget reads");
	CHECK(object.matches(original, equal) == 0 && !equal, "reused caller descriptor names a different object");
	require(renameat(directory, "first", directory, "retired") == 0 &&
		renameat(directory, "second", directory, "first") == 0, "replace the original pathname");
	int replacement = openat(directory, "alias", O_RDONLY | O_CLOEXEC);
	require(replacement >= 0, "open retargeted pathname alias");
	CHECK(object.matches(replacement, equal) == 0 && !equal, "retargeted pathname is not the held object");
	CHECK(object.matches(hard, equal) == 0 && equal && contents(object, "original-payload"),
		"rename preserves held identity and data through an existing hard link");
	require(unlinkat(directory, "retired", 0) == 0 && unlinkat(directory, "hard", 0) == 0, "remove every original pathname");
	CHECK(metadata(object).links == 0 && contents(object, "original-payload"), "last unlink does not discard the held readable file");
	CHECK(sameIdentity(first, metadata(object)), "held native identity remains stable after rename and unlink");

	// A pin is deliberately not a content snapshot or a new permission grant.
	require(fchmod(writer, 0) == 0, "remove current pathname permissions");
	CHECK(contents(object, "original-payload"), "pin preserves already-open native read access after chmod");
	require(pwrite(writer, "mutable", 7, 0) == 7 && ftruncate(writer, 7) == 0, "modify the held object through an existing writer");
	CHECK(contents(object, "mutable") && metadata(object).size == 7, "fresh reads and metadata expose concurrent native mutation");
	require(fchmod(writer, 06755) == 0, "native set-ID metadata observation control");
	NativeMetadata setId = metadata(object);
	CHECK(setId.owner == uid && setId.group == gid && (setId.mode & 06777) == 06755,
		"native set-ID bits remain native observations with the actual ordinary owner");
	require(fchmod(writer, 0640) == 0, "restore ordinary fixture mode");

	int deniedWriter = makeFile(directory, "denied", "unreadable");
	require(fchmod(deniedWriter, 0) == 0, "native read-denial fixture");
	errno = 0;
	int denied = openat(directory, "denied", O_RDONLY | O_CLOEXEC);
	CHECK(denied < 0 && errno == EACCES, "native read permission remains required for a new input descriptor");
	if (denied >= 0) close(denied);
	int deniedPath = openat(directory, "denied", O_PATH | O_CLOEXEC);
	require(deniedPath >= 0, "non-readable O_PATH fixture");
	CHECK(ReadableObject::pin(deniedPath, object) == -EINVAL && contents(object, "mutable"),
		"an unreadable pathname handle cannot replace the readable object");
	close(deniedPath);
	close(deniedWriter);

	std::atomic<bool> concurrentOkay{true};
	std::vector<std::thread> readers;
	try {
		for (unsigned index = 0; index < 4; ++index) readers.emplace_back([&] {
			for (unsigned i = 0; i < 500; ++i) {
				char data[8]{};
				size_t size = 100;
				if (object.readAt(data, 7, 0, size) || size != 7 || std::memcmp(data, "mutable", 7))
					concurrentOkay = false;
			}
		});
	} catch (...) {
		for (auto& reader : readers) reader.join();
		require(false, "create bounded concurrent readers");
	}
	for (unsigned i = 0; i < 500; ++i) require(lseek(object.descriptor(), i % 7, SEEK_SET) >= 0, "concurrent native offset changes");
	for (auto& reader : readers) reader.join();
	CHECK(concurrentOkay, "concurrent positioned reads retain their own offsets");

	int movedFd = object.descriptor();
	ReadableObject moved(std::move(object));
	CHECK(object.descriptor() == -1 && moved.descriptor() == movedFd && contents(moved, "mutable"),
		"move construction transfers exactly one descriptor owner");
	ReadableObject& same = moved;
	moved = std::move(same);
	CHECK(moved.descriptor() == movedFd && contents(moved, "mutable"), "self-move preserves the owned reference");
	requireCall(ReadableObject::pin(moved.descriptor(), moved), "replace output from its own borrowed descriptor");
	CHECK(moved.descriptor() != movedFd && contents(moved, "mutable"), "pinning from output duplicates before closing its old descriptor");
	require(dup2(second, movedFd) == movedFd, "reuse the replaced owned descriptor");
	{
		ReadableObject replacementOwner;
		requireCall(ReadableObject::pin(second, replacementOwner), "seed move assignment target");
		int released = replacementOwner.descriptor();
		replacementOwner = std::move(moved);
		CHECK(moved.descriptor() == -1 && contents(replacementOwner, "mutable"), "move assignment keeps the transferred file alive");
		errno = 0;
		CHECK(fcntl(released, F_GETFD) == -1 && errno == EBADF, "move assignment closes its previous descriptor");
		moved = std::move(replacementOwner);
	}
	CHECK(fcntl(movedFd, F_GETFD) >= 0, "moved-from destruction does not close a reused descriptor number");
	close(movedFd);

	std::fflush(nullptr);
	child = fork();
	require(child >= 0, "fork close-on-exec control");
	if (child == 0) {
		char fd[32];
		std::snprintf(fd, sizeof(fd), "%d", moved.descriptor());
		execl("/proc/self/exe", argv[0], "--closed", fd, static_cast<char*>(nullptr));
		_exit(2);
	}
	childResult = waitFor(child);
	require(childResult != 2, "native close-on-exec replacement");
	CHECK(childResult == 0, "owned reference is closed by actual native exec");
	int finalFd = moved.descriptor();
	moved = ReadableObject();
	errno = 0;
	CHECK(fcntl(finalFd, F_GETFD) == -1 && errno == EBADF, "releasing the final owner closes its descriptor");
	CHECK(fcntl(alias, F_GETFD) >= 0 && fcntl(second, F_GETFD) >= 0, "owned cleanup retains borrowed aliases");
	CHECK(getuid() == uid && geteuid() == euid && getgid() == gid && getegid() == egid,
		"native user and group identities remain unchanged");
	for (int fd : {writer, secondWriter, original, second, hard, alias, replacement, directory}) close(fd);
	std::printf("readable object checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}
