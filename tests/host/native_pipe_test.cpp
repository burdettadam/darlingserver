// Linux O_PATH supplies an inode reference, not an I/O endpoint. These native
// controls exercise that contract and ownership through the production class;
// no selected Process, descriptor import or guest ABI is modeled here.
#include <darlingserver/native-pipe.hpp>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <new>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>

using namespace DarlingServer;
static unsigned checks;
static bool failAllocation, failPin;
extern "C" int __real_open(const char*, int, ...);
extern "C" int __wrap_open(const char* path, int flags, ...) {
	if (failPin && (flags & O_PATH)) { failPin = false; errno = EACCES; return -1; }
	return __real_open(path, flags);
}
__attribute__((noinline)) void* operator new(size_t size) {
	if (failAllocation) { failAllocation = false; throw std::bad_alloc(); }
	if (void* result = std::malloc(size ? size : 1)) return result;
	throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* memory) noexcept { std::free(memory); }
__attribute__((noinline)) void operator delete(void* memory, size_t) noexcept { std::free(memory); }
static void require(bool condition, const char* label) {
	if (!condition) { std::fprintf(stderr, "BLOCKED: %s (%s)\n", label, std::strerror(errno)); std::exit(2); }
}
static void check(bool condition, const char* label) {
	++checks;
	if (!condition) { std::fprintf(stderr, "FAIL: %s (%s)\n", label, std::strerror(errno)); std::exit(1); }
	std::printf("PASS: %s\n", label);
}
static unsigned descriptorCount() {
	DIR* directory = opendir("/proc/self/fd"); require(directory, "descriptor inventory");
	unsigned count = 0; while (readdir(directory)) ++count;
	closedir(directory); return count;
}
static struct stat identity(int descriptor) {
	struct stat status{}; require(!fstat(descriptor, &status), "inspect retained native identity"); return status;
}
static bool matches(const std::shared_ptr<NativePipe>& pipe, int descriptor) {
	auto status = identity(descriptor); return S_ISFIFO(status.st_mode) && pipe->matches(status.st_dev, status.st_ino);
}
static void identityAndLifetime() {
	const unsigned before = descriptorCount();
	FD reader, writer; auto pipe = NativePipe::create(reader, writer);
	check(descriptorCount() == before + 3, "one created pipe owns exactly two endpoints and one identity pin");
	check((fcntl(reader.fd(), F_GETFD) & FD_CLOEXEC) && (fcntl(writer.fd(), F_GETFD) & FD_CLOEXEC) &&
		!(fcntl(reader.fd(), F_GETFL) & O_NONBLOCK) && !(fcntl(writer.fd(), F_GETFL) & O_NONBLOCK),
		"both published endpoints are blocking and close-on-exec");
	check((fcntl(reader.fd(), F_GETFL) & O_ACCMODE) == O_RDONLY &&
		(fcntl(writer.fd(), F_GETFL) & O_ACCMODE) == O_WRONLY && matches(pipe, reader.fd()) && matches(pipe, writer.fd()),
		"both endpoint directions identify the server-created ordinary pipe");
	FD alias(fcntl(writer.fd(), F_DUPFD_CLOEXEC, 0)); require(alias.fd() >= 0, "duplicate endpoint");
	const int reusedNumber = writer.fd(); writer = FD{};
	FD replacement(open("/dev/null", O_WRONLY | O_CLOEXEC)); require(replacement.fd() >= 0, "replacement descriptor");
	if (replacement.fd() != reusedNumber) {
		require(dup2(replacement.fd(), reusedNumber) == reusedNumber, "reuse exact descriptor number");
		replacement = FD(reusedNumber);
	}
	check(matches(pipe, alias.fd()) && !matches(pipe, replacement.fd()),
		"classification identity follows the retained object across descriptor-number reuse");
	char path[64]; std::snprintf(path, sizeof(path), "/proc/self/fd/%d", reader.fd());
	FD reopened(open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC)); require(reopened.fd() >= 0, "reopen positive native origin");
	check(matches(pipe, reopened.fd()), "an endpoint reopened from positive native provenance preserves that origin");
	reopened = FD{};
	pollfd event{reader.fd(), POLLIN | POLLHUP, 0};
	check(poll(&event, 1, 0) == 0, "a real writer alias keeps EOF pending");
	require(write(alias.fd(), "x", 1) == 1, "write through real native pipe");
	char byte = 0; check(read(reader.fd(), &byte, 1) == 1 && byte == 'x', "native endpoint I/O remains ordinary pipe I/O");
	alias = FD{}; event.revents = 0;
	check(poll(&event, 1, 0) == 1 && (event.revents & POLLHUP) && read(reader.fd(), &byte, 1) == 0,
		"the identity pin does not postpone EOF or final-writer hangup");
	auto original = identity(reader.fd()); reader = FD{}; replacement = FD{};
	check(descriptorCount() == before + 1 && pipe->matches(original.st_dev, original.st_ino),
		"after final endpoint close only the inode identity reference remains");
	FD otherReader, otherWriter; auto other = NativePipe::create(otherReader, otherWriter);
	check(!matches(pipe, otherReader.fd()), "another created pipe cannot reuse a still-pinned identity");
	otherReader = FD{}; otherWriter = FD{}; other.reset(); pipe.reset();
	check(descriptorCount() == before, "retiring the provenance owner closes its final identity pin");
}
static void brokenPipeAndRetirement() {
	FD reader, writer; auto pipe = NativePipe::create(reader, writer);
	reader = FD{};
	pollfd event{writer.fd(), POLLOUT | POLLERR, 0};
	check(poll(&event, 1, 0) == 1 && (event.revents & POLLERR), "the identity pin does not hide final-reader loss");
	errno = 0; check(write(writer.fd(), "x", 1) == -1 && errno == EPIPE, "the identity pin does not suppress EPIPE");
	pipe.reset();
	errno = 0; check(write(writer.fd(), "x", 1) == -1 && errno == EPIPE, "retiring provenance does not add or remove a pipe reader");
	writer = FD{};
	pipe = NativePipe::create(reader, writer); pipe.reset();
	require(write(writer.fd(), "y", 1) == 1, "write after provenance retirement");
	char byte = 0;
	check(read(reader.fd(), &byte, 1) == 1 && byte == 'y', "provenance retirement leaves existing native endpoint ownership intact");
}
static void queuedRights() {
	FD reader, writer; auto pipe = NativePipe::create(reader, writer);
	int sockets[2]; require(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets), "rights transport");
	FD sender(sockets[0]), receiver(sockets[1]);
	char byte = 'x'; iovec payload{&byte, 1};
	alignas(cmsghdr) unsigned char control[CMSG_SPACE(sizeof(int))]{};
	msghdr packet{}; packet.msg_iov = &payload; packet.msg_iovlen = 1;
	packet.msg_control = control; packet.msg_controllen = sizeof(control);
	auto* header = CMSG_FIRSTHDR(&packet); header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(sizeof(int)); int descriptor = writer.fd();
	std::memcpy(CMSG_DATA(header), &descriptor, sizeof(descriptor));
	require(sendmsg(sender.fd(), &packet, 0) == 1, "queue writer reference"); writer = FD{};
	pollfd event{reader.fd(), POLLHUP, 0};
	check(poll(&event, 1, 0) == 0, "queued rights retain the actual writer independently of the identity pin");
	std::memset(control, 0, sizeof(control)); packet.msg_controllen = sizeof(control);
	require(recvmsg(receiver.fd(), &packet, MSG_CMSG_CLOEXEC) == 1 && !(packet.msg_flags & (MSG_TRUNC | MSG_CTRUNC)), "receive queued writer");
	header = CMSG_FIRSTHDR(&packet); require(header && header->cmsg_len == CMSG_LEN(sizeof(int)), "one received writer");
	std::memcpy(&descriptor, CMSG_DATA(header), sizeof(descriptor)); FD received(descriptor);
	check(matches(pipe, received.fd()) && (fcntl(received.fd(), F_GETFD) & FD_CLOEXEC),
		"SCM_RIGHTS retains the native object identity without manufacturing a new provenance record");
	received = FD{}; event.revents = 0;
	check(poll(&event, 1, 0) == 1 && (event.revents & POLLHUP), "received endpoint close restores EOF despite the identity pin");
}
static void preparationFailures() {
	FD reader, writer; auto prior = NativePipe::create(reader, writer);
	const int oldReader = reader.fd(), oldWriter = writer.fd(); const unsigned before = descriptorCount();
	for (bool allocation : {false, true}) {
		int error = 0; failAllocation = allocation; failPin = !allocation;
		try { auto unused = NativePipe::create(reader, writer); }
		catch (const std::bad_alloc&) { error = ENOMEM; }
		catch (const std::system_error& failure) { error = failure.code().value(); }
		check(error == (allocation ? ENOMEM : EACCES) && reader.fd() == oldReader && writer.fd() == oldWriter &&
			descriptorCount() == before && matches(prior, reader.fd()) && matches(prior, writer.fd()),
			"failed pin or owner allocation retires every prepared FD and preserves both existing outputs");
	}
	int error = 0; try { auto unused = NativePipe::create(reader, reader); }
	catch (const std::system_error& failure) { error = failure.code().value(); }
	check(error == EINVAL && reader.fd() == oldReader && descriptorCount() == before,
		"overlapping endpoint owners are refused before allocation or publication");
	pid_t child = fork(); require(child >= 0, "bounded descriptor-exhaustion child");
	if (child == 0) {
		rlimit limit{}; if (getrlimit(RLIMIT_NOFILE, &limit)) _exit(2);
		limit.rlim_cur = 0; if (setrlimit(RLIMIT_NOFILE, &limit)) _exit(2);
		try { auto unavailable = NativePipe::create(reader, writer); _exit(1); }
		catch (const std::system_error& failure) {
			_exit(failure.code().value() == EMFILE && reader.fd() == oldReader && writer.fd() == oldWriter ? 0 : 1);
		}
	}
	int status; require(waitpid(child, &status, 0) == child, "reap exhaustion child");
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "native endpoint exhaustion preserves both existing owners");
}
int main() {
	alarm(20); std::signal(SIGPIPE, SIG_IGN); const unsigned before = descriptorCount();
	identityAndLifetime(); brokenPipeAndRetirement(); queuedRights(); preparationFailures();
	check(descriptorCount() == before, "all component controls restore the descriptor baseline");
	std::printf("native pipe controls: %u checks passed\n", checks);
}
