// SPDX-License-Identifier: GPL-3.0-or-later
// Native pipe/SCM_RIGHTS contracts only. No selected authority is fabricated.
#include <darlingserver/inert-pipe.hpp>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>

using namespace DarlingServer;
static unsigned checks;
static void require(bool condition, const char* text) {
	if (!condition) { std::fprintf(stderr, "BLOCKED: %s errno=%d\n", text, errno); std::exit(2); }
}
static void check(bool condition, const char* text) {
	++checks;
	if (!condition) { std::fprintf(stderr, "FAIL: %s errno=%d\n", text, errno); std::exit(1); }
	std::printf("PASS: %s\n", text);
}
static size_t descriptors() {
	DIR* directory = opendir("/proc/self/fd"); require(directory != nullptr, "descriptor inventory");
	size_t count = 0;
	while (auto* item = readdir(directory)) if (item->d_name[0] != '.') ++count;
	require(closedir(directory) == 0, "close descriptor inventory"); return count;
}
static bool unreferenced(const std::shared_ptr<InertPipe>& pipe) {
	bool value = false; require(pipe->unreferenced(value) == 0, "poll actual pipe lifetime"); return value;
}
static void sendWriter(int socket, int writer) {
	char byte = 'x'; struct iovec data{&byte, 1};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
	struct msghdr message{}; message.msg_iov = &data; message.msg_iovlen = 1;
	message.msg_control = control; message.msg_controllen = sizeof(control);
	auto* header = CMSG_FIRSTHDR(&message); header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(sizeof(int)); std::memcpy(CMSG_DATA(header), &writer, sizeof(writer));
	require(sendmsg(socket, &message, 0) == 1, "queue actual writer through SCM_RIGHTS");
}
static FD receiveWriter(int socket) {
	char byte; struct iovec data{&byte, 1};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
	struct msghdr message{}; message.msg_iov = &data; message.msg_iovlen = 1;
	message.msg_control = control; message.msg_controllen = sizeof(control);
	require(recvmsg(socket, &message, MSG_CMSG_CLOEXEC) == 1 && !(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)),
		"receive complete writer packet");
	auto* header = CMSG_FIRSTHDR(&message);
	require(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
		header->cmsg_len == CMSG_LEN(sizeof(int)) && CMSG_NXTHDR(&message, header) == nullptr, "exact received writer field");
	int descriptor; std::memcpy(&descriptor, CMSG_DATA(header), sizeof(descriptor)); return FD(descriptor);
}
static void identityAndAliases() {
	FD writer; auto pipe = InertPipe::create(writer);
	check((fcntl(writer.fd(), F_GETFD) & FD_CLOEXEC) && (fcntl(pipe->reader()->fd(), F_GETFD) & FD_CLOEXEC),
		"both inert endpoints are close-on-exec");
	check(pipe->matches(writer.fd()) && !pipe->matches(pipe->reader()->fd()) && !pipe->matches(-1),
		"only an inspected writer of the pinned pipe matches");
	FD unrelated; auto other = InertPipe::create(unrelated);
	check(!pipe->matches(unrelated.fd()), "an unrelated real pipe cannot match the retained identity");
	InertPipe::WriterIdentity unchanged{123, 456};
	check(InertPipe::inspectWriter(pipe->reader()->fd(), unchanged) == -EBADF &&
		unchanged.device == 123 && unchanged.inode == 456, "invalid-direction inspection preserves its output");
	FD duplicate(dup(writer.fd())); require(duplicate.fd() >= 0, "native duplicate");
	FD cloexec(fcntl(writer.fd(), F_DUPFD_CLOEXEC, 0)); require(cloexec.fd() >= 0, "native close-on-exec duplicate");
	check(pipe->matches(duplicate.fd()) && pipe->matches(cloexec.fd()) &&
		!(fcntl(duplicate.fd(), F_GETFD) & FD_CLOEXEC) && (fcntl(cloexec.fd(), F_GETFD) & FD_CLOEXEC),
		"native aliases share pipe identity with independent descriptor flags");
	FD replacement(open("/dev/null", O_WRONLY | O_CLOEXEC)); require(replacement.fd() >= 0, "native mixed destination");
	require(dup2(writer.fd(), replacement.fd()) == replacement.fd(), "replace native destination with writer");
	check(pipe->matches(replacement.fd()), "managed-source dup2 preserves the captured endpoint object");
	FD native(open("/dev/null", O_WRONLY | O_CLOEXEC)); require(native.fd() >= 0, "native mixed source");
	require(dup2(native.fd(), replacement.fd()) == replacement.fd(), "replace one writer with native object");
	check(!pipe->matches(replacement.fd()) && !unreferenced(pipe),
		"native-source dup2 retires only its replaced alias without revoking surviving writers");
	char value = 0;
	check(read(writer.fd(), &value, 1) < 0 && errno == EBADF,
		"the inert writer supplies no native file data capability");
	writer = FD{}; duplicate = FD{};
	check(!unreferenced(pipe), "one remaining native alias prevents hangup");
	cloexec = FD{};
	check(unreferenced(pipe), "closing the final writer produces kernel hangup");
}
static void queuedAndReused() {
	FD writer; auto pipe = InertPipe::create(writer);
	int sockets[2]; require(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets) == 0, "rights socket pair");
	FD sender(sockets[0]), receiver(sockets[1]);
	sendWriter(sender.fd(), writer.fd());
	const int oldNumber = writer.fd(); writer = FD{};
	check(!unreferenced(pipe), "queued SCM_RIGHTS retains a writer after its sending descriptor closes");
	FD reused(open("/dev/null", O_WRONLY | O_CLOEXEC)); require(reused.fd() >= 0, "native FD-number reuse");
	if (reused.fd() != oldNumber) {
		require(dup2(reused.fd(), oldNumber) == oldNumber, "force exact descriptor-number reuse");
		reused = FD(oldNumber);
	}
	FD captured = receiveWriter(receiver.fd());
	check(!pipe->matches(reused.fd()) && pipe->matches(captured.fd()),
		"received kernel object remains valid while the old numeric FD names unrelated state");
	check(!unreferenced(pipe), "the received writer pins the lease for its operation");
	captured = FD{};
	check(unreferenced(pipe), "closing the received writer releases the queued lifetime reference");
	FD secondWriter; auto second = InertPipe::create(secondWriter);
	sendWriter(sender.fd(), secondWriter.fd()); secondWriter = FD{};
	receiver = FD{};
	check(unreferenced(second), "discarding an undelivered rights packet releases its writer");
}
static void independentReaderRetirement() {
	FD writer; auto pipe = InertPipe::create(writer);
	FD foreignAlias(dup(writer.fd())); require(foreignAlias.fd() >= 0, "retained foreign alias");
	writer = FD{}; pipe.reset();
	struct pollfd event{foreignAlias.fd(), POLLERR, 0};
	check(poll(&event, 1, 0) == 1 && (event.revents & POLLERR),
		"retiring the reader revokes the endpoint despite a still-live foreign writer");
}
static void childLifetime() {
	FD writer; auto pipe = InertPipe::create(writer);
	int gate[2]; require(::pipe(gate) == 0, "child lifetime gate");
	FD gateReader(gate[0]), gateWriter(gate[1]);
	pid_t child = fork(); require(child >= 0, "actual holder child");
	if (child == 0) {
		gateWriter = FD{}; char byte;
		ssize_t count; do { count = read(gateReader.fd(), &byte, 1); } while (count < 0 && errno == EINTR);
		_exit(count == 1 ? 0 : 2);
	}
	gateReader = FD{}; writer = FD{};
	check(!unreferenced(pipe), "a native child holder keeps an inherited writer alive");
	require(write(gateWriter.fd(), "x", 1) == 1, "release actual holder child");
	int status; require(waitpid(child, &status, 0) == child, "reap actual holder child");
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0 && unreferenced(pipe),
		"actual holder death closes its final writer without guessing a PID lifetime");
}
static void allocationFailure() {
	FD writer; auto pipe = InertPipe::create(writer);
	pid_t child = fork(); require(child >= 0, "descriptor exhaustion child");
	if (child == 0) {
		struct rlimit limit{}; if (getrlimit(RLIMIT_NOFILE, &limit)) _exit(2);
		limit.rlim_cur = 0; if (setrlimit(RLIMIT_NOFILE, &limit)) _exit(2);
		const int prior = writer.fd(); int error = 0;
		try { auto unavailable = InertPipe::create(writer); }
		catch (const std::system_error& failure) { error = failure.code().value(); }
		_exit(error == EMFILE && writer.fd() == prior && pipe->matches(prior) ? 0 : 1);
	}
	int status; require(waitpid(child, &status, 0) == child, "reap descriptor exhaustion child");
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"native pipe allocation failure leaves an existing output writer unchanged");
}
int main() {
	alarm(20); const size_t baseline = descriptors();
	identityAndAliases(); queuedAndReused(); independentReaderRetirement(); childLifetime(); allocationFailure();
	check(descriptors() == baseline, "all native test endpoints return to the descriptor baseline");
	std::printf("inert pipe controls: %u checks passed\n", checks);
}
