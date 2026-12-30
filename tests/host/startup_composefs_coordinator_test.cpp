// SPDX-License-Identifier: GPL-3.0-or-later
// Real coordinator parsing, static ELF validation, fixed execveat setup,
// helper deadline/reaping and child readiness ownership. Capture is explicitly
// a model refusal; positive protected mounting/capture uses the native VM.
#include <cstdlib>
#include <type_traits>
#include "../../src/startup-composefs-coordinator.cpp"

static unsigned checks, captures;
static void check(bool value, const char* message) {
	++checks;
	if (!value) { fprintf(stderr, "FAIL: %s (errno=%d)\n", message, errno); std::exit(1); }
	printf("PASS: %s\n", message);
}

namespace DarlingServer {
int StartupComposefsGeneration::captureAndDrop(const char*, const char*, const char*,
	const Filesystem::ComposefsGenerationSelection&, StartupComposefsGeneration&) {
	++captures; return -ENOTSUP;
}
}

using namespace DarlingServer;
static_assert(!std::is_copy_constructible_v<StartupComposefsRequest>);
static_assert(!std::is_copy_assignable_v<StartupComposefsRequest>);
static_assert(std::is_nothrow_move_constructible_v<StartupComposefsRequest>);
static_assert(std::is_nothrow_move_assignable_v<StartupComposefsRequest>);
static_assert(!std::is_copy_constructible_v<StartupComposefsChild>);

static pid_t waitingChild(int (&sockets)[2], bool holdOnEOF = false) {
	check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0, "create real startup readiness socket");
	pid_t child = fork();
	check(child >= 0, "fork real waiting startup child");
	if (!child) {
		close(sockets[0]);
		if (prctl(PR_SET_PDEATHSIG, SIGKILL)) _exit(90);
		char ready = 0;
		ssize_t received;
		do { received = read(sockets[1], &ready, 1); } while (received < 0 && errno == EINTR);
		// SHUT_WR delivers EOF before the parent attempts the failing send.
		// Keep the recipient alive for pidfd checks until the owner retires it.
		if (!received && holdOnEOF) sleep(10);
		_exit(received == 1 && ready == '.' ? 0 : 91);
	}
	close(sockets[1]); sockets[1] = -1;
	return child;
}

static int statusOf(pid_t child) {
	int status = 0; pid_t result;
	do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
	check(result == child, "reap child after readiness ownership transfers");
	return status;
}

static size_t descriptorCount() {
	DIR* directory = opendir("/proc/self/fd");
	if (!directory) std::abort();
	size_t count = 0;
	while (auto entry = readdir(directory)) if (entry->d_name[0] != '.') ++count;
	closedir(directory);
	return count;
}

// Public native contracts: Linux unix(7)/recvmsg(2) descriptor transfer and
// POSIX pipe/dup2 endpoint lifetime. No selected filesystem is fabricated.
static void pipeStreamHandoff(bool closeStandardSlots) {
	int sockets[2];
	check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0, "create stream handoff readiness pair");
	pid_t child = fork();
	check(child >= 0, "fork initial owned-pipe receiver");
	if (!child) {
		close(sockets[0]);
		if (prctl(PR_SET_PDEATHSIG, SIGKILL)) _exit(80);
		if (closeStandardSlots) for (int slot = 0; slot != 3; ++slot) close(slot);
		if (StartupComposefsChild::receivePipeStreams(sockets[1])) _exit(81);
		for (int slot = 0; slot != 3; ++slot) {
			struct stat status{};
			int flags = fcntl(slot, F_GETFL);
			if (fstat(slot, &status) || !S_ISFIFO(status.st_mode) ||
				fcntl(slot, F_GETFD) != 0 || (flags & O_NONBLOCK) ||
				(flags & O_ACCMODE) != (slot == 0 ? O_RDONLY : O_WRONLY)) _exit(82);
		}
		char input[3]{};
		if (read(0, input, 2) != 2 || memcmp(input, "in", 2) || read(0, input + 2, 1) != 0) _exit(83);
		close(0);
		int alias = fcntl(1, F_DUPFD_CLOEXEC, 16);
		if (alias < 0 || write(1, "out", 3) != 3 || close(1) || write(alias, "+", 1) != 1 || close(alias) ||
			write(2, "err", 3) != 3 || close(2)) _exit(84);
		char ready = 0;
		_exit(read(sockets[1], &ready, 1) == 1 && ready == '.' ? 0 : 85);
	}
	close(sockets[1]);
	StartupComposefsChild guard;
	check(StartupComposefsChild::adopt(child, sockets[0], guard) == 0, "retain exact stream receiver child");
	StartupPipePeers peers;
	check(guard.preparePipeStreams(peers) == 0 && peers.input && peers.output && peers.error && guard,
		"stream preparation waits for complete initial-child installation and keeps readiness ownership");
	check(write(peers.input.fd(), "in", 2) == 2, "supervisor writes the bounded stdin payload");
	peers.input = FD();
	char output[8]{}; size_t used = 0;
	for (;;) {
		ssize_t count = read(peers.output.fd(), output + used, sizeof(output) - used);
		check(count >= 0 && used + static_cast<size_t>(count) < sizeof(output), "observe bounded stdout bytes");
		if (!count) break;
		used += count;
	}
	check(used == 4 && memcmp(output, "out+", 4) == 0 && guard,
		"stdout aliases preserve bytes and final EOF while startup still retains the identity pin");
	char error[4]{};
	check(read(peers.error.fd(), error, sizeof(error)) == 3 && memcmp(error, "err", 3) == 0 &&
		read(peers.error.fd(), error, 1) == 0, "stderr remains independent and reaches EOF without a retained writer");
	check(guard.allowReady() == 0, "installed stream child still requires the original final readiness byte");
	const int status = statusOf(child);
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		closeStandardSlots ? "colliding received standard slots are remapped without losing endpoint owners" :
		"initial stream receiver preserves native direction and loader inheritance flags");
	close(sockets[0]);
}

static void malformedStreamHandoff(size_t rights) {
	int sockets[2], endpoints[2];
	check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0 && pipe2(endpoints, O_CLOEXEC) == 0,
		"create malformed stream handoff fixture");
	pid_t child = fork();
	check(child >= 0, "fork malformed stream receiver");
	if (!child) {
		close(sockets[0]); close(endpoints[0]); close(endpoints[1]);
		const auto before = descriptorCount();
		const int error = StartupComposefsChild::receivePipeStreams(sockets[1]);
		_exit(error == -EPROTO && descriptorCount() == before ? 0 : 86);
	}
	close(sockets[1]);
	char marker = 'P'; struct iovec bytes{&marker, 1};
	alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(4 * sizeof(int))]{};
	struct msghdr message{};
	message.msg_iov = &bytes; message.msg_iovlen = 1;
	message.msg_control = control; message.msg_controllen = CMSG_SPACE(rights * sizeof(int));
	auto header = CMSG_FIRSTHDR(&message);
	header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(rights * sizeof(int));
	for (size_t index = 0; index < rights; ++index) memcpy(CMSG_DATA(header) + index * sizeof(int), endpoints, sizeof(int));
	check(sendmsg(sockets[0], &message, MSG_NOSIGNAL) == 1, "send a bounded incorrect stream endpoint count");
	const int status = statusOf(child);
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"malformed handoff retires every received right before returning terminal failure");
	close(sockets[0]); close(endpoints[0]); close(endpoints[1]);
}

static void nullDeviceProducer() {
	const auto before = descriptorCount();
	StartupComposefsChild guard;
	check(guard.prepareNullDevice() == -ENOENT && descriptorCount() == before,
		"null preparation requires an already-owned original startup child");
	int sockets[2];
	pid_t child = waitingChild(sockets);
	check(StartupComposefsChild::adopt(child, sockets[0], guard) == 0, "adopt child for selected null preparation");
	const auto adopted = descriptorCount();
	check(guard.prepareNullDevice() == 0 && guard && descriptorCount() == adopted + 1,
		"explicit post-drop null preparation retains exactly one checked native owner");
	check(guard.allowReady() == 0 && !guard && descriptorCount() == adopted - 1,
		"readiness transfer retires producer null and pidfd references");
	int status = statusOf(child);
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"null preparation does not change the original child readiness contract");
	close(sockets[0]);
	child = waitingChild(sockets);
	check(StartupComposefsChild::adopt(child, sockets[0], guard) == 0 && guard.prepareNullDevice() == 0,
		"prepare an owned null before the repeated-preparation refusal");
	check(guard.prepareNullDevice() == -EBUSY && !guard,
		"repeated null preparation retires the exact pending child and grant");
	errno = 0;
	check(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD,
		"repeated null preparation leaves no unreaped child");
	close(sockets[0]);
	child = waitingChild(sockets);
	check(StartupComposefsChild::adopt(child, sockets[0], guard) == 0,
		"adopt child before terminal-lifetime null refusal");
	check(send(sockets[0], ".", 1, MSG_NOSIGNAL) == 1, "retire original child before null capture");
	siginfo_t ended{};
	check(waitid(P_PID, child, &ended, WEXITED | WNOWAIT) == 0 && ended.si_pid == child,
		"observe ended original child without consuming its guard-owned wait");
	check(guard.prepareNullDevice() == -ESRCH && !guard,
		"ended child cannot acquire a later null resource");
	errno = 0;
	check(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD,
		"lifetime refusal reaps the original child");
	close(sockets[0]);
	check(descriptorCount() == before, "null producer success and refusals retire every local descriptor");
}

int main(int argc, char** argv) {
	alarm(60);
	check(argc == 2, "static process helper path supplied by test harness");
	check(getuid() != 0 && getgid() != 0, "coordinator local controls use ordinary native IDs");
	StartupComposefsRequest request; StartupComposefsChild child; StartupComposefsGeneration owner;
	int before = prctl(PR_GET_DUMPABLE);
	check(StartupComposefsCoordinator::prepare(std::move(request), child, owner) == 0 && !owner && !request && !child &&
		!captures && prctl(PR_GET_DUMPABLE) == before, "empty production selection does not mutate credentials, child or capture");
	Filesystem::ComposefsGenerationSelection selection;
	selection.generation.identifier = std::string(32, '1'); selection.generation.manifestDigest.fill(2);
	selection.imageVerityDigest.fill(3); selection.volume.fill(4);
	selection.finalUid = getuid(); selection.finalGid = getgid(); selection.finalGroups = {getgid()};
	check(validSelection(selection), "complete independent selection validates");
	for (const char* path : {"", "relative", "/", "/a/", "/a//b", "/a/../b", "/a/./b"})
		check(StartupComposefsRequest::protectedInstallation(path, selection, request) == -EINVAL && !request,
			"malformed installation path refuses before any input opens");
	auto altered = selection; altered.volume.fill(0);
	check(StartupComposefsRequest::protectedInstallation("/does-not-exist", altered, request) == -EINVAL && !request,
		"missing independent volume identity refuses before input opens");
	altered = selection; altered.finalGroups = {3, 2}; check(!validSelection(altered), "unsorted native groups refuse");
	altered.finalGroups = {2, 2}; check(!validSelection(altered), "duplicate native groups refuse");
	check(StartupComposefsRequest::protectedInstallation("/does-not-exist", selection, request) == -EPERM && !request &&
		prctl(PR_GET_DUMPABLE) == before, "ordinary process cannot manufacture a protected installation request or repair confinement");
	check(helperReceipt("DSCM1 OK " + std::string(64, '1') + "\n", std::string(64, '1'), 0) == 0,
		"strict helper receipt binds the complete independently selected digest");
	check(helperReceipt("DSCM1 OK " + std::string(64, '1') + "\nextra", std::string(64, '1'), 0) == -EPROTO,
		"trailing receipt output refuses");
	check(helperReceipt("DSCM1 ERR 95\n", std::string(64, '1'), 2) == -EOPNOTSUPP,
		"helper error receipt preserves a native errno");
	for (const char* receipt : {"DSCM1 ERR 0\n", "DSCM1 ERR 05\n", "DSCM1 ERR -5\n", "DSCM1 ERR 4096\n", "DSCM1 ERR 5\n\n"})
		check(helperReceipt(receipt, std::string(64, '1'), 2) == -EPROTO, "malformed errno receipt refuses");
	FD helper(open(argv[1], O_RDONLY | O_CLOEXEC));
	check(helper.fd() >= 0 && staticExecutable(helper.fd()) == 0, "actual static fixture passes bounded ELF and execution-property checks");
	check(fchmod(helper.fd(), 04700) == 0 && staticExecutable(helper.fd()) == -ENOEXEC,
		"set-user-ID executable cannot clear helper parent-death ownership");
	check(fchmod(helper.fd(), 02700) == 0 && staticExecutable(helper.fd()) == -ENOEXEC,
		"set-group-ID executable cannot clear helper parent-death ownership");
	check(fchmod(helper.fd(), 0700) == 0 && staticExecutable(helper.fd()) == 0, "restore plain static fixture execution properties");
	FD dynamic(open("/bin/sh", O_RDONLY | O_CLOEXEC));
	check(dynamic.fd() >= 0 && staticExecutable(dynamic.fd()) == -ENOEXEC, "dynamic runtime dependency cannot enter fixed helper execution");
	char filename[] = "/tmp/darling-coordinator-elf.XXXXXX";
	FD malformed(mkstemp(filename)); check(malformed.fd() >= 0, "create single-link malformed ELF fixture");
	check(fchmod(malformed.fd(), 0700) == 0, "executable malformed fixture mode");
	Elf64_Ehdr header{}; memcpy(header.e_ident, ELFMAG, SELFMAG); header.e_ident[EI_CLASS] = ELFCLASS64;
	header.e_ident[EI_DATA] = ELFDATA2LSB; header.e_ident[EI_VERSION] = EV_CURRENT; header.e_version = EV_CURRENT;
	header.e_type = ET_EXEC; header.e_machine = EM_X86_64; header.e_ehsize = sizeof(header); header.e_phnum = 129;
	header.e_phentsize = sizeof(Elf64_Phdr); header.e_phoff = sizeof(header);
	check(write(malformed.fd(), &header, sizeof(header)) == sizeof(header) && staticExecutable(malformed.fd()) == -ENOEXEC,
		"bounded ELF rejects excessive program headers");
	check(unlink(filename) == 0, "retire malformed ELF pathname after validation");
	FD directory(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)); check(directory.fd() >= 0, "open ordinary directory process fixtures");
	check(setenv("LD_PRELOAD", "/nonexistent-untrusted.so", 1) == 0 && setenv("OPENSSL_MODULES", "/untrusted", 1) == 0,
		"seed ambient executable configuration that must be scrubbed");
	for (auto item : {std::pair<char, int>{'1', 0}, {'2', -EIO}, {'3', -EPROTO}, {'4', -E2BIG}, {'7', -E2BIG}}) {
		bool started = false;
		check(runHelper(helper.fd(), directory.fd(), directory.fd(), std::string(64, item.first), started) == item.second && started,
			"real fixed exec scrubs descriptors/environment and reaps bounded helper receipt outcome");
		int status; errno = 0;
		check(waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD, "helper has been reaped before any capture can start");
	}
	bool started = false; int64_t begin = milliseconds();
	check(runHelper(helper.fd(), directory.fd(), directory.fd(), std::string(64, '5'), started) == -ETIMEDOUT && started &&
		milliseconds() - begin >= helperDeadlineMilliseconds, "actual helper deadline kills and reaps a stalled helper");
	int status; errno = 0;
	check(waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD, "timeout leaves no waitable helper");
	int sockets[2]; pid_t waiting = waitingChild(sockets);
	auto childSelection = selection;
	int groups = getgroups(0, nullptr); check(groups >= 0, "observe independent ordinary supplementary groups");
	childSelection.finalGroups.resize(groups);
	check(getgroups(groups, childSelection.finalGroups.data()) == groups, "bind expected complete child supplementary groups");
	std::sort(childSelection.finalGroups.begin(), childSelection.finalGroups.end());
	std::array<struct stat, 3> namespaces{};
	check(stat("/proc/self/ns/user", &namespaces[0]) == 0 && stat("/proc/self/ns/mnt", &namespaces[1]) == 0 &&
		stat("/proc/self/ns/pid", &namespaces[2]) == 0, "observe expected native namespace identities");
	FD waitingPin(syscall(SYS_pidfd_open, waiting, 0));
	check(waitingPin.fd() >= 0 && checkWaitingChild(waiting, -1) == -EBADF, "require a pinned child for observation");
	check(waitingChildIdentity(getpid(), waitingPin.fd(), childSelection, namespaces) == -ESTALE,
		"refuse a numeric identity different from the pinned child");
	check(waitingChildIdentity(waiting, waitingPin.fd(), childSelection, namespaces) == 0,
		"actual waiting child binds final native IDs, groups, zero capabilities and namespaces");
	++childSelection.finalUid;
	check(waitingChildIdentity(waiting, waitingPin.fd(), childSelection, namespaces) == -EPERM,
		"different child UID refuses before a native parent drop could make retirement fail");
	--childSelection.finalUid;
	++namespaces[1].st_ino;
	check(waitingChildIdentity(waiting, waitingPin.fd(), childSelection, namespaces) == -ESTALE,
		"waiting child in a different mount namespace refuses");
	FD tcp(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
	check(tcp.fd() >= 0 && child.cloneInit(tcp.fd()) == -EINVAL && !child,
		"protected creation rejects a network socket before cloning");
	check(tcp.fd() >= 0 && StartupComposefsChild::adopt(waiting, tcp.fd(), child) == -EINVAL && !child,
		"network stream cannot replace fixed local startup readiness socket");
	check(StartupComposefsChild::adopt(waiting, sockets[0], child) == 0 && child, "guard adopts only a live direct child");
	check(child.cloneInit(sockets[0]) == -EBUSY, "protected creation cannot replace an owned lifetime");
	check(StartupComposefsChild::adopt(waiting, sockets[0], child) == -EBUSY, "occupied child guard refuses replacement");
	check(child.allowReady() == 0 && !child, "fixed readiness byte transfers child ownership and retires its pidfd");
	status = statusOf(waiting); check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "waiting child receives exact fixed ready byte");
	close(sockets[0]);
	waiting = waitingChild(sockets);
	{
		StartupComposefsChild owned;
		check(StartupComposefsChild::adopt(waiting, sockets[0], owned) == 0, "adopt child for unwind cleanup");
	}
	errno = 0; check(waitpid(waiting, &status, WNOHANG) == -1 && errno == ECHILD, "guard destructor kills and reaps an unreleased child");
	close(sockets[0]);
	waiting = waitingChild(sockets, true);
	check(StartupComposefsChild::adopt(waiting, sockets[0], child) == 0, "adopt child for readiness failure");
	check(shutdown(sockets[0], SHUT_WR) == 0, "make final startup readiness fail without a SIGPIPE");
	check(child.allowReady() == -EPIPE && !child, "failed readiness retires child instead of transferring ownership");
	errno = 0; check(waitpid(waiting, &status, WNOHANG) == -1 && errno == ECHILD, "failed readiness leaves no unreaped child");
	close(sockets[0]);
	const auto streamsBefore = descriptorCount();
	pipeStreamHandoff(false);
	pipeStreamHandoff(true);
	malformedStreamHandoff(2);
	malformedStreamHandoff(4);
	waiting = waitingChild(sockets, true);
	check(StartupComposefsChild::adopt(waiting, sockets[0], child) == 0, "adopt child for stream handoff failure");
	check(shutdown(sockets[0], SHUT_WR) == 0, "close handoff transport before stream transfer");
	StartupPipePeers untouched;
	check(child.preparePipeStreams(untouched) == -EPIPE && !child && !untouched.input && !untouched.output && !untouched.error,
		"failed stream transfer retires pending child and preserves all peer outputs");
	errno = 0;
	check(waitpid(waiting, &status, WNOHANG) == -1 && errno == ECHILD, "failed stream transfer reaps its exact original child");
	close(sockets[0]);
	check(descriptorCount() == streamsBefore, "all stream success and failure controls restore endpoint and identity descriptors");
	nullDeviceProducer();
	check(!captures, "local mechanics cannot manufacture captured filesystem authority");
	printf("%u coordinator checks passed\n", checks);
}
