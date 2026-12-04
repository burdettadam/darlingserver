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

static pid_t waitingChild(int (&sockets)[2]) {
	check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0, "create real startup readiness socket");
	pid_t child = fork();
	check(child >= 0, "fork real waiting startup child");
	if (!child) {
		close(sockets[0]);
		if (prctl(PR_SET_PDEATHSIG, SIGKILL)) _exit(90);
		char ready = 0;
		ssize_t received;
		do { received = read(sockets[1], &ready, 1); } while (received < 0 && errno == EINTR);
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

int main(int argc, char** argv) {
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
	check(helperReceipt("DSCM1 ERR 95\n", std::string(64, '1'), 2 << 8) == -EOPNOTSUPP,
		"helper error receipt preserves a native errno");
	for (const char* receipt : {"DSCM1 ERR 0\n", "DSCM1 ERR 05\n", "DSCM1 ERR -5\n", "DSCM1 ERR 4096\n", "DSCM1 ERR 5\n\n"})
		check(helperReceipt(receipt, std::string(64, '1'), 2 << 8) == -EPROTO, "malformed errno receipt refuses");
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
	check(waitingChildIdentity(waiting, childSelection, namespaces) == 0,
		"actual waiting child binds final native IDs, groups, zero capabilities and namespaces");
	++childSelection.finalUid;
	check(waitingChildIdentity(waiting, childSelection, namespaces) == -EPERM,
		"different child UID refuses before a native parent drop could make retirement fail");
	--childSelection.finalUid;
	++namespaces[1].st_ino;
	check(waitingChildIdentity(waiting, childSelection, namespaces) == -ESTALE,
		"waiting child in a different mount namespace refuses");
	FD tcp(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
	check(tcp.fd() >= 0 && StartupComposefsChild::adopt(waiting, tcp.fd(), child) == -EINVAL && !child,
		"network stream cannot replace fixed local startup readiness socket");
	check(StartupComposefsChild::adopt(waiting, sockets[0], child) == 0 && child, "guard adopts only a live direct child");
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
	waiting = waitingChild(sockets);
	check(StartupComposefsChild::adopt(waiting, sockets[0], child) == 0, "adopt child for readiness failure");
	check(shutdown(sockets[0], SHUT_WR) == 0, "make final startup readiness fail without a SIGPIPE");
	check(child.allowReady() == -EPIPE && !child, "failed readiness retires child instead of transferring ownership");
	errno = 0; check(waitpid(waiting, &status, WNOHANG) == -1 && errno == ECHILD, "failed readiness leaves no unreaped child");
	close(sockets[0]);
	check(!captures, "local mechanics cannot manufacture captured filesystem authority");
	printf("%u coordinator checks passed\n", checks);
}
