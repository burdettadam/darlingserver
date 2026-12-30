// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/startup-protected-generation.hpp>
#include <darlingserver/startup-readiness.hpp>
#include <darlingserver/startup-birth-report.hpp>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <sys/wait.h>
#include <thread>

using namespace DarlingServer;

static void check(bool ok, const char* description) {
	if (!ok) {
		std::fprintf(stderr, "FAIL: %s (errno=%d)\n", description, errno);
		std::exit(1);
	}
}

static void makePair(int (&pair)[2], bool credentials) {
	check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "create readiness socketpair");
	if (credentials) check(enableStartupCredentials(pair[0]) == 0, "enable credentials before sending");
}

static int receive(const char* text, const struct ucred& expected, bool credentials = true) {
	int pair[2];
	makePair(pair, credentials);
	FD reader(pair[0]), writer(pair[1]);
	if (text) {
		const auto length = std::strlen(text);
		check(send(writer.fd(), text, length, MSG_NOSIGNAL) == static_cast<ssize_t>(length), "send test marker");
	} else {
		check(shutdown(writer.fd(), SHUT_WR) == 0, "close sender without a marker");
	}
	return receiveStartupReadiness(reader.fd(), expected);
}

static void rejectRights(bool credentials) {
	int pair[2], pipe[2];
	makePair(pair, credentials);
	FD reader(pair[0]), writer(pair[1]);
	check(pipe2(pipe, O_NONBLOCK | O_CLOEXEC) == 0, "open descriptor lifetime witness");
	FD witness(pipe[0]);
	char marker = '.';
	struct iovec bytes{&marker, 1};
	alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(sizeof(int))]{};
	struct msghdr message{};
	message.msg_iov = &bytes;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);
	auto header = CMSG_FIRSTHDR(&message);
	header->cmsg_level = SOL_SOCKET;
	header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(sizeof(int));
	std::memcpy(CMSG_DATA(header), &pipe[1], sizeof(int));
	check(sendmsg(writer.fd(), &message, MSG_NOSIGNAL) == 1, "send an unexpected descriptor");
	close(pipe[1]);
	check(receiveStartupReadiness(reader.fd(), {getpid(), getuid(), getgid()}) == -EPROTO,
		"reject rights alone and rights truncated by credentials");
	check(read(witness.fd(), &marker, 1) == 0, "no delivered descriptor survives rejection");
}

enum class ChildCase { Release, ExitEarly, ExtraThread, MissingSupervisorAuthority, MissingLegacyAuthority };

static void guardedChild(ChildCase scenario) {
	int pair[2];
	makePair(pair, true);
	FD server(pair[0]), peer(pair[1]);
	pid_t child = fork();
	check(child >= 0, "fork readiness child");
	if (!child) {
		close(server.fd());
		std::thread worker;
		if (scenario == ChildCase::ExtraThread) worker = std::thread([] { for (;;) pause(); });
		if (write(peer.fd(), ".", 1) != 1) _exit(1);
		char release = 0;
		_exit(read(peer.fd(), &release, 1) == 1 && release == '.' ? 0 : 1);
	}
	// Keep a copy of the peer open for the exit case. The socket alone will
	// remain writable after child death and cannot prove its lifetime.
	if (scenario != ChildCase::ExitEarly) peer = FD();
	StartupComposefsChild guard;
	check(StartupComposefsChild::adopt(child, server.fd(), guard) == 0, "pin direct child");
	check(receiveStartupReadiness(server.fd(), {child, getuid(), getgid()}) == 0, "authenticate child after fork");
	int enabled = -1;
	socklen_t length = sizeof(enabled);
	check(getsockopt(server.fd(), SOL_SOCKET, SO_PASSCRED, &enabled, &length) == 0 && !enabled,
		"restore socket before subsequent handoff");
	int status;
	if (scenario == ChildCase::MissingSupervisorAuthority || scenario == ChildCase::MissingLegacyAuthority) {
		check(guard.prepareNullDevice() == 0, "pin startup null device before enrollment");
		int error;
		if (scenario == ChildCase::MissingLegacyAuthority) {
			error = guard.prepareExecutionSupervisor(StartupProtectedGeneration{});
		} else {
			int reports[2];
			check(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, reports) == 0, "create birth endpoints");
			FD receiver(reports[0]);
			StartupBirthReport report{FD(reports[1])};
			error = guard.prepareExecutionSupervisor(StartupComposefsGeneration{},
				SupervisorMemoryMode::WriteOnly, false, &report);
			char byte;
			check(!report.channel && recv(receiver.fd(), &byte, 1, MSG_DONTWAIT) == 0,
				"early refusal consumes the report and closes the sender");
		}
		check(error == -ENODATA && !guard,
			"refuse supervisor enrollment without a selected image");
		check(guard.allowReady() == -ENOENT, "refused enrollment cannot release the startup child");
		check(waitpid(child, &status, WNOHANG) < 0 && errno == ECHILD,
			"enrollment refusal reaps the waiting child");
	} else if (scenario == ChildCase::ExtraThread) {
		check(guard.allowReady() == -EBUSY && !guard, "refuse multithreaded child before release");
		check(waitpid(child, &status, WNOHANG) < 0 && errno == ECHILD, "reap rejected multithreaded child");
	} else if (scenario == ChildCase::ExitEarly) {
		check(kill(child, SIGKILL) == 0, "end child before release");
		siginfo_t observed{};
		check(waitid(P_PID, child, &observed, WEXITED | WNOWAIT) == 0 && observed.si_pid == child,
			"observe exited child without reaping");
		check(guard.allowReady() == -EPIPE && !guard, "reject a dead child with an open peer");
		check(waitpid(child, &status, WNOHANG) < 0 && errno == ECHILD, "guard reaped the refused child");
	} else {
		check(guard.allowReady() == 0 && !guard, "release the authenticated live child");
		check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
			"child received the expected release byte");
	}
}

int main() {
	alarm(10);
	const struct ucred self{getpid(), getuid(), getgid()};
	check(receive("?", self) == -EPROTO, "reject wrong marker");
	check(receive("..", self) == -EPROTO, "reject excess payload");
	check(receive(nullptr, self) == -ECONNRESET, "reject EOF");
	check(receive(".", self, false) == -EPROTO, "require credentials");
	check(receive(".", {self.pid + 1, self.uid, self.gid}) == -EPERM, "reject wrong process");
	check(receive(".", {self.pid, self.uid ^ 1u, self.gid}) == -EPERM, "reject wrong user");
	check(receive(".", {self.pid, self.uid, self.gid ^ 1u}) == -EPERM, "reject wrong group");
	rejectRights(false);
	rejectRights(true);
	guardedChild(ChildCase::Release);
	guardedChild(ChildCase::ExitEarly);
	guardedChild(ChildCase::ExtraThread);
	guardedChild(ChildCase::MissingSupervisorAuthority);
	guardedChild(ChildCase::MissingLegacyAuthority);
	std::puts("PASS: protected startup credentials, descriptor cleanup and direct-child lifetime");
}
