// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/startup-readiness.hpp>
#include <sys/syscall.h>
#include <sys/stat.h>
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

static void guardedChild(bool exitEarly, bool extraThread = false) {
	int pair[2];
	makePair(pair, true);
	FD server(pair[0]), peer(pair[1]);
	pid_t child = fork();
	check(child >= 0, "fork readiness child");
	if (!child) {
		close(server.fd());
		std::thread worker;
		if (extraThread) worker = std::thread([] { for (;;) pause(); });
		if (write(peer.fd(), ".", 1) != 1) _exit(1);
		char release = 0;
		_exit(read(peer.fd(), &release, 1) == 1 && release == '.' ? 0 : 1);
	}
	// Keep a copy of the peer open for the exit case. The socket alone will
	// remain writable after child death and cannot prove its lifetime.
	if (!exitEarly) peer = FD();
	StartupComposefsChild guard;
	check(StartupComposefsChild::adopt(child, server.fd(), guard) == 0, "pin direct child");
	check(receiveStartupReadiness(server.fd(), {child, getuid(), getgid()}) == 0, "authenticate child after fork");
	int enabled = -1;
	socklen_t length = sizeof(enabled);
	check(getsockopt(server.fd(), SOL_SOCKET, SO_PASSCRED, &enabled, &length) == 0 && !enabled,
		"restore socket before subsequent handoff");
	int status;
	if (extraThread) {
		check(guard.allowReady() == -EBUSY && !guard, "refuse multithreaded child before release");
		check(waitpid(child, &status, WNOHANG) < 0 && errno == ECHILD, "reap rejected multithreaded child");
	} else if (exitEarly) {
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

static void enrollment() {
	using Capture = InitialImageMemoryCapture;
	int gate[2];
	check(pipe2(gate, O_CLOEXEC) == 0, "hold enrollment subject");
	pid_t child = fork();
	check(child >= 0, "fork enrollment subject");
	if (!child) {
		close(gate[1]);
		char byte;
		_exit(read(gate[0], &byte, 1) == 0 ? 0 : 1);
	}
	close(gate[0]);
	FD lifetime(syscall(SYS_pidfd_open, child, 0));
	check(lifetime.fd() >= 0, "pin enrollment subject");
	const struct ucred self{getpid(), getuid(), getgid()};
	Capture::Enrollment request{4, child, {1}};
	FD initial, replacement;
	auto enroll = [&](int socket, const struct ucred& peer) {
		return Capture::enroll(socket, peer, request, lifetime.fd(), initial, replacement);
	};
	request.nativeProcess++;
	check(enroll(-1, self) == -ESTALE, "reject mismatched lifetime before exchange");
	request.nativeProcess = child;
	enum Reply { Good, WrongManifest, Duplicate, Short, Extra, NotSocket, Control, ExitDuringExchange };
	for (Reply reply : {Good, WrongManifest, Duplicate, Short, Extra, NotSocket, Control, ExitDuringExchange}) {
		int pair[2];
		auto make = [&] {
			check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair), "create supervisor pair");
		};
		make();
		FD client(pair[0]), server(pair[1]);
		make();
		FD a(pair[0]), watchA(pair[1]);
		make();
		FD b(pair[0]), watchB(pair[1]);
		auto wrong = self;
		wrong.pid = child + 1;
		check(enroll(client.fd(), wrong) == -EPERM, "reject foreign supervisor");
		std::thread supervisor([&] {
			Capture::Enrollment echo{};
			iovec data{&echo, sizeof(echo)};
			alignas(cmsghdr) char buffer[CMSG_SPACE(3 * sizeof(int))]{};
			msghdr packet{};
			packet.msg_iov = &data;
			packet.msg_iovlen = 1;
			packet.msg_control = buffer;
			packet.msg_controllen = sizeof(buffer);
			check(recvmsg(server.fd(), &packet, MSG_CMSG_CLOEXEC) == sizeof(echo) &&
				!(packet.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
				!std::memcmp(&echo, &request, sizeof(echo)), "exact enrollment request");
			auto* header = CMSG_FIRSTHDR(&packet);
			check(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
				header->cmsg_len == CMSG_LEN(sizeof(int)) && !CMSG_NXTHDR(&packet, header), "one child pidfd");
			int fd;
			std::memcpy(&fd, CMSG_DATA(header), sizeof(fd));
			FD received(fd);
			struct stat before{}, after{};
			check(!fstat(lifetime.fd(), &before) && !fstat(fd, &after) &&
				before.st_dev == after.st_dev && before.st_ino == after.st_ino, "original child lifetime");
			if (reply == ExitDuringExchange) {
				close(gate[1]);
				return;
			}
			if (reply == WrongManifest) echo.manifest.back() ^= 1;
			int channels[] = {a.fd(), b.fd(), a.fd()};
			if (reply == Duplicate) channels[1] = a.fd();
			if (reply == NotSocket) channels[1] = lifetime.fd();
			if (reply == Control) channels[1] = client.fd();
			const size_t bytes = (reply == Short ? 1 : reply == Extra ? 3 : 2) * sizeof(int);
			packet.msg_controllen = CMSG_SPACE(bytes);
			header->cmsg_len = CMSG_LEN(bytes);
			std::memcpy(CMSG_DATA(header), channels, bytes);
			check(sendmsg(server.fd(), &packet, MSG_NOSIGNAL) == sizeof(echo), "send enrollment response");
		});
		const int result = enroll(client.fd(), self);
		supervisor.join();
		if (reply == Good) {
			check(!result && fcntl(initial.fd(), F_GETFD) == FD_CLOEXEC &&
				fcntl(replacement.fd(), F_GETFD) == FD_CLOEXEC, "publish both close-on-exec channels");
			check(enroll(client.fd(), self) == -EBUSY, "preserve existing enrollment");
			initial = FD();
			replacement = FD();
		} else if (reply == ExitDuringExchange) {
			check(result == -ESRCH && initial.fd() < 0 && replacement.fd() < 0,
				"abandon the exchange when the child exits with a live supervisor");
		} else {
			int expected = reply == Duplicate || reply == Control ? -EINVAL : reply == NotSocket ? -ENOTSOCK : -EPROTO;
			check(result == expected && initial.fd() < 0 && replacement.fd() < 0, "reject whole invalid pair");
		}
		a = FD();
		b = FD();
		char byte;
		check(!recv(watchA.fd(), &byte, 1, MSG_DONTWAIT) && !recv(watchB.fd(), &byte, 1, MSG_DONTWAIT),
			"no channel copies leaked");
	}
	int status;
	check(waitpid(child, &status, 0) == child && status == 0, "reap enrollment subject");
	check(enroll(-1, self) == -ESRCH, "refuse dead enrollment subject");
}

int main() {
	alarm(10);
	enrollment();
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
	guardedChild(false);
	guardedChild(true);
	guardedChild(false, true);
	std::puts("PASS: protected startup credentials, descriptor cleanup and direct-child lifetime");
}
