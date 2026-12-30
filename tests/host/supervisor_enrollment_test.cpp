// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-enrollment.hpp>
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

int main() {
	alarm(10);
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
	SupervisorEnrollment request{4, child, {1}};
	FD initial, replacement;
	auto enroll = [&](int socket, const struct ucred& peer) {
		return SupervisorTransport::enroll(socket, peer, request, lifetime.fd(), initial, replacement);
	};
	request.nativeProcess++;
	check(enroll(-1, self) == -ESTALE, "reject mismatched lifetime before exchange");
	request.nativeProcess = child;
	enum Reply { Good, UnexpectedEscrow, MissingEscrow, WrongManifest, Duplicate, Short, Extra, NotSocket, Control, ClosedInitial, ExitDuringExchange };
	for (Reply reply : {Good, UnexpectedEscrow, MissingEscrow, WrongManifest, Duplicate, Short, Extra, NotSocket, Control, ClosedInitial, ExitDuringExchange}) {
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
			SupervisorEnrollment echo{};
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
			if (reply == UnexpectedEscrow) echo.format = supervisorEscrowReply;
			if (reply == WrongManifest) echo.manifest.back() ^= 1;
			if (reply == ClosedInitial) check(!shutdown(watchA.fd(), SHUT_WR), "retire initial reply path");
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
		const int result = SupervisorTransport::enroll(client.fd(), self, request, lifetime.fd(),
			initial, replacement, reply == MissingEscrow);
		supervisor.join();
		if (reply == Good) {
			check(!result && fcntl(initial.fd(), F_GETFD) == FD_CLOEXEC &&
				fcntl(replacement.fd(), F_GETFD) == FD_CLOEXEC, "publish both close-on-exec channels");
			check(enroll(client.fd(), self) == -EBUSY, "preserve existing enrollment");
			check(!shutdown(watchB.fd(), SHUT_WR), "retire replacement reply path after enrollment");
			check(SupervisorTransport::prepareChannelPair(initial.fd(), replacement.fd(), self) == -EPIPE,
				"refuse a retired channel even while the supervisor is alive");
			initial = FD();
			replacement = FD();
		} else if (reply == ClosedInitial) {
			check(result == -EPIPE && !initial && !replacement, "reject a retired initial reply path");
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
