// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <cstdlib>
#include <cstring>
#include <sys/syscall.h>
#include <darlingserver/supervisor-packet.hpp>
#include <sys/wait.h>

using namespace DarlingServer;
using Capture = InitialImageMemoryCapture;

static void check(bool condition) {
	if (!condition) std::abort();
}
static void reap(pid_t pid) {
	int status;
	check(waitpid(pid, &status, 0) == pid && status == 0);
}
static FD pin(pid_t pid) {
	FD result(syscall(SYS_pidfd_open, pid, 0));
	check(result.fd() >= 0);
	return result;
}
enum class Case { Valid, WrongManifest, WrongLauncher, WrongChild, WrongLifetime, MissingCredentials };

static void exchange(pid_t child, Case mode) {
	const ucred launcher{getpid(), getuid(), getgid()};
	auto parent = pin(launcher.pid);
	auto subject = pin(child);
	Capture::Enrollment offer{4, child, {0x49}};
	// The launcher creates the fixture connection so the supervisor sees
	// its real SO_PEERCRED. Authenticate the reply using per-packet credentials.
	int pair[2], enable = 1;
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
	if (mode != Case::MissingCredentials)
		check(!setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
	check(!setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
	auto service = fork();
	check(service >= 0);
	if (!service) {
		alarm(5);
		close(pair[1]);
		FD client(pair[0]);
		auto expected = offer;
		auto peer = launcher;
		if (mode == Case::WrongManifest) expected.manifest[0]++;
		if (mode == Case::WrongLauncher) peer.uid++;
		if (mode == Case::WrongChild) subject = pin(launcher.pid);
		ExternalSupervisor session(peer, expected, std::move(parent), std::move(subject));
		pollfd input{client.fd(), POLLIN, 0};
		check(poll(&input, 1, 2000) == 1);
		int result = session.enroll(std::move(client));
		check(session.enroll(FD()) == -EALREADY);
		if (mode == Case::Valid) {
			check(!result && !session.status());
			char a, b;
			check(read(session.initial(), &a, 1) == 1 && a == 'a');
			check(read(session.replacement(), &b, 1) == 1 && b == 'b');
		} else {
			check(result == (mode == Case::WrongLauncher ? -EPERM :
				mode == Case::MissingCredentials ? -EPROTO : -ESTALE));
			check(session.initial() < 0 && session.replacement() < 0);
		}
		_exit(0);
	}
	close(pair[0]);
	FD control(pair[1]);
	auto expected = offer;
	iovec body{&offer, sizeof(offer)};
	alignas(cmsghdr) char data[CMSG_SPACE(2 * sizeof(int)) + CMSG_SPACE(sizeof(ucred))]{};
	msghdr packet{};
	packet.msg_iov = &body;
	packet.msg_iovlen = 1;
	packet.msg_control = data;
	packet.msg_controllen = CMSG_SPACE(sizeof(int));
	auto* header = CMSG_FIRSTHDR(&packet);
	header->cmsg_level = SOL_SOCKET;
	header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(sizeof(int));
	int descriptor = mode == Case::WrongLifetime ? parent.fd() : subject.fd();
	std::memcpy(CMSG_DATA(header), &descriptor, sizeof(descriptor));
	check(sendmsg(control.fd(), &packet, MSG_NOSIGNAL) == sizeof(offer));
	packet.msg_controllen = sizeof(data);
	offer = {};
	auto count = recvmsg(control.fd(), &packet, MSG_CMSG_CLOEXEC);
	if (mode == Case::Valid) {
		FD first, second;
		const ucred supervisor{service, getuid(), getgid()};
		check(!decodeSupervisorPacket(packet, count, sizeof(offer), 2, supervisor, first, second));
		check(!std::memcmp(&offer, &expected, sizeof(offer)));
		check(!Capture::prepareChannelPair(first.fd(), second.fd(), supervisor));
		check(send(first.fd(), "a", 1, MSG_NOSIGNAL) == 1);
		check(send(second.fd(), "b", 1, MSG_NOSIGNAL) == 1);
	} else check(count == 0 || (count < 0 && errno == ECONNRESET));
	reap(service);
}

int main() {
	alarm(15);
	int gate[2];
	check(!pipe2(gate, O_CLOEXEC));
	auto child = fork();
	check(child >= 0);
	if (!child) {
		close(gate[1]);
		char byte;
		_exit(read(gate[0], &byte, 1) == 0 ? 0 : 1);
	}
	close(gate[0]);
	auto lifetime = pin(child);
	check(ExecNativeObservers::inspect(lifetime.fd(), child, child) == -ESTALE);
	for (auto mode : {Case::Valid, Case::WrongManifest, Case::WrongLauncher,
		Case::WrongChild, Case::WrongLifetime, Case::MissingCredentials}) exchange(child, mode);
	close(gate[1]);
	reap(child);
	check(ExecNativeObservers::inspect(lifetime.fd(), child, getpid()) == -ESRCH);
}
