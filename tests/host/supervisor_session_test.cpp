// SPDX-License-Identifier: GPL-3.0-or-later
// Three unprivileged processes exercise the service and launcher wire paths.
// The fixture provides a separate launch record before enrollment.
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <cstdlib>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

using namespace DarlingServer;
using Protocol = SupervisorStandardProtocol;
enum class Case { Normal, WrongAttempt, WrongPhase, ExtraRight, Replay, ConfirmFirst, Exited };

static void check(bool ok) { if (!ok) std::abort(); }
static FD pin(pid_t pid) {
	FD fd(syscall(SYS_pidfd_open, pid, 0));
	check(fd.fd() >= 0);
	return fd;
}
static void reap(pid_t pid) {
	int status;
	check(waitpid(pid, &status, 0) == pid && status == 0);
}
static void ready(int fd) {
	pollfd p{fd, POLLIN, 0};
	check(poll(&p, 1, 3000) == 1 && (p.revents & POLLIN));
}
static void pair(int (&fds)[2]) {
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds));
	int enable = 1;
	for (int fd : fds) check(!setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
}
static Protocol::Binding binding(pid_t child, uint32_t phase, uint64_t attempt = 7) {
	return {3, child, 91, attempt, attempt, phase, 0};
}

static void launcher(int fixture, const ucred& supervisor, Case scenario) {
	int gate[2];
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, gate));
	FD source(open("/dev/null", O_RDWR | O_CLOEXEC));
	check(source.fd() > 2);
	auto child = fork();
	check(child >= 0);
	if (!child) {
		close(gate[1]);
		close(fixture);
		if (dup2(source.fd(), 0) != 0 || dup3(source.fd(), 1, O_CLOEXEC) != 1 || close(2)) _exit(2);
		close(source.fd());
		check(write(gate[0], ".", 1) == 1);
		char byte;
		check(read(gate[0], &byte, 1) == 0);
		_exit(0);
	}
	close(gate[0]);
	char ack;
	check(read(gate[1], &ack, 1) == 1);
	auto lifetime = pin(child);
	int channel[2];
	pair(channel);
	check(!sendSupervisorPacket(fixture, &child, sizeof(child), &channel[0], 1));
	close(channel[0]);
	FD control(channel[1]);
	SupervisorEnrollment offer{4, child, {0x49}};
	int descriptor = lifetime.fd();
	check(!sendSupervisorPacket(control.fd(), &offer, sizeof(offer), &descriptor, 1));
	ready(control.fd());
	SupervisorEnrollment echo{};
	FD first, second;
	check(!receiveSupervisorPacket(control.fd(), supervisor, &echo, sizeof(echo), 2, first, second));
	check(!std::memcmp(&offer, &echo, sizeof(echo)));
	check(!SupervisorTransport::prepareChannelPair(first.fd(), second.fd(), supervisor));
	auto phase = [&](uint32_t kind, uint64_t sequence) {
		Protocol::Request request{};
		Protocol::Response response{};
		check(!Protocol::encode(binding(child, kind, sequence), request));
		bool started = false;
		SupervisorTransport::Reply reply;
		auto result = SupervisorTransport::exchange(NativeWorkContext{}, second.fd(), supervisor,
			&request, sizeof(request), &response, sizeof(response), 0, descriptor, reply, started);
		check(!SupervisorTransport::supervisorStatus(reply.peer.fd()) && !reply.first && !reply.second);
		check(started && result.succeeded());
		Protocol::Slots slots{};
		check(!Protocol::decode(request, response, slots));
		struct stat st{};
		check(!fstat(source.fd(), &st));
		for (unsigned i : {0u, 1u}) {
			check(slots[i].present && slots[i].inode == st.st_ino && slots[i].device == st.st_dev &&
				slots[i].mode == st.st_mode && slots[i].specialDevice == st.st_rdev &&
				slots[i].statusFlags == static_cast<unsigned>(fcntl(source.fd(), F_GETFL)));
		}
		check(slots[0].descriptorFlags == 0 && slots[1].descriptorFlags == DSERVER_EXEC_STANDARD_CLOEXEC);
		check(!slots[2].present);
	};
	if (scenario == Case::Normal || scenario == Case::Replay) phase(dserver_exec_startup_admit, 7);
	if (scenario == Case::Normal) {
		phase(dserver_exec_startup_confirm, 7);
		phase(dserver_exec_startup_admit, 9);
	} else {
		if (scenario == Case::Exited) {
			close(gate[1]);
			reap(child);
		}
		Protocol::Request request{};
		const bool confirm = scenario == Case::WrongPhase || scenario == Case::ConfirmFirst;
		check(!Protocol::encode(binding(child, confirm ? dserver_exec_startup_confirm : dserver_exec_startup_admit,
			scenario == Case::WrongAttempt ? 8 : 7), request));
		check(!sendSupervisorPacket(second.fd(), &request, sizeof(request), &descriptor, scenario == Case::ExtraRight));
		char byte;
		int count = recv(second.fd(), &byte, 1, 0);
		check(!count || (count < 0 && errno == ECONNRESET));
	}
	if (scenario != Case::Exited) {
		close(gate[1]);
		reap(child);
	}
}

static void run(Case scenario) {
	int link[2];
	pair(link);
	ucred supervisor{getpid(), getuid(), getgid()};
	auto server = fork();
	check(server >= 0);
	if (!server) {
		alarm(6);
		close(link[0]);
		launcher(link[1], supervisor, scenario);
		_exit(0);
	}
	close(link[1]);
	FD fixture(link[0]), control, extra;
	ready(fixture.fd());
	pid_t child = -1;
	const ucred sender{server, getuid(), getgid()};
	check(!receiveSupervisorPacket(fixture.fd(), sender, &child, sizeof(child), 1, control, extra));
	ExternalSupervisor service(sender, {4, child, {0x49}}, pin(server), pin(child));
	const auto admit = binding(child, dserver_exec_startup_admit);
	check(service.respondStandards(admit) == -ENOTCONN);
	ready(control.fd());
	check(!service.enroll(std::move(control)));
	auto respond = [&](Protocol::Binding expected) {
		ready(service.replacement());
		return service.respondStandards(expected);
	};
	if (scenario == Case::Normal || scenario == Case::Replay) check(!respond(admit));
	if (scenario == Case::Normal) {
		check(!respond(binding(child, dserver_exec_startup_confirm)));
		check(!respond(binding(child, dserver_exec_startup_admit, 9)));
	} else {
		auto expected = scenario == Case::ConfirmFirst ? binding(child, dserver_exec_startup_confirm) : admit;
		const int error = scenario == Case::Exited ? -ESRCH : scenario == Case::Replay ? -ESTALE : -EPROTO;
		check(respond(expected) == error);
		check(service.initial() < 0 && service.replacement() < 0 && service.status() == -ENOTCONN);
		check(service.respondStandards(admit) == -ENOTCONN);
	}
	reap(server);
}

int main() {
	alarm(15);
	for (auto scenario : {Case::Normal, Case::WrongAttempt, Case::WrongPhase, Case::ExtraRight,
		Case::Replay, Case::ConfirmFirst, Case::Exited}) run(scenario);
}
