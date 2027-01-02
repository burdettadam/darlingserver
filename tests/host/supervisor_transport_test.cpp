// SPDX-License-Identifier: GPL-3.0-or-later
// Real capture transport with an inert test descriptor. No address space,
// protected installation or loader participates.
#include <darlingserver/capture-policy.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <darlingserver/native-standard-descriptors.h>
#include <darlingserver/supervisor-issued-standards.hpp>
#include <cstdlib>
#include <sys/syscall.h>
#include <thread>
#include <sys/resource.h>
#include <sys/wait.h>

using namespace DarlingServer;
static void check(bool ok) { if (!ok) std::abort(); }

// Reject extra rights without publishing or retaining their descriptors.
static void unexpectedDescriptor(bool peer) {
	int pair[2];
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
	FD client(pair[0]), server(pair[1]);
	const int enable = 1;
	if (peer) {
#if defined(SO_PASSPIDFD) && defined(SCM_PIDFD)
		if (setsockopt(client.fd(), SOL_SOCKET, SO_PASSPIDFD, &enable, sizeof(enable))) {
			check(errno == ENOPROTOOPT);
			return;
		}
#else
		return;
#endif
	}
	check(!setsockopt(client.fd(), SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
	char byte = 'x';
	const int right = server.fd();
	check(!sendSupervisorPacket(server.fd(), &byte, sizeof(byte), &right, peer ? 0 : 1));
	// Single-threaded here. The next installed descriptor must be gone
	// immediately after receive returns, even while the socket stays open.
	const int slot = dup(client.fd());
	check(slot >= 0 && !close(slot));
	FD first, second;
	check(receiveSupervisorPacket(client.fd(), {getpid(), getuid(), getgid()}, &byte,
		sizeof(byte), 0, first, second) == -EPROTO);
	check(!first && !second);
	check(fcntl(slot, F_GETFD) == -1 && errno == EBADF);
}

// Exercise real SCM_RIGHTS delivery into vacant standard slots, then
// force the second relocation to fail after the first one succeeded.
static void closedSlots() {
	auto child = fork();
	check(child >= 0);
	if (!child) {
		for (int fd : {0, 1, 2})
			if (fcntl(fd, F_GETFD) < 0) check(open("/dev/null", O_RDWR | O_CLOEXEC) == fd);
		int pair[2], enable = 1;
		check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
		check(!setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
		int spare = fcntl(pair[0], F_DUPFD_CLOEXEC, 3);
		check(spare >= 3 && !close(spare));
		close(0);
		close(1);
		const ucred peer{getpid(), getuid(), getgid()};
		for (bool exhaust : {false, true}) {
			if (exhaust) {
				auto high = static_cast<rlim_t>(spare + 1);
				struct rlimit limit{high, high};
				check(!setrlimit(RLIMIT_NOFILE, &limit));
			}
			char byte = 's';
			check(!sendSupervisorPacket(pair[1], &byte, 1, pair, 2));
			FD first, second;
			int error = receiveSupervisorPacket(pair[0], peer, &byte, 1, 2, first, second);
			if (exhaust) {
				check(error == -EMFILE && !first && !second);
				check(fcntl(spare, F_GETFD) == -1 && errno == EBADF);
			} else {
				check(!error && first.fd() >= 3 && second.fd() >= 3);
				check(fcntl(first.fd(), F_GETFD) == FD_CLOEXEC && fcntl(second.fd(), F_GETFD) == FD_CLOEXEC);
			}
			for (int fd : {0, 1}) check(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
		}
		_exit(0);
	}
	int status;
	check(waitpid(child, &status, 0) == child && status == 0);
}

static void closedThreeSlots() {
    const pid_t child = fork(); check(child >= 0);
    if (!child) {
        for (int fd : {0, 1, 2})
            if (fcntl(fd, F_GETFD) < 0) check(open("/dev/null", O_RDWR | O_CLOEXEC) == fd);
        int pair[2], enable = 1;
        check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
        check(!setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
        // Inherited descriptors can separate the first two free slots.
        // Reserve both so only the third relocation runs out of space.
        const int first = fcntl(pair[0], F_DUPFD_CLOEXEC, 3);
        const int second = fcntl(pair[0], F_DUPFD_CLOEXEC, 3);
        check(first >= 3 && second > first);
        check(!close(first) && !close(second));
        for (int fd : {0, 1, 2}) check(!close(fd));
        const auto high = static_cast<rlim_t>(second) + 1;
        const struct rlimit limit{high, high};
        check(!setrlimit(RLIMIT_NOFILE, &limit));
        char byte = '3'; const int rights[3]{pair[0], pair[1], pair[0]};
        check(!sendSupervisorPacket3(pair[1], &byte, 1, rights, 3));
        std::array<FD, 3> output;
        check(receiveSupervisorPacket3(pair[0], {getpid(), getuid(), getgid()}, &byte, 1, 3, output) == -EMFILE);
        for (const auto& owner : output) check(owner.fd() < 0);
        for (int fd : {0, 1, 2, first, second}) check(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
        _exit(0);
    }
    int status; check(waitpid(child, &status, 0) == child && status == 0);
}

static void issuedStandardsPackets() {
    using Issued = SupervisorIssuedStandards;
    const SupervisorStandardProtocol::Binding admit{3, getpid(), 17, 3, 3, dserver_exec_startup_admit, 0};
    Issued::Frame frame{}, ack{};
    check(Issued::encode(admit, dserver_exec_standard_plan_repair, 7, frame) == -EOPNOTSUPP);
    check(Issued::encode(admit, dserver_exec_standard_plan_preserve, 8, frame) == -EINVAL);
    check(!Issued::encodeRepair(admit, frame) && !Issued::validateRepair(frame, admit));
    check(Issued::validate(frame, admit, dserver_exec_standard_plan_preserve, 7) == -ESTALE);
    frame.openMask = htole32(3);
    check(Issued::validateRepair(frame, admit) == -ESTALE);
    check(!Issued::encode(admit, dserver_exec_standard_plan_preserve, 7, frame));
    check(Issued::validateRepair(frame, admit) == -ESTALE);
    int pair[2], enable = 1;
    check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
    FD client(pair[0]), server(pair[1]), inert(open("/dev/null", O_RDWR | O_CLOEXEC));
    for (int fd : pair) check(!setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
    const ucred peer{getpid(), getuid(), getgid()};
    // Repeated borrowed sender numbers intentionally issue distinct owned
    // aliases of one OFD. Slot aliasing is legitimate, not duplicate ownership.
    const int rights[3]{inert.fd(), inert.fd(), inert.fd()};
    for (uint32_t mask = 0; mask <= 7; ++mask) {
        check(!Issued::encode(admit, dserver_exec_standard_plan_preserve, mask, frame));
        check(Issued::valid(frame) && Issued::count(mask) <= 3);
        check(!sendSupervisorPacket3(server.fd(), &frame, sizeof(frame), rights, Issued::count(mask)));
        std::array<FD, 3> received;
        check(!receiveSupervisorPacket3(client.fd(), peer, &ack, sizeof(ack), Issued::count(mask), received));
        check(!Issued::validate(ack, admit, dserver_exec_standard_plan_preserve, mask));
        for (unsigned i = 0; i < received.size(); ++i) {
            if (i >= Issued::count(mask)) { check(!received[i]); continue; }
            check(received[i].fd() > 2 && fcntl(received[i].fd(), F_GETFD) == FD_CLOEXEC);
            for (unsigned j = 0; j < i; ++j) check(received[i].fd() != received[j].fd());
        }
        check(!sendSupervisorPacket3(client.fd(), &ack, sizeof(ack)));
        std::array<FD, 3> noRights;
        check(!receiveSupervisorPacket3(server.fd(), peer, &ack, sizeof(ack), 0, noRights));
        check(!Issued::validate(ack, admit, dserver_exec_standard_plan_preserve, mask));
    }
    auto wrong = frame;
    wrong.attempt = htole64(le64toh(frame.attempt) + 1);
    check(!Issued::valid(wrong) && Issued::validate(wrong, admit, dserver_exec_standard_plan_preserve, 7) == -ESTALE);
    wrong = frame; wrong.format = htole32(7); check(!Issued::valid(wrong));
    wrong = frame; wrong.openMask = htole32(8); check(!Issued::valid(wrong));
    check(sendSupervisorPacket(server.fd(), &frame, sizeof(frame), rights, 3) == -EINVAL);
    check(sendSupervisorPacket3(server.fd(), &frame, sizeof(frame), rights, 4) == -EINVAL);
    // Every rejection must close all installed rights and preserve outputs.
    for (unsigned failure = 0; failure < 8; ++failure) {
        std::array<FD, 3> output;
        if (failure == 5) output[2] = FD(dup(inert.fd()));
        std::array<bool, 256> before{};
        for (unsigned fd = 0; fd < before.size(); ++fd) before[fd] = fcntl(fd, F_GETFD) >= 0;
        if (failure == 6) {
            const int disabled = 0;
            check(!setsockopt(client.fd(), SOL_SOCKET, SO_PASSCRED, &disabled, sizeof(disabled)));
        }
        check(!sendSupervisorPacket3(server.fd(), &frame, sizeof(frame), rights, 3));
        ucred expected = peer;
        if (failure == 1) ++expected.pid;
        int error;
        if (failure == 0) {
            FD first, second;
            error = receiveSupervisorPacket(client.fd(), peer, &ack, sizeof(ack), 2, first, second);
            check(!first && !second);
        } else if (failure == 7) {
            iovec payload{&ack, sizeof(ack)};
            alignas(cmsghdr) char control[CMSG_SPACE(3 * sizeof(int)) + CMSG_SPACE(sizeof(ucred))]{};
            msghdr packet{}; packet.msg_iov = &payload; packet.msg_iovlen = 1;
            packet.msg_control = control; packet.msg_controllen = sizeof(control);
            const auto size = recvmsg(client.fd(), &packet, MSG_DONTWAIT);
            check(size == static_cast<ssize_t>(sizeof(ack)));
            error = decodeSupervisorPacketN(packet, size, sizeof(ack), 3, peer, output);
        } else error = receiveSupervisorPacket3(client.fd(), expected, &ack,
            failure == 2 ? sizeof(ack) - 1 : sizeof(ack), failure == 3 ? 2 : failure == 4 ? 0 : 3, output);
        check(error == (failure == 5 ? -EBUSY : -EPROTO));
        if (failure == 6) check(!setsockopt(client.fd(), SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
        check(!output[0] && !output[1] && (bool(output[2]) == (failure == 5)));
        for (unsigned fd = 0; fd < before.size(); ++fd) check((fcntl(fd, F_GETFD) >= 0) == before[fd]);
    }
    check(!sendSupervisorPacket3(server.fd(), &frame, sizeof(frame), rights, 3));
    std::array<FD, 3> aliases;
    check(!receiveSupervisorPacket3(client.fd(), peer, &ack, sizeof(ack), 3, aliases));
    for (const auto& owner : aliases) check(!dserver_native_standard_verify_alias(inert.fd(), owner.fd()));
}

static void policyCancellation() {
	int pair[2];
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
	FD service(pair[0]), peer(pair[1]);
	const auto budget = NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(2));
	for (bool revision : {false, true}) {
		int pipe[2];
		check(!pipe2(pipe, O_CLOEXEC | O_NONBLOCK));
		FD watch(pipe[0]), trigger(pipe[1]);
		SupervisorTransport::PolicyWatches policy{revision ? watch.fd() : -1, revision ? -1 : watch.fd()};
		auto wait = [&](short events) {
			return SupervisorTransport::waitCapture(budget, service.fd(), -1, -1, events, -1, -1, -1, policy);
		};
		check(wait(POLLOUT).succeeded());
		check(write(trigger.fd(), "x", 1) == 1);
		check(wait(POLLIN).error == -ESTALE);
		check(send(peer.fd(), "y", 1, 0) == 1);
		check(wait(POLLIN).error == -ESTALE && wait(POLLOUT).error == -ESTALE);
		char byte;
		check(read(watch.fd(), &byte, 1) == 1 && byte == 'x');
		check(recv(service.fd(), &byte, 1, MSG_DONTWAIT) == 1 && byte == 'y');
	}
}

static void captureActivity() {
	int sockets[2], pipe[2];
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sockets));
	check(!pipe2(pipe, O_CLOEXEC | O_NONBLOCK));
	FD channel(sockets[0]), peer(sockets[1]), watch(pipe[0]), trigger(pipe[1]);
	bool cancelled = false;
	const auto budget = NativeWorkContext([&] { return cancelled; })
		.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(2));
	auto wait = [&](auto service) {
		return SupervisorTransport::waitCapture(budget, channel.fd(), -1, -1, POLLIN,
			-1, -1, -1, {-1, watch.fd()}, {[](void* data) {
				return (*static_cast<decltype(service)*>(data))();
			}, &service});
	};

	// With no other worker, only the second idle slice can queue the reply.
	int calls = 0;
	check(wait([&] {
		if (++calls == 2) check(send(peer.fd(), "y", 1, 0) == 1);
		return 0;
	}).succeeded());
	check(calls == 2);
	// Keep this same packet ready throughout. Neither a service error nor
	// retirement during service can publish readiness.
	check(wait([] { return -EIO; }).error == -EIO);
	check(wait([&] { cancelled = true; return 0; }).stop == NativeWorkStop::Cancelled);
	auto unexpected = []() -> int { std::abort(); };
	check(wait(unexpected).stop == NativeWorkStop::Cancelled);
	cancelled = false;
	check(wait([&] {
		check(write(trigger.fd(), "x", 1) == 1);
		return 0;
	}).error == -ESTALE);
	check(wait(unexpected).error == -ESTALE);
	char byte;
	check(read(watch.fd(), &byte, 1) == 1 && byte == 'x');
	check(!shutdown(peer.fd(), SHUT_RDWR));
	check(wait(unexpected).error == -EPIPE);
	check(recv(channel.fd(), &byte, 1, 0) == 1 && byte == 'y');
}

#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
static void restorationExchange() {
    using Wire = SupervisorForkProtocol;
    SupervisorStandardProtocol::Binding parent{};
    parent.nativeProcess = getpid();
    parent.processIdentity = 11;
    parent.imageSequence = parent.attempt = 1;
    parent.phase = dserver_exec_startup_admit;
    const ucred peer{getpid(), getuid(), getgid()};
    FD lifetime(syscall(SYS_pidfd_open, getpid(), 0));
    check(lifetime.fd() >= 3);
    const Wire::TerminalNumbers slots{4,5,6};
    constexpr auto op = Wire::selectedOperation;
    enum Scenario { Valid, Stale, ExtraRight, OldReceipt };
    for (auto scenario : {Valid, Stale, ExtraRight, OldReceipt}) {
        int pair[2];
        check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
        FD client(pair[0]), server(pair[1]);
        std::thread responder([&] {
            Wire::Frame request{};
            check(recv(server.fd(), &request, sizeof(request), MSG_TRUNC) == sizeof(request));
            check(!Wire::match(request, parent, 7, op, Wire::Phase::ConfirmRestoration));
            Wire::RestorationReceipt response{};
            check(!Wire::encodeTerminals(parent, 7, scenario == Stale ? op+1 : op, slots, response));
            FD inert(open("/dev/null", O_RDONLY | O_CLOEXEC));
            const int extra = inert.fd();
            if (scenario == OldReceipt) {
                Wire::TerminalReceipt old{};
                check(!Wire::encode(parent, 7, op, Wire::Phase::TerminalDelivered, old.binding));
                check(!sendSupervisorPacket(server.fd(), &old, sizeof(old)));
            } else {
                check(!sendSupervisorPacket(server.fd(), &response, sizeof(response),
                    scenario == ExtraRight ? &extra : nullptr, scenario == ExtraRight ? 1 : 0));
            }
        });
        bool started = false;
        Wire::RestorationReceipt receipt{};
        auto outcome = SupervisorTransport::confirmRestoration({}, client.fd(), peer, parent,
            7, op, lifetime.fd(), slots, receipt, started);
        responder.join();
        check(started && outcome.succeeded() == (scenario == Valid));
        if (scenario == Valid) check(!Wire::matchRestoration(receipt, parent, 7, op, slots));
        else {
            const Wire::RestorationReceipt empty{};
            check(!std::memcmp(&receipt, &empty, sizeof(receipt)));
        }
    }
}
#endif

// Exercise the installed wire sequence on one channel. No task is activated.
static void installedPublicationExchange() {
	using Wire = SupervisorIssuedStandards;
	const SupervisorStandardProtocol::Binding admit{3, getpid(), 8, 1, 1, dserver_exec_startup_admit, 0};
	const SupervisorStandardProtocol::Command image{123, {7}, 0, 0, 04755};
	const Wire::Endpoints endpoints{1, 2, {0, 'a', '1', '2', '3', '4'}, 0};
	const ucred peer{getpid(), getuid(), getgid()};
	int pair[2];
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
	FD client(pair[0]), server(pair[1]), lifetime(syscall(SYS_pidfd_open, getpid(), 0));
	const int enable = 1;
	check(lifetime.fd() >= 0 && !setsockopt(server.fd(), SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
	std::thread supervisor([&] {
		auto receive = [&](const Wire::Frame& expected) {
			check(SupervisorTransport::waitCapture(NativeWorkContext{}, server.fd(),
				lifetime.fd(), -1, POLLIN).succeeded());
			Wire::CredentialRequest frame{};
			FD first, second;
			check(!receiveSupervisorPacket(server.fd(), peer, &frame, sizeof(frame), 0, first, second));
			check(!first && !second && !std::memcmp(&frame.stop, &expected, sizeof(expected)) &&
				!std::memcmp(&frame.endpoints, &endpoints, sizeof(endpoints)));
		};
		Wire::Frame request{}, unused{};
		for (bool published : {false, true}) {
			check(!(published ? Wire::publication(admit, request, unused, true) :
				Wire::completion(admit, request, unused)));
			check(le32toh(request.format) == (published ? 26u : 8u));
			receive(request);
			Wire::CredentialReply reply{};
			check(!Wire::credentialReply(admit, image, 501, 20, published, reply));
			check(!sendSupervisorPacket(server.fd(), &reply, sizeof(reply)));
		}
		check(!Wire::finalized(admit, false, 7, request));
		receive(request);
	});
	for (bool published : {false, true}) {
		Wire::Frame request{}, unused{};
		check(!(published ? Wire::publication(admit, request, unused, true) :
			Wire::completion(admit, request, unused)));
		Wire::CredentialReply expected{}, reply{};
		check(!Wire::credentialReply(admit, image, 501, 20, published, expected));
		SupervisorTransport::Reply rights;
		bool started = false;
		const Wire::CredentialRequest packet{request, endpoints};
		auto outcome = SupervisorTransport::exchange(NativeWorkContext{}, client.fd(), peer,
			&packet, sizeof(packet), &reply, sizeof(reply), 0, lifetime.fd(), rights, started,
			SupervisorTransport::ReplyKind::HeldCredentials);
		check(started && outcome.succeeded() && !rights.first && !rights.second);
		check(!std::memcmp(&expected, &reply, sizeof(reply)));
	}
	Wire::Frame final{};
	check(!Wire::finalized(admit, false, 7, final));
	const Wire::CredentialRequest packet{final, endpoints};
	check(!sendSupervisorPacket(client.fd(), &packet, sizeof(packet)));
	supervisor.join();
}

int main() {
	policyCancellation();
	captureActivity();
    closedThreeSlots();
    issuedStandardsPackets();
	closedSlots();
	alarm(10);
	installedPublicationExchange();
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    restorationExchange();
#endif
	unexpectedDescriptor(false);
	unexpectedDescriptor(true);
	int pair[2];
	check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
	FD client(pair[0]), server(pair[1]), inert(open("/dev/null", O_RDONLY | O_CLOEXEC));
	FD lifetime(syscall(SYS_pidfd_open, getpid(), 0));
	check(lifetime.fd() >= 0 && inert.fd() >= 0);
	const ucred peer{getpid(), getuid(), getgid()};
	const SupervisorCaptureBinding request{2, getpid(), 17, 3};
	SupervisorCaptureBinding response{};
	bool sent = false;
	SupervisorTransport::Reply received;
	auto exchange = [&](const NativeWorkContext& context) {
		return SupervisorTransport::exchange(context, client.fd(), peer, &request, sizeof(request),
			&response, sizeof(response), 1, lifetime.fd(), received, sent);
	};
	auto stopped = exchange(NativeWorkContext([] { return true; }));
	check(stopped.stop == NativeWorkStop::Cancelled && !sent && received.first.fd() < 0);
	auto expired = exchange(NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now()));
	check(expired.stop == NativeWorkStop::TimedOut && !sent && received.first.fd() < 0);
	char byte;
	check(recv(server.fd(), &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);

	std::thread responder([&] {
		SupervisorCaptureBinding echo{};
		check(recv(server.fd(), &echo, sizeof(echo), 0) == sizeof(echo));
		check(!std::memcmp(&echo, &request, sizeof(echo)));
		const int fd = inert.fd();
		check(!sendSupervisorPacket(server.fd(), &echo, sizeof(echo), &fd, 1));
	});
	check(exchange(NativeWorkContext{}).succeeded() && sent);
	responder.join();
	check(!std::memcmp(&response, &request, sizeof(response)));
	check(fcntl(received.first.fd(), F_GETFD) == FD_CLOEXEC);
	check(!dserver_native_standard_verify_alias(inert.fd(), received.first.fd()));
	check(!SupervisorTransport::supervisorStatus(received.peer.fd()) && !received.second);
	check(fcntl(received.peer.fd(), F_GETFD) == FD_CLOEXEC);
	const int savedPeer = received.peer.fd(), savedRight = received.first.fd();

	// Stop once data is queued. The caller must retire an uncertain exchange.
	auto result = exchange(NativeWorkContext([&] {
		return recv(server.fd(), &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 1;
	}));
	check(result.stop == NativeWorkStop::Cancelled && sent && received.first.fd() == savedRight &&
		received.peer.fd() == savedPeer && !received.second);
}
