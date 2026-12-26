// SPDX-License-Identifier: GPL-3.0-or-later
// Real capture transport with an inert test descriptor. No address space,
// protected installation or loader participates.
#include <darlingserver/capture-policy.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <darlingserver/native-standard-descriptors.h>
#include <cstdlib>
#include <sys/syscall.h>
#include <thread>

using namespace DarlingServer;
static void check(bool ok) { if (!ok) std::abort(); }

int main() {
	alarm(10);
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
