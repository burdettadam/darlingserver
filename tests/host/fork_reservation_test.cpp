// Real fork authority implementation, pipes, fork, SCM_RIGHTS and Message.
// This tests a delegable authority, not a claim that an FD proves parentage.
#include <darlingserver/fork-reservation.hpp>
#include <darlingserver/message.hpp>
#include <darlingserver/process.hpp>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

using namespace DarlingServer;
using Result = ForkReservation::ConsumeResult;
static int failures;
#define CHECK(c, text) do { bool ok = (c); std::printf("%s %s\n", ok ? "PASS" : "FAIL", text); if (!ok) ++failures; } while (0)

static std::shared_ptr<const ForkCredentials> snapshot(std::optional<bool> taint = true) {
	dtape_fork_credentials_t values = {{501, 0, 0, 20, 80, 80}, {0, 80}, {501, 0, 80, 501, 20, 15, 77, 88}};
	return std::make_shared<const ForkCredentials>(ForkCredentials{values, {20, 80}, taint, {}, std::make_shared<Process>()});
}

// This existing create() interface also runs against the pre-completion source.
// Its explicit standalone mode is a baseline control, not a replacement for the
// full socket/SCM_RIGHTS suite or the new completion tests.
static void requiredIssuer() {
	FD writer;
	bool rejected = false;
	auto missing = std::make_shared<const ForkCredentials>(ForkCredentials{{}, {}, false, {}, {}});
	try { (void)ForkReservation::create(std::move(missing), writer); }
	catch (const std::invalid_argument&) { rejected = true; }
	CHECK(rejected && writer.fd() == -1, "a reservation cannot be created without its originating Process");
}

static int duplicate(int fd) {
	int result = fcntl(fd, F_DUPFD_CLOEXEC, 0);
	if (result < 0) throw std::runtime_error("duplicating descriptor");
	return result;
}

static void pair(FD& a, FD& b) {
	int descriptors[2];
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, descriptors) != 0) throw std::runtime_error("socketpair");
	a = FD(descriptors[0]); b = FD(descriptors[1]);
	int enabled = 1;
	if (setsockopt(a.fd(), SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) != 0 ||
		setsockopt(b.fd(), SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) != 0) throw std::runtime_error("SO_PASSCRED");
}

static void send(int socket, int first, int second = -1) {
	Message message(1, 0);
	message.pushDescriptor(duplicate(first));
	if (second >= 0) message.pushDescriptor(duplicate(second));
	auto header = message.rawHeader();
	header.msg_name = nullptr; header.msg_namelen = 0;
	if (sendmsg(socket, &header, MSG_NOSIGNAL) != 1) throw std::runtime_error("sendmsg");
}

static Message receive(int socket) {
	struct pollfd ready = {socket, POLLIN, 0};
	if (poll(&ready, 1, 3000) != 1) throw std::runtime_error("bounded message receive");
	Message message(1, 2);
	auto& header = message.rawHeader();
	if (recvmsg(socket, &header, MSG_CMSG_CLOEXEC) != 1 || (header.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) {
		throw std::runtime_error("recvmsg");
	}
	return message;
}

static bool successful(pid_t child) {
	int status = 0;
	return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// Tests have no registry lock. Keep a concise result/snapshot assertion helper;
// production consumption returns its ownership without resetting caller state.
static Result consume(const std::shared_ptr<ForkReservation>& reservation, int descriptor, pid_t pid,
	bool registered, std::shared_ptr<const ForkCredentials>& output) {
	auto result = reservation->consume(descriptor, pid, registered, std::make_shared<Process>());
	output = std::move(result.credentials);
	return result.result;
}

static void identityAndConsumption() {
	FD capability, other;
	auto reservation = ForkReservation::create(snapshot(), capability);
	auto unrelated = ForkReservation::create(snapshot(), other);
	CHECK((fcntl(capability.fd(), F_GETFD) & FD_CLOEXEC) != 0 &&
		(fcntl(reservation->monitorDescriptor()->fd(), F_GETFD) & FD_CLOEXEC) != 0, "both authority endpoints close on exec");
	CHECK(reservation->matches(capability.fd()) && !reservation->matches(other.fd()), "matching requires the actual pinned pipe object");
	CHECK(!reservation->matches(-1) && !reservation->matches(reservation->monitorDescriptor()->fd()), "invalid descriptors and the read endpoint grant no authority");
	FD copied(duplicate(capability.fd()));
	CHECK(reservation->matches(copied.fd()), "a duplicate holds the same authority");
	std::shared_ptr<const ForkCredentials> inherited;
	CHECK(consume(reservation, other.fd(), 41, false, inherited) == Result::InvalidDescriptor && !inherited, "an unrelated pipe cannot consume a reservation");
	CHECK(consume(reservation, capability.fd(), 0, false, inherited) == Result::InvalidProcess, "consumption requires a valid native PID");
	CHECK(consume(reservation, capability.fd(), 41, true, inherited) == Result::AlreadyRegistered && reservation->consumedBy() == 0, "a registry-reported existing process is rejected before consumption");
	CHECK(consume(reservation, capability.fd(), 41, false, inherited) == Result::Success && inherited &&
		inherited->values.ids.saved_uid == 0 && inherited->values.audit_token[6] == 77 && inherited->groups.size() == 2 && *inherited->tainted,
		"consumption delivers the immutable complete snapshot");
	CHECK(reservation->consumedBy() == 41, "successful consumption binds the authority to one native PID");
	CHECK(consume(reservation, copied.fd(), 42, false, inherited) == Result::AlreadyConsumed && !inherited && reservation->consumedBy() == 41,
		"a duplicate cannot replay or rebind a consumed authority");
	capability = FD(); copied = FD();
	CHECK(!reservation->abandonIfUnreferenced(), "closing a consumed authority does not turn it into an abandoned one");
	FD incompleteFD;
	auto incomplete = ForkReservation::create(snapshot(std::nullopt), incompleteFD);
	CHECK(consume(incomplete, incompleteFD.fd(), 45, false, inherited) == Result::IncompleteCredentials && !inherited,
		"missing taint state fails closed instead of becoming untainted");
}

static void competingConsumers() {
	FD capability;
	auto reservation = ForkReservation::create(snapshot(false), capability);
	std::atomic<int> successes{0};
	auto consumer = [&](pid_t pid) {
		std::shared_ptr<const ForkCredentials> output;
		if (consume(reservation, capability.fd(), pid, false, output) == Result::Success) ++successes;
	};
	std::thread first(consumer, 61), second(consumer, 62);
	first.join(); second.join();
	CHECK(successes == 1 && (reservation->consumedBy() == 61 || reservation->consumedBy() == 62), "competing consumers have exactly one winner");
}

static void queuedDescriptorLifetime() {
	FD capability, outgoing, incoming;
	auto state = snapshot();
	std::weak_ptr<const ForkCredentials> retained = state;
	auto reservation = ForkReservation::create(std::move(state), capability);
	pair(outgoing, incoming);
	send(outgoing.fd(), capability.fd());
	capability = FD();
	CHECK(!reservation->abandonIfUnreferenced() && !retained.expired(), "an SCM_RIGHTS reference queued in the kernel keeps the snapshot alive");
	{
		auto received = receive(incoming.fd());
		FD transferred(received.extractDescriptorAtIndex(0));
		CHECK(reservation->matches(transferred.fd()) && (fcntl(transferred.fd(), F_GETFD) & FD_CLOEXEC), "received authority is checked by object identity and received with CLOEXEC");
		CHECK(!reservation->abandonIfUnreferenced(), "a received writer retains the reservation");
	}
	CHECK(reservation->abandonIfUnreferenced() && retained.expired(), "closing the last writer releases an unconsumed snapshot");
	CHECK(!reservation->abandonIfUnreferenced(), "abandonment is terminal and releases state only once");
	FD droppedCapability, sender, recipient;
	auto dropped = ForkReservation::create(snapshot(), droppedCapability);
	pair(sender, recipient);
	send(sender.fd(), droppedCapability.fd());
	droppedCapability = FD();
	CHECK(!dropped->abandonIfUnreferenced(), "an undelivered reply still owns its queued authority");
	recipient = FD();
	CHECK(dropped->abandonIfUnreferenced(), "discarding an undelivered reply reclaims its authority");
}

static void inheritedDescriptorLifetime() {
	FD capability, parent, child;
	auto reservation = ForkReservation::create(snapshot(), capability);
	pair(parent, child);
	pid_t pid = fork();
	if (pid == 0) {
		parent = FD();
		char byte;
		_exit(read(child.fd(), &byte, 1) == 1 ? 0 : 1);
	}
	if (pid < 0) throw std::runtime_error("fork");
	child = FD(); capability = FD();
	CHECK(!reservation->abandonIfUnreferenced(), "an inherited child writer survives closure of the parent's copy");
	CHECK(write(parent.fd(), "x", 1) == 1 && successful(pid), "the holder exits cleanly");
	CHECK(reservation->abandonIfUnreferenced(), "child death closes the inherited authority without a timeout or PID lookup");
}

static void delegationAndConcurrentInheritance() {
	FD first, second, parent, child;
	auto one = ForkReservation::create(snapshot(), first);
	auto two = ForkReservation::create(snapshot(), second);
	pair(parent, child);
	pid_t pid = fork();
	if (pid == 0) {
		parent = FD();
		try { send(child.fd(), first.fd(), second.fd()); _exit(0); } catch (...) { _exit(1); }
	}
	if (pid < 0) throw std::runtime_error("fork");
	child = FD();
	auto inherited = receive(parent.fd());
	FD inheritedFirst(inherited.extractDescriptorAtIndex(0)), inheritedSecond(inherited.extractDescriptorAtIndex(0));
	CHECK(inherited.pid() == pid && one->matches(inheritedFirst.fd()) && two->matches(inheritedSecond.fd()),
		"one native child inherits all concurrent pending authorities: normal clients must close unrelated ones");
	CHECK(successful(pid), "the child forwarding inherited descriptors exits cleanly");

	// This recipient already exists before its new authority is created. Its
	// returned descriptor is deliberate delegation, not inheritance by fork.
	FD sendEnd, receiveEnd;
	pair(sendEnd, receiveEnd);
	pid = fork();
	if (pid == 0) {
		sendEnd = FD();
		try {
			auto message = receive(receiveEnd.fd());
			FD delegated(message.extractDescriptorAtIndex(0));
			send(receiveEnd.fd(), delegated.fd());
			_exit(0);
		} catch (...) { _exit(1); }
	}
	if (pid < 0) throw std::runtime_error("fork");
	receiveEnd = FD();
	FD delegated;
	auto authority = ForkReservation::create(snapshot(), delegated);
	send(sendEnd.fd(), delegated.fd());
	auto returned = receive(sendEnd.fd());
	FD delivered(returned.extractDescriptorAtIndex(0));
	CHECK(returned.pid() == pid && authority->matches(delivered.fd()), "a preexisting recipient can deliberately receive the same authority: FD possession does not prove parentage");
	CHECK(successful(pid), "the explicit delegation recipient exits cleanly");
}

int main(int argc, char** argv) {
	setvbuf(stdout, nullptr, _IOLBF, 0);
	alarm(15);
	try {
		requiredIssuer();
		if (argc == 2 && std::strcmp(argv[1], "issuer") == 0) return failures != 0;
		identityAndConsumption();
		competingConsumers();
		queuedDescriptorLifetime();
		inheritedDescriptorLifetime();
		delegationAndConcurrentInheritance();
	} catch (const std::exception& exception) {
		std::fprintf(stderr, "FAIL setup: %s\n", exception.what());
		return 2;
	}
	std::printf("%s (%d failures)\n", failures ? "FAILED" : "OK", failures);
	return failures != 0;
}
