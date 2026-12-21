// Queue/transport prerequisite for a proposed independent exec event witness.
// Actual headers and selected complete bodies are compiled, not a replacement
// queue model. This is not the public libkqueue client or a guest/RPC witness.
#include <darlingserver/kqchan.hpp>
#include <darlingserver/rpc-supplement.h>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <system_error>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>
#include <shared_mutex>
#include <unordered_map>

static unsigned checks, failures;
static void check(bool condition, const char* description) {
	++checks;
	std::printf("%s: %s\n", condition ? "PASS" : "FAIL", description);
	if (!condition) ++failures;
}

namespace DarlingServer {

// The asynchronous scheduler is deliberately controlled. Event checks run only
// after sendMany releases its queue lock; the successful-send callback itself
// still runs inline in actual sendMany. This seam does not exercise the
// production scheduler's concurrency or prove its dispatch ordering.
class Thread {
public:
	static std::deque<std::function<void()>> scheduled;
	static size_t schedulingCount;
	static void kernelAsync(std::function<void()> callback) {
		++schedulingCount;
		scheduled.push_back(std::move(callback));
	}
	static void drain() {
		unsigned bound = 0;
		while (!scheduled.empty()) {
			if (++bound > 100) throw std::runtime_error("unexpected callback cycle");
			auto callback = std::move(scheduled.front());
			scheduled.pop_front();
			callback();
		}
	}
};
std::deque<std::function<void()>> Thread::scheduled;
size_t Thread::schedulingCount = 0;

// This test does not exercise process registration, fork tracking or monitor
// dispatch. The actual Kqchan header names Process as friend, letting this seam
// drive the methods without modifying production visibility or field defaults.
class Process {
public:
	static std::shared_ptr<Kqchan::Process> channel(std::shared_ptr<Process> owner, int descriptor) {
		auto result = std::make_shared<Kqchan::Process>(owner, 123, NOTE_EXEC);
		result->_socket = std::make_shared<FD>(descriptor);
		return result;
	}
	static bool fresh(const Kqchan::Process& channel) {
		return channel._nspid == 123 && channel._flags == NOTE_EXEC &&
			channel._canSendNotification && !channel._deferNotification &&
			!channel._deferredNotification && channel._events.empty();
	}
	static void notify(Kqchan::Process& channel) { channel._notify(NOTE_EXEC, 0); }
	static void modify(Kqchan::Process& channel) { channel._modify(NOTE_EXEC); }
	static void read(Kqchan::Process& channel) { channel._read(); }
	static bool flush(Kqchan::Process& channel) {
		bool result = channel._outbox.sendMany(channel._socket->fd());
		Thread::drain();
		return result;
	}
	static bool queued(Kqchan::Process& channel) { return !channel._outbox.empty(); }
	static int descriptor(Kqchan::Process& channel) { return channel._socket->fd(); }
	static size_t events(Kqchan::Process& channel) { return channel._events.size(); }
	static bool deferred(Kqchan::Process& channel) { return channel._deferredNotification.has_value(); }
	static void enterDeferredReadState(Kqchan::Process& channel) {
		// Explicitly supplied state, not a claimed observation of a racing read.
		// _read sets these fields while a reply must precede notification.
		channel._canSendNotification = true;
		channel._deferNotification = true;
	}
	static void releaseDeferred(Kqchan::Process& channel) { channel._sendDeferredNotification(); }
	static void closeServer(Kqchan::Process& channel) { channel._socket.reset(); }
	using ExecAttemptID = uint64_t;
	std::shared_mutex _rwlock;
	ExecAttemptID _forkWaitGeneration = 0;
	struct ProcessWatch {
		std::weak_ptr<Kqchan::Process> channel;
		ExecAttemptID taskGeneration;
	};
	std::unordered_map<uintptr_t, ProcessWatch> _listeningKqchannels;
	void unregisterListeningKqchan(uintptr_t);
	void registerListeningKqchan(std::shared_ptr<Kqchan::Process>);
	void _notifyListeningKqchannels(uint32_t, int64_t, ExecAttemptID);
	void registerKqchan(std::shared_ptr<Kqchan::Process>) {
		throw std::runtime_error("fork tracking is outside this fixture");
	}
	std::shared_ptr<Process> parentProcess() { return nullptr; }
	pid_t nsid() const { return 123; }
};
struct Registry {
	std::optional<std::shared_ptr<Process>> lookupEntryByNSID(pid_t) {
		throw std::runtime_error("registry lookup is outside this fixture");
	}
};
static Registry& processRegistry() { static Registry registry; return registry; }

// Required virtual functions outside the selected methods are explicit seams.
// The real destructor removes an armed retry monitor. This fixture never
// installs one. A monitor here is an error even if the destructor catches it.
class Server {
public:
	static Server& sharedInstance() { static Server server; return server; }
	void removeMonitor(std::shared_ptr<Monitor>) {
		std::fputs("FAIL: unexpected retry monitor in ordering fixture\n", stderr);
		std::abort();
	}
};

uintptr_t Kqchan::_idForProcess() const { throw std::runtime_error("base ID called"); }
void Kqchan::_processMessages() { throw std::runtime_error("monitor dispatch called"); }
std::shared_ptr<Kqchan> Kqchan::sharedFromRoot() { throw std::runtime_error("base sharing called"); }
int Kqchan::setup() { throw std::runtime_error("monitor setup called"); }
int Kqchan::Process::setup() { throw std::runtime_error("process monitor setup called"); }
void Kqchan::Process::_processMessages() { throw std::runtime_error("process dispatch called"); }
void Kqchan::logToStream(Log::Stream& stream) const { stream << "control-channel"; }
void Kqchan::Process::logToStream(Log::Stream& stream) const { Kqchan::logToStream(stream); }
Log::Stream& Log::Stream::operator<<(const Loggable& object) {
	object.logToStream(*this);
	return *this;
}
}

static DarlingServer::Log kqchanLog("kqchan-control");
static DarlingServer::Log kqchanProcLog("kqchan-proc-control");
static std::atomic_uint64_t kqchanDebugIDCounter{0};
#include KQCHAN_CONSTRUCTORS_INC
#include KQCHAN_METHODS_INC

using Driver = DarlingServer::Process;
using Channel = DarlingServer::Kqchan::Process;
using DarlingServer::FD;

struct Pair {
	std::shared_ptr<Driver> owner = std::make_shared<Driver>();
	std::shared_ptr<Channel> channel;
	FD peer;
	Pair() {
		int sockets[2];
		if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sockets))
			throw std::system_error(errno, std::generic_category(), "socketpair");
		peer = FD(sockets[1]);
		try { channel = Driver::channel(owner, sockets[0]); }
		catch (...) { close(sockets[0]); throw; }
	}
};

struct Packet {
	ssize_t size = -1;
	int error = 0;
	int flags = 0;
	std::array<unsigned char, 64> data{};
	bool number(dserver_kqchan_msgnum_t wanted, size_t exact) const {
		if (size != static_cast<ssize_t>(exact) || flags & (MSG_TRUNC | MSG_CTRUNC)) return false;
		dserver_kqchan_msgnum_t value{};
		std::memcpy(&value, data.data(), sizeof(value));
		return value == wanted;
	}
	bool modifyReply() const {
		if (!number(dserver_kqchan_msgnum_proc_modify, sizeof(dserver_kqchan_reply_proc_modify_t))) return false;
		dserver_kqchan_reply_proc_modify_t value{};
		std::memcpy(&value, data.data(), sizeof(value));
		return value.header.code == 0;
	}
	bool notification() const {
		return number(dserver_kqchan_msgnum_notification, sizeof(dserver_kqchan_call_notification_t));
	}
};

static Packet receive(int fd) {
	Packet result;
	iovec vector{result.data.data(), result.data.size()};
	msghdr message{};
	message.msg_iov = &vector;
	message.msg_iovlen = 1;
	result.size = recvmsg(fd, &message, MSG_DONTWAIT);
	result.error = result.size < 0 ? errno : 0;
	result.flags = message.msg_flags;
	return result;
}

static void freshEmpty() {
	Pair pair;
	check(Driver::fresh(*pair.channel), "actual class initializes a fresh channel for the requested target and event");
	Driver::modify(*pair.channel);
	check(Driver::queued(*pair.channel), "modification acknowledgement is queued before native send");
	check(Driver::flush(*pair.channel), "fresh empty channel sends its acknowledgement");
	check(receive(pair.peer.fd()).modifyReply(), "fresh empty channel receives the exact successful acknowledgement");
	check(Driver::events(*pair.channel) == 0 && !Driver::queued(*pair.channel), "empty case retains no pending event or outgoing packet");
	Packet empty = receive(pair.peer.fd());
	check(empty.size == -1 && (empty.error == EAGAIN || empty.error == EWOULDBLOCK), "empty native read alone is only a recorded observation");
}

static void priorEvent() {
	Pair pair;
	Driver::notify(*pair.channel);
	check(Driver::events(*pair.channel) == 1 && Driver::queued(*pair.channel), "completed event notification queues before the later modification");
	Driver::modify(*pair.channel);
	check(Driver::flush(*pair.channel), "prior event and modification packets are sent");
	Packet earlier = receive(pair.peer.fd());
	check(earlier.notification() && !earlier.modifyReply(), "an earlier notification cannot be accepted as an empty-channel acknowledgement");
	check(receive(pair.peer.fd()).modifyReply(), "the modification acknowledgement follows the earlier notification");
	Driver::read(*pair.channel);
	check(Driver::flush(*pair.channel), "actual process read sends the pending event result");
	Packet read = receive(pair.peer.fd());
	dserver_kqchan_reply_proc_read_t value{};
	if (read.size == static_cast<ssize_t>(sizeof(value))) std::memcpy(&value, read.data.data(), sizeof(value));
	check(read.number(dserver_kqchan_msgnum_proc_read, sizeof(value)) && value.header.code == 0 && value.fflags == NOTE_EXEC,
		"actual process read returns the queued NOTE_EXEC event");
	check(Driver::fresh(*pair.channel), "completed read restores empty notification state");
}

static void backpressure() {
	Pair pair;
	int sending = Driver::descriptor(*pair.channel);
	int size = 4096;
	check(setsockopt(sending, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) == 0,
		"bound the real native send queue for backpressure");
	std::array<unsigned char, sizeof(dserver_kqchan_reply_proc_modify_t)> filler{};
	filler.fill(0x5a);
	unsigned count = 0;
	int error = 0;
	for (; count < 4096; ++count) {
		ssize_t sent = send(sending, filler.data(), filler.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
		if (sent == -1) { error = errno; break; }
		if (sent != static_cast<ssize_t>(filler.size())) throw std::runtime_error("short seqpacket fill");
	}
	if (!count || (error != EAGAIN && error != EWOULDBLOCK))
		throw std::runtime_error("native queue did not reach bounded EAGAIN");
	check(true, "actual native queue reached EAGAIN before event publication");
	size_t scheduledBeforeSend = DarlingServer::Thread::schedulingCount;
	Driver::notify(*pair.channel);
	Driver::modify(*pair.channel);
	check(!Driver::flush(*pair.channel) && Driver::queued(*pair.channel),
		"actual MessageQueue retains unsent notification and acknowledgement under backpressure");
	check(DarlingServer::Thread::schedulingCount == scheduledBeforeSend,
		"an unsent modification does not enqueue its subsequent event check");
	bool complete = true;
	for (unsigned i = 0; i < count; ++i) {
		decltype(filler) data{};
		ssize_t received = recv(pair.peer.fd(), data.data(), data.size(), MSG_DONTWAIT);
		complete &= received == static_cast<ssize_t>(data.size()) && data == filler;
	}
	check(complete, "drain exactly the bounded native filler packets");
	Packet beforeRetry = receive(pair.peer.fd());
	check(beforeRetry.size == -1 && (beforeRetry.error == EAGAIN || beforeRetry.error == EWOULDBLOCK),
		"neither event nor acknowledgement was delivered behind the filler before retry");
	check(Driver::flush(*pair.channel) && !Driver::queued(*pair.channel), "native retry drains both retained packets");
	Packet event = receive(pair.peer.fd());
	check(event.notification() && !event.modifyReply(), "earlier event still precedes acknowledgement after native backpressure");
	check(receive(pair.peer.fd()).modifyReply(), "retry preserves the subsequent successful modification acknowledgement");
}

static void deferredCounterexample() {
	Pair pair;
	check(Driver::fresh(*pair.channel), "deferred counterexample begins with actual fresh defaults");
	Driver::enterDeferredReadState(*pair.channel);
	Driver::notify(*pair.channel);
	check(Driver::events(*pair.channel) == 1 && Driver::deferred(*pair.channel) && !Driver::queued(*pair.channel),
		"supplied deferred-read state retains an event outside the outgoing queue");
	Driver::modify(*pair.channel);
	Driver::flush(*pair.channel);
	check(receive(pair.peer.fd()).modifyReply() && Driver::events(*pair.channel) == 1,
		"a successful modification acknowledgement can precede a deferred earlier event");
	check(!Driver::fresh(*pair.channel), "the counterexample is excluded by the fresh-channel precondition");
	Driver::releaseDeferred(*pair.channel);
	Driver::flush(*pair.channel);
	check(receive(pair.peer.fd()).notification(), "releasing deferred delivery sends the earlier notification afterward");
}

static void endpointFailure() {
	Pair pair;
	Driver::modify(*pair.channel);
	Driver::closeServer(*pair.channel);
	Packet closed = receive(pair.peer.fd());
	check(closed.size == 0 && !closed.modifyReply(), "endpoint EOF is not an empty-channel acknowledgement");
	check(Driver::queued(*pair.channel), "unsent acknowledgement remains distinct from received success");
}

static void observationGuards() {
	Pair pair;
	int sending = Driver::descriptor(*pair.channel);
	dserver_kqchan_reply_proc_modify_t reply{};
	reply.header.number = dserver_kqchan_msgnum_proc_modify;
	reply.header.code = -EIO;
	if (send(sending, &reply, sizeof(reply), MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof(reply)))
		throw std::runtime_error("guard packet send failed");
	check(!receive(pair.peer.fd()).modifyReply(), "fixture rejects a modification error as an acknowledgement");
	reply.header.code = 0;
	if (send(sending, &reply, sizeof(reply) - 1, MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof(reply) - 1))
		throw std::runtime_error("short guard send failed");
	check(!receive(pair.peer.fd()).modifyReply(), "fixture rejects a short modification reply");
	std::array<unsigned char, 128> oversized{};
	std::memcpy(oversized.data(), &reply, sizeof(reply));
	if (send(sending, oversized.data(), oversized.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(oversized.size()))
		throw std::runtime_error("oversized guard send failed");
	Packet packet = receive(pair.peer.fd());
	check((packet.flags & MSG_TRUNC) && !packet.modifyReply(), "fixture rejects native packet truncation");
}

static void replacementWatchBoundary() {
	Pair before, after;
	Driver target;
	target.registerListeningKqchan(before.channel);
	// Task publication and loader completion are separate server calls.
	target._forkWaitGeneration = 7;
	target.registerListeningKqchan(after.channel);
	target._notifyListeningKqchannels(NOTE_EXEC, 0, 7);
	check(Driver::events(*before.channel) == 1 && Driver::fresh(*after.channel),
		"only a watch on the previous task sees its replacement");
	target._forkWaitGeneration = 9;
	target._notifyListeningKqchannels(NOTE_EXEC, 0, 9);
	check(Driver::events(*after.channel) == 1, "a late watch observes the next exec");
	DarlingServer::Thread::drain();
}

int main() {
	alarm(15);
	try {
		freshEmpty();
		priorEvent();
		replacementWatchBoundary();
		backpressure();
		deferredCounterexample();
		endpointFailure();
		observationGuards();
		check(DarlingServer::Thread::scheduled.empty(), "controlled callback queue is drained");
	} catch (const std::exception& error) {
		std::fprintf(stderr, "FAIL: kqchan ordering control: %s\n", error.what());
		++failures;
	}
	std::printf("KQCHAN_ORDERING_RESULT checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}
