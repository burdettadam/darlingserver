// The complete selected server methods are included verbatim. Wire structures
// are real. Message/outbox, registry, process memory, native port operations and
// Thread admission are explicit seams. The independent impersonation_admission
// driver exercises the actual Thread implementation and real scheduling queue.
#include <darlingserver/rpc-supplement.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <system_error>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>
#include <sys/types.h>

static bool failAllocation = false;
void* operator new(std::size_t size) {
	if (failAllocation) throw std::bad_alloc();
	if (void* result = std::malloc(size ? size : 1)) return result;
	throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }
void operator delete[](void* value) noexcept { std::free(value); }
void operator delete[](void* value, std::size_t) noexcept { std::free(value); }

using dtape_kqchan_mach_port_t = void;
namespace DarlingServer { struct Thread; }
using dtape_thread_t = DarlingServer::Thread;
namespace DarlingServer {
struct Process {
	dserver_kqchan_mach_port_shared_t shared{7, 0, 0, 42};
	std::function<void()> afterSequenceWrite;
	bool readMemory(uint64_t address, void* out, size_t length) const {
		auto start = reinterpret_cast<uintptr_t>(&shared);
		if (address < start || length > sizeof(shared) || address - start > sizeof(shared) - length) return false;
		std::memcpy(out, reinterpret_cast<void*>(address), length); return true;
	}
	bool writeMemory(uint64_t address, const void* data, size_t length) {
		auto start = reinterpret_cast<uintptr_t>(&shared);
		if (address < start || length > sizeof(shared) || address - start > sizeof(shared) - length) return false;
		std::memcpy(reinterpret_cast<void*>(address), data, length);
		if (address == start + offsetof(dserver_kqchan_mach_port_shared_t, sequence) && afterSequenceWrite) afterSequenceWrite();
		return true;
	}
};
struct Thread : std::enable_shared_from_this<Thread> {
	std::shared_ptr<Thread> _channelMemoryTarget;
	std::shared_ptr<Thread> impersonatingThread() const { return impersonating; }
	unsigned pins = 0;
	bool expectStack = false;
	dtape_thread_t* retainDuctTapeThread() {
		if (!alive || current->impersonating.get() != this) return nullptr;
		++pins;
		return this;
	}
	std::shared_ptr<Process> owner;
	std::shared_ptr<Thread> impersonating;
	bool alive = true;
	int admissionError = 0;
	unsigned scopedCalls = 0;
	static std::shared_ptr<Thread> current;
	static std::vector<std::function<void()>> jobs;
	std::shared_ptr<Process> process() const { return owner; }
	static std::shared_ptr<Thread> currentThread() { return current; }
	static void kernelAsync(std::function<void()> job) { jobs.push_back(std::move(job)); }
	int fillMachPortChannel(void* channel, dserver_kqchan_reply_mach_port_read_t* reply,
		uint64_t buffer, uint64_t bufferSize, bool stackData, bool& filled);
	// Legacy target binding only: actual terminal/refusal behavior is compared
	// in impersonation_admission; this seam exposes which caller invokes native.
	void impersonate(std::shared_ptr<Thread> target) { impersonating = std::move(target); }
	int withImpersonation(const std::shared_ptr<Thread>& target, const std::function<void()>& operation) noexcept {
		++scopedCalls;
		if (!target->alive) return ESRCH;
		if (target->admissionError) return target->admissionError;
		auto previous = std::exchange(impersonating, target); int error = 0;
		try { operation(); } catch (const std::bad_alloc&) { error = ENOMEM; } catch (...) { error = EIO; }
		impersonating = std::move(previous); return error;
	}
};
std::shared_ptr<Thread> Thread::current;
std::vector<std::function<void()>> Thread::jobs;
struct Registry {
	std::shared_ptr<Thread> entry;
	std::optional<std::shared_ptr<Thread>> lookupEntryByNSID(pid_t id) {
		return id == 42 && entry ? std::optional(entry) : std::nullopt;
	}
};
static Registry registry;
static Registry& threadRegistry() { return registry; }
struct Log {
	int endLog = 0;
	Log& debug() { return *this; }
	template<class T> Log& operator<<(const T&) { return *this; }
};
struct Message {
	std::vector<unsigned char> bytes;
	std::function<void()> sent;
	Message(size_t size, int, std::function<void()> callback = {}): bytes(size, 0xa5), sent(std::move(callback)) {}
	std::vector<unsigned char>& data() { return bytes; }
};
struct Outbox {
	std::vector<Message> messages;
	void push(Message&& message) { messages.push_back(std::move(message)); }
};
struct Kqchan {
	struct MachPort: std::enable_shared_from_this<MachPort> {
		std::weak_ptr<Process> _process;
		void* _dtapeKqchan = this;
		std::mutex _notificationMutex;
		bool _detached = false, _canSendNotification = false, _armed = false;
		bool _awaitingRead = false, _detachReplyPending = false;
		unsigned _notificationCount = 0, _memoryOperations = 0;
		uint64_t _sharedState = 0, _defaultBuffer = 80, _defaultBufferSize = 32;
		uint32_t _sequence = 10, _lastArming = 0;
		unsigned modifies = 0, fills = 0, unsafeUses = 0, checks = 0, notifications = 0, factories = 0;
		bool fill = true, more = false, vanished = false, failNative = false;
		Outbox _outbox;
		void _modify(uint64_t, uint64_t, uint64_t, pid_t);
		void _read(uint64_t, uint64_t, pid_t, bool);
		void _processInline();
		void _detach();
		void _finishMemoryOperation(bool, bool);
		void _notify() { ++notifications; }
		std::function<void()> _checkForEventsAsyncFactory() { ++factories; return [] {}; }
	};
};
}
static DarlingServer::Log kqchanMachPortLog;
static DarlingServer::Kqchan::MachPort& channel(void* pointer) { return *static_cast<DarlingServer::Kqchan::MachPort*>(pointer); }
static void observeNative(DarlingServer::Kqchan::MachPort& value) {
	auto borrower = DarlingServer::Thread::currentThread();
	if (!borrower || !borrower->impersonating || !borrower->impersonating->alive) ++value.unsafeUses;
}
static void dtape_kqchan_mach_port_modify(void* pointer, uint64_t, uint64_t, uint64_t) {
	auto& value = channel(pointer); ++value.modifies; observeNative(value);
	if (value.failNative) throw std::bad_alloc();
}
static void dtape_thread_release(dtape_thread_t* requester) { --requester->pins; }
static bool dtape_kqchan_mach_port_fill(void* pointer, dtape_thread_t* requester,
		dserver_kqchan_reply_mach_port_read_t* reply, uint64_t, uint64_t, bool stackData) {
	auto& value = channel(pointer); ++value.fills;
	auto worker = DarlingServer::Thread::currentThread();
	// The guest must be runnable to answer a memory callback during copyout.
	if (!worker || worker->impersonating || !requester || !requester->alive ||
	    requester->pins != 1 || worker->_channelMemoryTarget.get() != requester ||
	    requester != DarlingServer::registry.entry.get() || stackData != requester->expectStack) ++value.unsafeUses;
	std::memset(&reply->kev, 0, sizeof(reply->kev)); reply->kev.ident = 123; reply->kev.data = 456;
	if (value.failNative) throw std::bad_alloc();
	if (value.vanished) reply->kev.flags = 0x0200;
	return value.fill;
}
static bool dtape_kqchan_mach_port_has_events(void* pointer) { auto& value = channel(pointer); ++value.checks; return value.more; }

#include MACHPORT_ADMISSION_INC

using DarlingServer::Thread;
using DarlingServer::Process;
using MachPort = DarlingServer::Kqchan::MachPort;
struct Fixture {
	std::shared_ptr<Process> process = std::make_shared<Process>();
	std::shared_ptr<Thread> target = std::make_shared<Thread>();
	std::shared_ptr<MachPort> port = std::make_shared<MachPort>();
	Fixture() {
		Thread::jobs.clear(); Thread::current = std::make_shared<Thread>();
		target->owner = process; DarlingServer::registry.entry = target;
		port->_process = process; port->_sharedState = reinterpret_cast<uintptr_t>(&process->shared);
	}
	~Fixture() {
		if (target->pins || Thread::current->_channelMemoryTarget) std::abort();
		Thread::jobs.clear(); Thread::current.reset(); DarlingServer::registry.entry.reset();
	}
	void drain() { while (!Thread::jobs.empty()) { auto job = std::move(Thread::jobs.front()); Thread::jobs.erase(Thread::jobs.begin()); job(); } }
	void inlineEvent() { ++port->_memoryOperations; port->_processInline(); }
	template<class T> T reply(size_t index = 0) {
		T output{}; auto& bytes = port->_outbox.messages.at(index).bytes;
		if (bytes.size() != sizeof(T)) throw std::runtime_error("unexpected wire reply size");
		std::memcpy(&output, bytes.data(), sizeof(T)); return output;
	}
};
template<class T> static bool zero(const T& value) { const auto* p = reinterpret_cast<const unsigned char*>(&value); for (size_t i = 0; i != sizeof(value); ++i) if (p[i]) return false; return true; }
static unsigned checks = 0, failures = 0;
template<class Operation> static void report(Operation operation, const char* message) {
	bool success = false; try { success = operation(); } catch (...) { failAllocation = false; }
	++checks; if (!success) ++failures;
	std::printf("%s %s\n", success ? "PASS" : "FAIL", message);
	std::fflush(stdout);
}

int main() {
	report([] {
		Fixture fixture;
		fixture.target->expectStack = true;
		fixture.port->fill = true;
		fixture.port->_read(80, 32, 42, true);
		fixture.drain();
		auto reply = fixture.reply<dserver_kqchan_reply_mach_port_read_t>();
		return reply.header.code == 0 && fixture.port->fills == 1 && fixture.port->unsafeUses == 0 &&
			Thread::current->scopedCalls == 1 && !Thread::current->impersonating;
	}, "stack receive pins the admitted recipient but leaves it runnable for copyout callbacks");
	report([] {
		Fixture fixture;
		Thread::current->impersonating = std::make_shared<Thread>();
		fixture.port->_read(80, 32, 42, false);
		fixture.drain();
		auto reply = fixture.reply<dserver_kqchan_reply_mach_port_read_t>();
		return reply.header.code == -EINVAL && zero(reply.kev) && fixture.port->fills == 0 &&
			Thread::current->impersonating && fixture.port->_memoryOperations == 0;
	}, "a borrowed worker cannot start a receive in another thread context");
	for (unsigned mode = 0; mode != 3; ++mode) {
		for (unsigned operation = 0; operation != 3; ++operation) {
			report([mode, operation] {
				Fixture fixture;
				if (mode == 0) DarlingServer::registry.entry.reset();
				if (mode == 1) fixture.target->owner = std::make_shared<Process>();
				if (operation == 0) fixture.port->_modify(80, 32, 0, 42);
				else if (operation == 1) fixture.port->_read(80, 32, 42, false);
				if (mode == 2) {
					if (operation == 2) fixture.process->afterSequenceWrite = [&] { fixture.target->alive = false; };
					else fixture.target->alive = false;
				}
				if (operation == 2) fixture.inlineEvent(); else fixture.drain();
				if (fixture.port->modifies || fixture.port->fills || fixture.port->unsafeUses || Thread::current->impersonating) return false;
				if (operation == 0) {
					auto reply = fixture.reply<dserver_kqchan_reply_mach_port_modify_t>();
					return reply.header.number == dserver_kqchan_msgnum_mach_port_modify && reply.header.code == -ESRCH && fixture.port->factories == 0;
				}
				if (operation == 1) {
					auto reply = fixture.reply<dserver_kqchan_reply_mach_port_read_t>();
					return reply.header.number == dserver_kqchan_msgnum_mach_port_read && reply.header.code == -ESRCH && zero(reply.kev) &&
						fixture.port->_memoryOperations == 0 && fixture.port->_canSendNotification && !fixture.port->_awaitingRead;
				}
				auto event = fixture.reply<dserver_kqchan_mach_port_event_t>();
				return event.kind == dserver_kqchan_mach_port_event_unprocessed && event.flags == 0 && zero(event.kev) &&
					fixture.port->_memoryOperations == 0 && fixture.port->_lastArming == 0 && !fixture.port->_awaitingRead;
			}, mode == 0 ? (operation == 0 ? "missing target returns modify ESRCH without a native call" : operation == 1 ?
				"missing target returns zeroed read ESRCH and balances the memory operation" : "inline missing target remains unprocessed") :
				mode == 1 ? (operation == 0 ? "modify rejects a registry thread from another Process" : operation == 1 ?
				"read rejects a registry thread from another Process" : "inline retains its existing same-Process restriction") :
				(operation == 0 ? "death after modify lookup becomes an ESRCH reply" : operation == 1 ?
				"death after read lookup becomes zeroed ESRCH with balanced completion" : "death after inline lookup leaves arming unconsumed and the event unprocessed"));
		}
	}
	for (unsigned operation = 0; operation != 3; ++operation) {
		for (bool nativeException : {false, true}) {
			report([operation, nativeException] {
				Fixture fixture;
				if (nativeException) fixture.port->failNative = true; else fixture.target->admissionError = ENOMEM;
				if (operation == 0) fixture.port->_modify(80, 32, 0, 42);
				else if (operation == 1) fixture.port->_read(80, 32, 42, false);
				else fixture.inlineEvent();
				fixture.drain();
				if (Thread::current->impersonating || fixture.port->_memoryOperations != 0 || fixture.port->unsafeUses) return false;
				if (fixture.port->modifies + fixture.port->fills != (nativeException ? 1u : 0u)) return false;
				if (operation == 0) return fixture.reply<dserver_kqchan_reply_mach_port_modify_t>().header.code == -ENOMEM && fixture.port->factories == 0;
				if (operation == 1) {
					auto reply = fixture.reply<dserver_kqchan_reply_mach_port_read_t>();
					return reply.header.code == -ENOMEM && zero(reply.kev) && fixture.port->_canSendNotification;
				}
				auto event = fixture.reply<dserver_kqchan_mach_port_event_t>();
				return event.kind == dserver_kqchan_mach_port_event_unprocessed && event.flags == 0 && zero(event.kev) && fixture.port->_lastArming == 0;
			}, operation == 0 ? (nativeException ? "modify callback exception becomes an error reply after scope cleanup" : "modify preparation refusal becomes an error reply") :
				operation == 1 ? (nativeException ? "read callback exception clears partially written event data and completes once" : "read preparation refusal completes with a zeroed error reply") :
				(nativeException ? "inline callback exception does not mark arming processed or leak partial event data" : "inline preparation refusal leaves an unprocessed event"));
		}
	}
	report([] {
		Fixture fixture; fixture.port->_modify(80, 32, 0, 42); fixture.drain();
		auto reply = fixture.reply<dserver_kqchan_reply_mach_port_modify_t>();
		return reply.header.code == 0 && fixture.port->modifies == 1 && fixture.port->unsafeUses == 0 &&
			fixture.port->factories == 1 && bool(fixture.port->_outbox.messages[0].sent) && !Thread::current->impersonating;
	}, "successful modification preserves its acknowledgement and post-send event check");
	for (unsigned mode = 0; mode != 4; ++mode) {
		report([mode] {
			Fixture fixture; fixture.port->_armed = true;
			fixture.port->fill = mode != 0; fixture.port->more = mode == 2; fixture.port->vanished = mode == 3;
			fixture.port->_read(80, 32, 42, false); fixture.drain();
			auto reply = fixture.reply<dserver_kqchan_reply_mach_port_read_t>();
			int code = mode == 0 ? 0xdead : mode == 2 ? DSERVER_KQCHAN_MACH_PORT_MORE : 0;
			bool reopen = mode < 2;
			return reply.header.code == code && fixture.port->fills == 1 && fixture.port->unsafeUses == 0 && !Thread::current->impersonating &&
				fixture.port->_memoryOperations == 0 && fixture.port->_awaitingRead == (mode == 2) && fixture.port->_canSendNotification == reopen &&
				(mode == 0 || (reply.kev.ident == 123 && reply.kev.data == 456 && bool(reply.kev.flags & 0x0200) == (mode == 3)));
		}, mode == 0 ? "empty read preserves the existing no-event code and reopens notifications" : mode == 1 ?
			"successful read preserves event data and completion" : mode == 2 ? "armed read with MORE preserves acknowledgement backpressure" :
			"vanished read preserves final-event handling");
	}
	for (unsigned mode = 0; mode != 4; ++mode) {
		report([mode] {
			Fixture fixture; fixture.port->fill = mode != 0; fixture.port->more = mode == 2; fixture.port->vanished = mode == 3;
			fixture.inlineEvent();
			auto event = fixture.reply<dserver_kqchan_mach_port_event_t>();
			return event.header.number == dserver_kqchan_msgnum_mach_port_event && event.header.code == 0 &&
				event.kind == (mode == 0 ? dserver_kqchan_mach_port_event_none : dserver_kqchan_mach_port_event_processed) &&
				event.sequence == 11 && fixture.process->shared.sequence == 11 && fixture.port->_lastArming == (mode == 0 ? 0 : 7) &&
				event.flags == (mode == 2 ? DSERVER_KQCHAN_MACH_PORT_MORE : 0) && fixture.port->_awaitingRead == (mode == 2) &&
				fixture.port->_memoryOperations == 0 && fixture.port->fills == 1 && fixture.port->unsafeUses == 0 && !Thread::current->impersonating;
		}, mode == 0 ? "empty inline receive preserves the none event and does not consume arming" : mode == 1 ?
			"successful inline receive preserves sequence and arming consumption" : mode == 2 ? "inline MORE preserves read backpressure" :
			"inline vanished event preserves final-event state");
	}
	report([] {
		Fixture fixture; fixture.port->_lastArming = fixture.process->shared.armed;
		fixture.inlineEvent();
		return fixture.port->_outbox.messages.empty() && fixture.process->shared.wanted == 1 && fixture.port->_awaitingRead &&
			fixture.port->_memoryOperations == 0 && fixture.port->fills == 0;
	}, "already-consumed inline arming preserves wanted and suppresses duplicate processing");
	report([] {
		Fixture fixture; fixture.port->_read(80, 32, 42, false); fixture.port->_detach(); fixture.target->alive = false; fixture.drain();
		auto read = fixture.reply<dserver_kqchan_reply_mach_port_read_t>();
		auto detach = fixture.reply<dserver_kqchan_reply_mach_port_detach_t>(1);
		return read.header.code == -ESRCH && zero(read.kev) && detach.header.number == dserver_kqchan_msgnum_mach_port_detach &&
			detach.header.code == 0 && fixture.port->_memoryOperations == 0 && !fixture.port->_detachReplyPending && fixture.port->fills == 0;
	}, "refused read completes before the pending detach acknowledgement");
#if IMPERSONATION_SCOPED
	report([] {
		Fixture fixture;
		struct LargeOperation { std::array<unsigned, 64> values{}; void operator()() const { std::abort(); } } operation;
		failAllocation = true;
		int status = kqchanMachPortWithThread(fixture.port->_process, fixture.target, operation);
		failAllocation = false;
		return status == ENOMEM && Thread::current->scopedCalls == 0 && !Thread::current->impersonating;
	}, "helper catches callable-conversion allocation before entering Thread admission");
#else
	std::puts("NOT_APPLICABLE new helper callable-conversion boundary is absent from this baseline");
#endif
	std::printf("MACHPORT_ADMISSION_RESULT checks=%u failures=%u\n", checks, failures);
	return failures ? 1 : 0;
}
