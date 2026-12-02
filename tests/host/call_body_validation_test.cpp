// Fixed request bodies must be validated before registration, descriptor extraction,
// or changes to an existing thread. The dispatch function is extracted unchanged;
// Message, Process, Thread and their registries use the existing call-test stand-ins.
#include <cstddef>
#include <cstring>
#include "call_stubs.hpp"
#include CALL_FROM_MESSAGE_INC

using namespace DarlingServer;
static int failures;
static int checks;
#define CHECK(c, what) do { ++checks; bool ok = (c); std::printf("%s %s\n", ok ? "PASS" : "FAIL", what); if (!ok) ++failures; } while (0)

static Message request(uint32_t number, size_t size, int descriptor) {
	Message message(size, 0);
	dserver_rpc_callhdr_t header = {number, 100, 101, 0};
	std::memcpy(message.bytes.data(), &header, std::min(size, sizeof(header)));
	message.kernelPid = 500;
	message.addr = "sender";
	message.fds = {descriptor};
	return message;
}

static bool rejected(Message message) {
	try {
		Call::callFromMessage(std::move(message));
		return false;
	} catch (const std::invalid_argument&) {
		return true;
	}
}

static void malformed(uint32_t number, size_t size, bool registered) {
	procs.m.clear();
	threads.m.clear();
	Message::extractedDescriptors = 0;
	std::shared_ptr<Thread> thread;
	if (registered) {
		auto process = std::make_shared<Process>(500, 100, Process::Architecture::x86_64, -1);
		procs.m[100] = process;
		thread = std::make_shared<Thread>(process, 101, nullptr);
		thread->address = "registered";
		thread->_interrupts.push({});
		threads.m[101] = thread;
	}

	int pipeFds[2];
	if (pipe2(pipeFds, O_CLOEXEC | O_NONBLOCK) != 0) throw std::system_error(errno, std::generic_category());
	std::printf("request=%u size=%zu registered=%d\n", number, size, registered);
	CHECK(rejected(request(number, size, pipeFds[1])), "incomplete request is rejected");
	CHECK(procs.m.size() == (registered ? 1 : 0), "request creates no process");
	CHECK(threads.m.size() == (registered ? 1 : 0), "request creates no thread");
	CHECK(Message::extractedDescriptors == 0, "request extracts no descriptor");
	if (thread) {
		CHECK(thread->address == "registered", "request preserves the thread reply address");
		CHECK(!thread->_pendingCall, "request installs no pending call");
		CHECK(thread->_interrupts.top().savedReplies.empty(), "request saves no pushed reply");
	}
	char byte;
	CHECK(read(pipeFds[0], &byte, 1) == 0, "rejected message closes its received pipe writer");
	close(pipeFds[0]);
	// A regressed extraction can transfer the writer to a stand-in that does not
	// own it. Report the failed EOF above, then keep this fixture from leaking it.
	if (fcntl(pipeFds[1], F_GETFD) >= 0) close(pipeFds[1]);
}

static void inFlightReply(size_t size) {
	procs.m.clear();
	threads.m.clear();
	auto process = std::make_shared<Process>(500, 100, Process::Architecture::x86_64, -1);
	procs.m[100] = process;
	auto thread = std::make_shared<Thread>(process, 101, nullptr);
	thread->_s2cCallInFlight = true;
	threads.m[101] = thread;
	// Reply shape is checked by the waiting S2C consumer. Dispatch must hand
	// it the reply even when that consumer will reject a header-only body.
	CHECK(!Call::callFromMessage(request(dserver_callnum_s2c, size, -1)),
		"in-flight S2C reply is dispatched without constructing a call");
	CHECK(thread->_s2cReply && thread->_s2cReply->data().size() == size,
		"S2C consumer receives the unchanged reply envelope");
	CHECK(!thread->_pendingCall, "S2C reply creates no pending ordinary call");
}

int main() {
	// Keep the failures preceding an ASan abort visible in the baseline log.
	std::setvbuf(stdout, nullptr, _IONBF, 0);
	const size_t legacy = offsetof(dserver_rpc_call_sigprocess_t, body.exception_fault_address);
	const struct { uint32_t number; size_t size; } cases[] = {
		{dserver_callnum_sigprocess, sizeof(dserver_rpc_callhdr_t)},
		{dserver_callnum_sigprocess, legacy - 1},
		{dserver_callnum_sigprocess, legacy + 1},
		{dserver_callnum_sigprocess, sizeof(dserver_rpc_call_sigprocess_t) - 1},
		{dserver_callnum_checkin, sizeof(dserver_rpc_callhdr_t)},
		{dserver_callnum_checkin, sizeof(dserver_rpc_call_checkin_t) - 1},
		{dserver_callnum_exec_checkin, sizeof(dserver_rpc_callhdr_t)},
		{dserver_callnum_exec_checkin, sizeof(dserver_rpc_call_exec_checkin_t) - 1},
		{dserver_callnum_push_reply, sizeof(dserver_rpc_callhdr_t)},
		{dserver_callnum_push_reply, sizeof(dserver_rpc_call_push_reply_t) - 1},
		{dserver_callnum_dummy, sizeof(dserver_rpc_callhdr_t) - 1},
		{0x1234, sizeof(dserver_rpc_callhdr_t)},
	};
	for (const auto& test : cases) {
		malformed(test.number, test.size, false);
		malformed(test.number, test.size, true);
	}
	inFlightReply(sizeof(dserver_rpc_callhdr_t));
	inFlightReply(sizeof(dserver_rpc_callhdr_t) + sizeof(uint64_t));
	std::printf("%d checks, %d failures\n", checks, failures);
	return failures != 0;
}
