// Actual Call::callFromMessage ordering against the existing registry seams.
// The generated validator itself is compiled separately with real wire types.
#include <cstddef>
#include <cstring>
#include "call_stubs.hpp"
#include CALL_FROM_MESSAGE_INC

using namespace DarlingServer;
static unsigned checks, failures;
#define CHECK(condition, label) do { ++checks; bool okay = (condition); failures += !okay; \
    std::printf("%s: %s\n", okay ? "PASS" : "FAIL", label); } while (0)
static void run(bool existing, bool bounded, bool valid) {
    procs.m.clear(); threads.m.clear();
    std::shared_ptr<Thread> existingThread;
    if (existing) {
        auto process = std::make_shared<Process>(500, 100, Process::Architecture::x86_64, -1);
        procs.m[100] = process;
        existingThread = std::make_shared<Thread>(process, 101, nullptr);
        existingThread->address = "unchanged"; threads.m[101] = existingThread;
    }
    Process::preparations = 0; Thread::preparations = 0; Message::extractedDescriptors = 0;
    boundedCallControl = bounded; boundedRequestControl = valid; boundedRequestValidations = 0;
    int marker[2];
    if (pipe2(marker, O_CLOEXEC | O_NONBLOCK)) throw std::system_error(errno, std::generic_category());
    bool refused = false;
    {
        Message message(sizeof(dserver_rpc_call_dummy_t), 0);
        dserver_rpc_callhdr_t header{dserver_callnum_dummy, 100, 101, 0};
        std::memcpy(message.bytes.data(), &header, sizeof(header));
        message.kernelPid = 500; message.addr = "new-address"; message.fds = {marker[1]};
        try { Call::callFromMessage(std::move(message)); }
        catch (const std::invalid_argument&) { refused = true; }
        CHECK(refused == (bounded && !valid), "only an invalid bounded envelope triggers the new early refusal");
        CHECK(boundedRequestValidations == (bounded ? 1U : 0U), "existing calls bypass the new descriptor-shape validator");
        if (bounded && !valid) {
            CHECK(Process::preparations == 0 && Thread::preparations == 0 && Message::extractedDescriptors == 0,
                "the actual dispatch gate runs before Process/Thread preparation or descriptor extraction");
            CHECK(procs.m.size() == (existing ? 1U : 0U) && threads.m.size() == (existing ? 1U : 0U),
                "a rejected bounded request leaves both registries unchanged");
            CHECK(!existingThread || (existingThread->address == "unchanged" && !existingThread->_pendingCall),
                "a rejected bounded request preserves an existing reply address and pending-call state");
        }
    }
    char byte;
    CHECK(read(marker[0], &byte, 1) == 0,
        "a request rejected before generated construction leaves its marker for Message cleanup");
    close(marker[0]);
}
int main() {
    for (bool existing : {false, true}) {
        run(existing, true, false);
        run(existing, true, true);
        run(existing, false, false);
    }
    std::printf("readonly filesystem registration controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
