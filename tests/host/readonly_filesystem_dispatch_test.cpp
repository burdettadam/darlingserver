// Actual generated classes, the three actual call.cpp handlers, and production
// Message/FD implementations. Process and Thread are explicit transport seams;
// this executable does not establish startup admission or filesystem authority.
#include <darlingserver/message.hpp>
#include <darlingserver/utility.hpp>
#include <darlingserver/filesystem-descriptor-lease.hpp>
#include <darlingserver/readonly-filesystem-protocol.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wunused-function"
#include <darlingserver/rpc.h>
#pragma GCC diagnostic pop
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

static bool failNextAllocation = false;
static bool failRightsAllocation = false;
static int watchedWriter = -1;
static unsigned writerCloses = 0;
extern "C" void* __real_malloc(size_t);
extern "C" int __real_close(int);
extern "C" void* __wrap_malloc(size_t size) {
    if (failRightsAllocation && size == CMSG_SPACE(sizeof(ucred)) + CMSG_SPACE(sizeof(int))) {
        failRightsAllocation = false; errno = ENOMEM; return nullptr;
    }
    return __real_malloc(size);
}
extern "C" int __wrap_close(int descriptor) {
    if (descriptor >= 0 && descriptor == watchedWriter) ++writerCloses;
    return __real_close(descriptor);
}
__attribute__((noinline)) void* operator new(size_t size) {
    if (failNextAllocation) { failNextAllocation = false; throw std::bad_alloc(); }
    if (void* result = __real_malloc(size ? size : 1)) return result;
    throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* pointer) noexcept { std::free(pointer); }
__attribute__((noinline)) void operator delete(void* pointer, size_t) noexcept { std::free(pointer); }

namespace DarlingServer {
struct Thread;
struct Process {
    int statusCode = 0, openCode = 0, readCode = 0;
    int exception = 0, allocationFailure = 0, sourceWriter = -1;
    unsigned statusCalls = 0, openCalls = 0, readCalls = 0;
    uint64_t observedOffset = 0;
    size_t requested = 0, produced = 3;
    int observedWriter = -1;
    std::shared_ptr<Thread> observedThread;
    std::string observedPath;
    void throwRequested() {
        if (exception == 1) throw std::bad_alloc();
        if (exception == 2) throw std::system_error(EPERM, std::generic_category());
        if (exception == 3) throw std::runtime_error("controlled backend failure");
    }
    int readonlyFilesystemStatus(const std::shared_ptr<Thread>& thread) {
        ++statusCalls; observedThread = thread; throwRequested(); return statusCode;
    }
    int readonlyFilesystemOpen(const std::shared_ptr<Thread>& thread, const std::string& path,
            FD& writer, Filesystem::ReadonlyDescriptorMetadata& metadata) {
        ++openCalls; observedThread = thread; observedPath = path;
        if (sourceWriter >= 0) {
            int duplicate = fcntl(sourceWriter, F_DUPFD_CLOEXEC, 0);
            if (duplicate < 0) throw std::system_error(errno, std::generic_category());
            writer = FD(duplicate); watchedWriter = duplicate; writerCloses = 0;
        }
        metadata = {1, 31, 47, 04750, 77, 3, 99};
        throwRequested();
        // Arm only after the returned writer exists. The next generated reply
        // must either own it or leave it to the argument's production FD RAII.
        if (allocationFailure == 1) failNextAllocation = true;
        if (allocationFailure == 2) failRightsAllocation = true;
        return openCode;
    }
    int readonlyFilesystemReadAt(const std::shared_ptr<Thread>& thread, int writer,
            uint64_t offset, size_t count, std::vector<uint8_t>& output) {
        ++readCalls; observedThread = thread; observedWriter = writer;
        observedOffset = offset; requested = count;
        output.assign(produced, 0x73); throwRequested(); return readCode;
    }
};
struct Call;
static std::optional<Message> delivered;
struct Thread {
    std::shared_ptr<Process> owner;
    bool failDelivery = false;
    std::shared_ptr<Process> process() const { return owner; }
    void pushCallReply(const std::shared_ptr<Call>&, Message&& message) {
        if (failDelivery) throw std::runtime_error("controlled reply delivery failure");
        delivered.emplace(std::move(message));
    }
};
struct NullLog {
    static constexpr int endLog = 0;
    NullLog& debug() { return *this; }
    template<class T> NullLog& operator<<(const T&) { return *this; }
};
struct Call {
    enum class Number { ReadonlyFilesystemStatus, ReadonlyFilesystemOpen, ReadonlyFilesystemReadAt };
    std::weak_ptr<Thread> _thread;
    Address _replyAddress;
    dserver_rpc_callhdr_t _header;
    inline static NullLog rpcReplyLog;
    Call(std::shared_ptr<Thread> thread, Address address, dserver_rpc_callhdr_t* header):
        _thread(thread), _replyAddress(address), _header(*header) {}
    virtual ~Call() = default;
    virtual Number number() const = 0;
    virtual void processCall() = 0;
    virtual void sendBasicReply(int) { throw std::runtime_error("unimplemented basic reply"); }
    static void sendReply(Message&& message) { delivered.emplace(std::move(message)); }
    class ReadonlyFilesystemStatus;
    class ReadonlyFilesystemOpen;
    class ReadonlyFilesystemReadAt;
};
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
#include READONLY_GENERATED_CLASSES
#pragma GCC diagnostic pop
}
#include READONLY_DISPATCH_METHODS

using namespace DarlingServer;
static unsigned checks, failures;
#define CHECK(condition, label) do { ++checks; bool okay = (condition); failures += !okay; \
    std::printf("%s: %s\n", okay ? "PASS" : "FAIL", label); } while (0)
static void require(bool condition, const char* label) {
    if (!condition) { std::fprintf(stderr, "BLOCKED: %s: %s\n", label, std::strerror(errno)); std::exit(2); }
}
static unsigned fdCount() {
    DIR* directory = opendir("/proc/self/fd"); require(directory, "open descriptor inventory");
    unsigned count = 0; while (readdir(directory)) ++count; closedir(directory); return count;
}
static bool allZero(const void* bytes, size_t size) {
    const auto* data = static_cast<const unsigned char*>(bytes);
    for (size_t index = 0; index < size; ++index) if (data[index]) return false;
    return true;
}
struct Fixture {
    int pipe[2]{-1, -1};
    std::shared_ptr<Process> process = std::make_shared<Process>();
    std::shared_ptr<Thread> thread = std::make_shared<Thread>();
    Fixture() {
        require(!pipe2(pipe, O_CLOEXEC | O_NONBLOCK), "create inert transport marker");
        thread->owner = process; process->sourceWriter = pipe[1];
    }
    ~Fixture() {
        delivered.reset(); process->observedThread.reset(); watchedWriter = -1;
        close(pipe[0]); close(pipe[1]);
    }
};
template<class Class, class Wire>
static std::shared_ptr<Class> construct(const std::shared_ptr<Thread>& thread, Wire& wire, int writer = -1) {
    Message request(sizeof(wire), 0);
    std::memcpy(request.data().data(), &wire, sizeof(wire));
    if (writer >= 0) request.pushDescriptor(writer);
    auto result = std::make_shared<Class>(thread, reinterpret_cast<Wire*>(request.data().data()), std::move(request));
    CHECK(request.descriptors().empty(), "the actual generated constructor transfers each declared request descriptor once");
    return result;
}
static std::shared_ptr<Call::ReadonlyFilesystemOpen> openCall(Fixture& fixture,
        const char* path = "/x", uint32_t length = 2) {
    dserver_rpc_call_readonly_filesystem_open_t wire{};
    wire.header.number = dserver_callnum_readonly_filesystem_open;
    wire.body.path_length = length;
    if (path) std::memcpy(wire.body.path, path, std::min<size_t>(length, sizeof(wire.body.path)));
    return construct<Call::ReadonlyFilesystemOpen>(fixture.thread, wire);
}
static std::shared_ptr<Call::ReadonlyFilesystemReadAt> readCall(Fixture& fixture,
        uint64_t offset = 17, uint32_t requested = 7) {
    dserver_rpc_call_readonly_filesystem_read_at_t wire{};
    wire.header.number = dserver_callnum_readonly_filesystem_read_at;
    wire.body.writer = 0; wire.body.offset = offset; wire.body.requested_count = requested;
    int duplicate = fcntl(fixture.pipe[1], F_DUPFD_CLOEXEC, 0);
    require(duplicate >= 0, "prepare received writer ownership");
    watchedWriter = duplicate; writerCloses = 0;
    return construct<Call::ReadonlyFilesystemReadAt>(fixture.thread, wire, duplicate);
}
template<class Wire> static Wire reply() {
    require(delivered && delivered->data().size() == sizeof(Wire), "capture actual generated reply");
    Wire wire; std::memcpy(&wire, delivered->data().data(), sizeof(wire)); return wire;
}
static void expectOpenError(int code, const char* label) {
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_open_t>();
    CHECK(wire.header.code == code && wire.body.writer == -1 && delivered->descriptors().empty(), label);
    wire.body.writer = 0;
    CHECK(allZero(&wire.body, sizeof(wire.body)), "an open error clears all recorded fields and wire padding");
}
static void expectReadError(int code, const char* label) {
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_read_at_t>();
    CHECK(wire.header.code == code && delivered->descriptors().empty() && allZero(&wire.body, sizeof(wire.body)), label);
}
static void openDispatch() {
    Fixture fixture;
    auto call = openCall(fixture); call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_open_t>();
    CHECK(wire.header.code == 0 && wire.body.writer == 0 && wire.body.kind == 1 &&
        wire.body.uid == 31 && wire.body.gid == 47 && wire.body.mode == 04750 &&
        wire.body.size == 77 && wire.body.links == 3 && wire.body.content_revision == 99 &&
        fixture.process->observedPath == "/x" && fixture.process->observedThread == fixture.thread,
        "the actual handler passes the selected Thread and inline path and serializes the recorded tuple");
    CHECK(delivered->descriptors().size() == 1 && delivered->descriptors()[0] == watchedWriter && writerCloses == 0,
        "the actual generated reply owns exactly the inert writer returned by Process");
    delivered.reset();
    CHECK(writerCloses == 1 && fcntl(watchedWriter, F_GETFD) < 0 && errno == EBADF,
        "discarding the actual unsent Message closes its transferred writer once");
    for (int code : {-EACCES, -ENXIO, -EAGAIN, 1}) {
        fixture.process->openCode = code;
        call->processCall(); expectOpenError(code > 0 ? -EIO : code, "the actual open handler returns a canonical operation refusal");
        CHECK(writerCloses == 1 && fcntl(watchedWriter, F_GETFD) < 0,
            "even a backend that supplies a writer on failure cannot leak it into the reply");
        delivered.reset();
    }
    fixture.process->openCode = 0;
    for (int exception : {1, 2, 3}) {
        fixture.process->exception = exception;
        call->processCall(); expectOpenError(exception == 1 ? -ENOMEM : exception == 2 ? -EPERM : -EIO,
            "the actual open handler converts backend exceptions into canonical errors");
        CHECK(writerCloses == 1, "exception paths retain exactly one owner of a created inert writer");
        delivered.reset();
    }
}
static void malformedPaths() {
    Fixture fixture;
    auto empty = openCall(fixture, nullptr, 0); empty->processCall(); expectOpenError(-EINVAL, "empty paths are refused");
    auto relative = openCall(fixture, "xx", 2); relative->processCall(); expectOpenError(-EINVAL, "relative paths are refused");
    auto nul = openCall(fixture, "/\0x", 3); nul->processCall(); expectOpenError(-EINVAL, "embedded NUL paths are refused");
    std::string longPath(4096, 'x'); longPath[0] = '/';
    auto longCall = openCall(fixture, longPath.data(), 4096); longCall->processCall();
    expectOpenError(-ENAMETOOLONG, "a full-capacity path is an operation error rather than an unbounded copy");
    CHECK(fixture.process->openCalls == 0, "invalid path shapes never reach the Process open operation");
}
static void readDispatch() {
    Fixture fixture;
    auto call = readCall(fixture); int captured = watchedWriter; call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_read_at_t>();
    CHECK(wire.header.code == 0 && wire.body.actual_count == 3 &&
        wire.body.data[0] == 0x73 && wire.body.data[2] == 0x73 &&
        allZero(wire.body.data + 3, sizeof(wire.body.data) - 3),
        "the actual read handler publishes only initialized returned bytes with a zero inline tail");
    CHECK(fixture.process->observedWriter == captured && fixture.process->observedThread == fixture.thread &&
        fixture.process->observedOffset == 17 && fixture.process->requested == 7 &&
        fcntl(captured, F_GETFD) >= 0 && writerCloses == 0,
        "read dispatch keeps the received writer alive throughout the Process operation");
    fixture.process->produced = 8; call->processCall();
    expectReadError(-EIO, "a backend overrun is refused before any bytes are serialized");
    fixture.process->produced = 3; fixture.process->readCode = -EBADF; call->processCall();
    expectReadError(-EBADF, "a read failure never exposes private bytes left in a backend output vector");
    fixture.process->readCode = 0;
    for (int exception : {1, 2, 3}) {
        fixture.process->exception = exception; call->processCall();
        expectReadError(exception == 1 ? -ENOMEM : exception == 2 ? -EPERM : -EIO,
            "read exceptions preserve the canonical empty error body");
    }
    call.reset();
    CHECK(writerCloses == 1 && fcntl(captured, F_GETFD) < 0 && errno == EBADF && fcntl(fixture.pipe[1], F_GETFD) >= 0,
        "the generated Call destructor closes only its received writer duplicate once");
}
static void basicAndMissingThread() {
    Fixture fixture;
    auto open = openCall(fixture); open->sendBasicReply(-EAGAIN);
    expectOpenError(-EAGAIN, "a reply-bearing open can send a canonical pending-call refusal");
    auto read = readCall(fixture); read->sendBasicReply(-EAGAIN);
    expectReadError(-EAGAIN, "a reply-bearing read can send a canonical pending-call refusal");
    dserver_rpc_call_readonly_filesystem_status_t statusWire{};
    statusWire.header.number = dserver_callnum_readonly_filesystem_status;
    auto status = construct<Call::ReadonlyFilesystemStatus>(fixture.thread, statusWire);
    status->sendBasicReply(-EAGAIN);
    auto refused = reply<dserver_rpc_reply_readonly_filesystem_status_t>();
    CHECK(refused.header.code == -EAGAIN && allZero(&refused.body, sizeof(refused.body)),
        "a pending-call status refusal publishes no successful capability values");
    status->processCall(); auto available = reply<dserver_rpc_reply_readonly_filesystem_status_t>();
    CHECK(available.header.code == 0 && available.body.protocol_version == 1 && available.body.path_capacity == 4096 &&
        available.body.read_limit == 4096 && available.body.capabilities == 7,
        "the actual status handler publishes transport availability only after the Process operation succeeds");
    fixture.process->observedThread.reset(); fixture.thread.reset();
    open->processCall(); expectOpenError(-ESRCH, "a vanished managed Thread cannot perform an open");
    read->processCall(); expectReadError(-ESRCH, "a vanished managed Thread cannot perform a read");
    status->processCall(); auto gone = reply<dserver_rpc_reply_readonly_filesystem_status_t>();
    CHECK(gone.header.code == -ESRCH && allZero(&gone.body, sizeof(gone.body)),
        "a vanished managed Thread cannot advertise transport availability");
}
static void replyFailureOwnership() {
    for (int failure : {1, 2, 3}) {
        Fixture fixture;
        auto call = openCall(fixture);
        fixture.process->allocationFailure = failure;
        fixture.thread->failDelivery = failure == 3;
        const unsigned before = fdCount(); bool threw = false;
        try { call->processCall(); } catch (const std::exception&) { threw = true; }
        failNextAllocation = false; failRightsAllocation = false;
        CHECK(threw && !delivered && writerCloses == 1 && fcntl(watchedWriter, F_GETFD) < 0 && fdCount() == before,
            "reply-buffer, ancillary-allocation and delivery failures close the generated reply's owned writer exactly once");
    }
}
int main() {
    alarm(30); const unsigned before = fdCount();
    openDispatch(); malformedPaths(); readDispatch(); basicAndMissingThread(); replyFailureOwnership();
    CHECK(fdCount() == before, "all actual Message/generated dispatch controls restore their descriptor count");
    std::printf("readonly filesystem dispatch controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
