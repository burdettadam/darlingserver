// SPDX-License-Identifier: GPL-3.0-or-later
// Actual vchroot setter/getter/RPC bodies, generated call destructor, and FD
// utility, with native descriptors/readlink and controlled preparation failures.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <shared_mutex>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wunused-function"
// The generated header's existing call-number helper is not used by this
// native fixture. Keep its warnings separate from the actual methods below.
#include <darlingserver/rpc.h>
#pragma GCC diagnostic pop
#include <darlingserver/utility.hpp>

static thread_local int allocationCountdown = -1;
static thread_local bool allocationFailed;
static std::atomic<unsigned> livePathBuffers{0};
struct alignas(std::max_align_t) Allocation { bool pathBuffer; };

static void* allocate(std::size_t size, bool array) {
    if (allocationCountdown == 0) {
        allocationCountdown = -1;
        allocationFailed = true;
        throw std::bad_alloc();
    }
    if (allocationCountdown > 0) --allocationCountdown;
    if (size > std::numeric_limits<std::size_t>::max() - sizeof(Allocation)) throw std::bad_alloc();
    auto* header = static_cast<Allocation*>(std::malloc(sizeof(Allocation) + (size ? size : 1)));
    if (!header) throw std::bad_alloc();
    header->pathBuffer = array && size == 4096;
    if (header->pathBuffer) ++livePathBuffers;
    return header + 1;
}
static void release(void* value) noexcept {
    if (!value) return;
    auto* header = static_cast<Allocation*>(value) - 1;
    if (header->pathBuffer) --livePathBuffers;
    std::free(header);
}
__attribute__((noinline)) void* operator new(std::size_t size) { return allocate(size, false); }
__attribute__((noinline)) void* operator new[](std::size_t size) { return allocate(size, true); }
__attribute__((noinline)) void operator delete(void* value) noexcept { release(value); }
__attribute__((noinline)) void operator delete(void* value, std::size_t) noexcept { release(value); }
__attribute__((noinline)) void operator delete[](void* value) noexcept { release(value); }
__attribute__((noinline)) void operator delete[](void* value, std::size_t) noexcept { release(value); }

static unsigned checks, failures;
#define CHECK(condition, message) do { ++checks; bool passed = (condition); \
    std::printf("%s: %s\n", passed ? "PASS" : "FAIL", message); failures += !passed; } while (0)
static void require(bool condition, const char* message) {
    if (condition) return;
    std::fprintf(stderr, "BLOCKED: %s (errno %d)\n", message, errno);
    std::exit(2);
}
static std::atomic<int> trackedDescriptor{-1};
static std::atomic<unsigned> descriptorCloses{0};
static int observed_close(int fd) {
    if (fd == trackedDescriptor.load()) ++descriptorCloses;
    return ::close(fd);
}
#define close observed_close
#include VCHROOT_UTILITY_SOURCE
#undef close

static thread_local bool failReadlink, pauseReadlink;
static std::atomic<bool> preparationReached{false}, preparationResume{false};
static ssize_t observed_readlink(const char* path, char* buffer, size_t size) {
    // The failure still comes from native readlink. Keep the owned candidate
    // descriptor open, so rejected-descriptor cleanup remains independently testable.
    ssize_t result = ::readlink(failReadlink ? "/proc/self/fd/-1" : path, buffer, size);
    if (pauseReadlink && result >= 0) {
        preparationReached = true;
        while (!preparationResume.load()) std::this_thread::yield();
    }
    return result;
}
static std::atomic<bool> scheduleReader{false}, readerCaptured{false}, writerFinished{false};

namespace DarlingServer {
// The shell retains the production lock and field types. No credential or
// filesystem-authority behavior is implemented by this host adapter.
struct Process {
    mutable std::shared_mutex _rwlock;
    std::shared_ptr<FD> _vchrootDescriptor;
    std::string _cachedVchrootPath;
#ifdef DSERVER_OBSERVED_USER_COMMAND
    bool _developmentFilesystem = false;
#endif
    unsigned writes = 0;
    int writeError = 0;
    static std::string _nativeRootPath(const FD&);
    std::string capturedVchrootPath() const;
    void setVchrootDirectory(std::shared_ptr<FD>);
    std::string vchrootPath() const {
        auto result = capturedVchrootPath();
        if (scheduleReader.exchange(false)) {
            readerCaptured = true;
            while (!writerFinished.load()) std::this_thread::yield();
        }
        return result;
    }
    bool writeMemory(uint64_t address, const void* data, size_t length, int* error) {
        ++writes;
        if (writeError) { *error = writeError; return false; }
        std::memcpy(reinterpret_cast<void*>(address), data, length);
        return true;
    }
};
struct Thread {
    std::shared_ptr<Process> owner;
    std::shared_ptr<Process> process() { return owner; }
};
struct Call {
    struct Vchroot {
        std::weak_ptr<Thread> _thread;
        decltype(dserver_rpc_call_vchroot_t{}.body) _body{};
        int code = 1;
        unsigned replies = 0;
        void _sendReply(int result) { code = result; ++replies; }
        void processCall();
#define close observed_close
#include VCHROOT_DESTRUCTOR_INC
#undef close
    };
    struct VchrootPath {
        std::weak_ptr<Thread> _thread;
        decltype(dserver_rpc_call_vchroot_path_t{}.body) _body{};
        int code = 1;
        uint64_t length = 1;
        unsigned replies = 0;
        void _sendReply(int result, uint64_t size) { code = result; length = size; ++replies; }
        void processCall();
    };
};
}

// Rename only the getter's host signature so the wrapper can schedule a real
// writer immediately after the actual getter releases its lock and returns.
#define vchrootPath capturedVchrootPath
#define readlink observed_readlink
#include VCHROOT_PROCESS_INC
#undef readlink
#undef vchrootPath
// Preserve the historical catch-by-value body in baseline runs. Its existing
// GCC warning is unrelated to the ownership/consistency controls.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcatch-value"
#endif
#include VCHROOT_CALL_INC
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

using namespace DarlingServer;
static std::string oldPath, nextPath;
static int openDirectory(const std::string& path) {
    int fd = open(path.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    require(fd >= 0, "native directory descriptor");
    return fd;
}
static bool closed(int fd) {
    errno = 0;
    return fcntl(fd, F_GETFD) < 0 && errno == EBADF;
}
static bool pairMatches(const Process& process, const std::string& expected) {
    std::shared_lock lock(process._rwlock);
    if (!process._vchrootDescriptor || process._cachedVchrootPath != expected) return false;
    char name[64], target[4096];
    std::snprintf(name, sizeof(name), "/proc/self/fd/%d", process._vchrootDescriptor->fd());
    ssize_t length = ::readlink(name, target, sizeof(target));
    return length >= 0 && static_cast<size_t>(length) == expected.size() &&
        std::memcmp(target, expected.data(), expected.size()) == 0;
}
struct Context {
    std::shared_ptr<Process> process = std::make_shared<Process>();
    std::shared_ptr<Thread> thread = std::make_shared<Thread>();
    int original;
    Context(): original(openDirectory(oldPath)) {
        thread->owner = process;
        process->setVchrootDirectory(std::make_shared<FD>(original));
    }
    std::unique_ptr<Call::Vchroot> call(int fd) {
        auto result = std::make_unique<Call::Vchroot>();
        result->_thread = thread;
        result->_body.directory_fd = fd;
        return result;
    }
    void destroy() { thread->owner.reset(); process.reset(); }
};

static void track(int fd) { trackedDescriptor = fd; descriptorCloses = 0; }
static void rejectionReuse(Context& context, std::unique_ptr<Call::Vchroot>& call, int fd) {
    call.reset();
    int replacement = open("/dev/null", O_RDONLY | O_CLOEXEC);
    require(replacement >= 0, "native replacement descriptor");
    if (replacement != fd) {
        require(dup3(replacement, fd, O_CLOEXEC) == fd, "reuse rejected descriptor number");
        ::close(replacement);
    }
    context.destroy();
    CHECK(!closed(fd), "rejected-call and Process teardown cannot close a reused descriptor number");
    CHECK(descriptorCloses == 1, "the rejected candidate is closed exactly once by its owning boundary");
    ::close(fd);
    trackedDescriptor = -1;
}

static void successfulPublication() {
    Context context;
    CHECK(context.process->vchrootPath() == oldPath && pairMatches(*context.process, oldPath),
        "initial getter and held descriptor describe the same directory");
    int fd = openDirectory(nextPath);
    track(fd);
    auto call = context.call(fd);
    call->processCall();
    CHECK(call->code == 0 && call->replies == 1 && call->_body.directory_fd == -1,
        "successful RPC transfers its descriptor and replies once");
    CHECK(pairMatches(*context.process, nextPath) && context.process->vchrootPath() == nextPath,
        "successful publication exposes the complete new descriptor/path pair");
    CHECK(closed(context.original), "unretained former root is released after replacement");
    call.reset();
    CHECK(!closed(fd) && descriptorCloses == 0, "generated call destruction retains the published root");
    context.destroy();
    CHECK(closed(fd) && descriptorCloses == 1, "Process teardown closes the published root once");
    trackedDescriptor = -1;
}

#ifdef DSERVER_OBSERVED_USER_COMMAND
static void managedRootIsRetained() {
    Context context;
    context.process->_developmentFilesystem = true;
    int fd = openDirectory(nextPath);
    track(fd);
    auto call = context.call(fd);
    call->processCall();
    CHECK(call->code == -EPERM && call->replies == 1,
        "managed attachment refuses a guest replacement root");
    CHECK(pairMatches(*context.process, oldPath) && !closed(context.original),
        "refusal retains the managed descriptor and native root path");
    CHECK(call->_body.directory_fd == -1 && closed(fd),
        "refusal releases the incoming directory descriptor");
    rejectionReuse(context, call, fd);
}
#endif

static void readlinkFailure() {
    Context context;
    int fd = openDirectory(nextPath);
    auto call = context.call(fd);
    track(fd);
    unsigned buffers = livePathBuffers;
    failReadlink = true;
    call->processCall();
    failReadlink = false;
    CHECK(call->code == -ENOENT && call->replies == 1, "native readlink failure keeps the existing RPC errno mapping");
    CHECK(pairMatches(*context.process, oldPath), "readlink failure preserves the prior descriptor/path pair");
    CHECK(livePathBuffers == buffers, "readlink failure releases its temporary path buffer");
    CHECK(call->_body.directory_fd == -1 && closed(fd), "readlink failure consumes and releases only the rejected candidate");
    rejectionReuse(context, call, fd);
}

static void allocationFailures() {
    unsigned faults = 0;
    bool reachedSuccess = false;
    for (int index = 0; index < 12; ++index) {
        Context context;
        int fd = openDirectory(nextPath);
        auto call = context.call(fd);
        track(fd);
        unsigned buffers = livePathBuffers;
        allocationFailed = false;
        allocationCountdown = index;
        call->processCall();
        allocationCountdown = -1;
        std::printf("Allocation boundary %d: %s\n", index, allocationFailed ? "injected" : "completed");
        if (!allocationFailed) {
            reachedSuccess = true;
            CHECK(call->code == 0 && pairMatches(*context.process, nextPath),
                "allocation sweep reaches a complete successful publication");
            call.reset();
            context.destroy();
            trackedDescriptor = -1;
            break;
        }
        ++faults;
        CHECK(call->code == std::numeric_limits<int>::min() && call->replies == 1,
            "allocation failure preserves the existing non-system RPC error mapping");
        CHECK(pairMatches(*context.process, oldPath), "allocation failure preserves the complete prior root");
        CHECK(livePathBuffers == buffers, "allocation failure releases every temporary path buffer");
        if (index == 0) {
            CHECK(call->_body.directory_fd == fd && !closed(fd),
                "failed shared-owner allocation leaves the generated call as sole descriptor owner");
        } else {
            CHECK(call->_body.directory_fd == -1 && closed(fd),
                "failure after handoff releases the candidate and detaches the raw RPC slot");
        }
        rejectionReuse(context, call, fd);
    }
    CHECK(reachedSuccess && faults >= 2, "every throwing preparation allocation is tested through completion");
}

static void retryAndInvalidReference() {
    Context context;
    auto failed = context.call(openDirectory(nextPath));
    failReadlink = true;
    failed->processCall();
    failReadlink = false;
    failed.reset();
    auto retry = context.call(openDirectory(nextPath));
    retry->processCall();
    CHECK(retry->code == 0 && pairMatches(*context.process, nextPath),
        "a failed preparation can be retried without stale descriptor ownership");
    retry.reset();
    auto invalid = context.call(-1);
    invalid->processCall();
    CHECK(invalid->code == -ENOENT && pairMatches(*context.process, nextPath),
        "real invalid descriptor readlink preserves its native error and the current root");
}

static void missingOwners() {
    for (bool missingThread : {true, false}) {
        auto thread = std::make_shared<Thread>();
        auto call = std::make_unique<Call::Vchroot>();
        if (!missingThread) call->_thread = thread;
        int fd = openDirectory(nextPath);
        call->_body.directory_fd = fd;
        track(fd);
        call->processCall();
        CHECK(call->code == -ESRCH && call->_body.directory_fd == fd && !closed(fd),
            "missing Thread or Process preserves ESRCH and call-owned descriptor cleanup");
        call.reset();
        CHECK(closed(fd) && descriptorCloses == 1, "generated destructor closes an unconsumed descriptor once");
        trackedDescriptor = -1;
    }
}

static bool awaitFlag(const std::atomic<bool>& flag) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!flag.load() && std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
    return flag.load();
}

static void concurrentPreparation() {
    Context context;
    std::shared_ptr<FD> retained;
    { std::shared_lock lock(context.process->_rwlock); retained = context.process->_vchrootDescriptor; }
    auto candidate = std::make_shared<FD>(openDirectory(nextPath));
    preparationReached = false;
    preparationResume = false;
    std::thread writer([&] {
        pauseReadlink = true;
        context.process->setVchrootDirectory(candidate);
        pauseReadlink = false;
    });
    bool ready = awaitFlag(preparationReached);
    bool available = false, oldPair = false;
    if (ready) {
        std::shared_lock lock(context.process->_rwlock, std::try_to_lock);
        available = lock.owns_lock();
        if (available) oldPair = context.process->_vchrootDescriptor == retained &&
            context.process->_cachedVchrootPath == oldPath;
    }
    preparationResume = true;
    writer.join();
    CHECK(ready && available && oldPair, "readers retain the complete old pair while a candidate is prepared");
    CHECK(pairMatches(*context.process, nextPath), "concurrent preparation publishes one complete new pair");
    CHECK(!closed(context.original), "a reader-held former root remains alive after publication");
    retained.reset();
    CHECK(closed(context.original), "the former root closes when its final reader reference is released");
}

static Call::VchrootPath pathCall(Context& context, char* buffer, size_t size) {
    Call::VchrootPath call;
    call._thread = context.thread;
    call._body.buffer = reinterpret_cast<uintptr_t>(buffer);
    call._body.buffer_size = size;
    return call;
}
static void pathObservation() {
    Context context;
    char buffer[4096];
    auto call = pathCall(context, buffer, sizeof(buffer));
    auto candidate = std::make_shared<FD>(openDirectory(nextPath));
    readerCaptured = false;
    writerFinished = false;
    scheduleReader = true;
    std::thread writer([&] {
        require(awaitFlag(readerCaptured), "deterministic getter/writer interleaving");
        context.process->setVchrootDirectory(candidate);
        writerFinished = true;
    });
    call.processCall();
    writer.join();
    CHECK(call.code == 0 && call.replies == 1 && std::strcmp(buffer, oldPath.c_str()) == 0,
        "path RPC returns its captured path across a concurrent publication");
    CHECK(call.length == oldPath.size(), "path RPC bytes and full length come from the same captured path");
    CHECK(pairMatches(*context.process, nextPath), "the scheduled writer independently publishes the new root");

    char shortBuffer[5]{};
    auto truncated = pathCall(context, shortBuffer, sizeof(shortBuffer));
    truncated.processCall();
    CHECK(truncated.code == 0 && truncated.length == nextPath.size() && shortBuffer[4] == 0 &&
        std::memcmp(shortBuffer, nextPath.data(), 4) == 0, "truncated reads retain the full captured length and terminator");
    unsigned writes = context.process->writes;
    auto zero = pathCall(context, nullptr, 0);
    zero.processCall();
    CHECK(zero.code == 0 && zero.length == 0 && context.process->writes == writes,
        "zero-size path requests preserve their existing zero-length and no-write behavior");
    context.process->writeError = EFAULT;
    auto inaccessible = pathCall(context, buffer, sizeof(buffer));
    inaccessible.processCall();
    CHECK(inaccessible.code == -EFAULT && inaccessible.length == nextPath.size(),
        "path copy failure preserves its error and captured full length");
    auto absent = pathCall(context, buffer, sizeof(buffer));
    context.thread->owner.reset();
    absent.processCall();
    CHECK(absent.code == -ESRCH && absent.length == 0, "path RPC retains ESRCH when its Process is unavailable");
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    alarm(20);
    oldPath = std::string(argv[1]) + "/previous-root-with-a-long-name-for-allocated-path-storage";
    nextPath = std::string(argv[1]) + "/replacement-root";
    require(mkdir(oldPath.c_str(), 0700) == 0 && mkdir(nextPath.c_str(), 0700) == 0, "private native root directories");
    successfulPublication();
#ifdef DSERVER_OBSERVED_USER_COMMAND
    managedRootIsRetained();
#endif
    readlinkFailure();
    allocationFailures();
    retryAndInvalidReference();
    missingOwners();
    concurrentPreparation();
    pathObservation();
    CHECK(livePathBuffers == 0, "all temporary path buffers have been released");
    std::printf("%u vchroot publication checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
