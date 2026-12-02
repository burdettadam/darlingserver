// SPDX-License-Identifier: GPL-3.0-or-later
// Executes actual Process checkout/cancellation/check-in/death and Checkout RPC
// bodies with native pipes and controlled monitor dispatch. The task/thread
// adapters observe lifecycle effects; they do not qualify guest credentials.
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

static std::atomic<bool> failAllocation{false};
__attribute__((noinline)) void* operator new(std::size_t size) {
    if (failAllocation.exchange(false)) throw std::bad_alloc();
    if (void* memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* pointer) noexcept { std::free(pointer); }
__attribute__((noinline)) void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }

struct dtape_task_t { unsigned generation; };
struct dtape_thread_t {};
struct dtape_semaphore_t { unsigned wakes = 0; };
using dserver_rpc_architecture_t = int;
static std::vector<std::unique_ptr<dtape_task_t>> tasks;
static std::vector<std::unique_ptr<dtape_thread_t>> threads;
static std::vector<std::unique_ptr<dtape_semaphore_t>> semaphores;
static std::function<void()> duringTaskRelease;
static dtape_task_t* dtape_task_create(dtape_task_t* parent, int, void*, int) {
    tasks.push_back(std::make_unique<dtape_task_t>(dtape_task_t{parent ? parent->generation + 1 : 0}));
    return tasks.back().get();
}
static void dtape_task_credentials_on_exec(dtape_task_t*) {}
static dtape_thread_t* dtape_thread_create(dtape_task_t*, int, void*) {
    threads.push_back(std::make_unique<dtape_thread_t>());
    return threads.back().get();
}
static dtape_semaphore_t* dtape_semaphore_create(dtape_task_t*, int) {
    semaphores.push_back(std::make_unique<dtape_semaphore_t>());
    return semaphores.back().get();
}
static void dtape_semaphore_destroy(dtape_semaphore_t*) {}
static void dtape_semaphore_up(dtape_semaphore_t* semaphore) { ++semaphore->wakes; }
static void dtape_thread_release(dtape_thread_t*) {}
static void dtape_task_dying(dtape_task_t*) {}
static void dtape_task_release(dtape_task_t*) {
    if (duringTaskRelease) {
        auto callback = std::move(duringTaskRelease);
        duringTaskRelease = {};
        callback();
    }
}
static constexpr unsigned NOTE_EXEC = 1, NOTE_EXIT = 2, NOTE_FORK = 3;
struct Log {
    int endLog = 0;
    Log& info() { return *this; }
    template<class T> Log& operator<<(const T&) { return *this; }
};
static Log processLog;

namespace DarlingServer {
struct Process;
struct FD {
    int value;
    explicit FD(int fd): value(fd) {}
    ~FD() { close(value); }
    int fd() const { return value; }
};
struct Thread {
    int _nstid = 7;
    std::shared_ptr<Process> _process;
    dtape_thread_t* _dtapeThread = nullptr;
    uintptr_t _cancelMarkedAddress = 1;
    dtape_semaphore_t *_s2cPerformSempahore = nullptr, *_s2cReplySempahore = nullptr;
    dtape_semaphore_t *_s2cInterruptEnterSemaphore = nullptr, *_s2cInterruptExitSemaphore = nullptr;
    std::shared_mutex _rwlock;
    std::optional<int> _s2cReply;
    bool _s2cCallInFlight = false, _s2cStaleReplyPending = false, _s2cStaleReplyUsedInterrupt = false;
    bool _s2cInterruptEntered = false, _s2cStaleMappingReusable = false;
    unsigned _s2cInterruptAbandoned = 0, _s2cStaleMappingLength = 0;
    std::vector<int> _s2cStaleMappings, _s2cReusableStaleMappings;
    unsigned deaths = 0, deactivations = 0;
    std::function<void()> onDeath;
    std::shared_ptr<Process> process() { return _process; }
    int nsid() const { return _nstid; }
    void notifyDead() { ++deaths; if (onDeath) onDeath(); }
    template<class T> void deactivateCall(T) { ++deactivations; }
    static void kernelAsync(std::function<void()> function) { function(); }
};
namespace CodeSigning {
static unsigned darlingFlagsKeptAcrossExec(unsigned flags) { return flags; }
}
struct IOSurfaceRegistry {
    static IOSurfaceRegistry& sharedInstance() { static IOSurfaceRegistry registry; return registry; }
    void forgetProcess(int) {}
};
struct Process: std::enable_shared_from_this<Process> {
    using ExecAttemptID = uint64_t;
    enum class Architecture { Native };
    std::shared_mutex _rwlock;
    int _nspid = 7;
    std::unordered_map<uint64_t, std::weak_ptr<Thread>> _threads;
    Architecture _architecture = Architecture::Native;
    dtape_task_t* _dtapeTask = dtape_task_create(nullptr, 7, this, 0);
    dtape_semaphore_t* _dtapeForkWaitSemaphore = dtape_semaphore_create(_dtapeTask, 0);
    std::array<uint8_t, 16> _executableUuid{};
    struct { unsigned darling_flags = 0; } _csState;
    bool _csMayRegister = false, _forkParentGone = false, _dead = false;
    std::weak_ptr<Process> _parentProcess;
    std::shared_ptr<Process> _selfReference;
    std::vector<int> _kqchannels;
    ExecAttemptID _lastExecAttempt = 0;
    std::unordered_set<ExecAttemptID> _pendingExecAttempts;
    unsigned int _execsInFlight = 0; // Historical body adapter only.
    unsigned execNotifications = 0, exitNotifications = 0, forkNotifications = 0;
    void notifyCheckin(Architecture, bool, bool);
#if EXEC_ATTEMPTS_LEGACY
    void noteExecCheckout();
    void noteExecFailed();
#else
    int noteExecCheckout(ExecAttemptID&);
    void noteExecFailed(ExecAttemptID);
#endif
    void notifyDead();
    static const char* architectureToString(Architecture) { return "native"; }
    int id() const { return _nspid; }
    int nsid() const { return _nspid; }
    void _closeMapsDescriptor() {}
    void _closeSmapsDescriptor() {}
    void _resetCodeSigningState() { _csState.darling_flags = 0; }
    void _notifyListeningKqchannels(unsigned event, int) {
        if (event == NOTE_EXEC) ++execNotifications;
        if (event == NOTE_EXIT) ++exitNotifications;
        if (event == NOTE_FORK) ++forkNotifications;
    }
    const char* executablePath() const { return "/unused"; }
    void setExecutablePath(const char*) {}
    std::array<uint8_t, 16> executableUuid() const { return {}; }
    void setExecutableUuid(std::array<uint8_t, 16>) {}
};
struct Registry { void unregisterEntry(std::shared_ptr<Process>) {} };
static Registry& processRegistry() { static Registry registry; return registry; }
static bool failMonitorConstruction = false;
struct Monitor {
    enum class Event { HangUp };
    std::shared_ptr<FD> descriptor;
    std::function<void(std::shared_ptr<Monitor>, Event)> callback;
    Monitor(std::shared_ptr<FD> fd, Event, bool, bool,
            std::function<void(std::shared_ptr<Monitor>, Event)> function):
            descriptor(fd), callback(std::move(function)) {
        if (failMonitorConstruction) throw std::bad_alloc();
    }
};
struct Server {
    bool failRegistration = false;
    std::vector<std::shared_ptr<Monitor>> monitors;
    static Server& sharedInstance() { static Server server; return server; }
    void addMonitor(std::shared_ptr<Monitor> monitor) {
        if (failRegistration) throw std::system_error(EPERM, std::generic_category());
        monitors.push_back(std::move(monitor));
    }
    void removeMonitor(std::shared_ptr<Monitor> monitor) {
        monitors.erase(std::remove(monitors.begin(), monitors.end(), monitor), monitors.end());
    }
};
struct Call {
    struct Checkout: std::enable_shared_from_this<Checkout> {
        std::weak_ptr<Thread> _thread;
        struct { int exec_listener_pipe = -1; bool executing_macho = false; } _body;
        int reply = 1;
        unsigned replies = 0;
        void processCall();
        void _sendReply(int code) { reply = code; ++replies; }
    };
};
}

#include EXEC_PROCESS_INC
#include EXEC_CHECKOUT_INC

using namespace DarlingServer;
static unsigned checks = 0, failures = 0;
#define CHECK(condition, message) do { ++checks; bool ok = (condition); \
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", message); failures += !ok; } while (0)

struct Fixture {
    std::shared_ptr<Process> process = std::make_shared<Process>();
    std::shared_ptr<Thread> main = std::make_shared<Thread>();
    Fixture() {
        main->_process = process;
        main->_dtapeThread = dtape_thread_create(process->_dtapeTask, 7, main.get());
        process->_threads[main->nsid()] = main;
    }
    ~Fixture() {
        process->_selfReference.reset();
        Server::sharedInstance().monitors.clear();
    }
    unsigned generation() const { return process->_dtapeTask->generation; }
    void checkin(bool fork = false, bool mainThread = true) {
        process->notifyCheckin(Process::Architecture::Native, fork, mainThread);
    }
};
static size_t pending(Process& process) {
#if EXEC_ATTEMPTS_LEGACY
    return process._execsInFlight;
#else
    return process._pendingExecAttempts.size();
#endif
}
static int begin(Process& process, Process::ExecAttemptID& attempt) {
#if EXEC_ATTEMPTS_LEGACY
    process.noteExecCheckout();
    attempt = ++process._lastExecAttempt;
    return 0;
#else
    return process.noteExecCheckout(attempt);
#endif
}
static void cancel(Process& process, Process::ExecAttemptID attempt) {
#if EXEC_ATTEMPTS_LEGACY
    process.noteExecFailed();
#else
    process.noteExecFailed(attempt);
#endif
}
struct Attempt {
    std::shared_ptr<Call::Checkout> call;
    std::shared_ptr<Monitor> monitor;
    int writer = -1;
    Attempt(Fixture& fixture, bool managed = true): call(std::make_shared<Call::Checkout>()) {
        int descriptors[2];
        if (pipe2(descriptors, O_CLOEXEC)) std::abort();
        writer = descriptors[1];
        call->_thread = fixture.main;
        call->_body = {descriptors[0], managed};
        try { call->processCall(); }
        catch (...) {
            close(writer); writer = -1;
            throw;
        }
        if (call->reply == 0) monitor = Server::sharedInstance().monitors.back();
        else if (call->_body.exec_listener_pipe >= 0) close(call->_body.exec_listener_pipe);
    }
    ~Attempt() { if (writer >= 0) close(writer); }
    void returnedFailure() {
        if (write(writer, "\1", 1) != 1) std::abort();
        close(writer); writer = -1;
    }
    void replaced() { close(writer); writer = -1; }
    void dispatch() {
        struct pollfd event{monitor->descriptor->fd(), POLLIN | POLLHUP, 0};
        if (poll(&event, 1, 0) != 1 || !(event.revents & POLLHUP)) std::abort();
        monitor->callback(monitor, Monitor::Event::HangUp);
    }
};

static void delayedFailureAcrossReplacement() {
    Fixture fixture;
    Attempt a(fixture);
    a.returnedFailure(); // Native failure is complete; its monitor is delayed.
    Attempt b(fixture);
    b.replaced();
    fixture.checkin(); // New image can check in before either monitor runs.
    CHECK(fixture.generation() == 1 && pending(*fixture.process) == 0,
        "B check-in replaces once and retires the old image's cohort");
    Attempt c(fixture);
    a.dispatch();
    CHECK(pending(*fixture.process) == 1,
        "A's delayed failure cannot consume C's checkout");
    c.replaced();
    fixture.checkin();
    CHECK(fixture.generation() == 2 && fixture.process->execNotifications == 2,
        "C still completes its own replacement and emits its normal exec notification");
    b.dispatch(); c.dispatch();
    fixture.checkin(false, false);
    CHECK(fixture.generation() == 2 && pending(*fixture.process) == 0,
        "late managed EOF callbacks and worker check-in cannot repeat replacement");
}

static void currentAndRetiredTokens() {
    Fixture fixture;
    Process::ExecAttemptID a = 0, b = 0, c = 0;
    CHECK(begin(*fixture.process, a) == 0 && begin(*fixture.process, b) == 0 && a != b,
        "simultaneous pending attempts have distinct identities");
    cancel(*fixture.process, a);
    CHECK(pending(*fixture.process) == 1, "cancellation removes only its own current attempt");
    cancel(*fixture.process, a); cancel(*fixture.process, 0);
    CHECK(pending(*fixture.process) == 1, "duplicate and unknown cancellation preserve the other attempt");
    begin(*fixture.process, c);
    fixture.checkin();
    CHECK(pending(*fixture.process) == 0, "successful replacement retires every old-image attempt");
    Process::ExecAttemptID d = 0;
    begin(*fixture.process, d);
    cancel(*fixture.process, b); cancel(*fixture.process, c);
    CHECK(pending(*fixture.process) == 1, "all retired cohort callbacks leave the new cohort untouched");
    cancel(*fixture.process, d);
    auto generation = fixture.generation();
    fixture.checkin();
    CHECK(fixture.generation() == generation, "a fully cancelled cohort cannot trigger replacement");
}

static void replacementUnlockWindow() {
    Fixture fixture;
    Process::ExecAttemptID old = 0, next = 0;
    begin(*fixture.process, old);
    bool oldRetired = false;
    duringTaskRelease = [&] {
        oldRetired = pending(*fixture.process) == 0;
        // The production task-release hook runs outside the Process lock.
        begin(*fixture.process, next);
        cancel(*fixture.process, old);
    };
    fixture.checkin();
    CHECK(oldRetired, "replacement retires its cohort before unlocked old-task cleanup");
    CHECK(next != old && pending(*fixture.process) == 1,
        "checkouts during unlocked cleanup survive the completing check-in");
    fixture.checkin();
    CHECK(fixture.generation() == 2, "the preserved checkout can complete afterward");
}

static void threadRetirementUnlockWindow() {
    Fixture fixture;
    auto worker = std::make_shared<Thread>();
    worker->_nstid = 8;
    worker->_process = fixture.process;
    fixture.process->_threads[8] = worker;
    Process::ExecAttemptID old = 0, next = 0;
    begin(*fixture.process, old);
    bool oldRetired = false;
    worker->onDeath = [&] {
        oldRetired = pending(*fixture.process) == 0;
        begin(*fixture.process, next);
        cancel(*fixture.process, old);
    };
    fixture.checkin();
    CHECK(oldRetired && worker->deaths == 1,
        "old attempts are retired before unlocked worker-thread retirement");
    CHECK(pending(*fixture.process) == 1 && next != old,
        "new accounting survives every replacement cleanup unlock");
}

static void registrationAndForkClassification() {
    Fixture parent, child;
    child.process->_parentProcess = parent.process;
    parent.checkin();
    CHECK(parent.generation() == 0, "initial main-thread registration does not replace a task");
    Process::ExecAttemptID attempt = 0;
    begin(*parent.process, attempt);
    parent.checkin(false, false);
    CHECK(pending(*parent.process) == 1 && parent.generation() == 0,
        "worker registration cannot consume a pending managed exec");
    child.checkin(true);
    CHECK(child.generation() == 0 && pending(*child.process) == 0 && pending(*parent.process) == 1 &&
        parent.process->_dtapeForkWaitSemaphore->wakes == 1 && parent.process->forkNotifications == 1,
        "fork-child registration wakes its parent without consuming either process's exec state");
}

static void monitorSetupAndExit() {
    Fixture fixture;
    Process::ExecAttemptID prior = 0;
    begin(*fixture.process, prior);
    failMonitorConstruction = true;
    try { Attempt attempt(fixture); CHECK(false, "construction fault is reached"); }
    catch (const std::bad_alloc&) {}
    failMonitorConstruction = false;
    CHECK(pending(*fixture.process) == 1 && Server::sharedInstance().monitors.empty(),
        "monitor construction failure rolls back only its new checkout");
    Server::sharedInstance().failRegistration = true;
    try { Attempt attempt(fixture); CHECK(false, "registration fault is reached"); }
    catch (const std::system_error&) {}
    Server::sharedInstance().failRegistration = false;
    CHECK(pending(*fixture.process) == 1 && Server::sharedInstance().monitors.empty(),
        "monitor registration failure cannot leave a phantom managed checkout");
    Attempt failedNative(fixture, false);
    failedNative.returnedFailure(); failedNative.dispatch();
    CHECK(!fixture.process->_dead && pending(*fixture.process) == 1,
        "returning non-managed exec failure leaves managed accounting unchanged");
    Attempt native(fixture, false);
    native.replaced(); native.dispatch();
    CHECK(fixture.process->_dead && fixture.process->exitNotifications == 1 && pending(*fixture.process) == 0,
        "non-managed exec keeps the existing death path and retires pending attempts");
    Process::ExecAttemptID untouched = 900;
    CHECK(begin(*fixture.process, untouched) == -ESRCH && untouched == 900,
        "a dead Process cannot allocate a new attempt or modify its output");
    cancel(*fixture.process, prior);
    CHECK(pending(*fixture.process) == 0, "cancellation after death is harmless");
}

static void allocationAndOverflow() {
#if !EXEC_ATTEMPTS_LEGACY
    Fixture fixture;
    Process::ExecAttemptID first = 0, output = 900;
    begin(*fixture.process, first);
    auto last = fixture.process->_lastExecAttempt;
    failAllocation = true;
    int result = begin(*fixture.process, output);
    failAllocation = false;
    CHECK(result == -ENOMEM && output == 900 && pending(*fixture.process) == 1 &&
        fixture.process->_lastExecAttempt == last,
        "attempt allocation failure preserves pending records, ID sequence and output");
    fixture.process->_lastExecAttempt = std::numeric_limits<Process::ExecAttemptID>::max() - 1;
    CHECK(begin(*fixture.process, output) == 0 && output == std::numeric_limits<Process::ExecAttemptID>::max(),
        "the last representable identity is usable without wrap");
    output = 901;
    CHECK(begin(*fixture.process, output) == -EOVERFLOW && output == 901 && pending(*fixture.process) == 2,
        "identity exhaustion fails explicitly without reusing a retired ID");
#endif
}

int main() {
    alarm(15);
    delayedFailureAcrossReplacement();
    currentAndRetiredTokens();
    replacementUnlockWindow();
    threadRetirementUnlockWindow();
    registrationAndForkClassification();
    monitorSetupAndExit();
    allocationAndOverflow();
    std::printf("exec attempt controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
