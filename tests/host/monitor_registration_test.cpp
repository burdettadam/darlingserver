// SPDX-License-Identifier: GPL-3.0-or-later
// Actual monitor-registry/Monitor methods, native epoll, descriptors and locks.
// Fault cases run in separate children so the old retained-mutex defect can be
// reported without destroying a locked mutex or blocking subsequent controls.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/wait.h>
#include <unistd.h>

#include <darlingserver/monitor.hpp>

static std::atomic<bool> failAllocation{false};
__attribute__((noinline)) void* operator new(std::size_t size) {
    if (failAllocation.exchange(false)) throw std::bad_alloc();
    if (void* value = std::malloc(size ? size : 1)) return value;
    throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* value) noexcept { std::free(value); }
__attribute__((noinline)) void operator delete(void* value, std::size_t) noexcept { std::free(value); }

static unsigned checks, failures, blocked;
#define CHECK(condition, message) do { ++checks; bool passed = (condition); \
    std::printf("%s: %s\n", passed ? "PASS" : "FAIL", message); failures += !passed; } while (0)

static void require(bool condition, const char* description) {
    if (condition) return;
    std::fprintf(stderr, "BLOCKED: %s: %s\n", description, std::generic_category().message(errno).c_str());
    _exit(2);
}

static int armAllocationAfter = 0;
static unsigned addCalls, removeCalls, modifyCalls;
static int observed_epoll_ctl(int fd, int operation, int target, struct epoll_event* event) {
    if (operation == EPOLL_CTL_ADD) ++addCalls;
    if (operation == EPOLL_CTL_DEL) ++removeCalls;
    if (operation == EPOLL_CTL_MOD) ++modifyCalls;
    int result = ::epoll_ctl(fd, operation, target, event);
    if (result == 0 && armAllocationAfter == operation) {
        armAllocationAfter = 0;
        failAllocation = true;
    }
    return result;
}

namespace DarlingServer {
// Only the Server shell is replaced. The containers and lock types match the
// production class, and the Monitor declaration and FD implementation are real.
class Server {
public:
    int _epollFD = epoll_create1(EPOLL_CLOEXEC);
    int _wakeupFD = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    std::vector<std::shared_ptr<Monitor>> _monitors, _monitorsWaitingToDie;
    std::mutex _monitorsLock;

    Server() { require(_epollFD >= 0 && _wakeupFD >= 0, "native epoll/eventfd prerequisite"); }
    void addMonitor(std::shared_ptr<Monitor>);
    void removeMonitor(std::shared_ptr<Monitor>);
    void retireMonitor(std::shared_ptr<Monitor>) noexcept;
    bool owns(const std::shared_ptr<Monitor>& monitor) const { return monitor->_server == this; }
    bool unattached(const std::shared_ptr<Monitor>& monitor) const { return !monitor->_server; }

    bool locksAvailable(const std::shared_ptr<Monitor>& monitor) {
        bool registryAvailable = false, monitorAvailable = false;
        // Probe from another thread; relocking an owned nonrecursive mutex
        // in the same thread is not a valid way to test the historical bug.
        std::thread probe([&] {
            std::unique_lock registry(_monitorsLock, std::try_to_lock);
            registryAvailable = registry.owns_lock();
            std::unique_lock local(monitor->_lock, std::try_to_lock);
            monitorAvailable = local.owns_lock();
        });
        probe.join();
        return registryAvailable && monitorAvailable;
    }
    void finishEventBatch() {
        std::unique_lock lock(_monitorsLock);
        _monitorsWaitingToDie.clear();
    }
    void dispatch(const std::shared_ptr<Monitor>& monitor) {
        monitor->_callback(monitor, Monitor::Event::Readable);
    }
};
}

#define epoll_ctl observed_epoll_ctl
#include MONITOR_REGISTRATION_INC
#undef epoll_ctl

using namespace DarlingServer;

struct Pipe {
    std::shared_ptr<FD> reader;
    int writer;
    Pipe() {
        int fds[2];
        require(pipe2(fds, O_CLOEXEC | O_NONBLOCK) == 0, "native pipe prerequisite");
        reader = std::make_shared<FD>(fds[0]);
        writer = fds[1];
    }
    ~Pipe() { close(writer); }
};

static std::shared_ptr<Monitor> makeMonitor(const std::shared_ptr<FD>& fd,
        std::function<void(std::shared_ptr<Monitor>, Monitor::Event)> callback = {}) {
    return std::make_shared<Monitor>(fd, Monitor::Event::Readable, false, false, std::move(callback));
}

static bool inKernel(Server& server, const std::shared_ptr<Monitor>& monitor) {
    struct epoll_event event{};
    event.events = EPOLLIN;
    event.data.ptr = monitor.get();
    int result = ::epoll_ctl(server._epollFD, EPOLL_CTL_MOD, monitor->fd()->fd(), &event);
    if (result == 0) return true;
    require(errno == ENOENT, "native registration query");
    return false;
}

static void normalAndDuplicate(Server& server) {
    Pipe pipe;
    auto monitor = makeMonitor(pipe.reader);
    server.addMonitor(monitor);
    CHECK(server._monitors.size() == 1 && server.owns(monitor) && inKernel(server, monitor),
        "successful add publishes one active monitor and its native epoll registration");
    server.addMonitor(monitor);
    CHECK(server._monitors.size() == 1 && addCalls == 1,
        "duplicate registration is unchanged and does not repeat epoll ADD");
    auto unused = makeMonitor(pipe.reader);
    server.removeMonitor(unused);
    CHECK(removeCalls == 0 && server._monitorsWaitingToDie.empty() && server.unattached(unused),
        "removal of an unregistered monitor remains a no-op");
    server.removeMonitor(monitor);
    CHECK(server._monitors.empty() && server._monitorsWaitingToDie.size() == 1 &&
        server.unattached(monitor) && !inKernel(server, monitor),
        "successful remove publishes deferred ownership after native epoll DEL");
    eventfd_t wakeups = 0;
    CHECK(eventfd_read(server._wakeupFD, &wakeups) == 0 && wakeups == 1,
        "successful removal preserves the event-loop wakeup");
    server.removeMonitor(monitor);
    CHECK(removeCalls == 1 && server._monitorsWaitingToDie.size() == 1,
        "duplicate removal neither repeats epoll DEL nor duplicates deferred ownership");
    auto modifications = modifyCalls;
    monitor->enable(); monitor->disable();
    CHECK(modifyCalls == modifications, "detached Monitor methods cannot modify the native epoll set");
    CHECK(server.locksAvailable(monitor), "normal and duplicate paths release both locks");
}

static void addKernelFailures(Server& server) {
    Pipe pipe;
    auto first = makeMonitor(pipe.reader);
    server.addMonitor(first);
    auto duplicateFd = makeMonitor(pipe.reader);
    int failure = 0;
    try { server.addMonitor(duplicateFd); }
    catch (const std::system_error& error) { failure = error.code().value(); }
    CHECK(failure == EEXIST && server._monitors.size() == 1 && server.owns(first) &&
        server.unattached(duplicateFd) && inKernel(server, first),
        "native duplicate-FD error preserves the original registration and unbound new monitor");
    CHECK(server.locksAvailable(duplicateFd), "native duplicate-FD add failure releases both locks");

    auto invalid = makeMonitor(std::make_shared<FD>(-1));
    failure = 0;
    try { server.addMonitor(invalid); }
    catch (const std::system_error& error) { failure = error.code().value(); }
    CHECK(failure == EBADF && server._monitors.size() == 1 && server.unattached(invalid),
        "native invalid-FD add failure preserves the registry and errno");
    CHECK(server.locksAvailable(invalid), "native invalid-FD add failure releases both locks");
}

static void addAllocationFailure(Server& server) {
    Pipe pipe;
    auto monitor = makeMonitor(pipe.reader);
    bool failed = false;
    failAllocation = true;
    try { server.addMonitor(monitor); }
    catch (const std::bad_alloc&) { failed = true; }
    failAllocation = false;
    CHECK(failed, "active-list allocation failure is exercised");
    CHECK(server._monitors.empty() && server.unattached(monitor) && !inKernel(server, monitor) && addCalls == 0,
        "failed active-list allocation publishes neither native registration nor server ownership");
    CHECK(server.locksAvailable(monitor), "failed active-list allocation releases both locks");
    CHECK(fcntl(pipe.reader->fd(), F_GETFD) >= 0, "failed add preserves the caller's descriptor");
}

static void addDeferredAllocationFailure(Server& server) {
    Pipe pipe;
    auto monitor = makeMonitor(pipe.reader);
    server._monitors.reserve(1); // Isolate reservation of deferred retirement.
    bool failed = false;
    failAllocation = true;
    try { server.addMonitor(monitor); }
    catch (const std::bad_alloc&) { failed = true; }
    failAllocation = false;
    CHECK(failed, "deferred-capacity allocation failure is exercised before registration");
    CHECK(server._monitors.empty() && server._monitorsWaitingToDie.empty() &&
        server.unattached(monitor) && !inKernel(server, monitor) && addCalls == 0,
        "failed deferred reservation publishes neither native registration nor ownership");
    CHECK(server.locksAvailable(monitor), "failed deferred reservation releases both locks");
}

static void removeWithoutAllocation(Server& server) {
    Pipe pipe;
    auto monitor = makeMonitor(pipe.reader);
    server.addMonitor(monitor);
    bool failed = false;
    failAllocation = true;
    try { server.removeMonitor(monitor); }
    catch (const std::bad_alloc&) { failed = true; }
    bool stillArmed = failAllocation.exchange(false);
    CHECK(!failed && stillArmed, "removal completes without attempting allocation after registration");
    CHECK(server._monitors.empty() && server._monitorsWaitingToDie.size() == 1 &&
        server.unattached(monitor) && !inKernel(server, monitor) && removeCalls == 1,
        "allocation-disabled removal retires both native registration and active ownership");
    CHECK(server.locksAvailable(monitor), "allocation-disabled removal releases both locks");
}

static void combinedRetirementCapacity(Server& server) {
    Pipe firstPipe, secondPipe, thirdPipe;
    auto first = makeMonitor(firstPipe.reader), second = makeMonitor(secondPipe.reader),
        third = makeMonitor(thirdPipe.reader);
    server.addMonitor(first); server.addMonitor(second);
    server.removeMonitor(first);
    server.addMonitor(third);
    bool failed = false;
    failAllocation = true;
    try { server.retireMonitor(second); server.retireMonitor(third); }
    catch (...) { failed = true; }
    bool stillArmed = failAllocation.exchange(false);
    CHECK(!failed && stillArmed && server._monitors.empty() && server._monitorsWaitingToDie.size() == 3,
        "one event batch can retire waiting plus all live monitors without allocation");
    CHECK(!inKernel(server, first) && !inKernel(server, second) && !inKernel(server, third),
        "combined deferred capacity preserves complete native removal");
}

static void retirementFailureIsFatal(Server&) {
    pid_t child = fork();
    require(child >= 0, "fatal-retirement control fork");
    if (child == 0) {
        std::set_terminate([] { _exit(77); });
        auto* server = new Server;
        Pipe pipe;
        auto monitor = makeMonitor(pipe.reader);
        server->addMonitor(monitor);
        require(close(server->_epollFD) == 0, "close native epoll for retirement failure");
        server->_epollFD = -1;
        server->retireMonitor(monitor);
        _exit(78);
    }
    int status;
    require(waitpid(child, &status, 0) == child, "fatal-retirement control wait");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 77,
        "nothrow retirement visibly terminates on genuine native removal failure");
}

static void removeKernelFailure(Server& server) {
    Pipe pipe;
    auto monitor = makeMonitor(pipe.reader);
    server.addMonitor(monitor);
    int retained = dup(server._epollFD);
    require(retained >= 0, "retain actual epoll object");
    require(close(server._epollFD) == 0, "close registration descriptor");
    server._epollFD = -1;
    int failure = 0;
    try { server.removeMonitor(monitor); }
    catch (const std::system_error& error) { failure = error.code().value(); }
    server._epollFD = retained;
    CHECK(failure == EBADF, "native epoll DEL failure preserves its errno");
    CHECK(server._monitors.size() == 1 && server._monitorsWaitingToDie.empty() &&
        server.owns(monitor) && inKernel(server, monitor),
        "native epoll DEL failure leaves the previous registration intact");
    bool available = server.locksAvailable(monitor);
    CHECK(available, "native epoll DEL failure releases both locks");
    if (available) {
        server.removeMonitor(monitor);
        CHECK(server._monitors.empty() && server.unattached(monitor) && !inKernel(server, monitor),
            "native epoll DEL can be retried without a phantom removal");
    }
}

static void noAllocationAfterKernelSuccess(Server& server) {
    Pipe pipe;
    auto monitor = makeMonitor(pipe.reader);
    bool failed = false;
    armAllocationAfter = EPOLL_CTL_ADD;
    try { server.addMonitor(monitor); }
    catch (const std::bad_alloc&) { failed = true; }
    bool stillArmed = failAllocation.exchange(false);
    CHECK(!failed && stillArmed, "no allocation remains between successful epoll ADD and completed publication");
    if (failed || !server.locksAvailable(monitor)) return;
    armAllocationAfter = EPOLL_CTL_DEL;
    try { server.removeMonitor(monitor); }
    catch (const std::bad_alloc&) { failed = true; }
    stillArmed = failAllocation.exchange(false);
    CHECK(!failed && stillArmed, "no allocation remains between successful epoll DEL and completed retirement");
    CHECK(server.locksAvailable(monitor) && server.unattached(monitor),
        "nonthrowing publication completes both lock and owner transitions");
}

static void deferredLifetime(Server& server) {
    Pipe pipe;
    unsigned callbacks = 0;
    auto monitor = makeMonitor(pipe.reader, [&](auto, auto) { ++callbacks; });
    const int descriptor = pipe.reader->fd();
    pipe.reader.reset();
    server.addMonitor(monitor);
    require(write(pipe.writer, "x", 1) == 1, "make monitored native pipe readable");
    struct epoll_event event{};
    require(epoll_wait(server._epollFD, &event, 1, 0) == 1, "obtain native queued event");
    CHECK(event.data.ptr == monitor.get(), "native event carries the registered monitor pointer");
    std::weak_ptr<Monitor> lifetime = monitor;
    server.removeMonitor(monitor);
    monitor.reset();
    CHECK(server._monitors.empty() && !lifetime.expired() && fcntl(descriptor, F_GETFD) >= 0 && !callbacks,
        "removed queued-event pointer stays owned until the deferred-destruction boundary");
    server.finishEventBatch();
    CHECK(lifetime.expired() && fcntl(descriptor, F_GETFD) < 0 && errno == EBADF,
        "the batch boundary releases the retired monitor and its last descriptor owner");

    Pipe activePipe;
    auto active = makeMonitor(activePipe.reader, [&](auto, auto) { ++callbacks; });
    const int activeDescriptor = active->fd()->fd();
    activePipe.reader.reset();
    server.addMonitor(active);
    auto dispatched = server._monitors.front(); // Existing event-loop strong hold.
    lifetime = active;
    server.removeMonitor(active);
    active.reset();
    server.finishEventBatch();
    CHECK(!lifetime.expired() && fcntl(activeDescriptor, F_GETFD) >= 0,
        "a dispatched callback's strong reference survives retirement and batch cleanup");
    server.dispatch(dispatched);
    CHECK(callbacks == 1, "the retained callback remains usable through its strong reference");
    dispatched.reset();
    CHECK(lifetime.expired() && fcntl(activeDescriptor, F_GETFD) < 0 && errno == EBADF,
        "final in-flight ownership releases the native descriptor exactly once");
}

static void isolated(void (*control)(Server&), const char* name) {
    int reportPipe[2];
    require(pipe2(reportPipe, O_CLOEXEC) == 0, "isolated-control report pipe");
    std::fflush(stdout);
    pid_t child = fork();
    require(child >= 0, "isolated-control fork");
    if (child == 0) {
        close(reportPipe[0]);
        alarm(3);
        checks = failures = 0;
        // On the historical failure path this Server may retain a locked
        // mutex. The child exits without destroying it; later controls still
        // get a fresh registry. This is not a leak-freedom assertion.
        auto* server = new Server;
        try { control(*server); }
        catch (const std::exception& error) {
            failAllocation = false;
            CHECK(false, "unexpected control exception");
            std::fprintf(stderr, "%s: %s\n", name, error.what());
        }
        unsigned report[] = {checks, failures};
        require(write(reportPipe[1], report, sizeof(report)) == sizeof(report), "control report write");
        std::fflush(stdout);
        _exit(failures ? 1 : 0);
    }
    close(reportPipe[1]);
    unsigned report[2]{};
    ssize_t length;
    do { length = read(reportPipe[0], report, sizeof(report)); } while (length < 0 && errno == EINTR);
    close(reportPipe[0]);
    int status;
    require(waitpid(child, &status, 0) == child, "isolated-control wait");
    if (WIFEXITED(status) && WEXITSTATUS(status) == 2) {
        ++blocked;
        std::printf("BLOCKED: %s prerequisites unavailable\n", name);
    } else if (length != sizeof(report) || !WIFEXITED(status)) {
        CHECK(false, "isolated control did not complete its report");
    } else {
        checks += report[0];
        failures += report[1];
    }
}

int main() {
    alarm(20);
    isolated(normalAndDuplicate, "normal/duplicate registration");
    isolated(addKernelFailures, "native add failures");
    isolated(addAllocationFailure, "active allocation failure");
    isolated(addDeferredAllocationFailure, "deferred reservation failure");
    isolated(removeWithoutAllocation, "allocation-disabled removal");
    isolated(combinedRetirementCapacity, "combined deferred retirement capacity");
    isolated(retirementFailureIsFatal, "fatal native retirement failure");
    isolated(removeKernelFailure, "native delete failure");
    isolated(noAllocationAfterKernelSuccess, "publication allocation boundary");
    isolated(deferredLifetime, "deferred callback lifetime");
    std::printf("monitor registration controls: %u checks, %u failures, %u blocked\n", checks, failures, blocked);
    return failures ? 1 : blocked ? 2 : 0;
}
