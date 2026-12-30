// SPDX-License-Identifier: GPL-3.0-or-later
// Included after the original Child/Observer harness. These native controls
// acquire only independently selected ordinary children of this fixture.
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <sys/uio.h>
#include <cstdarg>
#include <dirent.h>

// Linker-only counters cover rejected exec stops and capture. Production
// headers have no injection path and child startup/retirement stay unaffected.
static thread_local bool captureFaultsEnabled = false;
static thread_local unsigned captureFailAllocation = 0, captureAllocations = 0;
static thread_local unsigned captureFailMemOpen = 0, captureMemOpens = 0;
extern "C" void* __real__Znwm(size_t);
extern "C" void* __real__Znam(size_t);
static void captureAllocation() {
    if (!captureFaultsEnabled) return;
    ++captureAllocations;
    if (captureFailAllocation && --captureFailAllocation == 0) throw std::bad_alloc();
}
extern "C" void* __wrap__Znwm(size_t size) {
    captureAllocation();
    return __real__Znwm(size);
}
extern "C" void* __wrap__Znam(size_t size) {
    captureAllocation();
    return __real__Znam(size);
}
extern "C" int __real_openat(int, const char*, int, ...);
extern "C" int __wrap_openat(int directory, const char* path, int flags, ...) {
    mode_t mode = 0;
    const bool needsMode = (flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE;
    if (needsMode) {
        va_list args; va_start(args, flags); mode = va_arg(args, mode_t); va_end(args);
    }
    if (captureFaultsEnabled && !strcmp(path, "mem")) {
        ++captureMemOpens;
        if (captureFailMemOpen && --captureFailMemOpen == 0) { errno = EMFILE; return -1; }
    }
    return needsMode ? __real_openat(directory, path, flags, mode) : __real_openat(directory, path, flags);
}
static unsigned captureDescriptorCount() {
    DIR* directory = opendir("/proc/self/fd"); assert(directory);
    unsigned count = 0;
    while (auto* entry = readdir(directory))
        if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9') ++count;
    assert(closedir(directory) == 0);
    return count;
}

struct CaptureReport { uintptr_t address; size_t page; };
static int captureChildMain() {
    const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    auto* data = static_cast<char*>(mmap(nullptr, page * 2, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    assert(data != MAP_FAILED && mprotect(data + page, page, PROT_NONE) == 0);
    memset(data, 'P', page);
    CaptureReport report{reinterpret_cast<uintptr_t>(data), page};
    assert(write(STDOUT_FILENO, &report, sizeof(report)) == sizeof(report));
    char command;
    const ssize_t count = read(STDIN_FILENO, &command, 1);
    if (count == 1 && command == 'E') {
        execl("/proc/self/exe", "/proc/self/exe", "--capture-child", nullptr);
        return 125;
    }
    assert(count == 0);
    return 0;
}

namespace DarlingServer {
class RetainedImageMemoryFixture {
public:
    using Image = std::shared_ptr<const RetainedImageMemory>;
    static int receive(int channel, ucred service, SupervisorCaptureBinding binding, int lifetime, Image& output) {
        bool sent = false;
        auto result = RetainedImageMemory::exchangeCaptureOnChannel({}, channel, service, binding,
            lifetime, output, sent, SupervisorMemoryMode::IndependentReadWrite);
        assert(sent);
        return result.error;
    }
    static int read(const Image& image, uintptr_t address, void* buffer, size_t size) {
        assert(image && image->_read);
        return image->_read->read(address, buffer, size);
    }
    static int write(const Image& image, uintptr_t address, const void* buffer, size_t size) {
        auto result = image->deliver(address, static_cast<const uint8_t*>(buffer), size);
        return result.error ? result.error : result.transferred == size ? 0 : -EFAULT;
    }
};
}

static std::unique_ptr<Observer> captureObserve(Child& child, unsigned mismatch = 0) {
    std::unique_ptr<Observer> observer;
    Observer::CaptureIdentity selected{mismatch == 1 ? 1002u : 1001u,
        mismatch == 2 ? 1002u : 1001u, {},
        FD(open(mismatch == 4 ? "/proc/self/ns/mnt" : "/proc/self/ns/user", O_RDONLY | O_CLOEXEC))};
    if (mismatch == 3) selected.groups = {1001};
    assert(Observer::prepare(pin(child.pid), child.pid, pin(getpid()), getpid(), observer,
        std::optional<Observer::CaptureIdentity>(std::move(selected))) == 0);
    return observer;
}
static CaptureReport captureReady(Child& child, Observer& observer, int executable,
        Observer::Generation& held) {
    Observer::Generation initial;
    assert(observer.waitExec({}, executable, initial).succeeded());
    assert(observer.resume(initial) == 0);
    CaptureReport report{};
    assert(read(child.output.fd(), &report, sizeof(report)) == sizeof(report));
    assert(report.address && report.page > 0);
    assert(observer.hold({}, initial, executable, held).succeeded());
    return report;
}

// The ordinary sibling starts before acquisition, so it inherits no memory
// rights. It receives only the authenticated pair and starts reading after the
// root service has closed both of its response copies.
static void sendCapturePair(Child& child, Observer& observer, const Observer::Generation& held,
        int executable, CaptureReport report, FD& oldRead) {
    int sockets[2], gate[2];
    assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) == 0 && pipe2(gate, O_CLOEXEC) == 0);
    const int enabled = 1;
    assert(setsockopt(sockets[0], SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) == 0);
    const pid_t service = getpid();
    pid_t receiver = fork(); assert(receiver >= 0);
    if (!receiver) {
        close(sockets[0]); close(gate[1]);
        assert(setgroups(0, nullptr) == 0 && setresgid(1001, 1001, 1001) == 0 &&
            setresuid(1001, 1001, 1001) == 0);
        ucred peer{service, 0, 0};
        assert(SupervisorTransport::prepareChannel(sockets[1], peer) == 0);
        char buffer[16]{};
        iovec local{buffer, 1}, remote{reinterpret_cast<void*>(report.address), 1};
        errno = 0;
        assert(process_vm_readv(child.pid, &local, 1, &remote, 1, 0) == -1 && errno == EPERM);
        RetainedImageMemoryFixture::Image image;
        assert(RetainedImageMemoryFixture::receive(sockets[1], peer, {1, child.pid, 42, 0},
            pin(child.pid).fd(), image) == 0);
        byte(gate[0]);
        assert(RetainedImageMemoryFixture::read(image, report.address, buffer, 1) == 0 && buffer[0] == 'P');
        assert(RetainedImageMemoryFixture::write(image, report.address, "X", 1) == 0);
        assert(RetainedImageMemoryFixture::read(image, report.address, buffer, 1) == 0 && buffer[0] == 'X');
        assert(RetainedImageMemoryFixture::read(image, report.address + report.page, buffer, 1) == -EFAULT);
        assert(RetainedImageMemoryFixture::write(image, report.address + report.page, "X", 1) == -EFAULT);
        assert(RetainedImageMemoryFixture::read(image, report.address + report.page - 8, buffer, sizeof(buffer)) == -EFAULT);
        assert(RetainedImageMemoryFixture::write(image, report.address + report.page - 8, buffer, sizeof(buffer)) == -EFAULT);
        image.reset(); close(sockets[1]); close(gate[0]); _exit(0);
    }
    close(sockets[1]); close(gate[0]); FD channel(sockets[0]), release(gate[1]);
    ucred sender{receiver, 1001, 1001};
    SupervisorMemoryProtocol::Pair request;
    FD first, second;
    int error;
    do {
        error = receiveSupervisorPacket(channel.fd(), sender, &request, sizeof(request), 0, first, second);
        if (error == -EAGAIN || error == -EWOULDBLOCK) {
            pollfd event{channel.fd(), POLLIN, 0}; assert(poll(&event, 1, 2000) == 1);
        }
    } while (error == -EAGAIN || error == -EWOULDBLOCK);
    assert(error == 0 && request.format == 5 && request.access == 3 && request.image.initialFor(child.pid));
    assert(request.image.processIdentity == 42);
    Observer::MemoryPair pair;
    assert(observer.acquireMemoryPair({}, held, executable, pair).succeeded());
    oldRead = FD(fcntl(pair.reader(), F_DUPFD_CLOEXEC, 3)); assert(oldRead.fd() > 2);
    const int rights[]{pair.writer(), pair.reader()};
    assert(sendSupervisorPacket(channel.fd(), &request, sizeof(request), rights, 2) == 0);
    pair = Observer::MemoryPair();
    assert(write(release.fd(), "G", 1) == 1);
    int status;
    assert(waitpid(receiver, &status, 0) == receiver && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static int captureTests() {
    if (geteuid() != 0 || NativeImageMemory::nonforcingPolicy()) return 77;
    alarm(40);
    FD executable(open("/proc/self/exe", O_PATH | O_CLOEXEC)); assert(executable.fd() > 2);
    for (unsigned zero = 0; zero < 2; ++zero) {
        Child child("--capture-child");
        Observer::CaptureIdentity profile{zero == 0 ? 0u : 1001u, zero == 1 ? 0u : 1001u, {},
            FD(open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC))};
        std::unique_ptr<Observer> refused;
        assert(Observer::prepare(pin(child.pid), child.pid, pin(getpid()), getpid(), refused,
            std::optional<Observer::CaptureIdentity>(std::move(profile))) == -EINVAL && !refused);
        char path[64], buffer[8192]; std::string_view record;
        assert(snprintf(path, sizeof(path), "/proc/%d/status", child.pid) > 0);
        assert(NativeProc::readRecord(path, buffer, sizeof(buffer), record) == 0);
        int tracer = -1;
        assert(ExecNativeObservers::field(record, "TracerPid:", tracer) == 0 && tracer == 0);
        assert(syscall(SYS_pidfd_send_signal, pin(child.pid).fd(), SIGKILL, nullptr, 0) == 0);
        int status;
        assert(waitpid(child.pid, &status, 0) == child.pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    }
    {
        Child child("--capture-child"); auto observer = observe(child); child.go();
        Observer::Generation held; (void)captureReady(child, *observer, executable.fd(), held);
        Observer::MemoryPair pair;
        assert(observer->acquireMemoryPair({}, held, executable.fd(), pair).error == -EOPNOTSUPP);
        assert(pair.writer() < 0 && pair.reader() < 0 && observer->resume(held) == 0);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--capture-child"); auto observer = captureObserve(child); child.go();
        Observer::Generation held;
        auto report = captureReady(child, *observer, executable.fd(), held);
        Observer::MemoryPair pair;
        assert(observer->acquireMemoryPair({}, Observer::Generation(), executable.fd(), pair).error == -ESTALE);
        NativeWorkOutcome foreign;
        std::thread other([&] { foreign = observer->acquireMemoryPair({}, held, executable.fd(), pair); }); other.join();
        assert(foreign.error == -EPERM && pair.reader() < 0);
        FD oldRead;
        sendCapturePair(child, *observer, held, executable.fd(), report, oldRead);
        assert(observer->acquireMemoryPair({}, held, executable.fd(), pair).error == -EALREADY);
        assert(observer->resume(held) == 0);
        Observer::Generation reheld;
        assert(observer->hold({}, held, executable.fd(), reheld).succeeded());
        assert(observer->acquireMemoryPair({}, reheld, executable.fd(), pair).error == -EALREADY);
        assert(write(child.input.fd(), "E", 1) == 1);
        assert(observer->resume(reheld) == 0);
        Observer::Generation next;
        auto nextReport = captureReady(child, *observer, executable.fd(), next);
        char value;
        assert(pread(oldRead.fd(), &value, 1, report.address) == 0);
        assert(observer->acquireMemoryPair({}, reheld, executable.fd(), pair).error == -ESTALE);
        assert(observer->acquireMemoryPair({}, next, executable.fd(), pair).succeeded());
        assert(pread(pair.reader(), &value, 1, nextReport.address) == 1 && value == 'P');
        assert(observer->acquireMemoryPair({}, next, executable.fd(), pair).error == -EBUSY);
        assert(observer->retire().succeeded());
    }
    for (unsigned mismatch = 1; mismatch <= 4; ++mismatch) {
        Child child("--capture-child"); auto observer = captureObserve(child, mismatch); child.go();
        Observer::Generation held;
        Observer::HeldObservation observation{};
        Observer::MemoryPair pair;
        captureMemOpens = 0;
        captureFaultsEnabled = true;
        auto stopped = observer->waitExec({}, executable.fd(), held);
        assert(stopped.error == (mismatch == 4 ? -ESTALE : -EPERM));
        assert(observer->heldObservation(observation) == -EPIPE);
        assert(observer->acquireMemoryPair({}, held, executable.fd(), pair).error == -EPIPE);
        captureFaultsEnabled = false;
        assert(captureMemOpens == 0);
        assert(pair.writer() < 0 && pair.reader() < 0 && observer->retire().succeeded());
    }
    for (unsigned cancel = 1; cancel <= 3; ++cancel) {
        Child child("--capture-child"); auto observer = captureObserve(child); child.go();
        Observer::Generation held; (void)captureReady(child, *observer, executable.fd(), held);
        Observer::MemoryPair pair; unsigned checks = 0;
        auto result = observer->acquireMemoryPair(NativeWorkContext([&] { return ++checks == cancel; }), held, executable.fd(), pair);
        assert(result.stop == NativeWorkStop::Cancelled && checks == cancel);
        assert(pair.writer() < 0 && pair.reader() < 0 && observer->retire().succeeded());
    }
    {
        Child child("--capture-child"); auto observer = captureObserve(child); child.go();
        Observer::Generation held; (void)captureReady(child, *observer, executable.fd(), held);
        FD wrong(memfd_create("wrong-capture-image", MFD_CLOEXEC));
        Observer::MemoryPair pair;
        assert(observer->acquireMemoryPair({}, held, wrong.fd(), pair).error == -ESTALE);
        assert(pair.writer() < 0 && pair.reader() < 0 && observer->retire().succeeded());
    }
    for (unsigned failedOpen = 1; failedOpen <= 2; ++failedOpen) {
        Child child("--capture-child"); auto observer = captureObserve(child); child.go();
        Observer::Generation held; (void)captureReady(child, *observer, executable.fd(), held);
        Observer::MemoryPair pair;
        const unsigned descriptors = captureDescriptorCount();
        captureFailMemOpen = failedOpen; captureMemOpens = captureAllocations = 0;
        captureFaultsEnabled = true;
        auto result = observer->acquireMemoryPair({}, held, executable.fd(), pair);
        captureFaultsEnabled = false;
        assert(result.error == -EMFILE && captureFailMemOpen == 0 && captureMemOpens == failedOpen);
        assert(pair.writer() < 0 && pair.reader() < 0 && captureDescriptorCount() == descriptors);
        assert(observer->retire().succeeded());
    }
    bool completed = false, failedAfterBothOpens = false;
    {
        Child child("--capture-child"); auto observer = captureObserve(child); child.go();
        Observer::Generation held; (void)captureReady(child, *observer, executable.fd(), held);
        Observer::MemoryPair pair;
        // Copying a retained cancellation predicate may itself allocate.
        std::array<char, 128> retained{};
        NativeWorkContext context([retained] { return retained.front() != 0; });
        const unsigned descriptors = captureDescriptorCount();
        captureFailAllocation = 1; captureMemOpens = captureAllocations = 0;
        captureFaultsEnabled = true;
        auto result = observer->acquireMemoryPair(context, held, executable.fd(), pair);
        captureFaultsEnabled = false;
        assert(result.error == -ENOMEM && captureFailAllocation == 0 && captureMemOpens == 0);
        assert(pair.writer() < 0 && pair.reader() < 0 && captureDescriptorCount() == descriptors);
        assert(observer->resume(held) == -EPIPE && observer->retire().succeeded());
    }
    for (unsigned allocation = 1; allocation <= 128; ++allocation) {
        Child child("--capture-child"); auto observer = captureObserve(child); child.go();
        Observer::Generation held; (void)captureReady(child, *observer, executable.fd(), held);
        Observer::MemoryPair pair;
        const unsigned descriptors = captureDescriptorCount();
        captureFailAllocation = allocation; captureMemOpens = captureAllocations = 0;
        captureFaultsEnabled = true;
        auto result = observer->acquireMemoryPair({}, held, executable.fd(), pair);
        captureFaultsEnabled = false;
        if (captureFailAllocation == 0) {
            assert(result.error == -ENOMEM && captureAllocations == allocation);
            failedAfterBothOpens |= captureMemOpens == 2;
            assert(pair.writer() < 0 && pair.reader() < 0);
        } else {
            assert(result.succeeded() && captureAllocations + 1 == allocation && captureFailAllocation == 1);
            assert(pair.writer() >= 0 && pair.reader() >= 0);
            pair = Observer::MemoryPair();
            completed = true;
        }
        captureFailAllocation = 0;
        assert(captureDescriptorCount() == descriptors);
        assert(observer->retire().succeeded());
        if (completed) break;
    }
    assert(completed && failedAfterBothOpens);
    alarm(0);
    return 0;
}
