// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-exec-generation.hpp>
#include <darlingserver/native-child.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <cassert>
#include <cstring>
#include <string>
#include <thread>
#include <grp.h>
#include <sys/prctl.h>
#include <sys/mman.h>

using namespace DarlingServer;
using Observer = NativeExecGenerationObserver;
static int waitInterrupts = 0;
static bool cancelAtWait = false, cancelledAtWait = false;
extern "C" pid_t __real_waitpid(pid_t, int*, int);
extern "C" pid_t __wrap_waitpid(pid_t pid, int* status, int options) {
    if (cancelAtWait) {
        cancelAtWait = false; cancelledAtWait = true; errno = EINTR; return -1;
    }
    if (waitInterrupts) { --waitInterrupts; errno = EINTR; return -1; }
    return __real_waitpid(pid, status, options);
}
static FD pin(pid_t pid) { return FD(static_cast<int>(syscall(SYS_pidfd_open, pid, 0))); }
static void byte(int fd) { char value; assert(read(fd, &value, 1) == 1); }
static void tracingStop(pid_t pid) {
    char path[64], buffer[8192];
    assert(snprintf(path, sizeof(path), "/proc/%d/status", pid) > 0);
    const auto limit = NativeWorkContext::Clock::now() + std::chrono::seconds(3);
    for (;;) {
        std::string_view record;
        assert(NativeProc::readRecord(path, buffer, sizeof(buffer), record) == 0);
        if (record.find("\nState:\tt") != std::string_view::npos) return;
        assert(NativeWorkContext::Clock::now() < limit);
        assert(poll(nullptr, 0, 1) == 0);
    }
}
struct Child {
    pid_t pid;
    FD release, input, output;
    explicit Child(const char* mode, bool newNamespace = false) {
        int start[2], finish[2], ready[2], report[2]{-1, -1};
        const bool reporting = !strcmp(mode, "--capture-child") || !strcmp(mode, "--failed") ||
            !strcmp(mode, "--fork-gated");
        if (reporting) assert(pipe2(report, O_CLOEXEC) == 0);
        assert(pipe2(start, O_CLOEXEC) == 0 && pipe2(finish, O_CLOEXEC) == 0 && pipe2(ready, O_CLOEXEC) == 0);
        int birth[2]{-1, -1};
        const bool startup = !strcmp(mode, "--startup");
        if (startup) {
            assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, birth) == 0);
            int enable = 1;
            assert(!setsockopt(birth[0], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)));
        }
        pid = fork(); assert(pid >= 0);
        if (!pid) {
            if (reporting) {
                close(report[0]);
                assert(dup2(report[1], STDOUT_FILENO) == STDOUT_FILENO);
                close(report[1]);
            }
            close(start[1]); close(finish[1]); close(ready[0]);
            if (!newNamespace && geteuid() == 0) {
                assert(setgroups(0, nullptr) == 0 && setresgid(1001, 1001, 1001) == 0 &&
                    setresuid(1001, 1001, 1001) == 0 && prctl(PR_SET_DUMPABLE, 1) == 0);
            }
            assert(dup2(finish[0], STDIN_FILENO) == STDIN_FILENO);
            close(finish[0]);
            assert(write(ready[1], "R", 1) == 1); close(ready[1]);
            byte(start[0]); close(start[0]);
            if (startup) {
                close(birth[0]);
                assert(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) && !prctl(PR_SET_DUMPABLE, 0));
                int handle;
                const auto scope = newNamespace ? NativeChild::PidNamespace::New : NativeChild::PidNamespace::Inherit;
                pid_t init = NativeChild::create(scope, handle, NativeChild::Birth::Observed);
                assert(init >= 0);
                if (newNamespace) {
                    if (!init) assert(getpid() == 1);
                    assert(!setgroups(0, nullptr) && !setresgid(1001, 1001, 1001) &&
                        !setresuid(1001, 1001, 1001) && !prctl(PR_SET_DUMPABLE, 0));
                }
                if (init) {
                    assert(!sendSupervisorPacketN<1>(birth[1], &init, sizeof(init), &handle, 1));
                    close(handle);
                    close(birth[1]);
                    int status;
                    assert(waitpid(init, &status, 0) == init);
                    _exit(WIFEXITED(status) && !WEXITSTATUS(status) ? 0 : 125);
                }
                close(birth[1]);
                byte(STDIN_FILENO);
                mode = "--hold";
            }
            if (!strcmp(mode, "--single") || !strcmp(mode, "--unlimited") || !strcmp(mode, "--fork-gated")) {
                assert(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
                const struct rlimit tasks{0, 0};
                if (!strcmp(mode, "--single")) assert(!setrlimit(RLIMIT_NPROC, &tasks));
            }
            execl("/proc/self/exe", "/proc/self/exe", mode, nullptr);
            _exit(125);
        }
        close(start[0]); close(finish[0]); close(ready[1]);
        if (startup) { close(birth[1]); output = FD(birth[0]); }
        if (reporting) { close(report[1]); output = FD(report[0]); }
        byte(ready[0]); close(ready[0]);
        release = FD(start[1]); input = FD(finish[1]);
    }
    void go() { assert(write(release.fd(), "G", 1) == 1); release = FD(); }
};
static std::unique_ptr<Observer> observe(Child& child) {
    std::unique_ptr<Observer> observer;
    assert(Observer::prepare(pin(child.pid), child.pid, pin(getpid()), getpid(), observer) == 0);
    return observer;
}
#include "native_exec_capture_fixture.hpp"
static Observer::CaptureIdentity fixtureIdentity() {
    std::vector<gid_t> groups;
    if (geteuid()) {
        int n = getgroups(0, nullptr);
        assert(n >= 0);
        groups.resize(n);
        assert(getgroups(n, groups.data()) == n);
    }
    return {geteuid() ? getuid() : 1001u, geteuid() ? getgid() : 1001u,
        groups, FD(open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC))};
}
static std::unique_ptr<Observer> observeProfile(Child& child, bool singleTask = false) {
    std::unique_ptr<Observer> observer;
    auto profile = fixtureIdentity();
    profile.singleTask = singleTask;
    assert(!Observer::prepare(pin(child.pid), child.pid, pin(getpid()), getpid(), observer, std::move(profile)));
    return observer;
}
static pid_t forkChildOf(pid_t parent) {
    char path[96];
    assert(snprintf(path, sizeof(path), "/proc/%d/task/%d/children", parent, parent) > 0);
    FILE* children = fopen(path, "r"); assert(children);
    int created = -1;
    assert(fscanf(children, "%d", &created) == 1 && created > 1);
    assert(fclose(children) == 0);
    return created;
}
static constexpr uint32_t inheritedMarker = 0x1234abcd, childMarker = 0xa55a62e1;
static void transferCapturedChild(Observer& owner, const Observer::Generation& held,
        const Observer::ForkMemoryPair& pair, int executable, Child& parent, pid_t pid,
        const FD& creator, const FD& offspring, bool cancel) {
    Observer::Generation renewed, image;
    Observer* nested = nullptr;
    assert(owner.transferVerifiedForkChild({}, {}, pair, executable, renewed, nested).error == -ESTALE);
    assert(!nested);
    assert(owner.transferVerifiedForkChild({}, held, pair, executable, renewed, nested).succeeded());
    assert(nested && owner.validateExportedFork(held, pair) == -EBUSY);
    Observer* duplicate = nullptr;
    assert(owner.transferVerifiedForkChild({}, held, pair, executable, image, duplicate).error == -EBUSY);
    assert(!duplicate && owner.resume(renewed) == -EBUSY);
    Observer::HeldObservation observed{};
    assert(!owner.heldObservation(observed) && observed.child == parent.pid && observed.generation == 1);
    assert(static_cast<unsigned>(observed.waitStatus) >> 16 == PTRACE_EVENT_STOP);
    assert(nested->heldObservation(observed) == -ESTALE);
    assert(nested->waitExec({}, executable, image).error == -EBUSY);
    int result = -1;
    assert(owner.detach({}, renewed, executable, result).error == -EOPNOTSUPP);
    auto profile = fixtureIdentity();
    FD server = pin(getpid());
    const ucred launcher{getpid(), profile.uid, profile.gid};
    const Observer::LaunchBinding original{server.fd(), creator.fd(), launcher, parent.pid, profile, executable};
    const Observer::LaunchBinding child{server.fd(), offspring.fd(), launcher, pid, profile, executable};
    assert(!owner.validateHeldForLaunch(renewed, original));
    assert(owner.validateHeldForLaunch(held, original) == -ESTALE);
    if (cancel) {
        assert(nested->continueInheritedImage(NativeWorkContext([] { return true; })).stop == NativeWorkStop::Cancelled);
        assert(owner.resume(renewed) == -EBUSY);
        return;
    }
    assert(write(parent.input.fd(), "X", 1) == 1);
    assert(nested->continueInheritedImage({}).succeeded());
    assert(nested->continueInheritedImage({}).error == -ESTALE);
    assert(nested->waitExec({}, executable, image).succeeded());
    assert(!nested->heldObservation(observed) && observed.child == pid && observed.generation == 1);
    assert(static_cast<unsigned>(observed.waitStatus) >> 16 == PTRACE_EVENT_EXEC);
    assert(nested->validateHeldForLaunch(renewed, child) == -ESTALE);
    assert(!nested->validateHeldForLaunch(image, child));
    auto substituted = child;
    substituted.parentPin = creator.fd();
    substituted.launcher.pid = parent.pid;
    assert(nested->validateHeldForLaunch(image, substituted) == -ESTALE);
    assert(nested->detach({}, image, executable, result).error == -EOPNOTSUPP);
    Observer::MemoryPair replacement;
    assert(nested->acquireMemoryPair({}, image, executable, replacement).succeeded());
    assert(!nested->validateIssuedPair(image, replacement));
    assert(owner.validateIssuedPair(renewed, replacement) == -ESTALE);
    assert(owner.resume(renewed) == -EBUSY);
    tracingStop(parent.pid);
    parent.input = FD();
    assert(nested->finishObserved({}, image, executable, Observer::ExitMode::Execute, result,
        [&] { return nested->validateHeldForLaunch(image, child); }).succeeded());
    assert(WIFEXITED(result) && !WEXITSTATUS(result));
    assert(!owner.validateHeldForLaunch(renewed, original));
    tracingStop(parent.pid);
    result = -1;
    assert(owner.finishObserved({}, renewed, executable, Observer::ExitMode::Execute, result,
        [&] { return owner.validateHeldForLaunch(renewed, original); }).succeeded());
    assert(WIFEXITED(result) && !WEXITSTATUS(result));
    assert(waitpid(parent.pid, &result, __WALL | WNOHANG) == -1 && errno == ECHILD);
}
static void forkCaptureTests(int executable, bool requireCapture) {
    const int policy = NativeImageMemory::nonforcingPolicy();
    assert(!policy || (!requireCapture && policy == -EOPNOTSUPP));
    enum Scenario { InstalledWait, FailReader, CancelCreator, CancelChild, UnexpectedExec, UnexpectedFork, FailedSend,
        TransferExec, CancelTransfer };
    for (auto scenario : {InstalledWait, FailReader, CancelCreator, CancelChild, UnexpectedExec, UnexpectedFork, FailedSend,
            TransferExec, CancelTransfer}) {
        if (policy && scenario != InstalledWait) break;
        const bool failReader = scenario == FailReader;
        Child child("--fork-gated"); auto observer = observeProfile(child); child.go();
        Observer::Generation initial, held;
        assert(observer->waitExec({}, executable, initial).succeeded());
        assert(!observer->resume(initial));
        uintptr_t address = 0;
        assert(read(child.output.fd(), &address, sizeof(address)) == sizeof(address) && address);
        // Arm at the prepare boundary, after the dynamic loader has run.
        assert(observer->hold({}, initial, executable, held).succeeded());
        const bool transfer = scenario == TransferExec || scenario == CancelTransfer;
        const char command = scenario == UnexpectedExec ? 'E' : scenario == UnexpectedFork ? 'F' : transfer ? 'T' : 'G';
        assert(write(child.input.fd(), &command, 1) == 1);
        assert(observer->holdForkSyscall({}, held, executable).succeeded());
        const auto created = forkChildOf(child.pid);
        FD creator = pin(child.pid), offspring = pin(created), rejected;
        Observer::ForkMemoryPair pair, empty;
        assert(observer->acquireForkMemoryPair({}, {}, executable, pair).error == -ESTALE);
        const auto descriptors = captureDescriptorCount();
        captureMemOpens = 0;
        captureFailMemOpen = failReader ? 2 : 0;
        captureFaultsEnabled = true;
        auto acquired = observer->acquireForkMemoryPair({}, held, executable, pair);
        captureFaultsEnabled = false;
        assert(captureMemOpens == (policy ? 0u : 2u));
        if (policy || failReader) {
            assert(acquired.error == (policy ? policy : -EMFILE));
            assert(pair.writer() < 0 && pair.reader() < 0 && captureDescriptorCount() == descriptors);
            assert(observer->acquireForkMemoryPair({}, held, executable, empty).error == -EPIPE);
        } else {
            assert(acquired.succeeded());
            assert(!observer->validateForkMemoryPair(held, pair));
            assert(observer->validateForkMemoryPair({}, pair) == -ESTALE);
            assert(observer->validateForkMemoryPair(held, empty) == -ESTALE);
            assert(observer->acquireForkMemoryPair({}, held, executable, empty).error == -EALREADY);
            assert(!NativeImageMemory::validate(pair.writer(), O_WRONLY));
            assert(!NativeImageMemory::validate(pair.reader(), O_RDONLY));
            // Both descriptions must refer to the newborn, never the creator.
            const auto path = "/proc/" + std::to_string(created) + "/mem";
            struct stat expected{}, actual{};
            assert(!stat(path.c_str(), &expected));
            for (int fd : {pair.writer(), pair.reader()}) {
                assert(!fstat(fd, &actual));
                assert(expected.st_dev == actual.st_dev && expected.st_ino == actual.st_ino);
            }
            assert(!observer->matchHeldFork(creator.fd(), offspring.fd()));
            // Both tasks inherited the same address. The only write targets
            // the fixture child's private marker while both remain stopped.
            uint32_t value = 0;
            assert(pread(pair.reader(), &value, sizeof(value), address) == sizeof(value) && value == inheritedMarker);
            assert(pwrite(pair.writer(), &childMarker, sizeof(childMarker), address) == sizeof(childMarker));
            assert(pread(pair.reader(), &value, sizeof(value), address) == sizeof(value) && value == childMarker);
            auto progress = [&](char expectedMarker) {
                pollfd ready{child.output.fd(), POLLIN, 0};
                assert(poll(&ready, 1, 2000) == 1);
                char marker = 0;
                assert(read(ready.fd, &marker, 1) == 1 && marker == expectedMarker);
                uint32_t reported = 0;
                assert(read(ready.fd, &reported, sizeof(reported)) == sizeof(reported));
                assert(reported == (marker == 'P' ? inheritedMarker : childMarker));
            };
            int sends = 0;
            auto send = [&](int writer, int reader) {
                assert(writer == pair.writer() && reader == pair.reader() && ++sends == 1);
                return scenario == FailedSend ? -EPIPE : 0;
            };
            assert(observer->exportForkMemoryPair({}, held, executable, pair, send).error == -ESTALE && !sends);
            assert(observer->resumeForkChildForCheckin({}, held, executable, pair).error == -ESTALE);
            assert(observer->resumeForkCreator({}, initial, executable, pair).error == -ESTALE);
            assert(observer->resumeForkCreator({}, held, executable, pair).succeeded());
            progress('P');
            tracingStop(created);
            assert(observer->matchHeldFork(creator.fd(), offspring.fd()) == -ESTALE);
            const NativeWorkContext cancel([] { return cancelledAtWait; });
            cancelledAtWait = false;
            cancelAtWait = scenario == CancelCreator;
            auto ready = observer->holdForkCreatorReady(cancel, held, executable, pair);
            if (scenario == CancelCreator) {
                assert(cancelledAtWait && ready.stop == NativeWorkStop::Cancelled);
            } else {
                assert(ready.succeeded() && !observer->matchHeldFork(creator.fd(), offspring.fd()));
                assert(observer->resumeForkCreator({}, held, executable, pair).error == -ESTALE);
                assert(observer->resumeForkChildForCheckin({}, held, executable, pair).succeeded());
                progress('C');
                tracingStop(child.pid);
                assert(observer->matchHeldFork(creator.fd(), offspring.fd()) == -ESTALE);
                if (scenario == UnexpectedExec || scenario == UnexpectedFork) tracingStop(created);
                if (scenario == UnexpectedFork) {
                    rejected = pin(forkChildOf(created));
                    assert(rejected.fd() >= 0);
                }
                cancelAtWait = scenario == CancelChild;
                auto captured = observer->holdForkChildForCapture(cancel, held, executable, pair);
                if (scenario == CancelChild) assert(cancelledAtWait && captured.stop == NativeWorkStop::Cancelled);
                else if (scenario == UnexpectedExec) assert(captured.error == -ESTALE);
                else if (scenario == UnexpectedFork) assert(captured.error == -EOPNOTSUPP);
                else {
                    assert(captured.succeeded() && !observer->matchHeldFork(creator.fd(), offspring.fd()));
                    assert(!observer->validateForkMemoryPair(held, pair));
                    auto exported = observer->exportForkMemoryPair({}, held, executable, pair, send);
                    if (scenario == FailedSend) assert(exported.error == -EPIPE);
                    else {
                        assert(exported.succeeded() && !observer->validateExportedFork(held, pair));
                        assert(observer->validateExportedFork(initial, pair) == -ESTALE);
                        assert(observer->acquireForkMemoryPair({}, held, executable, empty).error == -EALREADY);
                        assert(observer->resumeForkChildForCheckin({}, held, executable, pair).error == -ESTALE);
                    }
                    assert(pair.writer() < 0 && pair.reader() < 0);
                    assert(!observer->exportForkMemoryPair({}, held, executable, pair, send).succeeded() && sends == 1);
                    if (transfer) transferCapturedChild(*observer, held, pair, executable, child, created,
                        creator, offspring, scenario == CancelTransfer);
                }
            }
            if (scenario != InstalledWait && scenario != FailedSend && !transfer) assert(!sends);
            cancelledAtWait = false;
        }
        assert(observer->retire().succeeded());
        assert(observer->validateForkMemoryPair(held, pair) == -EPIPE);
        assert(processLifetimeStatus(creator.fd()) == -ESRCH && processLifetimeStatus(offspring.fd()) == -ESRCH);
        if (rejected.fd() >= 0) assert(processLifetimeStatus(rejected.fd()) == -ESRCH);
    }
}
int main(int argc, char** argv) {
    if (argc == 2 && !strcmp(argv[1], "--capture-child")) return captureChildMain();
    if (argc == 2 && !strcmp(argv[1], "--capture")) return captureTests();
    if (argc == 2 && !strcmp(argv[1], "--fork-capture")) {
        alarm(30);
        assert(!prctl(PR_SET_CHILD_SUBREAPER, 1));
        FD executable(open("/proc/self/exe", O_PATH | O_CLOEXEC));
        assert(executable.fd() > 2);
        forkCaptureTests(executable.fd(), true);
        return 0;
    }
    const bool newNamespace = argc == 2 && !strcmp(argv[1], "--startup-namespace");
    if (newNamespace) assert(!geteuid());
    if (argc == 2 && !newNamespace) {
        if (!strcmp(argv[1], "--failed")) {
            assert(write(STDOUT_FILENO, "F", 1) == 1);
            byte(STDIN_FILENO);
            const std::string oversized(128 * 1024, 'x');
            execl("/proc/self/exe", "/proc/self/exe", oversized.c_str(), nullptr);
            assert(errno == E2BIG);
            byte(STDIN_FILENO);
            execl("/proc/self/exe", "/proc/self/exe", "--hold", nullptr);
            return 125;
        }
        if (!strcmp(argv[1], "--again")) {
            execl("/proc/self/exe", "/proc/self/exe", "--hold", nullptr);
            return 125;
        }
        if (!strcmp(argv[1], "--unlimited")) return 0;
        if (!strcmp(argv[1], "--single")) {
            struct rlimit tasks{};
            assert(!getrlimit(RLIMIT_NPROC, &tasks) && !tasks.rlim_cur && !tasks.rlim_max);
            assert(fork() == -1 && errno == EAGAIN);
            return 0;
        }
        if (!strcmp(argv[1], "--fork-refuse")) {
            const struct rlimit tasks{0, 0};
            assert(!setrlimit(RLIMIT_NPROC, &tasks));
            assert(fork() == -1 && errno == EAGAIN);
            _exit(0);
        }
        if (!strcmp(argv[1], "--fork-gated")) {
            volatile uint32_t marker = inheritedMarker;
            const auto address = reinterpret_cast<uintptr_t>(&marker);
            assert(write(STDOUT_FILENO, &address, sizeof(address)) == sizeof(address));
            char mode = 0;
            assert(read(STDIN_FILENO, &mode, 1) == 1);
            pid_t child = fork();
            assert(child >= 0);
            assert(write(STDOUT_FILENO, child ? "P" : "C", 1) == 1);
            const uint32_t reported = marker;
            assert(write(STDOUT_FILENO, &reported, sizeof(reported)) == sizeof(reported));
            if (!child && (mode == 'E' || mode == 'T')) {
                if (mode == 'T') byte(STDIN_FILENO);
                execl("/proc/self/exe", "/proc/self/exe", "--hold", nullptr);
                _exit(125);
            }
            if (!child && mode == 'F') {
                (void)fork();
                _exit(125);
            }
            if (child && mode == 'T') {
                int status;
                pid_t reaped;
                do { reaped = waitpid(child, &status, 0); } while (reaped < 0 && errno == EINTR);
                assert(reaped == child && WIFEXITED(status) && !WEXITSTATUS(status));
                _exit(0);
            }
            for (;;) pause();
        }
        if (!strcmp(argv[1], "--fork")) {
            pid_t child = fork();
            assert(child >= 0);
            if (!child) _exit(0);
        }
        if (!strcmp(argv[1], "--signal")) assert(raise(SIGSTOP) == 0);
        assert(!strcmp(argv[1], "--hold") || !strcmp(argv[1], "--fork") || !strcmp(argv[1], "--signal"));
        char value;
        assert(read(STDIN_FILENO, &value, 1) == 0);
        return 0;
    }
    assert(argc == 1 || newNamespace);
    alarm(30);
    {
        FD regular(open("/proc/self/status", O_PATH | O_CLOEXEC));
        FD task(open("/proc/self", O_PATH | O_DIRECTORY | O_CLOEXEC));
        FD root(open("/proc", O_PATH | O_DIRECTORY | O_CLOEXEC));
        FD rootAlias(fcntl(root.fd(), F_DUPFD_CLOEXEC, 3));
        assert(regular.fd() >= 0 && task.fd() >= 0 && root.fd() >= 0 && rootAlias.fd() >= 0);
        assert(Observer::validateProcRoot(-1) == -EBADF);
        assert(Observer::validateProcRoot(regular.fd()) == -EINVAL);
        assert(Observer::validateProcRoot(task.fd()) == -EINVAL);
        assert(Observer::matchProcRoots(root.fd(), rootAlias.fd()) == 0);
        assert(Observer::matchProcRoots(root.fd(), task.fd()) == -ESTALE);
        struct statvfs flags{};
        assert(fstatvfs(root.fd(), &flags) == 0);
        assert(Observer::validateProcRoot(root.fd()) == ((flags.f_flag & ST_RDONLY) ? -EROFS : 0));
        assert(fcntl(rootAlias.fd(), F_SETFD, 0) == 0);
        assert(Observer::validateProcRoot(rootAlias.fd()) == ((flags.f_flag & ST_RDONLY) ? -EROFS : -EINVAL));
    }
    assert(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
    FD executable(open("/proc/self/exe", O_PATH | O_CLOEXEC));
    assert(executable.fd() > 2);
    for (bool substitute : {true, false}) {
        Child launcher("--startup", newNamespace); auto observer = observe(launcher); launcher.go();
        assert(observer->followStartupFork({}).succeeded());
        assert(observer->followStartupFork({}).error == -EALREADY);
        pollfd report{launcher.output.fd(), POLLIN, 0};
        assert(poll(&report, 1, 3000) == 1);
        std::array<FD, 1> handles;
        pid_t init;
        const ucred sender{launcher.pid, geteuid() ? getuid() : 1001, geteuid() ? getgid() : 1001};
        assert(!receiveSupervisorPacketN(report.fd, sender, &init, sizeof(init), 1, handles));
        FD server = pin(launcher.pid);
        Observer::Generation first;
        assert(observer->waitExec({}, executable.fd(), first).error == -EPROTO);
        int result = observer->matchStartupFork(server.fd(), launcher.pid,
            substitute ? server.fd() : handles[0].fd(), init);
        if (substitute || !newNamespace) {
            assert(result == -ESTALE);
            assert(observer->matchStartupFork(server.fd(), launcher.pid, handles[0].fd(), init) == -EPIPE);
            assert(observer->retire().succeeded());
            int status;
            assert(waitpid(launcher.pid, &status, 0) == launcher.pid && WIFEXITED(status) && WEXITSTATUS(status) == 125);
            continue;
        }
        assert(!result);
        assert(observer->matchStartupFork(server.fd(), launcher.pid, handles[0].fd(), init) == -ESTALE);
        assert(write(launcher.input.fd(), "G", 1) == 1);
        assert(observer->waitExec({}, executable.fd(), first).succeeded());
        Observer::HeldObservation observed{};
        assert(observer->heldObservation(observed) == 0 && observed.generation == 1 &&
            observed.child == init && observed.formerThread == observed.child);
        assert(observer->resume(first) == 0);
        launcher.input = FD();
        int status;
        assert(observer->waitExit({}, first, status).succeeded() && WIFEXITED(status) && !WEXITSTATUS(status));
        assert(waitpid(launcher.pid, &status, 0) == launcher.pid && WIFEXITED(status) && !WEXITSTATUS(status));
    }
    if (newNamespace) return 0;
    forkCaptureTests(executable.fd(), false);
    // Exercise the same group exit loop on kernels lacking thread pidfds.
    {
        Child child("--unlimited"); auto observer = observeProfile(child); child.go();
        Observer::Generation held;
        assert(observer->waitExec({}, executable.fd(), held).succeeded());
        assert(!observer->enableNativeThreads(held, executable.fd()));
        int status = -1;
        assert(observer->finishObserved({}, held, executable.fd(), Observer::ExitMode::Execute,
            status, [] { return 0; }).succeeded());
        assert(WIFEXITED(status) && !WEXITSTATUS(status));
        assert(waitpid(child.pid, &status, __WALL | WNOHANG) == -1 && errno == ECHILD);
    }
    struct rlimit original{}, current{};
    assert(!getrlimit(RLIMIT_NPROC, &original) && original.rlim_max);
    for (int scenario : {0, 1, 2, 3, 4}) {
        auto mode = scenario == 0 || scenario == 3 ? Observer::ExitMode::Execute : Observer::ExitMode::Terminate;
        Child child(scenario == 3 ? "--single" : scenario == 4 ? "--unlimited" : "--hold");
        auto observer = observeProfile(child, scenario >= 3);
        child.go();
        Observer::Generation held;
        if (scenario == 4) {
            assert(observer->waitExec({}, executable.fd(), held).error == -EPERM);
            assert(observer->retire().succeeded());
            continue;
        }
        assert(observer->waitExec({}, executable.fd(), held).succeeded());
        child.input = FD();
        int status = -1;
        assert(observer->finishObserved({}, {}, executable.fd(), mode, status, [] { return 0; }).error == -ESTALE && status == -1);
        if (scenario == 2) {
            // Reject after arming TRACEEXIT. Retirement must consume the delayed stop.
            assert(observer->finishObserved({}, held, executable.fd(), mode, status,
                [] { return -ECANCELED; }).error == -ECANCELED);
            assert(status == -1 && observer->retire().succeeded());
            continue;
        }
        auto result = observer->finishObserved({}, held, executable.fd(), mode, status, [] { return 0; });
        assert(result.succeeded());
        if (mode == Observer::ExitMode::Terminate) assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        else assert(WIFEXITED(status) && !WEXITSTATUS(status));
        assert(observer->retire().succeeded());
    }
    assert(!getrlimit(RLIMIT_NPROC, &current));
    assert(current.rlim_cur == original.rlim_cur && current.rlim_max == original.rlim_max);
    Observer::Generation retiredTicket;
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation first, held;
        assert(observer->waitExec({}, executable.fd(), first).succeeded());
        Observer::HeldObservation observed{};
        assert(observer->heldObservation(observed) == 0 && observed.generation == 1 &&
            observed.child == child.pid && observed.formerThread == child.pid &&
            (static_cast<unsigned>(observed.waitStatus) >> 16) == PTRACE_EVENT_EXEC);
        assert(observer->resume(first) == 0 && observer->hold({}, first, executable.fd(), held).succeeded());
        assert(observer->heldObservation(observed) == 0 &&
            (static_cast<unsigned>(observed.waitStatus) >> 16) == PTRACE_EVENT_STOP);
        int status = -1; NativeWorkOutcome wrongWorker;
        std::thread worker([&] { wrongWorker = observer->detach({}, held, executable.fd(), status); });
        worker.join(); assert(wrongWorker.error == -EPERM && status == -1);
        assert(observer->detach({}, first, executable.fd(), status).error == -ESTALE && status == -1);
        assert(observer->detach({}, held, executable.fd(), status).succeeded() && status == observed.waitStatus);
        assert(observer->retire().error == -EPIPE && processLifetimeStatus(pin(child.pid).fd()) == 0);
        child.input = FD();
        assert(waitpid(child.pid, &status, 0) == child.pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    {
        Child child("--failed"); auto observer = observe(child); child.go();
        Observer::Generation first, held, after, replacement;
        assert(observer->waitExec({}, executable.fd(), first).succeeded());
        assert(observer->resume(first) == 0);
        byte(child.output.fd());
        assert(observer->hold({}, first, executable.fd(), held).succeeded());
        Observer::ExecFailure result;
        NativeWorkOutcome wrongWorker;
        std::thread worker([&] { wrongWorker = observer->waitExecFailure({}, held, executable.fd(), E2BIG, result, after); });
        worker.join(); assert(wrongWorker.error == -EPERM && result.stops == 0);
        assert(observer->waitExecFailure({}, first, executable.fd(), E2BIG, result, after).error == -ESTALE);
        assert(write(child.input.fd(), "F", 1) == 1);
        assert(observer->waitExecFailure({}, held, executable.fd(), E2BIG, result, after).succeeded());
        assert(result.generation == 1 && result.syscallNumber == SYS_execve && result.isError &&
            result.returnValue == -E2BIG && result.entryIndex < result.exitIndex && result.stops <= 128);
        assert(observer->waitExecFailure({}, after, executable.fd(), E2BIG, result, held).error == -EALREADY);
        assert(observer->resume(after) == 0);
        assert(write(child.input.fd(), "E", 1) == 1);
        assert(observer->waitExec({}, executable.fd(), replacement).succeeded());
        assert(observer->resume(replacement) == 0);
        child.input = FD(); int status = -1;
        assert(observer->waitExit({}, replacement, status).succeeded());
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0 && observer->retire().succeeded());
    }
    {
        Child child("--failed"); auto observer = observe(child); child.go();
        Observer::Generation first, held, after;
        assert(observer->waitExec({}, executable.fd(), first).succeeded());
        assert(observer->resume(first) == 0 && observer->hold({}, first, executable.fd(), held).succeeded());
        Observer::ExecFailure result; result.returnValue = 77;
        auto outcome = observer->waitExecFailure(NativeWorkContext([] { return true; }), held,
            executable.fd(), E2BIG, result, after);
        assert(outcome.stop == NativeWorkStop::Cancelled && result.returnValue == 77);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation initial, held, next;
        assert(observer->waitExec({}, executable.fd(), initial).succeeded());
        assert(observer->resume(initial) == 0);
        assert(observer->hold({}, initial, executable.fd(), held).succeeded());
        assert(observer->resume(initial) == -ESTALE);
        assert(observer->resume(held) == 0);
        assert(observer->hold({}, initial, executable.fd(), next).error == -ESTALE);
        assert(observer->hold({}, held, executable.fd(), next).succeeded());
        assert(observer->resume(held) == -ESTALE);
        assert(observer->resume(next) == 0);
        NativeWorkOutcome wrongThread;
        std::thread other([&] { wrongThread = observer->hold({}, next, executable.fd(), held); });
        other.join();
        assert(wrongThread.error == -EPERM);
        assert(observer->hold({}, Observer::Generation(), executable.fd(), held).error == -ESTALE);
        assert(observer->hold({}, next, executable.fd(), held).succeeded());
        assert(observer->retire().succeeded());
    }
    for (bool cancelled : {false, true}) {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation generation;
        assert(observer->waitExec({}, executable.fd(), generation).succeeded());
        const NativeWorkContext context = cancelled ? NativeWorkContext([] { return true; }) :
            NativeWorkContext().withDeadline(NativeWorkContext::Clock::now());
        assert(observer->resume(generation, context) == (cancelled ? -ECANCELED : -ETIMEDOUT));
        assert(observer->retire().succeeded());
    }
    {
        // The inode is unchanged, but a queued exec is a different mm.
        Child child("--again"); auto observer = observe(child); child.go();
        Observer::Generation initial, held;
        assert(observer->waitExec({}, executable.fd(), initial).succeeded());
        assert(observer->resume(initial) == 0);
        tracingStop(child.pid);
        assert(observer->hold({}, initial, executable.fd(), held).error == -ESTALE);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--fork"); auto observer = observe(child); child.go();
        Observer::Generation initial, held;
        assert(observer->waitExec({}, executable.fd(), initial).succeeded());
        assert(observer->resume(initial) == 0);
        tracingStop(child.pid);
        assert(observer->hold({}, initial, executable.fd(), held).error == -EOPNOTSUPP);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--fork-refuse"); auto observer = observe(child); child.go();
        Observer::Generation held;
        assert(observer->waitExec({}, executable.fd(), held).succeeded());
        assert(observer->holdForkSyscall({}, held, executable.fd()).error == -EPROTO);
        assert(observer->retire().succeeded());
    }
    for (bool syscallEntry : {false, true}) {
        Child child("--fork"); auto observer = observe(child); child.go();
        Observer::Generation generation;
        assert(observer->waitExec({}, executable.fd(), generation).succeeded());
        assert(observer->holdFork({}, generation, executable.fd()).error == -EBUSY);
        if (syscallEntry) {
            assert(observer->holdForkSyscall({}, generation, executable.fd()).succeeded());
        } else {
            assert(!observer->resume(generation));
            assert(observer->holdFork({}, generation, executable.fd()).succeeded());
        }
        Observer::ForkMemoryPair pair;
        assert(observer->acquireForkMemoryPair({}, generation, executable.fd(), pair).error ==
            (syscallEntry ? -EOPNOTSUPP : -ESTALE));
        const auto created = forkChildOf(child.pid);
        FD creator = pin(child.pid), offspring = pin(created);
        assert(!observer->matchHeldFork(creator.fd(), offspring.fd()));
        assert(observer->matchHeldFork(offspring.fd(), creator.fd()) == -ESTALE);
        assert(observer->holdFork({}, generation, executable.fd()).error == -EALREADY);
        assert(observer->resume(generation) == -ESTALE);
        Observer::Generation unused;
        int untouched = 123;
        assert(observer->hold({}, generation, executable.fd(), unused).error == -EBUSY);
        assert(observer->waitExec({}, executable.fd(), unused).error == -EBUSY);
        assert(observer->waitExit({}, generation, untouched).error == -EBUSY && untouched == 123);
        assert(!observer->matchHeldFork(creator.fd(), offspring.fd()));
        int otherThread = 0;
        std::thread other([&] { otherThread = observer->matchHeldFork(creator.fd(), offspring.fd()); });
        other.join(); assert(otherThread == -EPERM);
        // Neither native task may execute while admission is incomplete.
        assert(processLifetimeStatus(creator.fd()) == 0);
        assert(processLifetimeStatus(offspring.fd()) == 0);
        assert(observer->retire().succeeded());
        assert(processLifetimeStatus(creator.fd()) == -ESRCH);
        assert(processLifetimeStatus(offspring.fd()) == -ESRCH);
        assert(observer->matchHeldFork(creator.fd(), offspring.fd()) == -EPIPE);
    }
    {
        Child child("--signal"); auto observer = observe(child); child.go();
        Observer::Generation initial, held;
        assert(observer->waitExec({}, executable.fd(), initial).succeeded());
        assert(observer->resume(initial) == 0);
        tracingStop(child.pid);
        assert(observer->hold({}, initial, executable.fd(), held).error == -EPROTO);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation initial, held;
        assert(observer->waitExec({}, executable.fd(), initial).succeeded());
        assert(observer->resume(initial) == 0);
        cancelAtWait = true; cancelledAtWait = false;
        auto stopped = observer->hold(NativeWorkContext([] { return cancelledAtWait; }),
            initial, executable.fd(), held);
        assert(stopped.stop == NativeWorkStop::Cancelled && cancelledAtWait && !cancelAtWait);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--again");
        {
            FD leaky = pin(child.pid);
            assert(fcntl(leaky.fd(), F_SETFD, 0) == 0);
            std::unique_ptr<Observer> rejected;
            assert(Observer::prepare(std::move(leaky), child.pid, pin(getpid()), getpid(), rejected) == -EINVAL);
            assert(!rejected);
        }
        auto observer = observe(child); child.go();
        Observer::Generation first, second;
        assert(observer->waitExec({}, executable.fd(), first).succeeded());
        retiredTicket = first;
        pid_t copied = fork(); assert(copied >= 0);
        if (!copied) { observer.reset(); _exit(0); }
        int copiedStatus;
        assert(waitpid(copied, &copiedStatus, 0) == copied && copiedStatus == 0);
        assert(processLifetimeStatus(pin(child.pid).fd()) == 0);
        assert(Observer::prepare(FD(), -1, FD(), 0, observer) == -EBUSY);
        int refused = 0;
        std::thread other([&] { refused = observer->resume(first); }); other.join();
        assert(refused == -EPERM);
        assert(observer->resume(first) == 0);
        assert(observer->resume(first) == -ESTALE);
        assert(observer->waitExec({}, executable.fd(), second).succeeded());
        assert(observer->resume(first) == -ESTALE);
        assert(observer->resume(second) == 0);
        waitInterrupts = 1;
        assert(observer->retire().succeeded() && waitInterrupts == 0);
        int status;
        errno = 0;
        assert(waitpid(child.pid, &status, WNOHANG) == -1 && errno == ECHILD);
    }
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation initial, held;
        assert(observer->waitExec({}, executable.fd(), initial).succeeded());
        assert(observer->resume(initial) == 0);
        assert(observer->hold({}, retiredTicket, executable.fd(), held).error == -ESTALE);
        assert(observer->hold({}, initial, executable.fd(), held).succeeded());
        assert(observer->retire().succeeded());
    }
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation initial, held;
        assert(observer->waitExec({}, executable.fd(), initial).succeeded());
        assert(observer->resume(initial) == 0);
        FD wrong(memfd_create("wrong-held-image", MFD_CLOEXEC));
        assert(wrong.fd() > 2);
        assert(observer->hold({}, initial, wrong.fd(), held).error == -ESTALE);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation initial, held;
        assert(observer->waitExec({}, executable.fd(), initial).succeeded());
        assert(observer->resume(initial) == 0);
        auto stopped = observer->hold(NativeWorkContext([] { return true; }), initial, executable.fd(), held);
        assert(stopped.stop == NativeWorkStop::Cancelled);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--hold");
        auto observer = observe(child);
        Observer::Generation generation;
        auto cancelled = observer->waitExec(NativeWorkContext([] { return true; }), executable.fd(), generation);
        assert(cancelled.stop == NativeWorkStop::Cancelled);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--signal"); auto observer = observe(child); child.go();
        Observer::Generation generation;
        assert(observer->waitExec({}, executable.fd(), generation).succeeded());
        assert(observer->resume(retiredTicket) == -ESTALE);
        assert(observer->resume(generation) == 0);
        assert(observer->waitExec({}, executable.fd(), generation).error == -EPROTO);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation generation;
        assert(observer->waitExec({}, executable.fd(), generation).succeeded());
        auto stopped = observer->retire(NativeWorkContext([] { return true; }));
        assert(stopped.succeeded() || stopped.stop == NativeWorkStop::Cancelled);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation generation;
        assert(observer->waitExec({}, executable.fd(), generation).succeeded());
        assert(observer->resume(generation) == 0);
        FD target = pin(child.pid);
        assert(syscall(SYS_pidfd_send_signal, target.fd(), SIGKILL, nullptr, 0) == 0);
        int status;
        assert(waitpid(child.pid, &status, __WALL) == child.pid && WIFSIGNALED(status));
        assert(observer->waitExec({}, executable.fd(), generation).error == -ECHILD);
        assert(observer->retire().error == -ECHILD);
    }
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        FD wrong(memfd_create("wrong-executable-pin", MFD_CLOEXEC));
        assert(wrong.fd() > 2);
        Observer::Generation generation;
        assert(observer->waitExec({}, wrong.fd(), generation).error == -ESTALE);
        assert(observer->retire().succeeded());
    }
    {
        Child child("--fork"); auto observer = observe(child); child.go();
        Observer::Generation generation;
        assert(observer->waitExec({}, executable.fd(), generation).succeeded());
        assert(observer->resume(generation) == 0);
        assert(observer->waitExec({}, executable.fd(), generation).error == -EOPNOTSUPP);
        assert(observer->retire().succeeded());
    }
    {
        // Leave the fork event queued for retirement to discover.
        Child child("--fork"); auto observer = observe(child); child.go();
        Observer::Generation generation;
        assert(observer->waitExec({}, executable.fd(), generation).succeeded());
        assert(observer->resume(generation) == 0);
        char path[96], buffer[64];
        assert(snprintf(path, sizeof(path), "/proc/%d/task/%d/children", child.pid, child.pid) > 0);
        const auto limit = NativeWorkContext::Clock::now() + std::chrono::seconds(3);
        pid_t created = -1;
        while (created < 0) {
            std::string_view text;
            assert(NativeProc::readRecord(path, buffer, sizeof(buffer), text) == 0);
            if (!text.empty()) {
                auto result = std::from_chars(text.data(), text.data() + text.size(), created);
                assert(result.ec == std::errc{} && created > 1);
            }
            assert(NativeWorkContext::Clock::now() < limit);
            if (created < 0) assert(poll(nullptr, 0, 1) == 0);
        }
        assert(observer->retire().succeeded());
        int status; errno = 0;
        assert(waitpid(created, &status, __WALL | WNOHANG) == -1 && errno == ECHILD);
    }
    {
        Child child("--hold"); auto observer = observe(child); child.go();
        Observer::Generation generation;
        assert(observer->waitExec({}, executable.fd(), generation).succeeded());
        assert(observer->resume(generation) == 0);
        observer.reset();
        int status = 0;
        assert(waitpid(child.pid, &status, __WALL) == child.pid &&
            WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    }
    {
        int result[2], end[2];
        assert(pipe2(result, O_CLOEXEC) == 0 && pipe2(end, O_CLOEXEC) == 0);
        pid_t service = fork(); assert(service >= 0);
        if (!service) {
            close(result[0]); close(end[1]);
            Child child("--hold"); auto observer = observe(child); child.go();
            Observer::Generation generation;
            assert(observer->waitExec({}, executable.fd(), generation).succeeded());
            assert(observer->resume(generation) == 0);
            assert(write(result[1], &child.pid, sizeof(child.pid)) == sizeof(child.pid));
            char value; assert(read(end[0], &value, 1) == 0);
            _exit(0); // Bypass the destructor to exercise kernel EXITKILL.
        }
        close(result[1]); close(end[0]);
        pid_t target;
        assert(read(result[0], &target, sizeof(target)) == sizeof(target));
        FD targetPin = pin(target); assert(targetPin.fd() > 2);
        close(result[0]); close(end[1]);
        int status;
        assert(waitpid(service, &status, 0) == service && status == 0);
        assert(waitpid(target, &status, __WALL) == target && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        assert(processLifetimeStatus(targetPin.fd()) == -ESRCH);
    }
}
