// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-exec-generation.hpp>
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
    explicit Child(const char* mode) {
        int start[2], finish[2], ready[2], report[2]{-1, -1};
        const bool reporting = !strcmp(mode, "--capture-child") || !strcmp(mode, "--failed");
        if (reporting) assert(pipe2(report, O_CLOEXEC) == 0);
        assert(pipe2(start, O_CLOEXEC) == 0 && pipe2(finish, O_CLOEXEC) == 0 && pipe2(ready, O_CLOEXEC) == 0);
        pid = fork(); assert(pid >= 0);
        if (!pid) {
            if (reporting) {
                close(report[0]);
                assert(dup2(report[1], STDOUT_FILENO) == STDOUT_FILENO);
                close(report[1]);
            }
            close(start[1]); close(finish[1]); close(ready[0]);
            if (geteuid() == 0) {
                assert(setgroups(0, nullptr) == 0 && setresgid(1001, 1001, 1001) == 0 &&
                    setresuid(1001, 1001, 1001) == 0 && prctl(PR_SET_DUMPABLE, 1) == 0);
            }
            assert(dup2(finish[0], STDIN_FILENO) == STDIN_FILENO);
            close(finish[0]);
            assert(write(ready[1], "R", 1) == 1); close(ready[1]);
            byte(start[0]); close(start[0]);
            execl("/proc/self/exe", "/proc/self/exe", mode, nullptr);
            _exit(125);
        }
        close(start[0]); close(finish[0]); close(ready[1]);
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
int main(int argc, char** argv) {
    if (argc == 2 && !strcmp(argv[1], "--capture-child")) return captureChildMain();
    if (argc == 2 && !strcmp(argv[1], "--capture")) return captureTests();
    if (argc == 2) {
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
    assert(argc == 1);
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
