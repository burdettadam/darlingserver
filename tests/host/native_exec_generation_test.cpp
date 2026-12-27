// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-exec-generation.hpp>
#include <cassert>
#include <cstring>
#include <thread>
#include <grp.h>
#include <sys/prctl.h>
#include <sys/mman.h>

using namespace DarlingServer;
using Observer = NativeExecGenerationObserver;
static int waitInterrupts = 0;
extern "C" pid_t __real_waitpid(pid_t, int*, int);
extern "C" pid_t __wrap_waitpid(pid_t pid, int* status, int options) {
    if (waitInterrupts) { --waitInterrupts; errno = EINTR; return -1; }
    return __real_waitpid(pid, status, options);
}
static FD pin(pid_t pid) { return FD(static_cast<int>(syscall(SYS_pidfd_open, pid, 0))); }
static void byte(int fd) { char value; assert(read(fd, &value, 1) == 1); }
struct Child {
    pid_t pid;
    FD release, input;
    explicit Child(const char* mode) {
        int start[2], finish[2], ready[2];
        assert(pipe2(start, O_CLOEXEC) == 0 && pipe2(finish, O_CLOEXEC) == 0 && pipe2(ready, O_CLOEXEC) == 0);
        pid = fork(); assert(pid >= 0);
        if (!pid) {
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
int main(int argc, char** argv) {
    if (argc == 2) {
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
    assert(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
    FD executable(open("/proc/self/exe", O_PATH | O_CLOEXEC));
    assert(executable.fd() > 2);
    Observer::Generation retiredTicket;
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
