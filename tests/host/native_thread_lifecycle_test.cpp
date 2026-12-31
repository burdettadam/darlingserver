// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-exec-generation.hpp>
#include <cassert>
#include <cstring>
#include <grp.h>
#include <pthread.h>
#include <sys/prctl.h>
using namespace DarlingServer;
using Observer = NativeExecGenerationObserver;
static FD pin(pid_t pid) { return FD(static_cast<int>(syscall(SYS_pidfd_open, pid, 0))); }
static void* helper(void* report) {
    const pid_t tid = static_cast<pid_t>(syscall(SYS_gettid));
    assert(write(*static_cast<int*>(report), &tid, sizeof(tid)) == sizeof(tid));
    for (;;) pause();
}
int main(int argc, char** argv) {
    alarm(20);
    if (argc == 2 && !strcmp(argv[1], "--child")) {
        int started[2]; assert(!pipe2(started, O_CLOEXEC));
        auto startHelper = [&] {
            pthread_t thread; assert(!pthread_create(&thread, nullptr, helper, &started[1]));
            pid_t id;
            assert(read(started[0], &id, sizeof(id)) == sizeof(id));
            return id;
        };
        const pid_t first = startHelper();
        const pid_t tid = static_cast<pid_t>(syscall(SYS_gettid));
        assert(write(STDOUT_FILENO, &tid, sizeof(tid)) == sizeof(tid));
        char byte;
        assert(read(STDIN_FILENO, &byte, 1) == 1 && (byte == 'X' || byte == 'D'));
        // One helper predates the hold, another is born during final execution.
        const pid_t helpers[]{first, startHelper()};
        assert(write(STDOUT_FILENO, helpers, sizeof(helpers)) == sizeof(helpers));
        _exit(byte == 'D' ? 1 : 0);
    }
    assert(argc == 1);
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
    int start[2], report[2], ready[2];
    assert(!pipe2(start, O_CLOEXEC) && !pipe2(report, O_CLOEXEC) && !pipe2(ready, O_CLOEXEC));
    std::vector<uint32_t> groups;
    uid_t uid = getuid(); gid_t gid = getgid();
    if (geteuid()) {
        const int size = getgroups(0, nullptr); assert(size >= 0);
        std::vector<gid_t> values(size); assert(getgroups(size, values.data()) == size);
        groups.assign(values.begin(), values.end());
    } else { uid = gid = 1001; }
    const pid_t child = fork(); assert(child >= 0);
    if (!child) {
        close(start[1]); close(report[0]); close(ready[0]);
        assert(dup2(report[1], STDOUT_FILENO) == STDOUT_FILENO); close(report[1]);
        if (!geteuid()) assert(!setgroups(0, nullptr) && !setresgid(gid,gid,gid) && !setresuid(uid,uid,uid));
        assert(!prctl(PR_SET_DUMPABLE, 1) && !prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
        assert(write(ready[1], "R", 1) == 1); close(ready[1]);
        char byte; assert(read(start[0], &byte, 1) == 1);
        assert(dup2(start[0], STDIN_FILENO) == STDIN_FILENO); close(start[0]);
        execl("/proc/self/exe", "/proc/self/exe", "--child", nullptr); _exit(127);
    }
    close(start[0]); close(report[1]); close(ready[1]);
    char byte; assert(read(ready[0], &byte, 1) == 1); close(ready[0]);
    FD childPin = pin(child);
    NativePidfd::Info probe{};
    const int supported = NativePidfd::readInfo(childPin.fd(), NativePidfd::pidMask | NativePidfd::credsMask, probe);
    if (supported == -ENOTTY || supported == -EINVAL || supported == -ENOSYS || supported == -EOPNOTSUPP) {
        assert(!syscall(SYS_pidfd_send_signal, childPin.fd(), SIGKILL, nullptr, 0));
        int status; assert(waitpid(child, &status, 0) == child); return 77;
    }
    assert(!supported);
    Observer::CaptureIdentity identity{uid,gid,groups,FD(open("/proc/self/ns/user", O_RDONLY|O_CLOEXEC))};
    std::unique_ptr<Observer> observer;
    assert(!Observer::prepare(std::move(childPin), child, pin(getpid()), getpid(), observer, std::move(identity)));
    assert(write(start[1], "G", 1) == 1);
    FD image(open("/proc/self/exe", O_PATH|O_CLOEXEC));
    Observer::Generation generation;
    assert(observer->waitExec({}, image.fd(), generation).succeeded());
    assert(!observer->enableNativeThreads(generation, image.fd()));
    assert(observer->enableNativeThreads(generation, image.fd()) == -ESTALE);
    assert(!observer->resume(generation));
    const auto until = NativeWorkContext::Clock::now() + std::chrono::seconds(5);
    NativeWorkContext budget; budget = budget.withDeadline(until);
    pollfd activity{report[0], POLLIN, 0};
    for (;;) {
        assert(observer->serviceNativeThreads(budget).succeeded());
        assert(poll(&activity, 1, 1) >= 0);
        if (activity.revents & POLLIN) break;
        assert(NativeWorkContext::Clock::now() < until);
    }
    pid_t reportPid; assert(read(report[0], &reportPid, sizeof(reportPid)) == sizeof(reportPid) && reportPid == child);
    Observer::Generation held;
    assert(observer->hold(budget, generation, image.fd(), held).succeeded());
    if (scenario >= 2) {
        const int expected = scenario == 3 ? 1 : 0;
        assert(write(start[1], expected ? "D" : "X", 1) == 1);
        int status = -1;
        assert(observer->finishObserved(budget, held, image.fd(), Observer::ExitMode::Execute, status,
            [] { return 0; }).succeeded());
        assert(WIFEXITED(status) && WEXITSTATUS(status) == expected);
        pid_t helpers[2];
        assert(read(report[0], helpers, sizeof(helpers)) == sizeof(helpers));
        assert(helpers[0] > 1 && helpers[1] > 1 && helpers[0] != helpers[1]);
        for (pid_t tid : {child, helpers[0], helpers[1]})
            assert(waitpid(tid, &status, __WALL|WNOHANG) == -1 && errno == ECHILD);
    } else {
        assert(!observer->resume(held));
        if (!scenario) {
            Observer::Generation heldAgain;
            assert(observer->hold(budget, held, image.fd(), heldAgain).succeeded());
        } else {
            // Cancellation starts while both admitted native tasks are running.
            const auto cancelled = observer->serviceNativeThreads(NativeWorkContext([] { return true; }));
            assert(cancelled.stop == NativeWorkStop::Cancelled);
        }
    }
    close(start[1]);
    assert(observer->retire().succeeded());
    int status; errno = 0; assert(waitpid(child, &status, __WALL|WNOHANG) == -1 && errno == ECHILD);
    close(report[0]);
    }
    return 0;
}
