// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-clone-birth.hpp>
#include <cassert>
#include <chrono>
#include <cstring>
#include <grp.h>
#include <pthread.h>
#include <string>
#include <sys/prctl.h>

using namespace DarlingServer;
namespace Birth = NativeCloneBirth;

static void controls() {
    const std::vector<uint32_t> groups{20, 80};
    Birth::Selection selected{41, -1, -1, AT_FDCWD, -1, 7, 1001, 1002, groups};
    NativePidfd::Info info{};
    info.mask = NativePidfd::pidMask | NativePidfd::credsMask;
    info.pid = 42; info.tgid = 41;
    info.ruid = info.euid = info.suid = info.fsuid = 1001;
    info.rgid = info.egid = info.sgid = info.fsgid = 1002;
    assert(!Birth::threadInfo(info, 42, selected));
    auto changed = info; changed.tgid = 42;
    assert(Birth::threadInfo(changed, 42, selected) == -EOPNOTSUPP);
    changed = info; changed.fsuid = 0;
    assert(Birth::threadInfo(changed, 42, selected) == -EPERM);
    changed = info; changed.mask = NativePidfd::pidMask;
    assert(Birth::threadInfo(changed, 42, selected) == -EPROTO);
    assert(Birth::threadInfo(info, 43, selected) == -ESTALE);
    const std::string status = "Pid:\t42\nTgid:\t41\nTracerPid:\t7\nThreads:\t2\nNoNewPrivs:\t1\nState:\tt (tracing stop)\n"
        "Uid:\t1001 1001 1001 1001\nGid:\t1002 1002 1002 1002\nGroups:\t20 80\n"
        "CapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n";
    assert(!Birth::stoppedStatus(status, 42, selected));
    auto checkChanged = [&](const char* old, const char* replacement, int expected) {
        auto copy = status;
        copy.replace(copy.find(old), std::strlen(old), replacement);
        assert(Birth::stoppedStatus(copy, 42, selected) == expected);
    };
    checkChanged("TracerPid:\t7", "TracerPid:\t8", -EPERM);
    checkChanged("Threads:\t2", "Threads:\t1", -ESTALE);
    checkChanged("NoNewPrivs:\t1", "NoNewPrivs:\t0", -EPERM);
    checkChanged("State:\tt", "State:\tR", -EBUSY);
    checkChanged("CapEff:\t0", "CapEff:\t1", -EPERM);
    checkChanged("Tgid:\t41", "Tgid:\t42", -ESTALE);
    assert(Birth::stoppedStatus(status + "TracerPid:\t7\n", 42, selected) == -EPROTO);
    Birth::Pending pending;
    assert(Birth::pin(41, 0, pending) == -EINVAL && pending.tid == -1 && pending.lifetime.fd() < 0);
    const int exec = (PTRACE_EVENT_EXEC << 16) | (SIGTRAP << 8) | 0x7f;
    assert(Birth::pin(41, exec, pending) == -EINVAL && pending.tid == -1);
}

static void* block(void* descriptor) {
    char value;
    ssize_t count;
    do { count = read(*static_cast<int*>(descriptor), &value, 1); } while (count < 0 && errno == EINTR);
    assert(count >= 0);
    return nullptr;
}

static int live() {
    int gate[2], ready[2];
    assert(!pipe2(gate, O_CLOEXEC) && !pipe2(ready, O_CLOEXEC));
    std::vector<uint32_t> groups;
    uid_t uid = getuid(); gid_t gid = getgid();
    if (geteuid()) {
        const int count = getgroups(0, nullptr); assert(count >= 0);
        std::vector<gid_t> values(count);
        assert(getgroups(count, values.data()) == count);
        groups.assign(values.begin(), values.end());
    } else { uid = 1001; gid = 1002; }
    const pid_t child = fork(); assert(child > -1);
    if (!child) {
        close(gate[1]); close(ready[0]);
        if (!geteuid()) assert(!setgroups(0, nullptr) && !setresgid(gid, gid, gid) && !setresuid(uid, uid, uid));
        assert(!prctl(PR_SET_DUMPABLE, 1) && !prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
        assert(write(ready[1], "R", 1) == 1);
        char value; assert(read(gate[0], &value, 1) == 1);
        pthread_t thread;
        assert(!pthread_create(&thread, nullptr, block, &gate[0]));
        block(&gate[0]);
        _exit(0);
    }
    close(gate[0]); close(ready[1]);
    char value; assert(read(ready[0], &value, 1) == 1); close(ready[0]);
    const auto options = PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXIT | PTRACE_O_EXITKILL;
    assert(!ptrace(PTRACE_SEIZE, child, nullptr, options));
    FD group(static_cast<int>(syscall(SYS_pidfd_open, child, 0)));
    FD image(open("/proc/self/exe", O_PATH | O_CLOEXEC));
    FD user(open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC));
    assert(group && image && user);
    assert(write(gate[1], "G", 1) == 1);
    int status = 0;
    assert(waitpid(child, &status, __WALL | __WNOTHREAD) == child);
    assert(WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP && (static_cast<unsigned>(status) >> 16) == PTRACE_EVENT_CLONE);
    Birth::Pending pending;
    int result = Birth::pin(child, status, pending);
    assert(pending.tid > 1);
    assert(waitpid(pending.tid, &status, __WALL | __WNOTHREAD) == pending.tid && WIFSTOPPED(status));
    if (!result) {
        Birth::Selection selection{child, group.fd(), image.fd(), AT_FDCWD, user.fd(),
            static_cast<pid_t>(syscall(SYS_gettid)), uid, gid, groups};
        FD directory;
        result = Birth::inspectThread(pending, selection, directory);
        if (!result) assert(!Birth::recheck(pending.tid, pending.lifetime.fd(), directory.fd(), selection));
    }
    // The fixture never resumes the new thread. SIGKILL ends its complete group.
    assert(!syscall(SYS_pidfd_send_signal, group.fd(), SIGKILL, nullptr, 0));
    bool done[2]{};
    const pid_t subjects[]{child, pending.tid};
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!done[0] || !done[1]) {
        for (unsigned i = 0; i < 2; ++i) {
            if (done[i]) continue;
            const auto waited = waitpid(subjects[i], &status, __WALL | __WNOTHREAD | WNOHANG);
            assert(waited >= 0 || errno == EINTR);
            if (waited != subjects[i]) continue;
            if (WIFEXITED(status) || WIFSIGNALED(status)) done[i] = true;
            else if (WIFSTOPPED(status) && (static_cast<unsigned>(status) >> 16) == PTRACE_EVENT_EXIT)
                assert(!ptrace(PTRACE_CONT, subjects[i], nullptr, nullptr));
        }
        assert(std::chrono::steady_clock::now() < until);
        poll(nullptr, 0, 1);
    }
    close(gate[1]);
    if (result == -EINVAL || result == -ENOTTY || result == -ENOSYS || result == -EOPNOTSUPP) return 77;
    assert(!result);
    return 0;
}

int main(int argc, char** argv) {
    alarm(15);
    controls();
    if (argc == 2 && !std::strcmp(argv[1], "--live")) return live();
    assert(argc == 1);
    return 0;
}
