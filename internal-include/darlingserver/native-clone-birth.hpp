// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-process-identity.hpp>
#include <darlingserver/native-private-fd.hpp>
#ifdef DSERVER_OBSERVED_APPARMOR
#include <darlingserver/observed-apparmor.hpp>
#endif
#include <linux/kcmp.h>
#include <limits>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>

namespace DarlingServer::NativeCloneBirth {
inline constexpr unsigned maxThreads = 1024;
struct Pending {
    pid_t creator = -1, tid = -1;
    FD lifetime;
};
struct Selection {
    pid_t tgid;
    int groupPin, image, procRoot, userNamespace;
    pid_t tracer;
    uid_t uid;
    gid_t gid;
    const std::vector<uint32_t>& groups;
};

// The caller owns the actual CLONE stop. Record the kernel TID before any
// fallible pin operation, preserving failure cleanup even on older kernels.
inline int pin(pid_t creator, int waitStatus, Pending& output) noexcept {
    if (output.tid > 0 || output.lifetime.fd() >= 0) return -EBUSY;
    if (creator <= 1 || !WIFSTOPPED(waitStatus) || WSTOPSIG(waitStatus) != SIGTRAP ||
            (static_cast<unsigned>(waitStatus) >> 16) != PTRACE_EVENT_CLONE) return -EINVAL;
    unsigned long tid = 0;
    if (ptrace(PTRACE_GETEVENTMSG, creator, nullptr, &tid) < 0) return -errno;
    if (tid <= 1 || tid > static_cast<unsigned long>(std::numeric_limits<pid_t>::max()) ||
            tid == static_cast<unsigned long>(creator)) return -EPROTO;
    output.creator = creator;
    output.tid = static_cast<pid_t>(tid);
    // Linux UAPI PIDFD_THREAD is O_EXCL, also when libc headers predate it.
    output.lifetime = FD(static_cast<int>(syscall(SYS_pidfd_open, output.tid, O_EXCL)));
    if (output.lifetime.fd() < 0) return -errno;
    return moveAboveStdio(output.lifetime);
}

inline int threadInfo(const NativePidfd::Info& info, pid_t tid, const Selection& selected) noexcept {
    if (!(info.mask & NativePidfd::pidMask) || !(info.mask & NativePidfd::credsMask)) return -EPROTO;
    if (tid <= 1 || selected.tgid <= 1 || tid == selected.tgid || info.pid != static_cast<uint32_t>(tid)) return -ESTALE;
    if (info.tgid != static_cast<uint32_t>(selected.tgid)) return -EOPNOTSUPP;
    if (!selected.uid || !selected.gid || selected.uid == static_cast<uid_t>(-1) || selected.gid == static_cast<gid_t>(-1))
        return -EINVAL;
    if (info.ruid != selected.uid || info.euid != selected.uid || info.suid != selected.uid || info.fsuid != selected.uid ||
            info.rgid != selected.gid || info.egid != selected.gid || info.sgid != selected.gid || info.fsgid != selected.gid)
        return -EPERM;
    return 0;
}

inline int stoppedStatus(std::string_view record, pid_t tid, const Selection& selected) {
    int actual, group, tracer, count, nnp;
    if (ExecNativeObservers::field(record, "Pid:", actual) || ExecNativeObservers::field(record, "Tgid:", group) ||
            ExecNativeObservers::field(record, "TracerPid:", tracer) || ExecNativeObservers::field(record, "Threads:", count) ||
            ExecNativeObservers::field(record, "NoNewPrivs:", nnp)) return -EPROTO;
    if (actual != tid || group != selected.tgid || count < 2 || static_cast<unsigned>(count) > maxThreads) return -ESTALE;
    if (tracer != selected.tracer || nnp != 1) return -EPERM;
    std::string_view state;
    if (ExecNativeObservers::fieldText(record, "State:", state)) return -EPROTO;
    if (state.empty() || state.front() != 't') return -EBUSY;
    return NativeProcessIdentity::credentials(record, selected.uid, selected.gid, selected.groups);
}

// Call only while every known group member, including the newborn, is held.
// The same selected image/user namespace remain owned by the observer. The
// pinned task directory never establishes a guest credential or memory grant.
inline int recheck(pid_t tid, int lifetime, int directory, const Selection& selected) try {
    if (syscall(SYS_gettid) != selected.tracer || selected.groups.size() > 65536) return -EPERM;
    if (int error = processLifetimeStatus(lifetime)) return error;
    if (int error = processLifetimeStatus(selected.groupPin)) return error;
    NativePidfd::Info child{}, group{};
    if (int error = NativePidfd::readInfo(lifetime, NativePidfd::pidMask | NativePidfd::credsMask, child)) return error;
    if (int error = threadInfo(child, tid, selected)) return error;
    if (int error = NativePidfd::readInfo(selected.groupPin, NativePidfd::pidMask | NativePidfd::credsMask, group)) return error;
    if (int error = NativePidfd::checkOrdinaryIds(group, selected.tgid, selected.uid, selected.gid)) return error;
    if (child.ppid != group.ppid) return -ESTALE;
    std::unique_ptr<char[]> buffer(new char[NativeProcessIdentity::statusCapacity]);
    std::string_view status;
    const int proc = selected.procRoot < 0 ? AT_FDCWD : selected.procRoot;
    if (int error = NativeProc::readRecord(proc == AT_FDCWD ? "/proc/self/status" : "self/status",
            buffer.get(), NativeProcessIdentity::statusCapacity, status, proc)) return error;
    if (int error = ExecNativeObservers::procNamespace(status, getpid())) return error;
    FD leader;
    if (int error = NativeProc::openTask(selected.tgid, proc, leader)) return error;
    for (const auto& member : {std::pair<int, pid_t>{leader.fd(), selected.tgid}, {directory, tid}}) {
        if (int error = NativeProc::readRecord("status", buffer.get(), NativeProcessIdentity::statusCapacity,
                status, member.first)) return error;
        if (int error = stoppedStatus(status, member.second, selected)) return error;
        if (int error = NativeProc::matchExecutable(selected.image, member.first)) return error;
        if (int error = NativeProcessIdentity::matchUserNamespace(member.first, selected.userNamespace)) return error;
#ifdef DSERVER_OBSERVED_APPARMOR
        if (int error = ObservedAppArmor::checkRole(member.second, ObservedAppArmor::runtimeLabel)) return error;
#endif
    }
    for (const char* name : {"ns/pid", "ns/mnt", "ns/net"}) {
        FD space(openat(leader.fd(), name, O_RDONLY | O_CLOEXEC));
        if (space.fd() < 0) return -errno;
        if (int error = NativeProcessIdentity::matchNamespace(directory, name, space.fd())) return error;
    }
#ifdef SYS_kcmp
    for (int kind : {KCMP_VM, KCMP_FILES, KCMP_FS}) {
        const long same = syscall(SYS_kcmp, selected.tgid, tid, kind, 0, 0);
        if (same < 0) return -errno;
        if (same) return -EOPNOTSUPP;
    }
#else
    return -EOPNOTSUPP;
#endif
    if (int error = processLifetimeStatus(lifetime)) return error;
    if (int error = processLifetimeStatus(selected.groupPin)) return error;
    NativePidfd::Info after{};
    if (int error = NativePidfd::readInfo(lifetime, NativePidfd::pidMask | NativePidfd::credsMask, after)) return error;
    return threadInfo(after, tid, selected);
} catch (const std::bad_alloc&) { return -ENOMEM; }

inline int inspectThread(const Pending& pending, const Selection& selected, FD& directory) try {
    if (directory.fd() >= 0) return -EBUSY;
    if (pending.creator <= 1 || pending.tid <= 1 || pending.creator == pending.tid) return -EINVAL;
    FD creator, born;
    const int proc = selected.procRoot < 0 ? AT_FDCWD : selected.procRoot;
    if (int error = NativeProc::openTask(pending.creator, proc, creator)) return error;
    std::unique_ptr<char[]> buffer(new char[NativeProcessIdentity::statusCapacity]);
    std::string_view status;
    if (int error = NativeProc::readRecord("status", buffer.get(), NativeProcessIdentity::statusCapacity,
            status, creator.fd())) return error;
    if (int error = stoppedStatus(status, pending.creator, selected)) return error;
    if (int error = NativeProc::matchExecutable(selected.image, creator.fd())) return error;
    if (int error = NativeProcessIdentity::matchUserNamespace(creator.fd(), selected.userNamespace)) return error;
    if (int error = NativeProc::openTask(pending.tid, proc, born)) return error;
    if (int error = recheck(pending.tid, pending.lifetime.fd(), born.fd(), selected)) return error;
    directory = std::move(born);
    return 0;
} catch (const std::bad_alloc&) { return -ENOMEM; }
}
