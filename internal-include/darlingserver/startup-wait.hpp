// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#if defined(DSERVER_QUALIFY_SUDO_COMMAND) && defined(DSERVER_OBSERVED_APPARMOR)
#include <darlingserver/native-work.hpp>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstddef>
#include <cstdint>
#include <cerrno>
namespace DarlingServer::StartupWait {
// Reserved only between init readiness and image receipt. Never replace a live slot.
inline constexpr int slot=193;
inline constexpr uint32_t waitTag=0x42575431;
inline int prepare() {
    if (getpid()!=1 || getppid()!=0 || !geteuid() ||
        prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1) return -EPERM;
#if defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_close,0,7),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0xffffffff,0,5),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])+4),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0xffffffff,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[2])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,waitTag,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog prog={sizeof(code)/sizeof(*code),code};
    int listener=syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,SECCOMP_FILTER_FLAG_NEW_LISTENER|SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,&prog);
    if (listener<0) return -errno;
    if (listener<3) return -EBADF;
    if (listener!=slot) {
        int copy=fcntl(listener,F_DUPFD_CLOEXEC,slot);
        if (copy<0) return -errno;
        if (close(listener)) return -errno;
        if (copy!=slot) return -EBUSY;
    }
    return fcntl(slot,F_GETFD)==FD_CLOEXEC ? 0 : -EBADF;
#else
    return -EOPNOTSUPP;
#endif
}
#if defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
// Only the observer reads this listener. Consume one POLLIN indication
// exactly once, even if the task disappears. Never retry a stale request.
inline NativeWorkOutcome receiveReady(const NativeWorkContext& budget, int listener,
        seccomp_notif& request) {
    if (auto check=budget.checkpoint(); !check.succeeded()) return check;
    seccomp_notif pending{};
    if (ioctl(listener,SECCOMP_IOCTL_NOTIF_RECV,&pending)) return {-errno};
    // Keep the consumed request private to the owner for cancellation.
    // The owner checks the budget again before returning success.
    request=pending;
    return {};
}
#endif
inline int release() {
    if (close(slot)) return -errno;
    return fcntl(slot,F_GETFD)==-1 && errno==EBADF ? 0 : -EBUSY;
}
}
#endif
