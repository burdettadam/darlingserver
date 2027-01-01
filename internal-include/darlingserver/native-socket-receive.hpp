// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <unistd.h>
#include <darlingserver/native-standard-snapshot.hpp>
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/supervisor-channel.hpp>
#include <sys/ptrace.h>
#include <linux/audit.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <algorithm>
#include <vector>

namespace DarlingServer::NativeSocketReceive {
// The observer retains its syscall stop. The returned pin only observes
// readiness. It does not consume data or authorize process execution.
inline int capture(int lifetime,pid_t process,const std::vector<uint64_t>& inherited,FD& output, __ptrace_syscall_info* waitAll=nullptr) {
    if (output || lifetime<3 || process<=1 || inherited.empty()) return -EINVAL;
    int actual=-1;
    if (int error=NativePidfd::query(lifetime,actual)) return error;
    if (actual!=process) return -ESTALE;
    __ptrace_syscall_info info{};
    const long count=ptrace(PTRACE_GET_SYSCALL_INFO,process,sizeof(info),&info);
    if (count<0) return -errno;
    if (count<static_cast<long>(offsetof(__ptrace_syscall_info,entry.args)+sizeof(info.entry.args)) ||
            info.op!=PTRACE_SYSCALL_INFO_ENTRY || info.arch!=AUDIT_ARCH_X86_64) return -EAGAIN;
    uint64_t flags;
    if (info.entry.nr==SYS_recvfrom) flags=info.entry.args[3];
    else if (info.entry.nr==SYS_recvmsg) flags=info.entry.args[2];
    else return -EAGAIN;
    if (flags&~uint64_t(MSG_WAITALL) || info.entry.args[0]>INT_MAX) return -EAGAIN;
    // recvmsg lengths reside in a guest iovec, not a syscall argument.
    // Do not guess a threshold for it or for a zero-length request.
    if (waitAll && (info.entry.nr!=SYS_recvfrom || flags!=MSG_WAITALL ||
            !info.entry.args[2] || info.entry.args[2]>INT_MAX)) return -EAGAIN;
    FD socket(syscall(SYS_pidfd_getfd,lifetime,static_cast<int>(info.entry.args[0]),0));
    if (!socket) return -errno;
    const int status=fcntl(socket.fd(),F_GETFL);
    if (status<0) return -errno;
    if (status&(O_NONBLOCK|O_PATH)) return -EAGAIN;
    for (const auto& item : {std::pair<int,int>{SO_DOMAIN,AF_UNIX},{SO_TYPE,SOCK_STREAM}}) {
        int value=-1;socklen_t size=sizeof(value);
        if (getsockopt(socket.fd(),SOL_SOCKET,item.first,&value,&size)) return -errno;
        if (size!=sizeof(value) || value!=item.second) return -EAGAIN;
    }
    uint64_t cookie=0;
    if (int error=SupervisorTransport::socketCookie(socket.fd(),cookie)) return error;
    if (!cookie || std::find(inherited.begin(),inherited.end(),cookie)==inherited.end()) return -ESTALE;
    pollfd ready{socket.fd(),POLLIN,0};
    int polled=poll(&ready,1,0);
    if (polled<0) return -errno;
    if (polled || ready.revents) return -EAGAIN;
    __ptrace_syscall_info repeated{};
    if (ptrace(PTRACE_GET_SYSCALL_INFO,process,sizeof(repeated),&repeated)!=count ||
            memcmp(&info,&repeated,sizeof(info))) return -ESTALE;
    if (int error=NativePidfd::query(lifetime,actual)) return error;
    if (actual!=process) return -ESTALE;
    if (waitAll) *waitAll=info;
    output=std::move(socket);
    return 0;
}

// POLLIN can mean only a prefix is queued. Sample the queue without reading
// the stream. The caller must recheck after stopping the writer.
class WaitAll {
    FD _socket;
    __ptrace_syscall_info _entry{};
    pid_t _process=-1;
public:
    int capture(int lifetime, pid_t process, const std::vector<uint64_t>& inherited) {
        int error=NativeSocketReceive::capture(lifetime,process,inherited,_socket,&_entry);
        if (!error) _process=process;
        return error;
    }
    // A scheduling hint only. The retained pin can outlive a guest slot.
    int sample(bool& complete) const {
        complete=false;
        if (_socket.fd()<0 || _process<=1) return -EINVAL;
        pollfd event{_socket.fd(),POLLIN|POLLRDHUP,0};
        int n=poll(&event,1,0);
        if (n<0) return -errno;
        if (!n) return 0;
        if (event.revents!=POLLIN) return -EPIPE;
        int queued=0;
        if (ioctl(_socket.fd(),FIONREAD,&queued)<0) return -errno;
        if (queued<0) return -EOVERFLOW;
        if (queued<static_cast<int>(_entry.entry.args[2])) return 0;
        // Peer shutdown may have raced the queue measurement.
        event.revents=0;
        n=poll(&event,1,0);
        if (n<0) return -errno;
        if (!n) return 0;
        if (event.revents!=POLLIN) return -EPIPE;
        complete=true;
        return 0;
    }
    // Only for the same uninterrupted syscall stop, with the writer held.
    int recheck(int lifetime, pid_t process, bool& complete) const {
        complete=false;
        if (_socket.fd()<0 || _process!=process || process<=1) return -ESTALE;
        int actual=-1;
        if (int error=NativePidfd::query(lifetime,actual)) return error;
        if (actual!=process) return -ESTALE;
        __ptrace_syscall_info current{};
        long count=ptrace(PTRACE_GET_SYSCALL_INFO,process,sizeof(current),&current);
        if (count<0) return -errno;
        if (count<static_cast<long>(offsetof(__ptrace_syscall_info,entry.args)+sizeof(current.entry.args)) ||
                memcmp(&_entry,&current,sizeof(current))) return -ESTALE;
        FD alias(syscall(SYS_pidfd_getfd,lifetime,static_cast<int>(_entry.entry.args[0]),0));
        if (!alias) return -errno;
        if (int error=dserver_native_standard_verify_alias(_socket.fd(),alias.fd())) return error;
        int flags=fcntl(alias.fd(),F_GETFL);
        if (flags<0) return -errno;
        if (flags&(O_NONBLOCK|O_PATH)) return -ESTALE;
        return sample(complete);
    }
};
}
