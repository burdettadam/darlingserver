// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-startup.h>
#include <dirent.h>
#include <charconv>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <darlingserver/native-standard-snapshot.hpp>
#include <darlingserver/native-fork-entry.hpp>
#include <darlingserver/native-clone-birth.hpp>
#include <darlingserver/native-work.hpp>
#include <darlingserver/native-image-memory.hpp>
#include <darlingserver/native-process-identity.hpp>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
#include <darlingserver/supervisor-fork-protocol.hpp>
#include <darlingserver/startup-wait.hpp>
#include <darlingserver/native-socket-receive.hpp>
#endif
#include <cstring>
#include <darlingserver/supervisor-channel.hpp>
#include <sys/ioctl.h>
#include <sys/statvfs.h>
#include <algorithm>
#include <limits>
#include <optional>

namespace DarlingServer {
class ExternalSupervisor;
// The launch owner must hold a private pre-exec gate until prepare succeeds.
// This object owns wait/ptrace on one worker thread. No other reaper may
// consume these events, including preinspection through seize. The trusted
// gate/reap owner must prevent exit/reap/PID reuse during numeric seize.
// It provides event evidence, never image authority.
class NativeExecGenerationObserver final {
    friend class ExternalSupervisor;
    struct Session {};
public:
    // Independently selected by the launch owner before observing the child.
    // Never construct this profile from a capture request or target sample.
    struct CaptureIdentity {
        uid_t uid;
        gid_t gid;
        std::vector<uint32_t> groups;
        FD userNamespace;
        // Optional independently retained procfs view in this PID namespace.
        // Never supplied by a capture request or inherited by the guest.
        FD procRoot{};
        bool singleTask = false;
    };
    struct LaunchBinding {
        int parentPin, childPin;
        ucred launcher;
        pid_t child;
        const CaptureIdentity& identity;
        int loader;
    };
    struct ExecFailure {
        uint64_t generation = 0;
        uint32_t auditArch = 0;
        uint64_t syscallNumber = 0;
        int expectedErrno = 0, armStatus = 0, entryStatus = 0, exitStatus = 0;
        unsigned stops = 0, entryIndex = 0, exitIndex = 0;
        int64_t returnValue = 0;
        bool isError = false, initialUnpairedExit = false;
    };
    struct HeldObservation {
        uint64_t generation;
        pid_t child, formerThread;
        int waitStatus;
    };
    class Generation {
        friend class NativeExecGenerationObserver;
        std::shared_ptr<const Session> _session;
        uint64_t _event = 0;
        uint64_t _hold = 0;
        Generation(std::shared_ptr<const Session> session, uint64_t event, uint64_t hold):
            _session(std::move(session)), _event(event), _hold(hold) {}
    public:
        Generation() = default;
    };
    class MemoryPair {
        friend class NativeExecGenerationObserver;
        FD _writer, _reader;
        Generation _generation;
    public:
        MemoryPair() = default;
        MemoryPair(const MemoryPair&) = delete;
        MemoryPair& operator=(const MemoryPair&) = delete;
        MemoryPair(MemoryPair&&) = default;
        MemoryPair& operator=(MemoryPair&&) = default;
        // Borrowed service-side descriptors. The enclosing session still
        // owns request binding, image authority and response publication.
        int writer() const noexcept { return _writer.fd(); }
        int reader() const noexcept { return _reader.fd(); }
    };
    // A fork inherits an image without an exec event. Keep its rights and
    // creator ticket distinct from a pair issued for an exec generation.
private:
    // Snapshot socket identities without prolonging any socket lifetime.
    // Valid only while this same offspring remains stopped.
    class InheritedSockets {
        friend class NativeExecGenerationObserver;
        std::vector<uint64_t> cookies;
        bool captured=false;
        [[maybe_unused]] bool verified=false; // Only terminal builds validate inherited socket pairs.
        // For disposable connected endpoints only. Retire both on error.
        int verifyPair(int sender, int receiver, const ucred& creator, int creatorPin) const {
            const int ends[]{sender,receiver};
            FD peers[2];
            uint64_t cookies[2]{};
            FD localSocket(socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0));
            if (!localSocket) return -errno;
            auto network=[](int fd,uint64_t& id) -> int {
                socklen_t size=sizeof(id);
                if (getsockopt(fd,SOL_SOCKET,SO_NETNS_COOKIE,&id,&size)) return -errno;
                return size==sizeof(id) ? 0 : -EPROTO;
            };
            uint64_t expected{};
            if (int error=network(localSocket.fd(),expected)) return error;
            constexpr auto prefix=offsetof(sockaddr_un,sun_path);
            for (int i=0;i<2;++i) {
                if (int error=exclude(ends[i])) return error;
                if (int error=SupervisorTransport::socketCookie(ends[i],cookies[i])) return error;
                if (int error=SupervisorTransport::pinExpectedChannelPeer(ends[i],creator,peers[i])) return error;
                if (int error=ExecNativeObservers::matchProcessPins(creatorPin,peers[i].fd(),creator.pid)) return error;
                uint64_t actual{};
                if (int error=network(ends[i],actual)) return error;
                if (actual!=expected) return -EXDEV;
                sockaddr_un before{};
                socklen_t size=sizeof(before);
                if (getsockname(ends[i],reinterpret_cast<sockaddr*>(&before),&size)) return -errno;
                if (before.sun_family!=AF_UNIX || size!=prefix) return -ESTALE;
            }
            if (cookies[0]==cookies[1]) return -ESTALE;
            // Keep both kernel-assigned abstract names pinned. No listen or connect.
            sockaddr_un local[2]{};
            socklen_t lengths[2]{};
            for (int i=0;i<2;++i) {
                local[i].sun_family=AF_UNIX;
                auto* addr=reinterpret_cast<sockaddr*>(&local[i]);
                if (bind(ends[i],addr,prefix)) return -errno;
                lengths[i]=sizeof(local[i]);
                if (getsockname(ends[i],addr,&lengths[i])) return -errno;
                if (local[i].sun_family!=AF_UNIX || lengths[i]<=prefix+1 ||
                    lengths[i]>sizeof(local[i]) || local[i].sun_path[0]) return -EPROTO;
            }
            if (lengths[0]==lengths[1] && !std::memcmp(local,local+1,lengths[0])) return -ESTALE;
            for (int i=0;i<2;++i) {
                sockaddr_un peer{};
                socklen_t length=sizeof(peer);
                if (getpeername(ends[i],reinterpret_cast<sockaddr*>(&peer),&length)) return -errno;
                if (length!=lengths[1-i] || std::memcmp(&peer,&local[1-i],length)) return -ESTALE;
            }
            return 0;
        }
        int exclude(int endpoint) const {
            uint64_t cookie{};
            if (int error=SupervisorTransport::socketCookie(endpoint,cookie)) return error;
            for (auto existing:cookies) if (cookie==existing) return -EPERM;
            return 0;
        }
    };

public:
    class ForkMemoryPair {
        friend class NativeExecGenerationObserver;
        MemoryPair _memory;
        InheritedSockets _inherited;
        FD _childPin;
    public:
        ForkMemoryPair() = default;
        ForkMemoryPair(const ForkMemoryPair&) = delete;
        ForkMemoryPair& operator=(const ForkMemoryPair&) = delete;
        ForkMemoryPair(ForkMemoryPair&&) = default;
        ForkMemoryPair& operator=(ForkMemoryPair&&) = default;
        int writer() const noexcept { return _memory.writer(); }
        int reader() const noexcept { return _memory.reader(); }
    };
private:
    enum class ForkCapture { Unavailable, Checked, Issued, CreatorRunning, ReceiverHeld, CreatorReady,
        ChildRunning, CheckinHeld, Exporting, Exported };
    struct Subject {
        pid_t pid;
        FD lifetime;
        bool terminal = false;
        ForkCapture capture = ForkCapture::Unavailable;
        bool stopped = false, interruptPending = false, killIssued = false, exitPendingReap = false;
        int stopStatus = 0;
        bool running() const noexcept { return !stopped && !terminal && !exitPendingReap; }
    };
    Subject _child;
    FD _parent;
    const pid_t _ownerProcess;
    const pid_t _ownerThread;
    const std::shared_ptr<const Session> _session;
    const std::optional<CaptureIdentity> _captureIdentity;
    std::optional<Subject> _offspring;
    // A checked child has its own exec sequence but never a second tracer.
    // The owner outlives the borrowed child and remains at the exact creator stop.
    std::unique_ptr<NativeExecGenerationObserver> _transferred;
    const NativeExecGenerationObserver* _creator = nullptr;
    Generation _creatorStop;
    FD _inheritedImage;
    bool _verifiedExit = false;
    int _verifiedExitCode = -1;
    pid_t _pidInCreator = -1;
    bool creatorBlocked() const noexcept { return _transferred && !_transferred->_verifiedExit; }
    bool nestedCreatorReady() const noexcept {
        // Entry verifies heldGeneration. Transfer verifies the exported pair
        // after that hold was consumed. Both require a stopped creator.
        return _creator && !_creator->_creator && _creator->_transferred.get() == this &&
            _creator->heldGeneration(_creatorStop) && _nativeThreadsEnabled && _event &&
            _captureIdentity && !_captureIdentity->singleTask && _child.stopped;
    }
    // Only one task of a held pair may run. A further auto-attached birth
    // is pinned exclusively for failure cleanup, never for continuation.
    std::optional<Subject> _rejected;
    struct NativeThread {
        Subject task;
        pid_t creator;
        FD directory;
        bool verified = false;
    };
    std::vector<NativeThread> _nativeThreads;
    FD _nativeThreadsImage;
    bool _nativeThreadsEnabled = false, _nativeRuntimeRunning = false, _nativeGroupHold = false;
    uint64_t _nativeThreadEvent = 0;
    enum class Birth { Direct, AwaitingReport, Matched };
    Birth _birth = Birth::Direct;
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR)
    FD _forkListener;
    seccomp_notif _pendingForkWait{};
    bool _waitReceived=false;
    uint64_t _restoredOperation=0;
    // Set once, only after the monitor's actual kernel fork has been checked.
    uint64_t _monitorBirth = 0;
    bool _restorationConfirmed=false;
    bool _waitDenied=false, _waitStopObserved=false;
    // A pending interrupt alone cannot wake a killable seccomp receive.
    // Only refuse an owned request after the observer commits to retirement.
    void denyRetiringWait() noexcept {
        if (!_retired || !_waitReceived || _restoredOperation || !_forkListener || !ownerThread() ||
            !_child.interruptPending || _pendingForkWait.pid!=uint32_t(_child.pid)) return;
        seccomp_notif_resp denial{};
        denial.id=_pendingForkWait.id;
        denial.error=-ECANCELED;
        for (unsigned i=0;i<3;++i) {
            if (!ioctl(_forkListener.fd(),SECCOMP_IOCTL_NOTIF_SEND,&denial)) {
                _waitDenied=true;
                return;
            }
            if (errno!=EINTR) return;
        }
    }
    int verifyWaitRetirement() const noexcept {
        if (!ownerThread() || _attached || !_retired || !_waitDenied || !_waitStopObserved ||
            _untrackedCreation || !_waitReceived || _forkListener.fd()<3 || !_offspring ||
            !_child.terminal || !_offspring->terminal) return -EUCLEAN;
        auto id=_pendingForkWait.id;
        if (ioctl(_forkListener.fd(),SECCOMP_IOCTL_NOTIF_ID_VALID,&id)!=-1 || errno!=ENOENT)
            return -EBUSY;
        if (processLifetimeStatus(_child.lifetime.fd())!=-ESRCH ||
            processLifetimeStatus(_offspring->lifetime.fd())!=-ESRCH) return -EBUSY;
        return 0;
    }
    int captureInitWait() noexcept {
#if defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
        if (!ownerThread()) return -EPERM;
        if (!_attached || _retired || _birth!=Birth::Matched || _event || _forkListener ||
            _offspring) return -ESTALE;
        if (int error=processLifetimeStatus(_parent.fd())) return error;
        FD listener(syscall(SYS_pidfd_getfd,_child.lifetime.fd(),StartupWait::slot,0));
        if (listener.fd()<0) return -errno;
        if (listener.fd()<3 || fcntl(listener.fd(),F_GETFD)!=FD_CLOEXEC) return -EBADF;
        uint64_t unused=0;
        if (ioctl(listener.fd(),SECCOMP_IOCTL_NOTIF_ID_VALID,&unused)!=-1 || errno!=ENOENT) return -ESTALE;
        if (int error=processLifetimeStatus(_child.lifetime.fd())) return error;
        _forkListener=std::move(listener);
        return 0;
#else
        return -EOPNOTSUPP;
#endif
    }
#endif
    static constexpr unsigned long traceOptions = PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD |
            PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK;
    bool _untrackedCreation = false;
    bool _attached = false, _retired = false, _held = false;
    uint64_t _event = 0;
    uint64_t _holdVersion = 0, _lastResumed = 0;
    uint64_t _capturedEvent = 0;
    uint64_t _failureEvent = 0;
    int _heldStatus = 0;
    pid_t _lastFormerThread = -1;
    NativeExecGenerationObserver(FD child, pid_t pid, FD parent, std::optional<CaptureIdentity> identity):
        _child{pid, std::move(child), false}, _parent(std::move(parent)),
        _ownerProcess(getpid()), _ownerThread(static_cast<pid_t>(syscall(SYS_gettid))),
        _session(std::make_shared<Session>()), _captureIdentity(std::move(identity)) {}
    bool ownerThread() const noexcept { return getpid() == _ownerProcess && syscall(SYS_gettid) == _ownerThread; }
    static void kill(Subject& subject) noexcept {
        if (!subject.terminal && !subject.exitPendingReap && subject.lifetime.fd() >= 0) {
            subject.killIssued = true;
            (void)syscall(SYS_pidfd_send_signal, subject.lifetime.fd(), SIGKILL, nullptr, 0);
        }
    }
    NativeWorkOutcome fail(NativeWorkOutcome error) noexcept {
        beginRetirement();
        return error;
    }
    int recordCreation(unsigned event, bool expected = false, const Subject* source = nullptr) noexcept {
        if (event != PTRACE_EVENT_CLONE && event != PTRACE_EVENT_FORK && event != PTRACE_EVENT_VFORK) return 0;
        const bool uncertain = _untrackedCreation;
        _untrackedCreation = true;
        if (_rejected) return -EUCLEAN;
        unsigned long created = 0;
        if (ptrace(PTRACE_GETEVENTMSG, source ? source->pid : _child.pid, nullptr, &created) < 0) return -errno;
        if (created <= 1 || created > static_cast<unsigned long>(std::numeric_limits<pid_t>::max())) return -EPROTO;
        FD pin(static_cast<int>(syscall(SYS_pidfd_open, static_cast<pid_t>(created), event == PTRACE_EVENT_CLONE ? O_EXCL : 0)));
        if (pin.fd() < 0) return -errno;
        if (int error = moveAboveStdio(pin)) return error;
        auto& slot = _offspring ? _rejected : _offspring;
        slot.emplace(Subject{static_cast<pid_t>(created), std::move(pin), false});
        slot->stopped = true; // auto-attach gates the newborn before any user instruction
        _untrackedCreation = uncertain;
        return expected && !_rejected && event == PTRACE_EVENT_FORK ? 0 : -EOPNOTSUPP;
    }
    // The existing tracer owns both kernel stops. This establishes native
    // birth only. It cannot authorize credentials, channels or child execution.
    NativeWorkOutcome awaitStoppedFork(const NativeWorkContext& budget) {
        int status = 0;
        if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            _child.terminal = true;
            return fail({-ESRCH});
        }
        _child.stopped = WIFSTOPPED(status);
        const auto event = static_cast<unsigned>(status) >> 16;
        if (int error = recordCreation(event, true)) return fail({error});
        if (!_child.stopped || WSTOPSIG(status) != SIGTRAP || event != PTRACE_EVENT_FORK || !_offspring)
            return fail({-EPROTO});
        if (auto error = nextEvent(budget, status, *_offspring); !error.succeeded()) return fail(error);
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            _offspring->terminal = true;
            return fail({-ESRCH});
        }
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP ||
                (static_cast<unsigned>(status) >> 16) != PTRACE_EVENT_STOP) return fail({-EPROTO});
        int actual;
        if (int error = ExecNativeObservers::lifetimePid(_offspring->lifetime.fd(), actual, _child.pid))
            return fail({error});
        if (actual != _offspring->pid) return fail({-ESTALE});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        return {};
    }
    // A consumed PTRACE_EVENT_EXIT cannot be waited for again. Complete
    // the kernel exit, but keep the subject owned until the terminal wait.
    static int continueExit(Subject& subject) noexcept {
        if (ptrace(PTRACE_CONT, subject.pid, nullptr, nullptr) < 0 && errno != ESRCH) return -errno;
        subject.interruptPending = subject.stopped = false;
        subject.exitPendingReap = true;
        return 0;
    }
    void issueKills() noexcept {
        kill(_child);
        if (_offspring) kill(*_offspring);
        if (_rejected) kill(*_rejected);
        for (auto& thread : _nativeThreads) kill(thread.task);
    }
    NativeCloneBirth::Selection nativeThreadSelection() const {
        const auto& identity = *_captureIdentity;
        return {_child.pid, _child.lifetime.fd(), _nativeThreadsImage.fd(), identity.procRoot.fd(),
            identity.userNamespace.fd(), _ownerThread, identity.uid, identity.gid, identity.groups};
    }
    int nativeThreadsStopped() const noexcept {
        if (!_nativeThreadsEnabled) return _nativeThreads.empty() ? 0 : -ESTALE;
        if (_nativeThreadEvent != _event || _nativeThreadsImage.fd() < 0 || !_captureIdentity) return -ESTALE;
        for (const auto& thread : _nativeThreads) {
            if (!thread.verified || !thread.task.stopped || thread.task.terminal || thread.task.exitPendingReap) return -EBUSY;
            if (int error = processLifetimeStatus(thread.task.lifetime.fd())) return error;
        }
        return 0;
    }
    bool nativeGroupStopped() const noexcept {
        if (!_child.stopped || _child.terminal || _child.exitPendingReap) return false;
        for (const auto& thread : _nativeThreads)
            if (!thread.task.stopped || thread.task.terminal || thread.task.exitPendingReap || !thread.task.stopStatus) return false;
        return true;
    }
    int nativeThreadsStatus() const {
        if (int error = nativeThreadsStopped()) return error;
        if (!_nativeThreadsEnabled || _nativeThreads.empty()) return 0;
        if (!_child.stopped) return -EBUSY;
        const auto selected = nativeThreadSelection();
        for (const auto& thread : _nativeThreads)
            if (int error = NativeCloneBirth::recheck(thread.task.pid, thread.task.lifetime.fd(), thread.directory.fd(), selected))
                return error;
        return 0;
    }
    int stopNativeGroup() noexcept {
        auto stop = [](Subject& subject) -> int {
            if (!subject.running() || subject.interruptPending) return 0;
            if (ptrace(PTRACE_INTERRUPT, subject.pid, nullptr, nullptr) < 0) return -errno;
            subject.interruptPending = true;
            return 0;
        };
        if (int error = stop(_child)) return error;
        for (auto& thread : _nativeThreads)
            if (thread.verified) if (int error = stop(thread.task)) return error;
        return 0;
    }
    int resumeNativeGroup() noexcept {
        for (auto& thread : _nativeThreads) {
            if (!thread.verified || !thread.task.stopped || thread.task.terminal) return -ESTALE;
            if (ptrace(PTRACE_CONT, thread.task.pid, nullptr, nullptr) < 0) return -errno;
            thread.task.stopped = thread.task.interruptPending = false;
        }
        if (ptrace(PTRACE_CONT, _child.pid, nullptr, nullptr) < 0) return -errno;
        _child.stopped = _child.interruptPending = false;
        return 0;
    }
    int queueNativeThread(Subject& source, int status) {
        NativeCloneBirth::Pending born;
        const int error = NativeCloneBirth::pin(source.pid, status, born);
        if (born.tid <= 1) { _untrackedCreation = true; return error ? error : -EPROTO; }
        auto reject = [&](int why) -> int {
            _untrackedCreation = true;
            if (!_rejected) {
                _rejected.emplace(Subject{born.tid, std::move(born.lifetime), false});
                _rejected->stopped = true;
            }
            return why;
        };
        if (born.tid == _child.pid || _nativeThreads.size() >= NativeCloneBirth::maxThreads - 1) return reject(-E2BIG);
        for (const auto& thread : _nativeThreads) if (thread.task.pid == born.tid) return reject(-ESTALE);
        _nativeThreads.push_back(NativeThread{Subject{born.tid, std::move(born.lifetime), false}, source.pid, FD(), false});
        _nativeThreads.back().task.stopped = true;
        if (error) { _untrackedCreation = true; return error; }
        _nativeGroupHold = true;
        return stopNativeGroup();
    }
    struct ExitWatch {
        int leaderStop = 0;
        int groupStatus = 0;
        Subject* notification = nullptr;
        bool childNotified = false;
    };
    int pollNativeThread(Subject& subject, NativeThread* member, ExitWatch* exiting) {
        int status = 0;
        const pid_t waited = waitpid(subject.pid, &status, __WALL | __WNOTHREAD | WNOHANG);
        if (waited < 0) return errno == EINTR ? 0 : -errno;
        if (!waited) return 0;
        const bool firstStop = member && !member->verified && !subject.stopStatus;
        const bool requested = subject.interruptPending;
        if (firstStop && (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP ||
                static_cast<unsigned>(status) >> 16 != PTRACE_EVENT_STOP)) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) subject.terminal = true;
            else if (WIFSTOPPED(status)) {
                subject.stopped = true;
                subject.stopStatus = status;
                const unsigned event = static_cast<unsigned>(status) >> 16;
                if (event == PTRACE_EVENT_CLONE) (void)queueNativeThread(subject, status);
                else (void)recordCreation(event, false, &subject);
            }
            return -EPROTO;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            subject.terminal = true;
            subject.stopped = subject.interruptPending = false;
            if (!member || !member->verified || !WIFEXITED(status)) return -ESRCH;
            // exit_group propagates its status to helpers. Reap in any
            // order, but require a matching leader before reporting it.
            if (WEXITSTATUS(status)) {
                if (!exiting || !subject.exitPendingReap) return -ESRCH;
                if (exiting->groupStatus && exiting->groupStatus != status) return -EPROTO;
                exiting->groupStatus = status;
            }
            return 0;
        }
        if (!WIFSTOPPED(status)) return -EPROTO;
        subject.stopped = true;
        subject.interruptPending = false;
        subject.stopStatus = status;
        const unsigned event = static_cast<unsigned>(status) >> 16;
        // A traced parent may receive the real child's completion before
        // waitpid returns. Deliver only that kernel notification, once.
        if (exiting && !exiting->leaderStop && !event && WSTOPSIG(status) == SIGCHLD && !exiting->childNotified &&
                _transferred && _transferred->_verifiedExit && _transferred->_pidInCreator > 1) {
            siginfo_t info{};
            if (ptrace(PTRACE_GETSIGINFO, subject.pid, nullptr, &info) < 0) return -errno;
            if (info.si_signo != SIGCHLD || info.si_code != CLD_EXITED || info.si_status != _transferred->_verifiedExitCode ||
                    info.si_pid != _transferred->_pidInCreator || info.si_uid != _captureIdentity->uid) return -EPROTO;
            exiting->notification = &subject;
            exiting->childNotified = true;
            return 0;
        }
        if (exiting && exiting->leaderStop && event != PTRACE_EVENT_EXIT) {
            if (int error = recordCreation(event, false, &subject)) return error;
            return -EPROTO;
        }
        if (WSTOPSIG(status) == SIGTRAP && event == PTRACE_EVENT_CLONE) return queueNativeThread(subject, status);
        if (int error = recordCreation(event, false, &subject)) return error;
        if (WSTOPSIG(status) != SIGTRAP) return -EPROTO;
        if (event == PTRACE_EVENT_EXIT && exiting && !member) {
            exiting->leaderStop = status;
            _nativeRuntimeRunning = false;
            return 0;
        }
        if (event == PTRACE_EVENT_EXIT && member && member->verified) {
            if (ptrace(PTRACE_CONT, subject.pid, nullptr, nullptr) < 0) return -errno;
            subject.stopped = false;
            subject.exitPendingReap = true;
            return 0;
        }
        if (event == PTRACE_EVENT_EXEC) return -ESTALE;
        if (event != PTRACE_EVENT_STOP || (exiting && !firstStop && !requested)) return -EPROTO;
        _nativeGroupHold = true;
        return stopNativeGroup();
    }
    bool retirementQuiescent() const noexcept {
        // An observed stop (including an unexpected exec stop) already
        // gates this task even if an earlier INTERRUPT is still coalesced.
        // Running tasks still require their own actual stop/birth report.
        auto stopped = [](const Subject& task) { return !task.running(); };
        if (!stopped(_child) || (_offspring && !stopped(*_offspring)) ||
                (_rejected && !stopped(*_rejected))) return false;
        for (const auto& thread : _nativeThreads) if (!stopped(thread.task)) return false;
        return true;
    }
    void beginRetirement() noexcept {
        if (_retired || !_attached) return;
        _retired = true;
        _held = false;
        if (_transferred && _transferred->_attached) {
            // The creator is still stopped. Drain the descendant first.
            _transferred->beginRetirement();
            return;
        }
        // Freeze every known running member before a group kill can hide a
        // concurrent birth report. Failure requires the existing EXITKILL path.
        auto stop = [&](Subject& task) {
            if (!task.running() || task.interruptPending) return;
            if (ptrace(PTRACE_INTERRUPT, task.pid, nullptr, nullptr) == 0) task.interruptPending = true;
            else _untrackedCreation = true;
        };
        stop(_child);
        if (_offspring) stop(*_offspring);
        if (_rejected) stop(*_rejected);
        for (auto& thread : _nativeThreads) stop(thread.task);
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR)
        denyRetiringWait();
#endif
        if (_untrackedCreation || retirementQuiescent()) issueKills();
    }
    int imageStatus(int expected, int directory = AT_FDCWD) const noexcept {
        FD task;
        if (directory == AT_FDCWD) {
            int root = AT_FDCWD;
            if (_captureIdentity && _captureIdentity->procRoot.fd() >= 0) {
                root = _captureIdentity->procRoot.fd();
                if (int error = validateProcRoot(root)) return error;
            }
            if (int error = NativeProc::openTask(_child.pid, root, task)) return error;
            directory = task.fd();
        }
        if (int error = NativeProc::matchExecutable(expected, directory)) return error;
        if (int error = processLifetimeStatus(_parent.fd())) return error;
        return processLifetimeStatus(_child.lifetime.fd());
    }
    NativeWorkOutcome nextEvent(const NativeWorkContext& budget, int& status) {
        return nextEvent(budget, status, _child);
    }
    // A pidfd becomes readable on exit, not at syscall entry/exit stops.
    // Keep waitpid authoritative and bound the sleep only while single-stepping
    // syscalls. The original cancellation and absolute deadline still apply.
    NativeWorkOutcome nextSyscallStop(const NativeWorkContext& budget, int& status) {
        return nextEvent(budget, status, _child, nullptr, 1);
    }
    template<class Activity = std::nullptr_t>
    NativeWorkOutcome nextEvent(const NativeWorkContext& budget, int& status, const Subject& subject,
            Activity activity = nullptr, int maxSleep = INT_MAX) {
        for (;;) {
            if (auto error = budget.checkpoint(); !error.succeeded()) return error;
            if (int error = processLifetimeStatus(_parent.fd())) return {error};
            const pid_t waited = waitpid(subject.pid, &status, __WALL | __WNOTHREAD | WNOHANG);
            if (waited < 0) {
                if (errno == EINTR) continue;
                return {-errno};
            }
            if (waited == subject.pid) return {};
            if constexpr (!std::is_same_v<Activity, std::nullptr_t>) {
                if (int error = activity()) return {error};
            }
            pollfd lifetime{subject.lifetime.fd(), POLLIN, 0};
            if (poll(&lifetime, 1, std::min(maxSleep, budget.pollTimeoutMilliseconds())) < 0 && errno != EINTR) return {-errno};
        }
    }
    NativeWorkOutcome publishHold(Generation& output, int status) {
        if (_holdVersion == UINT64_MAX) return fail({-EOVERFLOW});
        ++_holdVersion;
        _held = true;
        _heldStatus = status;
        output = Generation(_session, _event, _holdVersion);
        return {};
    }
    bool heldGeneration(const Generation& generation) const noexcept {
        return _held && _child.stopped && generation._session == _session &&
            generation._event == _event && generation._hold == _holdVersion;
    }
    int resumedStatus(const Generation& resumed) const noexcept {
        if (!ownerThread()) return -EPERM;
        if (!_attached || _retired) return -EPIPE;
        if (_held) return -EBUSY;
        if (!resumed._event || resumed._session != _session || resumed._event != _event ||
                resumed._hold != _lastResumed) return -ESTALE;
        return 0;
    }
    int captureIdentityStatus(int directory, char* buffer, size_t capacity, bool offspring = false) const {
        std::string_view record;
        if (int error = NativeProc::readRecord("status", buffer, capacity, record, directory)) return error;
        if (int error = observerStatus(record, offspring)) return error;
        const auto& identity = *_captureIdentity;
        if (int error = NativeProcessIdentity::credentials(record, identity.uid, identity.gid, identity.groups)) return error;
        if (identity.singleTask || offspring || _nativeThreadsEnabled || _creator) {
            int nnp = 0;
            if (!identity.uid || ExecNativeObservers::field(record, "NoNewPrivs:", nnp) || nnp != 1)
                return -EPERM;
        }
        if (identity.singleTask) {
            // The ptrace owner holds this exact task. Check the native limit
            // independently at exec, completion and the kernel exit stop.
            struct rlimit tasks{};
            if (prlimit(_child.pid, RLIMIT_NPROC, nullptr, &tasks)) return -errno;
            if (tasks.rlim_cur || tasks.rlim_max) return -EPERM;
        }
        return NativeProcessIdentity::matchUserNamespace(directory, identity.userNamespace.fd());
    }
    int observerStatus(std::string_view record, bool offspring = false) const {
        int pid, tgid, parent, tracer, threads, expectedParent;
        if (ExecNativeObservers::field(record, "Pid:", pid) ||
                ExecNativeObservers::field(record, "Tgid:", tgid) ||
                ExecNativeObservers::field(record, "PPid:", parent) ||
                ExecNativeObservers::field(record, "TracerPid:", tracer) ||
                ExecNativeObservers::field(record, "Threads:", threads)) return -EPROTO;
        if (offspring && !_offspring) return -ESTALE;
        const auto& subject = offspring ? *_offspring : _child;
        const int parentPin = offspring ? _child.lifetime.fd() : _parent.fd();
        if (int error = ExecNativeObservers::lifetimePid(parentPin, expectedParent)) return error;
        if (pid != subject.pid || tgid != subject.pid || parent != expectedParent) return -ESTALE;
        if (tracer != _ownerThread) return -EPERM;
        const auto expectedThreads = !offspring && _nativeThreadsEnabled ? 1 + _nativeThreads.size() : 1;
        return threads == static_cast<int>(expectedThreads) ? 0 : -EBUSY;
    }
    int observerDirectory(char* buffer, size_t capacity, FD& output) const {
        const int root = _captureIdentity ? _captureIdentity->procRoot.fd() : -1;
        std::string_view self;
        if (root >= 0) {
            if (int error = validateProcRoot(root)) return error;
        }
        if (int error = NativeProc::readRecord(root >= 0 ? "self/status" : "/proc/self/status",
                buffer, capacity, self, root >= 0 ? root : AT_FDCWD)) return error;
        if (int error = ExecNativeObservers::procNamespace(self, getpid())) return error;
        return NativeProc::openTask(_child.pid, root >= 0 ? root : AT_FDCWD, output);
    }
    int captureDirectory(int expectedImage, char* buffer, size_t capacity, FD& output) const {
        if (_creator) {
            if (_creator->_transferred.get() != this || !_creator->heldGeneration(_creatorStop)) return -ESTALE;
            if (int error = _creator->profileStatus(_inheritedImage.fd())) return error;
            if (int error = ExecNativeObservers::matchProcessPins(_parent.fd(),
                    _creator->_child.lifetime.fd(), _creator->_child.pid)) return error;
        }
        FD directory;
        if (int error = observerDirectory(buffer, capacity, directory)) return error;
        if (int error = imageStatus(expectedImage, directory.fd())) return error;
        if (int error = captureIdentityStatus(directory.fd(), buffer, capacity)) return error;
        if (int error = nativeThreadsStatus()) return error;
        output = std::move(directory);
        return 0;
    }
    // A selected host profile must already match at the kernel exec stop,
    // before publishing a generation that can be resumed. Recheck on each
    // new hold. This observation alone does not confer guest credentials.
    int profileStatus(int expectedImage) const try {
        if (!_captureIdentity) return imageStatus(expectedImage);
        constexpr size_t capacity = NativeProcessIdentity::statusCapacity;
        std::unique_ptr<char[]> buffer(new char[capacity]);
        FD directory;
        return captureDirectory(expectedImage, buffer.get(), capacity, directory);
    } catch (const std::bad_alloc&) { return -ENOMEM; }
public:
    // Validate the service's optional procfs pin before acquiring any rights.
    static int validateProcRoot(int root) {
        struct statfs filesystem{};
        struct stat object{};
        if (fstatfs(root, &filesystem) || fstat(root, &object)) return -errno;
        if (filesystem.f_type != PROC_SUPER_MAGIC || !S_ISDIR(object.st_mode) || object.st_ino != 1) return -EINVAL;
        struct statvfs mount{};
        if (fstatvfs(root, &mount)) return -errno;
        if (mount.f_flag & ST_RDONLY) return -EROFS;
        const int flags = fcntl(root, F_GETFD), status = fcntl(root, F_GETFL);
        if (flags < 0 || status < 0) return -errno;
        if (!(flags & FD_CLOEXEC) || (status & (O_PATH | O_DIRECTORY)) != (O_PATH | O_DIRECTORY)) return -EINVAL;
        char buffer[8192]; std::string_view record;
        if (int error = NativeProc::readRecord("self/status", buffer, sizeof(buffer), record, root)) return error;
        return ExecNativeObservers::procNamespace(record, getpid());
    }
    static int matchProcRoots(int original, int supplied) noexcept {
        // Distinct proc mounts can share a superblock and root inode. Keep
        // the independently retained mount itself bound to this session.
        struct statx first{}, second{};
        constexpr auto flags = AT_EMPTY_PATH | AT_NO_AUTOMOUNT;
        if (syscall(SYS_statx, original, "", flags, STATX_MNT_ID | STATX_INO, &first) ||
                syscall(SYS_statx, supplied, "", flags, STATX_MNT_ID | STATX_INO, &second)) return -errno;
        constexpr auto required = STATX_MNT_ID | STATX_INO;
        if ((first.stx_mask & required) != required || (second.stx_mask & required) != required) return -EOPNOTSUPP;
        return first.stx_mnt_id == second.stx_mnt_id && first.stx_ino == second.stx_ino &&
            first.stx_dev_major == second.stx_dev_major && first.stx_dev_minor == second.stx_dev_minor ? 0 : -ESTALE;
    }
    NativeExecGenerationObserver(const NativeExecGenerationObserver&) = delete;
    NativeExecGenerationObserver& operator=(const NativeExecGenerationObserver&) = delete;
    // Destruction requests termination only. The worker must explicitly
    // retire/drain first, or exit so EXITKILL also covers unknown descendants.
    ~NativeExecGenerationObserver() { requestRetirement(); }

    // Inputs belong to the independent launch record. Inspection rejects
    // visible observers; it cannot establish historical launch confinement.
    static int prepare(FD childPin, pid_t child, FD parentPin, pid_t parent,
            std::unique_ptr<NativeExecGenerationObserver>& output, std::optional<CaptureIdentity> identity = {}) {
        if (output) return -EBUSY;
        if (child <= 1 || child == getpid() || parent <= 0) return -EINVAL;
        if (identity) {
            if (!identity->uid || identity->uid == static_cast<uid_t>(-1) ||
                    !identity->gid || identity->gid == static_cast<gid_t>(-1) ||
                    identity->groups.size() > 65536) return -EINVAL;
            if (int error = moveAboveStdio(identity->userNamespace)) return error;
            struct statfs filesystem{};
            if (fstatfs(identity->userNamespace.fd(), &filesystem)) return -errno;
            if (filesystem.f_type != NSFS_MAGIC) return -EINVAL;
            const int flags = fcntl(identity->userNamespace.fd(), F_GETFD);
            if (flags < 0) return -errno;
            if (!(flags & FD_CLOEXEC)) return -EINVAL;
            if (identity->procRoot.fd() >= 0) {
                if (int error = moveAboveStdio(identity->procRoot)) return error;
                if (int error = validateProcRoot(identity->procRoot.fd())) return error;
            }
        }
        if (int error = moveAboveStdio(childPin)) return error;
        if (int error = moveAboveStdio(parentPin)) return error;
        for (int pin : {childPin.fd(), parentPin.fd()}) {
            const int flags = fcntl(pin, F_GETFD);
            if (flags < 0) return -errno;
            if (!(flags & FD_CLOEXEC)) return -EINVAL;
        }
        int actual;
        if (int error = ExecNativeObservers::lifetimePid(parentPin.fd(), actual)) return error;
        if (actual != parent) return -ESTALE;
        if (int error = ExecNativeObservers::inspect(childPin.fd(), child, parent)) return error;
        std::unique_ptr<NativeExecGenerationObserver> owned;
        try { owned.reset(new NativeExecGenerationObserver(std::move(childPin), child, std::move(parentPin), std::move(identity))); }
        catch (const std::bad_alloc&) { return -ENOMEM; }
        if (ptrace(PTRACE_SEIZE, child, nullptr, traceOptions) < 0) return -errno;
        owned->_attached = true;
        // A refusal after seize requests SIGKILL; it does not report a reap.
        // The launch owner retains cleanup responsibility on its worker.
        if (int error = processLifetimeStatus(owned->_parent.fd())) return error;
        if (int error = ExecNativeObservers::lifetimePid(owned->_child.lifetime.fd(), actual, parent)) return error;
        if (actual != child) return -ESTALE;
        output = std::move(owned);
        return 0;
    }
    // Observe a fork from the exact last resumed generation, retaining both
    // stops and lifetime pins. No detach, release, credential or channel grant.
    // The owner must either complete a separately authorized admission or retire.
    NativeWorkOutcome holdFork(const NativeWorkContext& context, const Generation& resumed,
            int expectedImage) {
        if (int error = resumedStatus(resumed)) return {error};
        if (_creator || _transferred || _offspring || _birth == Birth::AwaitingReport) return {-EALREADY};
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        if (auto result = awaitStoppedFork(budget); !result.succeeded()) return result;
        if (int error = profileStatus(expectedImage)) return fail({error});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        return {};
    }
    // Inspect creation flags before allowing the native syscall, using the
    // same owner and stops as exec observation. Call only after independently
    // authorizing the pending reservation. No child continuation is issued.
    NativeWorkOutcome holdForkSyscall(const NativeWorkContext& context, const Generation& held,
            int expectedImage) {
        if (!ownerThread()) return {-EPERM};
        if (!_attached || _retired) return {-EPIPE};
        if (_offspring || _transferred || (_creator && !nestedCreatorReady())) return {-EBUSY};
        if (!heldGeneration(held)) return {-ESTALE};
        return observeForkEntry(context, expectedImage);
    }
private:
    NativeWorkOutcome observeForkEntry(const NativeWorkContext& context, int expectedImage) {
        _nativeRuntimeRunning = false;
        if (int error = nativeThreadsStatus()) return fail({error});
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        for (unsigned stops = 0; stops < 256; ++stops) {
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            if (int error = profileStatus(expectedImage)) return fail({error});
            if (ptrace(PTRACE_SYSCALL, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
            _held = _child.stopped = false;
            _lastResumed = _holdVersion;
            int status = 0;
            if (auto error = nextSyscallStop(budget, status); !error.succeeded()) return fail(error);
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                _child.terminal = true;
                return fail({-ESRCH});
            }
            _child.stopped = WIFSTOPPED(status);
            const auto event = static_cast<unsigned>(status) >> 16;
            if (int error = recordCreation(event)) return fail({error});
            if (!_child.stopped || event || WSTOPSIG(status) != (SIGTRAP | 0x80)) return fail({-EPROTO});
            __ptrace_syscall_info info{};
            const long count = ptrace(PTRACE_GET_SYSCALL_INFO, _child.pid, sizeof(info), &info);
            if (count < 0) return fail({-errno});
            if (count < 8) return fail({-EPROTO});
            if (info.op == PTRACE_SYSCALL_INFO_EXIT) continue;
            if (info.op != PTRACE_SYSCALL_INFO_ENTRY ||
                    count < static_cast<long>(offsetof(__ptrace_syscall_info, entry.args) + sizeof(info.entry.args)))
                return fail({-EPROTO});
            if (!NativeForkEntry::nativeEntry(info)) return fail({-EOPNOTSUPP});
            bool creation = info.entry.nr == SYS_clone;
#ifdef SYS_fork
            creation = creation || info.entry.nr == SYS_fork;
#endif
#ifdef SYS_vfork
            creation = creation || info.entry.nr == SYS_vfork;
#endif
#ifdef SYS_clone3
            creation = creation || info.entry.nr == SYS_clone3;
#endif
            if (!creation) continue;
            if (!NativeForkEntry::matches(info)) return fail({-EOPNOTSUPP});
            if (int error = profileStatus(expectedImage)) return fail({error});
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            // A failed creation must stop at its syscall exit. It cannot be
            // confused with a later fork from the same executable.
            if (ptrace(PTRACE_SYSCALL, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
            _child.stopped = false;
            if (auto result = awaitStoppedFork(budget); !result.succeeded()) return result;
            if (int error = profileStatus(expectedImage)) return fail({error});
            _offspring->capture = ForkCapture::Checked;
            return {};
        }
        return fail({-E2BIG});
    }
public:
    // Compare retained kernel pidfds while both tasks are stopped. Numeric
    // PIDs and descriptor possession alone never establish a birth relationship.
    int matchHeldFork(int creator, int child) const noexcept {
        if (!ownerThread()) return -EPERM;
        if (!_attached || _retired) return -EPIPE;
        if (!_child.stopped || !_offspring || !_offspring->stopped || _held || _birth == Birth::AwaitingReport) return -ESTALE;
        if (int error = ExecNativeObservers::matchProcessPins(_child.lifetime.fd(), creator, _child.pid))
            return error;
        return ExecNativeObservers::matchProcessPins(_offspring->lifetime.fd(), child, _offspring->pid);
    }
    // Only for a gated, single-threaded launcher before its first event.
    // Follow the kernel-created child without detaching it. The launch owner
    // must still match both pins against its independent startup reports.
    NativeWorkOutcome followStartupFork(const NativeWorkContext& context) {
        if (!ownerThread()) return {-EPERM};
        if (!_attached || _retired) return {-EPIPE};
        if (_creator || _birth != Birth::Direct || _event || _child.stopped || _offspring) return {-EALREADY};
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        if (auto result = awaitStoppedFork(budget); !result.succeeded()) return result;
        if (ptrace(PTRACE_DETACH, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
        _parent = std::move(_child.lifetime);
        _child = std::move(*_offspring);
        _offspring.reset();
        _birth = Birth::AwaitingReport;
        if (int error = processLifetimeStatus(_parent.fd())) return fail({error});
        if (ptrace(PTRACE_CONT, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
        _child.stopped = false;
        return {};
    }
    // Match a separate launch report before the loader can be released.
    // A matching tracer number alone cannot establish a kernel birth event.
    int matchStartupFork(int launcherPin, pid_t launcher, int initPin, pid_t init) {
        if (!ownerThread()) return -EPERM;
        if (!_attached || _retired) return -EPIPE;
        if (_birth != Birth::AwaitingReport || _event || _child.stopped) return -ESTALE;
        auto refuse = [this](int error) { beginRetirement(); return error; };
        if (_child.pid != init) return refuse(-ESTALE);
        if (int error = ExecNativeObservers::matchProcessPins(_parent.fd(), launcherPin, launcher)) return refuse(error);
        if (int error = ExecNativeObservers::matchProcessPins(_child.lifetime.fd(), initPin, init)) return refuse(error);
        FD directory;
        constexpr auto capacity = NativeProcessIdentity::statusCapacity;
        std::unique_ptr<char[]> buffer(new (std::nothrow) char[capacity]);
        if (!buffer) return refuse(-ENOMEM);
        if (int error = observerDirectory(buffer.get(), capacity, directory)) return refuse(error);
        std::string_view record;
        if (int error = NativeProc::readRecord("status", buffer.get(), capacity, record, directory.fd())) return refuse(error);
        if (int error = observerStatus(record)) return refuse(error);
        if (int error = ExecNativeObservers::namespaceInit(record, init)) return refuse(error);
        if (int error = processLifetimeStatus(_child.lifetime.fd())) return refuse(error);
        _birth = Birth::Matched;
        return 0;
    }
    NativeWorkOutcome waitExec(const NativeWorkContext& context, int expectedImage, Generation& output) {
        if (!ownerThread()) return {-EPERM};
        if (!_attached || _retired) return {-EPIPE};
        if (_birth == Birth::AwaitingReport) return {-EPROTO};
        if (_held || _offspring || creatorBlocked() || (_creator && _child.stopped)) return {-EBUSY};
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        for (;;) {
            int status = 0;
            if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                _child.terminal = true;
                return fail({-ESRCH});
            }
            const unsigned event = static_cast<unsigned>(status) >> 16;
            _child.stopped = WIFSTOPPED(status);
            if (_child.stopped && WSTOPSIG(status) == SIGTRAP && event == PTRACE_EVENT_EXIT) {
                if (int error = continueExit(_child)) return fail({error});
                return fail({-EPROTO});
            }
            if (int error = recordCreation(event)) return fail({error});
            if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP || event != PTRACE_EVENT_EXEC)
                return fail({-EPROTO});
            unsigned long former = 0;
            if (ptrace(PTRACE_GETEVENTMSG, _child.pid, nullptr, &former) < 0) return fail({-errno});
            if (former != static_cast<unsigned long>(_child.pid)) return fail({-ESTALE});
            if (int error = profileStatus(expectedImage)) return fail({error});
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            if (_event == UINT64_MAX) return fail({-EOVERFLOW});
            _lastFormerThread = static_cast<pid_t>(former);
            ++_event;
            return publishHold(output, status);
        }
    }
    // Thread support is selected only after the existing finalized generation.
    int enableNativeThreads(const Generation& held, int expectedImage) {
        return armNativeThreads(held, expectedImage, false);
    }
private:
    int armNativeThreads(const Generation& held, int expectedImage, bool completingChild) {
        if (!ownerThread()) return -EPERM;
        if (_retired || !_attached) return -EPIPE;
        if (!heldGeneration(held) || _offspring || _rejected || _nativeThreadsEnabled || !_captureIdentity) return -ESTALE;
        if (_captureIdentity->singleTask || (_creator && !completingChild)) return -EOPNOTSUPP;
        if (int error = profileStatus(expectedImage)) return error;
        try { _nativeThreads.reserve(NativeCloneBirth::maxThreads - 1); }
        catch (const std::bad_alloc&) { return -ENOMEM; }
        const int duplicate = fcntl(expectedImage, F_DUPFD_CLOEXEC, 3);
        if (duplicate < 0) return -errno;
        _nativeThreadsImage = FD(duplicate);
        _nativeThreadEvent = _event;
        _nativeThreadsEnabled = true;
        if (int error = profileStatus(expectedImage)) { beginRetirement(); return error; }
        return 0;
    }
    // Poll only known kernel-born tasks. A partial group stop remains held;
    // publication and credential use still require the common all-stop check.
    NativeWorkOutcome serviceNativeGroup(const NativeWorkContext& context, ExitWatch* exiting) {
        if (!ownerThread()) return {-EPERM};
        if (_retired || !_attached) return {-EPIPE};
        if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
        if (!_nativeThreadsEnabled) return {};
        if (int error = processLifetimeStatus(_parent.fd())) return fail({error});
        int firstError = 0;
        if (!_held && !_offspring && !(exiting && exiting->leaderStop))
            firstError = pollNativeThread(_child, nullptr, exiting);
        // A first refusal cannot discard concurrent births on other tracked TIDs.
        for (size_t index = 0; index < _nativeThreads.size(); ++index) {
            auto& thread = _nativeThreads[index];
            if (thread.task.terminal) continue;
            const int error = pollNativeThread(thread.task, &thread, exiting);
            if (!firstError && error) firstError = error;
        }
        if (firstError) return fail({firstError});
        // No task can be continued on a pending refusal, during a partial
        // clone admission, or once the group leader has entered exit.
        if (exiting && exiting->notification) {
            if (_nativeGroupHold || exiting->leaderStop) return fail({-EBUSY});
            if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
            auto& task = *exiting->notification;
            if (ptrace(PTRACE_CONT, task.pid, nullptr, SIGCHLD) < 0) return fail({-errno});
            task.stopped = false;
            exiting->notification = nullptr;
        }
        _nativeThreads.erase(std::remove_if(_nativeThreads.begin(), _nativeThreads.end(),
            [](const NativeThread& thread) { return thread.task.terminal; }), _nativeThreads.end());
        if (exiting && exiting->leaderStop) return _nativeGroupHold ? fail({-EBUSY}) : NativeWorkOutcome{};
        if (!_nativeGroupHold || !nativeGroupStopped()) return {};
        const auto selected = nativeThreadSelection();
        for (auto& thread : _nativeThreads) if (!thread.verified) {
            NativeCloneBirth::Pending born{thread.creator, thread.task.pid, FD()};
            const int duplicate = fcntl(thread.task.lifetime.fd(), F_DUPFD_CLOEXEC, 3);
            if (duplicate < 0) return fail({-errno});
            born.lifetime = FD(duplicate);
            if (int error = NativeCloneBirth::inspectThread(born, selected, thread.directory)) return fail({error});
            thread.verified = true;
        }
        if (int error = profileStatus(_nativeThreadsImage.fd())) return fail({error});
        if (_nativeRuntimeRunning && !_offspring && !_held) {
            if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
            if (int error = resumeNativeGroup()) return fail({error});
            _nativeGroupHold = false;
        }
        return {};
    }
    // Keep the leader's EXIT stop until every verified helper has naturally
    // terminated. The ordinary all-stop profile then checks exactly one task.
    template<class Activity>
    NativeWorkOutcome waitGroupExit(const NativeWorkContext& budget, int& status, int& groupStatus, Activity activity) {
        ExitWatch exiting;
        for (;;) {
            if (auto result = serviceNativeGroup(budget, &exiting); !result.succeeded()) return result;
            if (exiting.leaderStop && _nativeThreads.empty()) {
                status = exiting.leaderStop;
                groupStatus = exiting.groupStatus;
                return {};
            }
            if constexpr (!std::is_same_v<Activity, std::nullptr_t>) {
                if (!exiting.leaderStop && !exiting.childNotified)
                    if (int error = activity()) return fail({error});
            }
            if (auto result = budget.checkpoint(); !result.succeeded()) return fail(result);
            (void)poll(nullptr, 0, budget.pollTimeoutMilliseconds());
        }
    }
public:
    NativeWorkOutcome serviceNativeThreads(const NativeWorkContext& context) {
        return serviceNativeGroup(context, nullptr);
    }
    // Reacquire a stop for the exact last resumed exec generation. The
    // worker must keep this stop held throughout any later reviewed capture.
    NativeWorkOutcome hold(const NativeWorkContext& context, const Generation& resumed,
            int expectedImage, Generation& output) {
        if (int error = resumedStatus(resumed)) return {error};
        if (_offspring) return {-EBUSY};
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        if (int error = processLifetimeStatus(_parent.fd())) return fail({error});
        if (int error = processLifetimeStatus(_child.lifetime.fd())) return fail({error});
        if (_nativeThreadsEnabled) {
            _nativeRuntimeRunning = false;
            _nativeGroupHold = true;
            if (int error = stopNativeGroup()) return fail({error});
            for (;;) {
                if (auto error = serviceNativeThreads(budget); !error.succeeded()) return error;
                if (nativeGroupStopped()) break;
                if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
                (void)poll(nullptr, 0, budget.pollTimeoutMilliseconds());
            }
            if (int error = profileStatus(expectedImage)) return fail({error});
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            return publishHold(output, _child.stopStatus);
        }
        if (ptrace(PTRACE_INTERRUPT, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
        _child.interruptPending = true;
        int status = 0;
        if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            _child.terminal = true;
            return fail({-ESRCH});
        }
        _child.stopped = WIFSTOPPED(status);
        const unsigned event = static_cast<unsigned>(status) >> 16;
        if (int error = recordCreation(event)) return fail({error});
        // An exec stop is a new mm, including re-exec of the same ELF inode.
        if (event == PTRACE_EVENT_EXEC) return fail({-ESTALE});
        if (!_child.stopped || WSTOPSIG(status) != SIGTRAP || event != PTRACE_EVENT_STOP)
            return fail({-EPROTO});
        _child.interruptPending = false;
        if (int error = profileStatus(expectedImage)) return fail({error});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        return publishHold(output, status);
    }
    int resume(const Generation& generation, const NativeWorkContext& context = {}) noexcept {
        if (!ownerThread()) return -EPERM;
        if (_retired || !_attached) return -EPIPE;
        if (creatorBlocked()) return -EBUSY;
        // A stopped initial image has no exec event to resume.
        if (!_event) return -ESTALE;
        return resumeHeld(generation, context);
    }
private:
    int resumeHeld(const Generation& generation, const NativeWorkContext& context) noexcept {
        if (!_held || generation._session != _session || generation._event != _event ||
                generation._hold != _holdVersion) return -ESTALE;
        if (int error = processLifetimeStatus(_parent.fd())) { beginRetirement(); return error; }
        if (int error = processLifetimeStatus(_child.lifetime.fd())) { beginRetirement(); return error; }
        if (_creator)
            if (int error = profileStatus(_inheritedImage.fd())) { beginRetirement(); return error; }
        if (_nativeThreadsEnabled)
            if (int error = profileStatus(_nativeThreadsImage.fd())) { beginRetirement(); return error; }
        // Recheck cancellation/revocation after identity inspection and before
        // the first continuation. Preserve this API's no-throw contract even
        // when an invalid caller predicate throws.
        NativeWorkOutcome checkpoint;
        try { checkpoint = context.checkpoint(); }
        catch (...) { beginRetirement(); return -EIO; }
        if (!checkpoint.succeeded()) {
            beginRetirement();
            if (checkpoint.stop == NativeWorkStop::Cancelled) return -ECANCELED;
            if (checkpoint.stop == NativeWorkStop::TimedOut) return -ETIMEDOUT;
            return checkpoint.error;
        }
        if (_nativeThreadsEnabled) {
            if (int error = resumeNativeGroup()) { beginRetirement(); return error; }
            _nativeRuntimeRunning = true;
            _nativeGroupHold = false;
        } else if (ptrace(PTRACE_CONT, _child.pid, nullptr, nullptr) < 0) {
            const int error = -errno; beginRetirement(); return error;
        }
        _held = false;
        _child.stopped = false;
        _lastResumed = _holdVersion;
        return 0;
    }
public:
    // Observe a bounded syscall-entry/exit pair after the owner has armed its
    // causal gate while held. Metadata only; no syscall arguments are decoded.
    // Success leaves the actual error-return stop held under a fresh ticket.
    NativeWorkOutcome waitExecFailure(const NativeWorkContext& context, const Generation& held,
            int expectedImage, int expectedErrno, ExecFailure& output, Generation& heldAfter) {
        if (!ownerThread()) return {-EPERM};
        if (_retired || !_attached) return {-EPIPE};
        if (!heldGeneration(held)) return {-ESTALE};
        if (creatorBlocked()) return {-EBUSY};
        if (expectedErrno <= 0 || expectedErrno > 4095) return {-EINVAL};
        if (_failureEvent == _event) return {-EALREADY};
#if !defined(__x86_64__)
        return {-EOPNOTSUPP};
#else
        _failureEvent = _event;
        try {
            const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(5));
            if (int error = profileStatus(expectedImage)) return fail({error});
            ExecFailure candidate;
            candidate.generation = _event; candidate.expectedErrno = expectedErrno; candidate.armStatus = _heldStatus;
            std::optional<uint64_t> pending;
            bool synchronizing = true;
            for (unsigned stops = 1; stops <= 128; ++stops) {
                if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
                if (int error = imageStatus(expectedImage)) return fail({error});
                if (ptrace(PTRACE_SYSCALL, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
                _held = false; _child.stopped = false;
                int status = 0;
                if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
                if (WIFEXITED(status) || WIFSIGNALED(status)) {
                    _child.terminal = true; return fail({-ESRCH});
                }
                _child.stopped = WIFSTOPPED(status);
                const unsigned event = static_cast<unsigned>(status) >> 16;
                if (int error = recordCreation(event)) return fail({error});
                if (!_child.stopped || event || WSTOPSIG(status) != (SIGTRAP | 0x80)) return fail({-EPROTO});
                __ptrace_syscall_info info{};
                const long count = ptrace(PTRACE_GET_SYSCALL_INFO, _child.pid, sizeof(info), &info);
                if (count < 0) return fail({-errno});
                if (count < 8 || info.arch != 0xc000003e) return fail({-EPROTO});
                candidate.stops = stops;
                if (info.op == PTRACE_SYSCALL_INFO_ENTRY) {
                    if (count < 80 || pending || info.entry.nr >= 0x40000000) return fail({-EPROTO});
                    pending = info.entry.nr; synchronizing = false;
                    if (*pending == SYS_execve || *pending == SYS_execveat) {
                        if (candidate.entryIndex) return fail({-EPROTO});
                        candidate.entryStatus = status; candidate.entryIndex = stops;
                        candidate.syscallNumber = *pending; candidate.auditArch = info.arch;
                    }
                } else if (info.op == PTRACE_SYSCALL_INFO_EXIT) {
                    if (count < 33 || info.exit.is_error > 1) return fail({-EPROTO});
                    if (!pending) {
                        if (!synchronizing) return fail({-EPROTO});
                        synchronizing = false; candidate.initialUnpairedExit = true;
                    } else {
                        const auto number = *pending; pending.reset();
                        if (number == SYS_execve || number == SYS_execveat) {
                            if (!info.exit.is_error || info.exit.rval != -expectedErrno) return fail({-EPROTO});
                            candidate.exitStatus = status; candidate.exitIndex = stops;
                            candidate.returnValue = info.exit.rval; candidate.isError = true;
                            if (int error = profileStatus(expectedImage)) return fail({error});
                            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
                            if (auto error = publishHold(heldAfter, status); !error.succeeded()) return error;
                            output = candidate; return {};
                        }
                    }
                } else return fail({-EPROTO});
            }
            return fail({-E2BIG});
        } catch (const std::bad_alloc&) { return fail({-ENOMEM}); }
#endif
    }
    // Consume natural termination before the real parent can reap it. Unlike
    // retirement, this never turns an already queued exit into a kill request.
    NativeWorkOutcome waitExit(const NativeWorkContext& context, const Generation& resumed, int& output) {
        if (!ownerThread()) return {-EPERM};
        if (_retired || !_attached) return {-EPIPE};
        if (_offspring || creatorBlocked()) return {-EBUSY};
        if (_held || resumed._session != _session || resumed._event != _event ||
                !resumed._event || resumed._hold != _lastResumed) return {-ESTALE};
        try {
            const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
            int status = 0;
            if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
            if (!WIFEXITED(status) && !WIFSIGNALED(status)) {
                _child.stopped = WIFSTOPPED(status);
                if (int error = recordCreation(static_cast<unsigned>(status) >> 16)) return fail({error});
                return fail({-EPROTO});
            }
            _child.terminal = true; _attached = !_nativeThreads.empty(); _retired = !_attached;
            output = status; return {};
        } catch (const std::bad_alloc&) { return fail({-ENOMEM}); }
    }
    // Inspect the pinned Linux identity while the kernel still has the
    // task's credentials, executable and namespace. A terminal check sends
    // SIGKILL at the original hold and must never resume guest instructions.
    enum class ExitMode { Execute, Terminate };
    template<class Validate, class Activity = std::nullptr_t>
    NativeWorkOutcome finishObserved(const NativeWorkContext& context, const Generation& held,
            int image, ExitMode mode, int& output, Validate validate, Activity activity = nullptr) {
        return finishHeld(context, held, image, mode, output, validate, activity, 0, 0);
    }
private:
    template<class Validate, class Activity>
    NativeWorkOutcome finishHeld(const NativeWorkContext& context, const Generation& held,
            int image, ExitMode mode, int& output, Validate& validate, Activity& activity, uint64_t monitorBirth, int expectedExit) {
        if (!monitorBirth && expectedExit) return {-EINVAL};
        if (!ownerThread()) return {-EPERM};
        if (!_attached || _retired) return {-EPIPE};
        if (creatorBlocked()) return {-EBUSY};
        if (!heldGeneration(held)) return {-ESTALE};
        if (!_captureIdentity) return fail({-EPERM});
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        if (int error = profileStatus(image)) return fail({error});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        // SETOPTIONS replaces the complete mask. Preserve EXITKILL and all
        // creation events, including those we must reject and drain.
        if (ptrace(PTRACE_SETOPTIONS, _child.pid, nullptr, traceOptions | PTRACE_O_TRACEEXIT) < 0)
            return fail({-errno});
        // Options are per TID. Helpers born before the final hold did
        // not inherit the leader's new exit-stop requirement.
        if (mode == ExitMode::Execute) for (const auto& member : _nativeThreads) {
            if (!member.verified || !member.task.stopped) return fail({-ESTALE});
            if (ptrace(PTRACE_SETOPTIONS, member.task.pid, nullptr, traceOptions | PTRACE_O_TRACEEXIT) < 0)
                return fail({-errno});
        }
        if (int error = validate()) return fail({error});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        if (mode == ExitMode::Terminate) {
            if (syscall(SYS_pidfd_send_signal, _child.lifetime.fd(), SIGKILL, nullptr, 0)) return fail({-errno});
            _child.killIssued = true;
            _held = _child.stopped = false;
        } else if (mode == ExitMode::Execute) {
            // A transferred command is still single-task at final validation.
            // Only the terminal execution phase can admit its runtime helpers.
            if ((_creator || _transferred) && !_nativeThreadsEnabled)
                if (int error = armNativeThreads(held, image, true)) return fail({error});
            if (monitorBirth) {
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
                if (!completedMonitor(held, monitorBirth) || image != _inheritedImage.fd()) return fail({-ESTALE});
                if (int error = resumeHeld(held, budget)) return fail({error});
#else
                return fail({-EOPNOTSUPP});
#endif
            } else if (int error = resume(held, budget)) return fail({error});
        } else return fail({-EINVAL});
        int status = 0, groupStatus = 0;
        if (mode == ExitMode::Execute && _nativeThreadsEnabled) {
            if (auto error = waitGroupExit(budget, status, groupStatus, activity); !error.succeeded()) return fail(error);
        } else if (auto error = nextEvent(budget, status, _child, activity); !error.succeeded()) return fail(error);
        if (!WIFSTOPPED(status)) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                _child.terminal = true;
                _attached = !_nativeThreads.empty();
                _retired = !_attached;
            }
            return fail({-EPROTO});
        }
        _child.stopped = true;
        const unsigned event = static_cast<unsigned>(status) >> 16;
        if (int error = recordCreation(event)) return fail({error});
        if (event != PTRACE_EVENT_EXIT || WSTOPSIG(status) != SIGTRAP) return fail({-EPROTO});
        unsigned long announced = 0;
        int error = ptrace(PTRACE_GETEVENTMSG, _child.pid, nullptr, &announced) < 0 ? -errno : profileStatus(image);
        // The kernel has already committed to exit. Complete that exit even
        // when identity verification failed. No other stop is continued.
        if (ptrace(PTRACE_CONT, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
        _child.stopped = false;
        _child.exitPendingReap = true;
        if (auto result = nextEvent(budget, status); !result.succeeded()) return fail(result);
        if (!WIFEXITED(status) && !WIFSIGNALED(status)) return fail({-EPROTO});
        _child.terminal = true;
        _attached = !_nativeThreads.empty();
        _retired = !_attached;
        if (error) return {error};
        if (announced != static_cast<unsigned>(status) || (groupStatus && groupStatus != status) ||
                (mode == ExitMode::Terminate && (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL)))
            return {-EPROTO};
        if (auto result = budget.checkpoint(); !result.succeeded()) return result;
        _verifiedExit = mode == ExitMode::Execute && !_attached && WIFEXITED(status) &&
            WEXITSTATUS(status) == expectedExit;
        if (_verifiedExit) _verifiedExitCode = WEXITSTATUS(status);
        output = status;
        return {};
    }
public:
    int heldObservation(HeldObservation& output) const noexcept {
        if (!ownerThread()) return -EPERM;
        if (!_attached || _retired) return -EPIPE;
        if (!_held || !_child.stopped || !_event || _lastFormerThread <= 0) return -ESTALE;
        output = {_event, _child.pid, _lastFormerThread, _heldStatus};
        return 0;
    }
    // Release an exact interrupt hold. The enclosing service must first end
    // its response session and arrange explicit event/reap ownership transfer.
    // This releases tracing; it does not establish terminal/drained cleanup.
    NativeWorkOutcome detach(const NativeWorkContext& context, const Generation& held,
            int expectedImage, int& observedWaitStatus) {
        if (!ownerThread()) return {-EPERM};
        if (_retired || !_attached) return {-EPIPE};
        if (!heldGeneration(held)) return {-ESTALE};
        if (_nativeThreadsEnabled || _creator || _transferred) return {-EOPNOTSUPP};
        if (!WIFSTOPPED(_heldStatus) || WSTOPSIG(_heldStatus) != SIGTRAP ||
                (static_cast<unsigned>(_heldStatus) >> 16) != PTRACE_EVENT_STOP) return {-EPROTO};
        try {
            if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
            if (int error = profileStatus(expectedImage)) return fail({error});
            if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
            if (ptrace(PTRACE_DETACH, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
            observedWaitStatus = _heldStatus;
            _attached = false; _retired = true; _held = false; _child.stopped = false;
            return {};
        } catch (const std::bad_alloc&) { return fail({-ENOMEM}); }
    }
    // Bind an already held reservation to an enclosing service's independent
    // record. This is not a tracer-number exception to generic inspection.
    int validateHeldForLaunch(const Generation& generation, const LaunchBinding& launch) const {
        if (!ownerThread()) return -EPERM;
        if (_retired || !_attached) return -EPIPE;
        if (!heldGeneration(generation)) return -ESTALE;
        return matchLaunchIdentity(launch);
    }
private:
    int matchLaunchIdentity(const LaunchBinding& launch) const {
        if (!_captureIdentity || launch.child != _child.pid) return -ESTALE;
        const auto& recorded = *_captureIdentity;
        const auto& selected = launch.identity;
        if (recorded.uid != selected.uid || recorded.gid != selected.gid || recorded.groups != selected.groups ||
                recorded.singleTask != selected.singleTask ||
                launch.launcher.uid != selected.uid || launch.launcher.gid != selected.gid) return -ESTALE;
        if (int error = ExecNativeObservers::matchProcessPins(_child.lifetime.fd(), launch.childPin, launch.child)) return error;
        if (_creator) {
            // The server is the protocol peer. The Linux parent is its held
            // tracee. Do not substitute either role for the other.
            const LaunchBinding original{launch.parentPin, _parent.fd(), launch.launcher,
                _creator->_child.pid, launch.identity, launch.loader};
            if (int error = _creator->validateHeldForLaunch(_creatorStop, original)) return error;
        } else {
            if (int error = ExecNativeObservers::matchProcessPins(_parent.fd(), launch.parentPin, launch.launcher.pid)) return error;
            if (int error = ExecNativeObservers::Detail::inspectTask(launch.parentPin, launch.launcher.pid, 0,
                    ExecNativeObservers::ThreadPolicy::Server)) return error;
        }
        struct stat original{}, supplied{};
        if (fstat(recorded.userNamespace.fd(), &original) || fstat(selected.userNamespace.fd(), &supplied)) return -errno;
        if (original.st_dev != supplied.st_dev || original.st_ino != supplied.st_ino) return -ESTALE;
        if ((recorded.procRoot.fd() >= 0) != (selected.procRoot.fd() >= 0)) return -ESTALE;
        if (recorded.procRoot.fd() >= 0) {
            if (int error = matchProcRoots(recorded.procRoot.fd(), selected.procRoot.fd())) return error;
        }
        try {
            constexpr size_t capacity = NativeProcessIdentity::statusCapacity;
            std::unique_ptr<char[]> buffer(new char[capacity]);
            FD directory;
            return captureDirectory(launch.loader, buffer.get(), capacity, directory);
        } catch (const std::bad_alloc&) { return -ENOMEM; }
    }
public:
    int validateIssuedPair(const Generation& generation, const MemoryPair& pair) const noexcept {
        if (!ownerThread()) return -EPERM;
        if (_retired || !_attached) return -EPIPE;
        if (!heldGeneration(generation) || _capturedEvent != _event ||
                pair._generation._session != _session || pair._generation._event != _event ||
                pair._generation._hold != _holdVersion || pair.writer() < 3 || pair.reader() < 3) return -ESTALE;
        return 0;
    }
private:
    static NativeWorkOutcome openMemoryPair(const NativeWorkContext& budget, int directory, MemoryPair& candidate) {
        candidate._writer = FD(openat(directory, "mem", O_WRONLY | O_NOFOLLOW | O_CLOEXEC));
        if (candidate.writer() < 0) return {-errno};
        if (int error = moveAboveStdio(candidate._writer)) return {error};
        if (int error = NativeImageMemory::validate(candidate.writer(), O_WRONLY)) return {error};
        if (auto error = budget.checkpoint(); !error.succeeded()) return error;
        candidate._reader = FD(openat(directory, "mem", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
        if (candidate.reader() < 0) return {-errno};
        if (int error = moveAboveStdio(candidate._reader)) return {error};
        if (int error = NativeImageMemory::validate(candidate.reader(), O_RDONLY)) return {error};
        struct stat writer{}, reader{};
        if (fstat(candidate.writer(), &writer) || fstat(candidate.reader(), &reader)) return {-errno};
        if (writer.st_dev != reader.st_dev || writer.st_ino != reader.st_ino) return {-ESTALE};
        return {};
    }
    int forkCaptureStatus(const Generation& creatorHold) const noexcept {
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR)
        if (_monitorBirth) {
            if (!ownerThread() || _retired || !_attached || _held || _event || creatorHold._event ||
                    creatorHold._session != _session || creatorHold._hold != _lastResumed ||
                    !_lastResumed || _lastResumed != _holdVersion || _transferred ||
                    !_creator || _creator->_creator || _creator->_transferred.get() != this ||
                    !_creator->heldGeneration(_creatorStop) || !_creator->_restorationConfirmed ||
                    _creator->_restoredOperation != _monitorBirth || _nativeThreadsEnabled ||
                    !_nativeThreads.empty()) return -ESTALE;
        } else
#endif
        if (int error = resumedStatus(creatorHold)) return error;
        if (!_offspring || _child.terminal || _offspring->terminal || _rejected ||
                _offspring->capture == ForkCapture::Unavailable) return -ESTALE;
        if (!_captureIdentity || _captureIdentity->singleTask) return -EOPNOTSUPP;
        return 0;
    }
    int forkPairStatus(const Generation& creatorHold, const ForkMemoryPair& pair) const noexcept {
        if (int error = forkCaptureStatus(creatorHold)) return error;
        if (int error = nativeThreadsStopped()) return error;
        const auto& ticket = pair._memory._generation;
        if (ticket._session != _session ||
                ticket._event != _event || ticket._hold != _lastResumed ||
                pair._childPin.fd() < 3) return -ESTALE;
        if (int error = processLifetimeStatus(_parent.fd())) return error;
        if (int error = processLifetimeStatus(_child.lifetime.fd())) return error;
        return ExecNativeObservers::matchProcessPins(_offspring->lifetime.fd(), pair._childPin.fd(), _offspring->pid);
    }
    int forkImageDirectory(int expectedImage, int childPin, FD& child, pid_t* pidInCreator = nullptr) const try {
        if (!_child.stopped || !_offspring || !_offspring->stopped) return -EBUSY;
        constexpr size_t capacity = NativeProcessIdentity::statusCapacity;
        std::unique_ptr<char[]> buffer(new char[capacity]);
        FD creator;
        if (int error = captureDirectory(expectedImage, buffer.get(), capacity, creator)) return error;
        const int root = _captureIdentity->procRoot.fd();
        if (int error = NativeProc::openTask(_offspring->pid, root < 0 ? AT_FDCWD : root, child)) return error;
        if (int error = captureIdentityStatus(child.fd(), buffer.get(), capacity, true)) return error;
        if (int error = NativeProc::matchExecutable(expectedImage, child.fd())) return error;
        for (const char* entry : {"ns/pid", "ns/mnt"}) {
            FD selected(openat(creator.fd(), entry, O_RDONLY | O_CLOEXEC));
            if (selected.fd() < 0) return -errno;
            if (int error = NativeProcessIdentity::matchNamespace(child.fd(), entry, selected.fd())) return error;
        }
        if (pidInCreator) {
            // Both tasks share a pinned PID namespace. The innermost entry
            // is the child's PID as reported to its real parent in SIGCHLD.
            std::string_view record, ids;
            std::vector<uint64_t> chain;
            if (int error = NativeProc::readRecord("status", buffer.get(), capacity, record, child.fd())) return error;
            if (ExecNativeObservers::fieldText(record, "NSpid:", ids) ||
                    NativeProcessIdentity::statusNumbers(ids, chain, 10) || chain.empty() ||
                    chain.front() != static_cast<uint64_t>(_offspring->pid) || chain.back() <= 1 ||
                    chain.back() > std::numeric_limits<pid_t>::max()) return -ESTALE;
            *pidInCreator = static_cast<pid_t>(chain.back());
        }
        return ExecNativeObservers::matchProcessPins(_offspring->lifetime.fd(), childPin, _offspring->pid);
    } catch (const std::bad_alloc&) { return -ENOMEM; }
    int forkImageStatus(int expectedImage, const ForkMemoryPair& pair) const {
        FD child;
        if (int error = forkImageDirectory(expectedImage, pair._childPin.fd(), child)) return error;
        if (int error = NativeImageMemory::validate(pair.writer(), O_WRONLY)) return error;
        if (int error = NativeImageMemory::validate(pair.reader(), O_RDONLY)) return error;
        struct stat expected{}, actual{};
        if (fstatat(child.fd(), "mem", &expected, AT_SYMLINK_NOFOLLOW)) return -errno;
        for (int fd : {pair.writer(), pair.reader()}) {
            if (fstat(fd, &actual)) return -errno;
            if (expected.st_dev != actual.st_dev || expected.st_ino != actual.st_ino) return -ESTALE;
        }
        return 0;
    }
public:
    int validateForkMemoryPair(const Generation& creatorHold, const ForkMemoryPair& pair) const noexcept {
        if (int error = forkPairStatus(creatorHold, pair)) return error;
        if (!_child.stopped || !_offspring->stopped || pair.writer() < 3 || pair.reader() < 3)
            return -ESTALE;
        return 0;
    }
    // Parent-only pins. These are not a standard-stream grant and never
    // enter the fork channels. Slot numbers refer to the observed task.
    struct TerminalSnapshot {
        enum Role : size_t { User, Master, Follower };
        std::array<int,3> numbers{-1,-1,-1};
        NativeStandardSnapshot descriptions;

        int retain(Role role, int slot, uint32_t state, int flags, FD alias) {
            if (slot < 3 || state != DSERVER_EXEC_STANDARD_CLOEXEC ||
                fcntl(alias.fd(),F_GETFD) != FD_CLOEXEC) return -EPERM;
            if (int error = descriptions.record(role,std::move(alias))) return error;
            if (descriptions.flags[role] != flags) return -ESTALE;
            descriptions.descriptorFlags[role]=state;
            numbers[role]=slot;
            return 0;
        }

#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        // Use only with the verified pair and while the creator waits for
        // the RPC reply. Check the kernel sender in its own PID namespace.
        int queueVerifiedTerminals(int sender, int receiver, uint64_t operation) const {
            auto checkReceiver = [&]() -> int {
                for (int option : {SO_PASSCRED, SO_PEEK_OFF}) {
                    int value = 0;
                    socklen_t size = sizeof(value);
                    if (getsockopt(receiver, SOL_SOCKET, option, &value, &size)) return -errno;
                    if (size != sizeof(value) || value != (option == SO_PASSCRED ? 1 : -1)) return -EPROTO;
                }
                return 0;
            };
            if (int error = checkReceiver()) return error;
            char byte;
            if (recv(receiver, &byte, 1, MSG_PEEK | MSG_DONTWAIT) >= 0) return -EPROTO;
            if (errno != EAGAIN && errno != EWOULDBLOCK) return -errno;
            const int rights[]{descriptions.slots[User].fd(), descriptions.slots[Master].fd(),
                descriptions.slots[Follower].fd()};
            const uint64_t wire = htole64(operation);
            if (int error = sendSupervisorPacket3(sender, &wire, sizeof(wire), rights, 3)) return error;
            if (shutdown(sender, SHUT_WR)) return -errno;
            if (int error = checkReceiver()) return error;
            const ucred self{getpid(), getuid(), getgid()};
            uint64_t received = 0;
            std::array<FD,3> aliases;
            if (int error = receiveSupervisorPacketN<3,true>(receiver, self, &received,
                    sizeof(received), 3, aliases)) return error;
            if (received != wire) return -ESTALE;
            for (size_t i = 0; i < aliases.size(); ++i)
                if (int error = dserver_native_standard_verify_alias(rights[i], aliases[i].fd())) return error;
            return checkReceiver();
        }
#endif
        int verifyReopenedUser(const TerminalSnapshot& prompt) const {
            const int before=prompt.descriptions.slots[User].fd();
            const int current=descriptions.slots[User].fd();
            if (prompt.numbers[User]<3 || numbers[User]<3 ||
                descriptions.descriptorFlags[User]!=prompt.descriptions.descriptorFlags[User])
                return -ESTALE;
            struct stat first{},second{};
            if (fstat(before,&first) || fstat(current,&second)) return -errno;
            if (!first.st_nlink || !second.st_nlink || first.st_dev!=second.st_dev ||
                first.st_ino!=second.st_ino || first.st_rdev!=second.st_rdev ||
                first.st_mode!=second.st_mode || first.st_uid!=second.st_uid ||
                first.st_gid!=second.st_gid) return -ESTALE;
            // The prompt closes before command setup opens the user terminal.
            // Reuse of a slot number does not prove or disprove a new open.
            int alias=dserver_native_standard_verify_alias(before,current);
            if (alias!=-ESTALE) return alias ? alias : -EEXIST;
            return 0;
        }

        int validate() const {
            for (size_t i=0; i<numbers.size(); ++i) {
                if (numbers[i]<3 || descriptions.descriptorFlags[i]!=DSERVER_EXEC_STANDARD_CLOEXEC ||
                    descriptions.slots[i].fd()<3) return -EBADF;
                for (size_t j=0;j<i;++j) if (numbers[i]==numbers[j]) return -ESTALE;
            }
            return descriptions.verifyFlags();
        }
        int compare(const TerminalSnapshot& observed) const {
            if (numbers!=observed.numbers) return -ESTALE;
            if (int error=validate()) return error;
            if (int error=observed.validate()) return error;
            return descriptions.compare(observed.descriptions);
        }
    };

    // Private qualification. Examine only stopped, identity-checked tasks.
    template<class CheckFlags>
    int terminalSlots(const Generation& held, const LaunchBinding& launch, CheckFlags checkFlags,
                      const struct stat& replica, const ForkMemoryPair* born=nullptr,
                      const struct stat* beforeForkMaster=nullptr, TerminalSnapshot* captured=nullptr,
                      const ForkMemoryPair* restoringParent=nullptr) const {
        return scanTerminalSlots(held,launch,checkFlags,replica,born,beforeForkMaster,captured,restoringParent,false);
    }

#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    // Consume the stopped child's snapshot exactly once, for the same
    // observer generation, while both the creator and child are stopped.
    template<class CheckFlags>
    int verifyParentReceiver(const Generation& held, const LaunchBinding& launch,
                             ForkMemoryPair& pair, const SupervisorForkProtocol::Frame& request,
                             const SupervisorStandardProtocol::Binding& admit, uint64_t issuer,
                             uint64_t operation, int sender, int receiver,
                             CheckFlags flags, const struct stat& terminal) const {
        auto& inherited=pair._inherited;
        if (!inherited.captured) return -ESTALE;
        inherited.captured=false;
        using Wire=SupervisorForkProtocol;
        if (admit.nativeProcess!=launch.child) return -ESTALE;
        if (int error=Wire::match(request,admit,issuer,operation,Wire::Phase::TerminalReceiver)) return error;
        auto current=[&]() -> int {
            if (int error=forkPairStatus(held,pair)) return error;
            if (!nativeGroupStopped() || !_offspring->stopped ||
                _offspring->capture!=ForkCapture::ReceiverHeld) return -ESTALE;
            if (int error=nativeThreadsStatus()) return error;
            return matchLaunchIdentity(launch);
        };
        if (int error=current()) return error;
        const ucred creator{launch.child,launch.identity.uid,launch.identity.gid};
        if (int error=inherited.verifyPair(sender,receiver,creator,launch.childPin)) return error;
        const std::array<int,2> endpoints{sender,receiver};
        if (int error=scanTerminalSlots(held,launch,flags,terminal,nullptr,nullptr,nullptr,&pair,true,
                nullptr,&endpoints)) return error;
        if (int error=scanTerminalSlots(held,launch,flags,terminal,&pair,nullptr,nullptr,nullptr,false,
                nullptr,&endpoints)) return error;
        if (int error=current()) return error;
        inherited.verified=true;
        return 0;
    }

#endif
    // The parent must have parked every private terminal before fork.
    // Check both stopped tables before the creator can receive any originals.
    template<class CheckFlags>
    int verifyTerminalVacancy(const Generation& held, const LaunchBinding& launch, CheckFlags checkFlags,
                              const struct stat& replica, ForkMemoryPair& pair) const {
        auto* inherited=&pair._inherited;
        *inherited={};
        if (int error=scanTerminalSlots(held,launch,checkFlags,replica,nullptr,nullptr,nullptr,&pair,true))
            return error;
        int error=scanTerminalSlots(held,launch,checkFlags,replica,&pair,nullptr,nullptr,nullptr,false,inherited);
        if (!error) inherited->captured=true;
        return error;
    }
private:
    template<class CheckFlags>
    int scanTerminalSlots(const Generation& held, const LaunchBinding& launch, CheckFlags checkFlags,
                          const struct stat& replica, const ForkMemoryPair* born,
                          const struct stat* beforeForkMaster, TerminalSnapshot* captured,
                          const ForkMemoryPair* restoringParent, bool parked,
                          InheritedSockets* inherited=nullptr,
                          const std::array<int,2>* endpoints=nullptr,
                          bool confirming=false) const {
        if (confirming && (!restoringParent || parked || endpoints || !captured)) return -EINVAL;
        if (endpoints && (inherited || (!born && !parked))) return -EINVAL;
        if (inherited && !born) return -EINVAL;
        if (born && (captured || beforeForkMaster || restoringParent)) return -EINVAL;
        if (parked) {
            if (!restoringParent || captured || beforeForkMaster || born) return -EINVAL;
        } else if (restoringParent && (!captured || !beforeForkMaster)) return -EINVAL;
        auto check=[&]() -> int {
            if (born) return validateForkMemoryPair(held,*born);
            if (!restoringParent) return validateHeldForLaunch(held,launch);
            if (int error=validateForkMemoryPair(held,*restoringParent)) return error;
            const auto stage=(endpoints || confirming) ? ForkCapture::ReceiverHeld :
                (parked ? ForkCapture::Issued : ForkCapture::CreatorReady);
            if (_offspring->capture!=stage) return -ESTALE;
            return matchLaunchIdentity(launch);
        };
        if (int error=check()) return error;
        const int pid=born ? _offspring->pid : launch.child;
        const int pin=born ? born->_childPin.fd() : launch.childPin;
        TerminalSnapshot pending;
        if (int error = inspectTerminalTable(pid, pin, launch, checkFlags, replica, beforeForkMaster,
                pending, born != nullptr, parked, inherited, endpoints)) return error;
        if (int error=check()) return error;
        if (captured) *captured=std::move(pending);
        return 0;
    }
    template<class CheckFlags>
    static int inspectTerminalTable(int pid, int pin, const LaunchBinding& launch, CheckFlags checkFlags,
            const struct stat& replica, const struct stat* beforeForkMaster, TerminalSnapshot& pending,
            bool born, bool parked, InheritedSockets* inherited, const std::array<int,2>* endpoints) {
        std::array<unsigned,2> copies{};
        FD task;
        if (int error=NativeProc::openTask(pid,launch.identity.procRoot.fd()>=0 ?
            launch.identity.procRoot.fd():AT_FDCWD,task)) return error;
        FD table(openat(task.fd(),"fd",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
        if(!table) return -errno;
        std::unique_ptr<DIR,int(*)(DIR*)> entries(fdopendir(table.fd()),closedir);
        if (!entries) return -errno;
        table.extract();
        unsigned matches=0;
        auto& commandMaster=pending.descriptions.slots[TerminalSnapshot::Master];
        struct stat follower{};
        auto sameTerminal=[](const struct stat& lhs, const struct stat& rhs) {
            return lhs.st_dev==rhs.st_dev && lhs.st_ino==rhs.st_ino &&
                lhs.st_rdev==rhs.st_rdev && lhs.st_mode==rhs.st_mode &&
                lhs.st_uid==rhs.st_uid && lhs.st_gid==rhs.st_gid && lhs.st_nlink && rhs.st_nlink;
        };
        for (;;) {
            errno=0;
            auto* item=readdir(entries.get());
            if (!item) { if (errno) return -errno; break; }
            std::string_view name(item->d_name);
            if(name=="." || name=="..") continue;
            int slot=-1;
            auto parsed=std::from_chars(name.data(),name.data()+name.size(),slot);
            if(parsed.ec!=std::errc{} || parsed.ptr!=name.data()+name.size() || slot<0) return -EPROTO;
            FD alias(syscall(SYS_pidfd_getfd,pin,slot,0));
            if(!alias) return -errno;
            struct stat actual{};
            if(fstat(alias.fd(),&actual)) return -errno;
            if (endpoints && S_ISSOCK(actual.st_mode)) {
                for (size_t i=0;i<copies.size();++i) {
                    int error=dserver_native_standard_verify_alias((*endpoints)[i],alias.fd());
                    if (error==-ESTALE) continue;
                    if (error) return error;
                    if (born || slot<3 || ++copies[i]!=1) return -EPERM;
                    const int status=fcntl(alias.fd(),F_GETFL);
                    if (status<0) return -errno;
                    uint32_t state=0;
                    if (int e=checkFlags(pid,slot,status,state,task.fd())) return e;
                    if (state!=DSERVER_EXEC_STANDARD_CLOEXEC) return -EPERM;
                }
            }
            if (inherited && S_ISSOCK(actual.st_mode)) {
                uint64_t cookie{};
                if (int error=SupervisorTransport::socketCookie(alias.fd(),cookie)) return error;
                try { inherited->cookies.push_back(cookie); }
                catch (const std::bad_alloc&) { return -ENOMEM; }
            }
            if(actual.st_dev!=replica.st_dev) continue;
            if (born || parked || slot<3 || !S_ISCHR(actual.st_mode)) return -EPERM;
            int flags=fcntl(alias.fd(),F_GETFL);
            if(flags<0 || (flags&(O_PATH|O_ACCMODE))!=O_RDWR) return -EPERM;
            uint32_t state=0;
            if(int error=checkFlags(pid,slot,flags,state,task.fd())) return error;
            if(state!=DSERVER_EXEC_STANDARD_CLOEXEC) return -EPERM;
            if (sameTerminal(actual,replica)) {
                if (++matches!=1) return -EPERM;
                if (int error=pending.retain(TerminalSnapshot::User,slot,state,flags,std::move(alias))) return error;
            } else if (!beforeForkMaster) {
                return -EPERM;
            } else if (sameTerminal(actual,*beforeForkMaster)) {
                if (commandMaster) return -EEXIST;
                if (int error=pending.retain(TerminalSnapshot::Master,slot,state,flags,std::move(alias))) return error;
            } else {
                if (follower.st_nlink || !actual.st_nlink || actual.st_uid!=replica.st_uid ||
                    (actual.st_mode&0777)!=0600 || actual.st_rdev==replica.st_rdev) return -EPERM;
                follower=actual;
                if (int error=pending.retain(TerminalSnapshot::Follower,slot,state,flags,std::move(alias))) return error;
            }
        }
        if (endpoints && !born && (copies[0]!=1 || copies[1]!=1)) return -ESTALE;
        if(matches!=((born || parked)?0u:1u)) return -ESTALE;
        if (beforeForkMaster) {
            if (!commandMaster || !follower.st_nlink) return -ENODATA;
            // Check the exact peer of the held master, never a path derived from a slot.
            FD peer(ioctl(commandMaster.fd(),TIOCGPTPEER,O_RDWR|O_NOCTTY|O_CLOEXEC));
            if (!peer) return -errno;
            struct stat paired{};
            if (fstat(peer.fd(),&paired)) return -errno;
            if (!sameTerminal(paired,follower)) return -ESTALE;
        }
        return 0;
    }
public:
    // Only the traced fork syscall establishes independent child memory.
    // A bare fork event does not prove the absence of shared VM flags.
    NativeWorkOutcome acquireForkMemoryPair(const NativeWorkContext& context, const Generation& creatorHold,
            int expectedImage, ForkMemoryPair& output) {
        if (int error = forkCaptureStatus(creatorHold)) return {error};
        if (output.writer() >= 0 || output.reader() >= 0 || output._childPin.fd() >= 0) return {-EBUSY};
        if (_offspring->capture != ForkCapture::Checked) return {-EALREADY};
        try {
            const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            if (int error = NativeImageMemory::nonforcingPolicy()) return fail({error});
            FD child;
            ForkMemoryPair candidate;
            candidate._childPin = FD(fcntl(_offspring->lifetime.fd(), F_DUPFD_CLOEXEC, 3));
            if (candidate._childPin.fd() < 0) return fail({-errno});
            if (int error = forkImageDirectory(expectedImage, candidate._childPin.fd(), child)) return fail({error});
            if (auto result = openMemoryPair(budget, child.fd(), candidate._memory); !result.succeeded())
                return fail(result);
            if (int error = forkImageStatus(expectedImage, candidate)) return fail({error});
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            if (int error = forkCaptureStatus(creatorHold)) return fail({error});
            candidate._memory._generation = creatorHold;
            _offspring->capture = ForkCapture::Issued;
            output = std::move(candidate);
            return {};
        } catch (const std::bad_alloc&) { return fail({-ENOMEM}); }
    }
private:
    // The caller coordinates the authenticated prepare, parent-ready and
    // check-in packets. Only one subject can run between the two-stop gates.
    NativeWorkOutcome advanceFork(const NativeWorkContext& context, const Generation& creatorHold,
            int expectedImage, const ForkMemoryPair& pair, ForkCapture from, ForkCapture to) {
        if (int error = forkPairStatus(creatorHold, pair)) return {error};
        if (_offspring->capture != from) return {-ESTALE};
        const bool creator = from == ForkCapture::Issued || from == ForkCapture::CreatorRunning || from == ForkCapture::ReceiverHeld;
        const bool resume = from == ForkCapture::Issued || from == ForkCapture::CreatorReady || from == ForkCapture::ReceiverHeld;
        Subject& subject = creator ? _child : *_offspring;
        const auto& peer = creator ? *_offspring : _child;
        if (!peer.stopped || subject.stopped != resume) return fail({-ESTALE});
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        if (!resume) {
            if (ptrace(PTRACE_INTERRUPT, subject.pid, nullptr, nullptr) < 0) return fail({-errno});
            subject.interruptPending = true;
            int status = 0;
            if (auto error = nextEvent(budget, status, subject); !error.succeeded()) return fail(error);
            subject.interruptPending = false;
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                subject.terminal = true;
                return fail({-ESRCH});
            }
            subject.stopped = WIFSTOPPED(status);
            const auto event = static_cast<unsigned>(status) >> 16;
            if (int error = recordCreation(event, false, &subject)) return fail({error});
            if (event == PTRACE_EVENT_EXEC) return fail({-ESTALE});
            if (!subject.stopped || WSTOPSIG(status) != SIGTRAP || event != PTRACE_EVENT_STOP)
                return fail({-EPROTO});
            subject.stopStatus = status;
        }
        if (int error = forkImageStatus(expectedImage, pair)) return fail({error});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        if (int error = forkPairStatus(creatorHold, pair)) return fail({error});
        if (resume) {
            if (ptrace(PTRACE_CONT, subject.pid, nullptr, nullptr) < 0) return fail({-errno});
            subject.stopped = false;
        }
        _offspring->capture = to;
        return {};
    }
public:
    NativeWorkOutcome resumeForkCreator(const NativeWorkContext& context, const Generation& creatorHold,
            int expectedImage, const ForkMemoryPair& pair) {
        return advanceFork(context, creatorHold, expectedImage, pair, ForkCapture::Issued, ForkCapture::CreatorRunning);
    }
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
#if defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
private:
    NativeWorkOutcome receiveForkWait(const NativeWorkContext& context,
            const Generation& held, const ForkMemoryPair& pair, uint64_t operation) {
        if (!ownerThread()) return {-EPERM};
        if (_birth!=Birth::Matched || !_forkListener || _waitReceived) return {-ESTALE};
        auto budget=context.withDeadline(NativeWorkContext::Clock::now()+std::chrono::seconds(2));
        for (;;) {
            if (auto result=budget.checkpoint(); !result.succeeded()) return fail(result);
            if (int error=forkPairStatus(held,pair)) return fail({error});
            if (_offspring->capture!=ForkCapture::CreatorRunning || !_offspring->stopped ||
                _child.stopped || !pair._inherited.captured || pair._inherited.verified) return fail({-ESTALE});
            pollfd event{_forkListener.fd(),POLLIN,0};
            int ready=poll(&event,1,budget.pollTimeoutMilliseconds());
            if (!ready || (ready<0 && errno==EINTR)) continue;
            if (ready<0) return fail({-errno});
            if (event.revents!=POLLIN) return fail({-EPIPE});
            if (auto received=StartupWait::receiveReady(budget,_forkListener.fd(),_pendingForkWait);
                !received.succeeded()) return fail(received);
            _waitReceived=true;
            if (int error=checkPendingForkWait(held,pair,operation)) return fail({error});
            if (auto result=budget.checkpoint(); !result.succeeded()) return fail(result);
            return {};
        }
    }
    // Qualification only. A pending notification is not a ptrace hold.
    // No generation, readiness or transfer authority follows from this check.
    int checkPendingForkWait(const Generation& held, const ForkMemoryPair& pair,
            uint64_t operation) const noexcept {
        if (!ownerThread() || !_waitReceived || _restoredOperation) return -ESTALE;
        if (int error = forkPairStatus(held, pair)) return error;
        if (!pair._inherited.captured || pair._inherited.verified ||
            _offspring->capture != ForkCapture::CreatorRunning || !_offspring->stopped ||
            _child.stopped || pair.writer() < 3 || pair.reader() < 3) return -ESTALE;
        if (int error=validateWait(_pendingForkWait,operation)) return error;
        return forkPairStatus(held,pair);
    }
private:
    template<class CheckFlags>
    static int checkReservedSlot(const Subject& task, int number, int directory, int expected,
            CheckFlags flags, FD& reservation) {
        FD copy(syscall(SYS_pidfd_getfd,task.lifetime.fd(),number,0));
        if (!copy) return -errno;
        int status=fcntl(copy.fd(),F_GETFL);
        if (status<0) return -errno;
        uint32_t remote=0;
        if (int error=flags(task.pid,number,status,remote,directory)) return error;
        if (remote!=DSERVER_EXEC_STANDARD_CLOEXEC) return -ESTALE;
        if (expected>=3) return dserver_native_standard_verify_alias(expected,copy.fd());
        struct stat state{};
        if (fstat(copy.fd(),&state)) return -errno;
        if (!S_ISFIFO(state.st_mode) || (status&(O_ACCMODE|O_NONBLOCK|O_PATH))!=(O_RDONLY|O_NONBLOCK))
            return -ESTALE;
        pollfd eof{copy.fd(),POLLIN,0};
        if (poll(&eof,1,0)!=1 || eof.revents!=POLLHUP) return -ESTALE;
        if (reservation) return dserver_native_standard_verify_alias(reservation.fd(),copy.fd());
        reservation=std::move(copy);
        return 0;
    }
    // Validate all aliases against one live description. The parent waits in
    // the kernel, so use its notification and never claim a ptrace stop.
    template<class CheckFlags>
    int checkForkReservations(const Generation& held,const ForkMemoryPair& pair,
            const LaunchBinding& launch,uint64_t operation,const TerminalSnapshot& original,
            CheckFlags flags,FD& reservation,size_t restored,
            bool stopped=false) const {
        if (restored>original.numbers.size() || (restored && !reservation)) return -EINVAL;
        const bool initial=!reservation;
        auto current=[&]() -> int {
            if (stopped) {
                if (initial || !operation || _restoredOperation!=operation ||
                        restored!=original.numbers.size()) return -ESTALE;
                if (int error=validateForkMemoryPair(held,pair)) return error;
                if (_offspring->capture!=ForkCapture::ReceiverHeld &&
                        _offspring->capture!=ForkCapture::CreatorReady) return -ESTALE;
                if (int error=matchLaunchIdentity(launch)) return error;
            } else if (initial) {
                if (int error=validateForkMemoryPair(held,pair)) return error;
                if (_offspring->capture!=ForkCapture::Issued) return -ESTALE;
                if (int error=matchLaunchIdentity(launch)) return error;
            } else {
                if (int error=checkPendingForkWait(held,pair,operation)) return error;
                if (int error=ExecNativeObservers::matchProcessPins(
                        _child.lifetime.fd(),launch.childPin,_child.pid)) return error;
            }
            return original.validate();
        };
        if (int error=current()) return error;
        FD parentDir,childDir;
        const int root=launch.identity.procRoot.fd();
        if (root<3 || !_captureIdentity) return -EBADF;
        if (int error=matchProcRoots(_captureIdentity->procRoot.fd(),root)) return error;
        if (int error=NativeProc::openTask(_child.pid,root,parentDir)) return error;
        if (int error=NativeProc::openTask(_offspring->pid,root,childDir)) return error;
        for (size_t i=0;i<original.numbers.size();++i) {
            const int slot=original.numbers[i];
            const int expected=i<restored ? original.descriptions.slots[i].fd() : -1;
            if (int error=checkReservedSlot(_child,slot,parentDir.fd(),expected,flags,reservation)) return error;
            if (int error=checkReservedSlot(*_offspring,slot,childDir.fd(),-1,flags,reservation)) return error;
        }
        return current();
    }
    // Recheck after check-in. The exported memory pair no longer owns
    // memory descriptors, so this requires the exported generation.
    template<class CheckFlags>
    int verifyInstalledReservations(const Generation& held, const ForkMemoryPair& pair,
            const LaunchBinding& launch, uint64_t operation, const SupervisorForkProtocol::TerminalNumbers& slots,
            int follower, int followerFlags, CheckFlags flags, FD& reservation) const {
        if (!ownerThread() || !_restorationConfirmed || operation != _restoredOperation || !operation ||
                !SupervisorForkProtocol::validNumbers(slots) || follower < 3 || reservation.fd() < 3 ||
                !_captureIdentity || !nativeGroupStopped()) return -ESTALE;
        if (int error=validateExportedFork(held,pair)) return error;
        if (int error=matchLaunchIdentity(launch)) return error;
        if (int error=nativeThreadsStatus()) return error;
        if (int error=NativeStandardSnapshot::verifyFlags(follower,followerFlags)) return error;
        const int root=launch.identity.procRoot.fd();
        if (root < 3) return -EBADF;
        if (int error=matchProcRoots(_captureIdentity->procRoot.fd(),root)) return error;
        FD parentDir,childDir;
        if (int error=NativeProc::openTask(_child.pid,root,parentDir)) return error;
        if (int error=NativeProc::openTask(_offspring->pid,root,childDir)) return error;
        if (int error=checkReservedSlot(_child,slots[TerminalSnapshot::Follower],parentDir.fd(),
                follower,flags,reservation)) return error;
        for (int slot : slots)
            if (int error=checkReservedSlot(*_offspring,slot,childDir.fd(),-1,flags,reservation)) return error;
        return validateExportedFork(held,pair);
    }
    int validateWait(const seccomp_notif& request,uint64_t operation) const noexcept {
        const int listener=_forkListener.fd();
#if defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
        if (listener < 3 || !operation || request.flags || request.pid != uint32_t(_child.pid) ||
            request.data.arch != AUDIT_ARCH_X86_64 || request.data.nr != SYS_close ||
            request.data.args[0] != UINT64_MAX || request.data.args[1] != operation ||
            request.data.args[2] != StartupWait::waitTag) return -ESTALE;
        auto id = request.id;
        if (ioctl(listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &id)) return -errno;
        return 0;
#else
        return -EOPNOTSUPP;
#endif
    }
    // Isolated direct restoration keeps the original socket inventory intact.
    // A wakeup is never evidence of a stopped or authorized creator.
    template<class CheckFlags>
    int checkRestoredPair(const Generation& held,const ForkMemoryPair& pair,
            const LaunchBinding& launch,uint64_t operation,const TerminalSnapshot& original,
            CheckFlags flags,FD& reservation,const struct stat& user,const struct stat& master,
            const struct stat& terminal,bool confirming) const {
        if (!ownerThread() || !_waitReceived || _waitDenied || _retired || !operation ||
                _restoredOperation!=operation || !pair._inherited.captured || pair._inherited.verified ||
                _restorationConfirmed==confirming || !nativeGroupStopped()) return -ESTALE;
        if (int error=validateForkMemoryPair(held,pair)) return error;
        if (_offspring->capture!=(confirming ? ForkCapture::ReceiverHeld : ForkCapture::CreatorReady))
            return -ESTALE;
        if (int error=nativeThreadsStatus()) return error;
        if (int error=checkForkReservations(held,pair,launch,operation,original,flags,reservation,
                original.numbers.size(),true)) return error;
        TerminalSnapshot observed;
        if (int error=scanTerminalSlots(held,launch,flags,user,nullptr,&master,&observed,&pair,
                false,nullptr,nullptr,confirming)) return error;
        if (int error=original.compare(observed)) return error;
        InheritedSockets child;
        if (int error=scanTerminalSlots(held,launch,flags,terminal,&pair,nullptr,nullptr,nullptr,
                false,&child)) return error;
        const auto& originalSockets=pair._inherited.cookies;
        if (!std::is_permutation(child.cookies.begin(),child.cookies.end(),
                originalSockets.begin(),originalSockets.end())) return -ESTALE;
        if (int error=matchLaunchIdentity(launch)) return error;
        return validateForkMemoryPair(held,pair);
    }
    NativeWorkOutcome resumeConfirmedCreator(const NativeWorkContext& budget, const Generation& held,
            int image, const ForkMemoryPair& pair, uint64_t operation) {
        if (!ownerThread() || !operation || _restoredOperation!=operation || _restorationConfirmed ||
                !pair._inherited.captured || pair._inherited.verified) return {-ESTALE};
        auto result=advanceFork(budget,held,image,pair,ForkCapture::ReceiverHeld,ForkCapture::CreatorRunning);
        if (result.succeeded()) _restorationConfirmed=true;
        return result;
    }
    NativeWorkOutcome holdConfirmedCreator(const NativeWorkContext& budget,const Generation& held,
            int image,const ForkMemoryPair& pair,uint64_t operation) {
        if (!ownerThread() || !operation || _restoredOperation!=operation || !_restorationConfirmed ||
                !pair._inherited.captured || pair._inherited.verified) return {-ESTALE};
        return advanceFork(budget,held,image,pair,ForkCapture::CreatorRunning,ForkCapture::CreatorReady);
    }
public:
#endif
    NativeWorkOutcome holdParentReceiver(const NativeWorkContext& context, const Generation& held,
            int image, const ForkMemoryPair& pair) {
        if (!pair._inherited.captured) return {-ESTALE};
        return advanceFork(context,held,image,pair,ForkCapture::CreatorRunning,ForkCapture::ReceiverHeld);
    }
    NativeWorkOutcome resumeParentReceiver(const NativeWorkContext& context, const Generation& held,
            int image, const ForkMemoryPair& pair) {
        if (!pair._inherited.verified) return {-ESTALE};
        return advanceFork(context,held,image,pair,ForkCapture::ReceiverHeld,ForkCapture::CreatorRunning);
    }
#endif
    NativeWorkOutcome holdForkCreatorReady(const NativeWorkContext& context, const Generation& creatorHold,
            int expectedImage, const ForkMemoryPair& pair) {
        if (pair._inherited.captured) return {-ESTALE};
        return advanceFork(context, creatorHold, expectedImage, pair, ForkCapture::CreatorRunning, ForkCapture::CreatorReady);
    }
    NativeWorkOutcome resumeForkChildForCheckin(const NativeWorkContext& context, const Generation& creatorHold,
            int expectedImage, const ForkMemoryPair& pair) {
        return advanceFork(context, creatorHold, expectedImage, pair, ForkCapture::CreatorReady, ForkCapture::ChildRunning);
    }
    NativeWorkOutcome holdForkChildForCapture(const NativeWorkContext& context, const Generation& creatorHold,
            int expectedImage, const ForkMemoryPair& pair) {
        return advanceFork(context, creatorHold, expectedImage, pair, ForkCapture::ChildRunning, ForkCapture::CheckinHeld);
    }
    int validateExportedFork(const Generation& creatorHold, const ForkMemoryPair& pair) const noexcept {
        if (int error = forkPairStatus(creatorHold, pair)) return error;
        return _child.stopped && _offspring->stopped && _offspring->capture == ForkCapture::Exported &&
            pair.writer() < 0 && pair.reader() < 0 ? 0 : -ESTALE;
    }
    // One synchronous send. Keep the private child pin and creator ticket for
    // installation checks. No send outcome releases either stopped task.
    template<class Send>
    NativeWorkOutcome exportForkMemoryPair(const NativeWorkContext& context, const Generation& creatorHold,
            int expectedImage, ForkMemoryPair& pair, Send send) {
        if (int error = forkPairStatus(creatorHold, pair)) return {error};
        if (_offspring->capture != ForkCapture::CheckinHeld) return {-ESTALE};
        if (int error = forkImageStatus(expectedImage, pair)) return fail({error});
        if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
        _offspring->capture = ForkCapture::Exporting;
        int status;
        try { status = send(pair.writer(), pair.reader()); }
        catch (const std::bad_alloc&) { status = -ENOMEM; }
        pair._memory._writer = {};
        pair._memory._reader = {};
        if (status) return fail({status});
        if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
        if (int error = forkPairStatus(creatorHold, pair)) return fail({error});
        _offspring->capture = ForkCapture::Exported;
        return {};
    }
    // The supervisor must have received the final server owner receipt.
    // This transfers observation only. Neither subject is resumed and the
    // inherited mapping does not count as an exec or a new capture.
    NativeWorkOutcome transferVerifiedForkChild(const NativeWorkContext& context,
            const Generation& creatorHold, const ForkMemoryPair& pair, int expectedImage,
            Generation& renewedCreator, NativeExecGenerationObserver*& childOut) {
        if (!ownerThread()) return {-EPERM};
        if (_creator && !nestedCreatorReady()) return {-EBUSY};
        return transferInstalledPair(context, creatorHold, pair, expectedImage, renewedCreator, childOut);
    }
private:
    NativeWorkOutcome transferInstalledPair(const NativeWorkContext& context,
            const Generation& creatorHold, const ForkMemoryPair& pair, int expectedImage,
            Generation& renewedCreator, NativeExecGenerationObserver*& childOut) try {
        if (!ownerThread()) return {-EPERM};
        if (childOut || _transferred || renewedCreator._session) return {-EBUSY};
        if (int error = validateExportedFork(creatorHold, pair)) return {error};
        if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
        for (const auto* task : {&_child, &*_offspring}) {
            if (task->interruptPending || task->exitPendingReap || task->killIssued ||
                    !WIFSTOPPED(task->stopStatus) || WSTOPSIG(task->stopStatus) != SIGTRAP ||
                    static_cast<unsigned>(task->stopStatus) >> 16 != PTRACE_EVENT_STOP) return fail({-ESTALE});
        }
        // Prepare all fallible owners before consuming the pair. In particular
        // never pass the only child lifetime pin into an allocating constructor.
        const auto& source = *_captureIdentity;
        CaptureIdentity identity{source.uid, source.gid, source.groups, FD(), FD(), source.singleTask};
        auto duplicate = [](int fd, FD& destination) -> int {
            const int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
            if (copy < 0) return -errno;
            destination = FD(copy);
            return 0;
        };
        if (int error = duplicate(source.userNamespace.fd(), identity.userNamespace)) return fail({error});
        if (source.procRoot.fd() >= 0)
            if (int error = duplicate(source.procRoot.fd(), identity.procRoot)) return fail({error});
        FD parent, image;
        if (int error = duplicate(_child.lifetime.fd(), parent)) return fail({error});
        if (int error = duplicate(expectedImage, image)) return fail({error});
        std::unique_ptr<NativeExecGenerationObserver> candidate(new NativeExecGenerationObserver(
            FD(), _offspring->pid, std::move(parent), std::move(identity)));
        FD directory;
        if (int error = forkImageDirectory(image.fd(), pair._childPin.fd(), directory, &candidate->_pidInCreator))
            return fail({error});
        if (int error = validateExportedFork(creatorHold, pair)) return fail({error});
        if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
        if (auto result = publishHold(renewedCreator, _child.stopStatus); !result.succeeded()) return result;
        candidate->_creator = this;
        candidate->_creatorStop = renewedCreator;
        candidate->_inheritedImage = std::move(image);
        candidate->_child = std::move(*_offspring);
        _offspring.reset();
        candidate->_attached = true;
        _transferred = std::move(candidate);
        childOut = _transferred.get();
        return {};
    } catch (const std::bad_alloc&) { return fail({-ENOMEM}); }

    // The next admissible event is a real leader exec. No generation is
    // available until waitExec verifies that kernel event and its image.
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
private:
    NativeWorkOutcome transferMonitorCommand(const NativeWorkContext& budget, uint64_t birth,
            const Generation& monitorStop, const ForkMemoryPair& pair, const LaunchBinding& launch,
            Generation& renewed, NativeExecGenerationObserver*& command) {
        if (!ownerThread() || !birth || _monitorBirth != birth || _event || !_creator ||
                !_creator->_event || !nativeGroupStopped() || _inheritedImage.fd() < 3) return {-ESTALE};
        if (int error = validateExportedFork(monitorStop, pair)) return {error};
        if (int error = matchLaunchIdentity(launch)) return fail({error});
        return transferInstalledPair(budget, monitorStop, pair, _inheritedImage.fd(), renewed, command);
    }

    // A monitor is still running the image inherited at the first fork.
    // Its held stop can identify a fork request, never a loader exec.
    NativeWorkOutcome holdMonitorFork(const NativeWorkContext& budget, uint64_t birth,
            const LaunchBinding& launch, Generation& stop) {
        if (!ownerThread() || !_creator || _creator->_creator || !_creator->_event ||
                !_creator->_restorationConfirmed || !birth || _creator->_restoredOperation != birth ||
                _offspring || _transferred || _rejected || _nativeThreadsEnabled || !_nativeThreads.empty() ||
                !_captureIdentity || _captureIdentity->singleTask || stop._session || _holdVersion)
            return {-ESTALE};
        if (auto result = holdInheritedTerminalRequest(budget); !result.succeeded()) return result;
        if (int error = matchLaunchIdentity(launch)) return fail({error});
        if (auto check = budget.checkpoint(); !check.succeeded()) return fail(check);
        return publishHold(stop, _child.stopStatus);
    }

    // Only the original monitor may finish without a loader event. Its
    // command must already be reaped and the launcher must remain stopped.
    bool completedMonitor(const Generation& stop, uint64_t birth) const noexcept {
        return ownerThread() && birth && _monitorBirth == birth && !_event && heldGeneration(stop) &&
            nativeGroupStopped() && !_offspring && !_rejected && _creator && !_creator->_creator &&
            _creator->_event && _creator->_restorationConfirmed && _creator->_restoredOperation == birth &&
            _creator->_transferred.get() == this && _creator->heldGeneration(_creatorStop) &&
            _transferred && _transferred->_creator == this && heldGeneration(_transferred->_creatorStop) &&
            _transferred->_verifiedExit && _transferred->_verifiedExitCode == 0 &&
            _transferred->_child.terminal && !_transferred->_attached &&
            _transferred->_retired && _inheritedImage.fd() >= 3;
    }

    // Scan the full terminal table. Only the original command follower may
    // remain from this devpts instance, at the slot selected before fork.
    template<class CheckFlags>
    int verifyMonitorTerminal(const Generation& stop, const LaunchBinding& launch,
            int slot, int follower, int expectedFlags, CheckFlags flags) const {
        if (!ownerThread() || !_creator || _event || !heldGeneration(stop) || !nativeGroupStopped() ||
                !_creator->heldGeneration(_creatorStop) || _creator->_transferred.get() != this ||
                _child.terminal || _child.interruptPending || _offspring || _rejected ||
                (_transferred && !completedMonitor(stop, _monitorBirth)) ||
                slot < 3 || follower < 3) return -ESTALE;
        if (int error = NativeStandardSnapshot::verifyFlags(follower, expectedFlags)) return error;
        struct stat command{};
        if (fstat(follower, &command)) return -errno;
        TerminalSnapshot snapshot;
        if (int error = terminalSlots(stop, launch, flags, command, nullptr, nullptr, &snapshot)) return error;
        // The single-terminal scan records its sole match at index User.
        constexpr auto index = TerminalSnapshot::User;
        if (snapshot.numbers[index] != slot || snapshot.descriptions.flags[index] != expectedFlags)
            return -ESTALE;
        return dserver_native_standard_verify_alias(follower, snapshot.descriptions.slots[index].fd());
    }

    template<class CheckFlags>
    int verifyMonitorPair(const Generation& stop, const ForkMemoryPair& pair, const LaunchBinding& launch,
            int slot, int follower, int expectedFlags, CheckFlags flags) const {
        auto current = [&]() -> int {
            if (!_monitorBirth || !nativeGroupStopped() || !_offspring || !_offspring->stopped) return -ESTALE;
            if (int error = forkPairStatus(stop, pair)) return error;
            if (int error = matchLaunchIdentity(launch)) return error;
            FD directory;
            return forkImageDirectory(_inheritedImage.fd(), pair._childPin.fd(), directory);
        };
        if (int error = current()) return error;
        if (int error = NativeStandardSnapshot::verifyFlags(follower, expectedFlags)) return error;
        struct stat command{};
        if (fstat(follower, &command)) return -errno;
        for (const Subject* task : {&_child, &*_offspring}) {
            TerminalSnapshot snapshot;
            if (int error = inspectTerminalTable(task->pid, task->lifetime.fd(), launch, flags, command,
                    nullptr, snapshot, false, false, nullptr, nullptr)) return error;
            constexpr auto index = TerminalSnapshot::User;
            if (snapshot.numbers[index] != slot || snapshot.descriptions.flags[index] != expectedFlags)
                return -ESTALE;
            if (int error = dserver_native_standard_verify_alias(follower, snapshot.descriptions.slots[index].fd()))
                return error;
        }
        return current();
    }

    // Only the still-held monitor can take this route. Do not issue a
    // replacement generation or admit it through the generic resume path.
    NativeWorkOutcome observeMonitorFork(const NativeWorkContext& budget, const Generation& stop,
            uint64_t birth, const LaunchBinding& launch) {
        if (!ownerThread() || !_attached || _retired || !_creator || _creator->_creator ||
                _creator->_transferred.get() != this || !_creator->heldGeneration(_creatorStop) ||
                !_creator->_restorationConfirmed || !birth || _creator->_restoredOperation != birth ||
                !heldGeneration(stop) || _event || _lastResumed || _holdVersion != 1 ||
                _nativeThreadsEnabled || !_nativeThreads.empty() || !_captureIdentity ||
                _captureIdentity->singleTask || !nativeGroupStopped() || _child.interruptPending ||
                _offspring || _transferred || _rejected) return {-ESTALE};
        if (int error = matchLaunchIdentity(launch)) return fail({error});
        if (auto result = observeForkEntry(budget, _inheritedImage.fd()); !result.succeeded()) return result;
        if (!_creator->heldGeneration(_creatorStop) || _event || !_offspring ||
                !_child.stopped || !_offspring->stopped || _offspring->capture != ForkCapture::Checked)
            return fail({-ESTALE});
        if (int error = matchLaunchIdentity(launch)) return fail({error});
        FD directory;
        if (int error = forkImageDirectory(_inheritedImage.fd(), _offspring->lifetime.fd(), directory))
            return fail({error});
        if (auto check = budget.checkpoint(); !check.succeeded()) return fail(check);
        _monitorBirth = birth;
        return {};
    }

    NativeWorkOutcome holdInheritedTerminalRequest(const NativeWorkContext& budget) {
        if (!ownerThread() || !_creator || _creator->_transferred.get()!=this ||
                !_creator->heldGeneration(_creatorStop) || !_attached || _retired || _held || _event ||
                _child.stopped || _child.capture!=ForkCapture::Unavailable ||
                _child.interruptPending || _child.terminal) return {-ESTALE};
        if (int error=profileStatus(_inheritedImage.fd())) return fail({error});
        if (ptrace(PTRACE_INTERRUPT,_child.pid,nullptr,nullptr)<0) return fail({-errno});
        _child.interruptPending=true;
        int status=0;
        if (auto result=nextEvent(budget,status,_child); !result.succeeded()) return fail(result);
        _child.interruptPending=false;
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            _child.terminal=true;
            return fail({-ESRCH});
        }
        _child.stopped=WIFSTOPPED(status);
        const auto event=static_cast<unsigned>(status)>>16;
        if (int error=recordCreation(event,false,&_child)) return fail({error});
        if (!_child.stopped || WSTOPSIG(status)!=SIGTRAP || event!=PTRACE_EVENT_STOP)
            return fail({-EPROTO});
        _child.stopStatus=status;
        if (int error=profileStatus(_inheritedImage.fd())) return fail({error});
        return budget.checkpoint();
    }
    template<class CheckFlags>
    int verifyInheritedTerminalRequest(const SupervisorForkProtocol::TerminalNumbers& slots,
            int follower,int expectedFlags,FD& reservation,CheckFlags flags) const {
        if (!ownerThread() || !_creator || _creator->_transferred.get()!=this ||
                !_creator->heldGeneration(_creatorStop) || !_attached || _retired || _held || _event ||
                !_child.stopped || _child.terminal || !nativeGroupStopped() ||
                !SupervisorForkProtocol::validNumbers(slots) || follower<3 || reservation.fd()<3)
            return -ESTALE;
        if (int error=profileStatus(_inheritedImage.fd())) return error;
        if (int error=NativeStandardSnapshot::verifyFlags(follower,expectedFlags)) return error;
        FD task;
        if (!_captureIdentity || _captureIdentity->procRoot.fd()<3) return -EBADF;
        if (int error=NativeProc::openTask(_child.pid,_captureIdentity->procRoot.fd(),task)) return error;
        for (int slot:slots)
            if (int error=checkReservedSlot(_child,slot,task.fd(),-1,flags,reservation)) return error;
        return profileStatus(_inheritedImage.fd());
    }
    NativeWorkOutcome resumeInheritedTerminalRequest(const NativeWorkContext& budget) {
        if (!ownerThread() || !_child.stopped || _event || _held || _retired || !_creator ||
                !_creator->heldGeneration(_creatorStop)) return {-ESTALE};
        if (auto result=budget.checkpoint(); !result.succeeded()) return result;
        if (int error=profileStatus(_inheritedImage.fd())) return fail({error});
        if (auto check=budget.checkpoint(); !check.succeeded()) return fail(check);
        if (ptrace(PTRACE_CONT,_child.pid,nullptr,nullptr)<0) return fail({-errno});
        _child.stopped=false;
        return {};
    }
    // Private qualification only. Identify a blocking inherited receive
    // while the creator is held, without reading data or releasing the creator.
    NativeWorkOutcome holdInheritedReceive(const NativeWorkContext& budget, const ForkMemoryPair& pair, uint64_t operation, NativeSocketReceive::WaitAll& pending) {
        if (!ownerThread() || !_creator || _creator->_transferred.get()!=this ||
                !operation || _creator->_restoredOperation!=operation || !_creator->_restorationConfirmed ||
                !pair._inherited.captured || pair._inherited.verified || !_attached || _retired ||
                _event || _held || !_child.stopped || _child.terminal) return {-ESTALE};
        for (unsigned i=0; i<1024; ++i) {
            if (auto result=budget.checkpoint(); !result.succeeded()) return fail(result);
            if (!_creator->heldGeneration(_creatorStop)) return fail({-ESTALE});
            if (int error=profileStatus(_inheritedImage.fd())) return fail({error});
            if (auto check=budget.checkpoint(); !check.succeeded()) return fail(check);
            if (ptrace(PTRACE_SYSCALL,_child.pid,nullptr,nullptr)<0) return fail({-errno});
            _child.stopped=false;
            int status=0;
            if (auto result=nextSyscallStop(budget, status); !result.succeeded()) return fail(result);
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                _child.terminal=true;
                return fail({-ESRCH});
            }
            _child.stopped=WIFSTOPPED(status);
            const auto event=static_cast<unsigned>(status)>>16;
            if (int error=recordCreation(event,false,&_child)) return fail({error});
            if (!_child.stopped || event || WSTOPSIG(status)!=(SIGTRAP|0x80)) return fail({-EPROTO});
            _child.stopStatus=status;
            __ptrace_syscall_info info{};
            long count=ptrace(PTRACE_GET_SYSCALL_INFO,_child.pid,sizeof(info),&info);
            if (count<0) return fail({-errno});
            if (info.op==PTRACE_SYSCALL_INFO_EXIT) continue;
            if (info.op!=PTRACE_SYSCALL_INFO_ENTRY || info.arch!=AUDIT_ARCH_X86_64 ||
                    count<static_cast<long>(offsetof(__ptrace_syscall_info,entry.args)+sizeof(info.entry.args)))
                return fail({-EPROTO});
            if (info.entry.nr!=SYS_recvfrom || info.entry.args[3]!=MSG_WAITALL || !info.entry.args[2]) continue;
            int error=pending.capture(_child.lifetime.fd(),_child.pid,pair._inherited.cookies);
            if (error) return fail({error});
            if (!_creator->heldGeneration(_creatorStop)) return fail({-ESTALE});
            if (int error=profileStatus(_inheritedImage.fd())) return fail({error});
            return budget.checkpoint();
        }
        return fail({-E2BIG});
    }

    // Both leaders start stopped. Only the existing creator leader can run
    // between syscall stops. Never grant another exec, thread or fork here.
    NativeWorkOutcome serviceInheritedReceive(const NativeWorkContext& budget,
            const Generation& held, int image, NativeSocketReceive::WaitAll& pending,
            Generation& renewed) {
        auto* receiver=_transferred.get();
        if (!ownerThread() || _retired || !_attached || _creator || _offspring ||
                !heldGeneration(held) || !nativeGroupStopped() || !_nativeThreadsEnabled ||
                !_restorationConfirmed || !receiver || receiver->_creator!=this ||
                !heldGeneration(receiver->_creatorStop) || receiver->_event || receiver->_held ||
                !receiver->_attached || receiver->_retired || !receiver->nativeGroupStopped() ||
                receiver->_child.interruptPending || _child.interruptPending || renewed._session)
            return {-ESTALE};
        if (int error=receiver->profileStatus(receiver->_inheritedImage.fd())) return fail({error});
        bool complete=false;
        auto verify=[&] { return pending.recheck(receiver->_child.lifetime.fd(),receiver->_child.pid,complete); };
        if (int error=verify()) return fail({error});
        if (complete) return fail({-ESTALE});
        for (unsigned i=0;i<256;++i) {
            if (int error=nativeThreadsStatus()) return fail({error});
            if (int error=profileStatus(image)) return fail({error});
            if (int error=processLifetimeStatus(receiver->_child.lifetime.fd())) return fail({error});
            if (auto check=budget.checkpoint(); !check.succeeded()) return fail(check);
            if (ptrace(PTRACE_SYSCALL,_child.pid,nullptr,nullptr)<0) return fail({-errno});
            _held=_child.stopped=false;
            _lastResumed=_holdVersion;
            int status=0;
            if (auto result=nextSyscallStop(budget, status); !result.succeeded()) return fail(result);
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                _child.terminal=true;
                return fail({-ESRCH});
            }
            _child.stopped=WIFSTOPPED(status);
            const auto event=static_cast<unsigned>(status)>>16;
            if (int error=recordCreation(event,false,&_child)) return fail({error});
            if (!_child.stopped || event || WSTOPSIG(status)!=(SIGTRAP|0x80)) return fail({-EPROTO});
            _child.stopStatus=status;
            if (int error=pending.sample(complete)) return fail({error});
            if (!complete) continue;
            if (int error=verify()) return fail({error});
            if (!complete) return fail({-ESTALE});
            if (int error=nativeThreadsStatus()) return fail({error});
            if (int error=profileStatus(image)) return fail({error});
            if (auto check=budget.checkpoint(); !check.succeeded()) return fail(check);
            if (auto result=publishHold(renewed,status); !result.succeeded()) return result;
            receiver->_creatorStop=renewed;
            return {};
        }
        return fail({-E2BIG});
    }
#endif
public:
    NativeWorkOutcome continueInheritedImage(const NativeWorkContext& context) {
        if (!ownerThread()) return {-EPERM};
        if (!_attached || _retired) return {-EPIPE};
        if (!_creator || _event || _held || !_child.stopped || _child.capture != ForkCapture::Exported)
            return {-ESTALE};
        if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
        if (int error = profileStatus(_inheritedImage.fd())) return fail({error});
        if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
        if (ptrace(PTRACE_CONT, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
        _child.stopped = false;
        _child.capture = ForkCapture::Unavailable;
        return {};
    }
    // Acquire while this worker holds the exact event reservation. This is
    // not a launch/image grant. Guest sequences are not native generations.
    // Reholding an event must not mint another pair for the same image.
    NativeWorkOutcome acquireMemoryPair(const NativeWorkContext& context, const Generation& generation,
            int expectedImage, MemoryPair& output) {
        if (!ownerThread()) return {-EPERM};
        if (_retired || !_attached) return {-EPIPE};
        if (output.writer() >= 0 || output.reader() >= 0) return {-EBUSY};
        if (!heldGeneration(generation)) return {-ESTALE};
        if (!_captureIdentity) return {-EOPNOTSUPP};
        if (_capturedEvent == _event) return {-EALREADY};
        _capturedEvent = _event;
        try {
            const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            if (int error = NativeImageMemory::nonforcingPolicy()) return fail({error});
            constexpr size_t capacity = NativeProcessIdentity::statusCapacity;
            std::unique_ptr<char[]> buffer(new char[capacity]);
            FD directory;
            if (int error = captureDirectory(expectedImage, buffer.get(), capacity, directory)) return fail({error});
            MemoryPair candidate;
            if (auto result = openMemoryPair(budget, directory.fd(), candidate); !result.succeeded())
                return fail(result);
            if (int error = captureIdentityStatus(directory.fd(), buffer.get(), capacity)) return fail({error});
            if (int error = imageStatus(expectedImage, directory.fd())) return fail({error});
            if (!heldGeneration(generation)) return fail({-ESTALE});
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            candidate._generation = generation;
            output = std::move(candidate);
            return {};
        } catch (const std::bad_alloc&) { return fail({-ENOMEM}); }
    }
    // May request termination from another thread after external serialization.
    // Sending SIGKILL is not confirmation that events were drained/reaped.
    void requestRetirement() noexcept {
        // A forked copy closes its inherited handles but does not own cleanup.
        if (getpid() != _ownerProcess) return;
        if (_transferred) _transferred->requestRetirement();
        if (!_attached) return;
        if (_child.running() || (_offspring && _offspring->running())) _untrackedCreation = true;
        for (const auto& thread : _nativeThreads) if (thread.task.running()) _untrackedCreation = true;
        _retired = true;
        _held = false;
        issueKills();
    }
    NativeWorkOutcome retire(const NativeWorkContext& context = {}) {
        if (!ownerThread()) return {-EPERM};
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(5));
        if (_transferred) {
            if (auto result = _transferred->retire(budget); !result.succeeded()) {
                requestRetirement();
                return result;
            }
        }
        if (!_attached) return {_child.terminal ? 0 : -EPIPE};
        beginRetirement();
        for (;;) {
            bool complete = true;
            auto drain = [&](Subject& subject) -> int {
                if (subject.terminal) return 0;
                int status = 0;
                pid_t waited = waitpid(subject.pid, &status, __WALL | __WNOTHREAD | WNOHANG);
                if (waited < 0) {
                    if (errno == EINTR) { complete = false; return 0; }
                    return -errno;
                }
                if (waited == subject.pid && (WIFEXITED(status) || WIFSIGNALED(status))) {
                    subject.terminal = true;
                    if (subject.interruptPending && !subject.killIssued) {
                        _untrackedCreation = true;
                    }
                } else if (waited == subject.pid && WIFSTOPPED(status)) {
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR)
                    if (_waitDenied && &subject==&_child && subject.interruptPending &&
                        WSTOPSIG(status)==SIGTRAP && (unsigned(status)>>16)==PTRACE_EVENT_STOP)
                        _waitStopObserved=true;
#endif
                    if (WSTOPSIG(status) == SIGTRAP && static_cast<unsigned>(status) >> 16 == PTRACE_EVENT_EXIT) {
                        if (int error = continueExit(subject)) return error;
                    } else {
                        subject.stopped = true;
                        subject.interruptPending = false;
                        const int creation = recordCreation(static_cast<unsigned>(status) >> 16, false, &subject);
                        if (creation && creation != -EOPNOTSUPP) _untrackedCreation = true;
                    }
                }
                if (!subject.terminal) complete = false;
                return 0;
            };
            if (int error = drain(_child)) return {error};
            if (_offspring) if (int error = drain(*_offspring)) return {error};
            if (_rejected) if (int error = drain(*_rejected)) return {error};
            for (auto& thread : _nativeThreads) if (int error = drain(thread.task)) return {error};
            if (_untrackedCreation || retirementQuiescent()) issueKills();
            // Failure to pin an automatically traced creation requires the
            // owning worker to exit, so EXITKILL can retire that unknown task.
            if (complete && _untrackedCreation) return {-EUCLEAN};
            if (complete) { _attached = false; return {}; }
            if (auto error = budget.checkpoint(); !error.succeeded()) return error;
            (void)poll(nullptr, 0, budget.pollTimeoutMilliseconds());
        }
    }
};
}
