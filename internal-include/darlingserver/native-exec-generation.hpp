// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <darlingserver/native-fork-entry.hpp>
#include <darlingserver/native-work.hpp>
#include <darlingserver/native-image-memory.hpp>
#include <darlingserver/native-process-identity.hpp>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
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
private:
    struct Subject { pid_t pid; FD lifetime; bool terminal = false; };
    Subject _child;
    FD _parent;
    const pid_t _ownerProcess;
    const pid_t _ownerThread;
    const std::shared_ptr<const Session> _session;
    const std::optional<CaptureIdentity> _captureIdentity;
    std::optional<Subject> _offspring;
    enum class Birth { Direct, AwaitingReport, Matched };
    Birth _birth = Birth::Direct;
    static constexpr unsigned long traceOptions = PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD |
            PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK;
    bool _untrackedCreation = false;
    bool _attached = false, _retired = false, _held = false, _stopped = false;
    bool _exitPendingReap = false;
    bool _interruptPending = false, _killIssued = false;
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
        if (!subject.terminal && subject.lifetime.fd() >= 0)
            (void)syscall(SYS_pidfd_send_signal, subject.lifetime.fd(), SIGKILL, nullptr, 0);
    }
    NativeWorkOutcome fail(NativeWorkOutcome error) noexcept {
        beginRetirement();
        return error;
    }
    int recordCreation(unsigned event, bool startup = false) noexcept {
        if (event != PTRACE_EVENT_CLONE && event != PTRACE_EVENT_FORK && event != PTRACE_EVENT_VFORK) return 0;
        _untrackedCreation = true;
        if (_offspring) return -EUCLEAN;
        unsigned long created = 0;
        if (ptrace(PTRACE_GETEVENTMSG, _child.pid, nullptr, &created) < 0) return -errno;
        if (created <= 1 || created > static_cast<unsigned long>(std::numeric_limits<pid_t>::max())) return -EPROTO;
        FD pin(static_cast<int>(syscall(SYS_pidfd_open, static_cast<pid_t>(created), 0)));
        if (pin.fd() < 0) return -errno;
        if (int error = moveAboveStdio(pin)) return error;
        _offspring.emplace(Subject{static_cast<pid_t>(created), std::move(pin), false});
        _untrackedCreation = false;
        return startup && event == PTRACE_EVENT_FORK ? 0 : -EOPNOTSUPP;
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
        _stopped = WIFSTOPPED(status);
        const auto event = static_cast<unsigned>(status) >> 16;
        if (int error = recordCreation(event, true)) return fail({error});
        if (!_stopped || WSTOPSIG(status) != SIGTRAP || event != PTRACE_EVENT_FORK || !_offspring)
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
    void issueKills() noexcept {
        _killIssued = true;
        kill(_child);
        if (_offspring) kill(*_offspring);
    }
    void beginRetirement() noexcept {
        if (_retired || !_attached) return;
        _retired = true;
        _held = false;
        if (_child.terminal || _exitPendingReap) return;
        if (_stopped) { issueKills(); return; }
        if (_interruptPending) return;
        // Stop first so a queued creation event cannot be lost behind our kill.
        if (ptrace(PTRACE_INTERRUPT, _child.pid, nullptr, nullptr) == 0) _interruptPending = true;
        else { _untrackedCreation = true; issueKills(); }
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
    NativeWorkOutcome nextEvent(const NativeWorkContext& budget, int& status, const Subject& subject) {
        for (;;) {
            if (auto error = budget.checkpoint(); !error.succeeded()) return error;
            if (int error = processLifetimeStatus(_parent.fd())) return {error};
            const pid_t waited = waitpid(subject.pid, &status, __WALL | __WNOTHREAD | WNOHANG);
            if (waited < 0) {
                if (errno == EINTR) continue;
                return {-errno};
            }
            if (waited == subject.pid) return {};
            pollfd lifetime{subject.lifetime.fd(), POLLIN, 0};
            if (poll(&lifetime, 1, budget.pollTimeoutMilliseconds()) < 0 && errno != EINTR) return {-errno};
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
        return _held && _stopped && generation._session == _session &&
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
    int captureIdentityStatus(int directory, char* buffer, size_t capacity) const {
        std::string_view record;
        if (int error = NativeProc::readRecord("status", buffer, capacity, record, directory)) return error;
        if (int error = observerStatus(record)) return error;
        const auto& identity = *_captureIdentity;
        if (int error = NativeProcessIdentity::credentials(record, identity.uid, identity.gid, identity.groups)) return error;
        if (identity.singleTask) {
            // The ptrace owner holds this exact task. Check the native limit
            // independently at exec, completion and the kernel exit stop.
            int nnp = 0;
            if (!identity.uid || ExecNativeObservers::field(record, "NoNewPrivs:", nnp) || nnp != 1)
                return -EPERM;
            struct rlimit tasks{};
            if (prlimit(_child.pid, RLIMIT_NPROC, nullptr, &tasks)) return -errno;
            if (tasks.rlim_cur || tasks.rlim_max) return -EPERM;
        }
        return NativeProcessIdentity::matchUserNamespace(directory, identity.userNamespace.fd());
    }
    int observerStatus(std::string_view record) const {
        int pid, tgid, parent, tracer, threads, expectedParent;
        if (ExecNativeObservers::field(record, "Pid:", pid) ||
                ExecNativeObservers::field(record, "Tgid:", tgid) ||
                ExecNativeObservers::field(record, "PPid:", parent) ||
                ExecNativeObservers::field(record, "TracerPid:", tracer) ||
                ExecNativeObservers::field(record, "Threads:", threads)) return -EPROTO;
        if (int error = ExecNativeObservers::lifetimePid(_parent.fd(), expectedParent)) return error;
        if (pid != _child.pid || tgid != _child.pid || parent != expectedParent) return -ESTALE;
        if (tracer != _ownerThread) return -EPERM;
        return threads == 1 ? 0 : -EBUSY;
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
        FD directory;
        if (int error = observerDirectory(buffer, capacity, directory)) return error;
        if (int error = imageStatus(expectedImage, directory.fd())) return error;
        if (int error = captureIdentityStatus(directory.fd(), buffer, capacity)) return error;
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
        if (_offspring || _birth == Birth::AwaitingReport) return {-EALREADY};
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
        if (_offspring) return {-EBUSY};
        if (!heldGeneration(held)) return {-ESTALE};
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        for (unsigned stops = 0; stops < 256; ++stops) {
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            if (int error = profileStatus(expectedImage)) return fail({error});
            if (ptrace(PTRACE_SYSCALL, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
            _held = _stopped = false;
            _lastResumed = _holdVersion;
            int status = 0;
            if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                _child.terminal = true;
                return fail({-ESRCH});
            }
            _stopped = WIFSTOPPED(status);
            const auto event = static_cast<unsigned>(status) >> 16;
            if (int error = recordCreation(event)) return fail({error});
            if (!_stopped || event || WSTOPSIG(status) != (SIGTRAP | 0x80)) return fail({-EPROTO});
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
            _stopped = false;
            if (auto result = awaitStoppedFork(budget); !result.succeeded()) return result;
            if (int error = profileStatus(expectedImage)) return fail({error});
            return {};
        }
        return fail({-E2BIG});
    }
    // Compare retained kernel pidfds while both tasks are stopped. Numeric
    // PIDs and descriptor possession alone never establish a birth relationship.
    int matchHeldFork(int creator, int child) const noexcept {
        if (!ownerThread()) return -EPERM;
        if (!_attached || _retired) return -EPIPE;
        if (!_stopped || !_offspring || _held || _birth == Birth::AwaitingReport) return -ESTALE;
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
        if (_birth != Birth::Direct || _event || _stopped || _offspring) return {-EALREADY};
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        if (auto result = awaitStoppedFork(budget); !result.succeeded()) return result;
        if (ptrace(PTRACE_DETACH, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
        _parent = std::move(_child.lifetime);
        _child = std::move(*_offspring);
        _offspring.reset();
        _birth = Birth::AwaitingReport;
        if (int error = processLifetimeStatus(_parent.fd())) return fail({error});
        if (ptrace(PTRACE_CONT, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
        _stopped = false;
        return {};
    }
    // Match a separate launch report before the loader can be released.
    // A matching tracer number alone cannot establish a kernel birth event.
    int matchStartupFork(int launcherPin, pid_t launcher, int initPin, pid_t init) {
        if (!ownerThread()) return -EPERM;
        if (!_attached || _retired) return -EPIPE;
        if (_birth != Birth::AwaitingReport || _event || _stopped) return -ESTALE;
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
        if (_held) return {-EBUSY};
        if (_offspring) return {-EBUSY};
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        for (;;) {
            int status = 0;
            if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                _child.terminal = true;
                return fail({-ESRCH});
            }
            const unsigned event = static_cast<unsigned>(status) >> 16;
            _stopped = WIFSTOPPED(status);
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
        if (ptrace(PTRACE_INTERRUPT, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
        _interruptPending = true;
        int status = 0;
        if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            _child.terminal = true;
            return fail({-ESRCH});
        }
        _stopped = WIFSTOPPED(status);
        const unsigned event = static_cast<unsigned>(status) >> 16;
        if (int error = recordCreation(event)) return fail({error});
        // An exec stop is a new mm, including re-exec of the same ELF inode.
        if (event == PTRACE_EVENT_EXEC) return fail({-ESTALE});
        if (!_stopped || WSTOPSIG(status) != SIGTRAP || event != PTRACE_EVENT_STOP)
            return fail({-EPROTO});
        _interruptPending = false;
        if (int error = profileStatus(expectedImage)) return fail({error});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        return publishHold(output, status);
    }
    int resume(const Generation& generation) noexcept {
        if (!ownerThread()) return -EPERM;
        if (_retired || !_attached) return -EPIPE;
        if (!_held || generation._session != _session || generation._event != _event ||
                generation._hold != _holdVersion) return -ESTALE;
        if (int error = processLifetimeStatus(_parent.fd())) { beginRetirement(); return error; }
        if (int error = processLifetimeStatus(_child.lifetime.fd())) { beginRetirement(); return error; }
        if (ptrace(PTRACE_CONT, _child.pid, nullptr, nullptr) < 0) {
            const int error = -errno; beginRetirement(); return error;
        }
        _held = false;
        _stopped = false;
        _lastResumed = _holdVersion;
        return 0;
    }
    // Observe a bounded syscall-entry/exit pair after the owner has armed its
    // causal gate while held. Metadata only; no syscall arguments are decoded.
    // Success leaves the actual error-return stop held under a fresh ticket.
    NativeWorkOutcome waitExecFailure(const NativeWorkContext& context, const Generation& held,
            int expectedImage, int expectedErrno, ExecFailure& output, Generation& heldAfter) {
        if (!ownerThread()) return {-EPERM};
        if (_retired || !_attached) return {-EPIPE};
        if (!heldGeneration(held)) return {-ESTALE};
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
                _held = false; _stopped = false;
                int status = 0;
                if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
                if (WIFEXITED(status) || WIFSIGNALED(status)) {
                    _child.terminal = true; return fail({-ESRCH});
                }
                _stopped = WIFSTOPPED(status);
                const unsigned event = static_cast<unsigned>(status) >> 16;
                if (int error = recordCreation(event)) return fail({error});
                if (!_stopped || event || WSTOPSIG(status) != (SIGTRAP | 0x80)) return fail({-EPROTO});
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
        if (_offspring) return {-EBUSY};
        if (_held || resumed._session != _session || resumed._event != _event ||
                !resumed._event || resumed._hold != _lastResumed) return {-ESTALE};
        try {
            const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
            int status = 0;
            if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
            if (!WIFEXITED(status) && !WIFSIGNALED(status)) {
                _stopped = WIFSTOPPED(status);
                if (int error = recordCreation(static_cast<unsigned>(status) >> 16)) return fail({error});
                return fail({-EPROTO});
            }
            _child.terminal = true; _attached = false; _retired = true;
            output = status; return {};
        } catch (const std::bad_alloc&) { return fail({-ENOMEM}); }
    }
    // Inspect the pinned Linux identity while the kernel still has the
    // task's credentials, executable and namespace. A terminal check sends
    // SIGKILL at the original hold and must never resume guest instructions.
    enum class ExitMode { Execute, Terminate };
    template<class Validate>
    NativeWorkOutcome finishObserved(const NativeWorkContext& context, const Generation& held,
            int image, ExitMode mode, int& output, Validate validate) {
        if (!ownerThread()) return {-EPERM};
        if (!_attached || _retired) return {-EPIPE};
        if (!heldGeneration(held)) return {-ESTALE};
        if (!_captureIdentity) return fail({-EPERM});
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(15));
        if (int error = profileStatus(image)) return fail({error});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        // SETOPTIONS replaces the complete mask. Preserve EXITKILL and all
        // creation events, including those we must reject and drain.
        if (ptrace(PTRACE_SETOPTIONS, _child.pid, nullptr, traceOptions | PTRACE_O_TRACEEXIT) < 0)
            return fail({-errno});
        if (int error = validate()) return fail({error});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        if (mode == ExitMode::Terminate) {
            if (syscall(SYS_pidfd_send_signal, _child.lifetime.fd(), SIGKILL, nullptr, 0)) return fail({-errno});
            _killIssued = true;
            _held = _stopped = false;
        } else if (mode == ExitMode::Execute) {
            if (int error = resume(held)) return fail({error});
        } else return fail({-EINVAL});
        int status = 0;
        if (auto error = nextEvent(budget, status); !error.succeeded()) return fail(error);
        if (!WIFSTOPPED(status)) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                _child.terminal = true;
                _attached = false;
                _retired = true;
            }
            return fail({-EPROTO});
        }
        _stopped = true;
        const unsigned event = static_cast<unsigned>(status) >> 16;
        if (int error = recordCreation(event)) return fail({error});
        if (event != PTRACE_EVENT_EXIT || WSTOPSIG(status) != SIGTRAP) return fail({-EPROTO});
        unsigned long announced = 0;
        int error = ptrace(PTRACE_GETEVENTMSG, _child.pid, nullptr, &announced) < 0 ? -errno : profileStatus(image);
        // The kernel has already committed to exit. Complete that exit even
        // when identity verification failed. No other stop is continued.
        if (ptrace(PTRACE_CONT, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
        _stopped = false;
        _exitPendingReap = true;
        if (auto result = nextEvent(budget, status); !result.succeeded()) return fail(result);
        if (!WIFEXITED(status) && !WIFSIGNALED(status)) return fail({-EPROTO});
        _child.terminal = true;
        _attached = false;
        _retired = true;
        if (error) return {error};
        if (announced != static_cast<unsigned>(status) ||
                (mode == ExitMode::Terminate && (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL)))
            return {-EPROTO};
        if (auto result = budget.checkpoint(); !result.succeeded()) return result;
        output = status;
        return {};
    }
    int heldObservation(HeldObservation& output) const noexcept {
        if (!ownerThread()) return -EPERM;
        if (!_attached || _retired) return -EPIPE;
        if (!_held || !_stopped || !_event || _lastFormerThread <= 0) return -ESTALE;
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
        if (!WIFSTOPPED(_heldStatus) || WSTOPSIG(_heldStatus) != SIGTRAP ||
                (static_cast<unsigned>(_heldStatus) >> 16) != PTRACE_EVENT_STOP) return {-EPROTO};
        try {
            if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
            if (int error = profileStatus(expectedImage)) return fail({error});
            if (auto error = context.checkpoint(); !error.succeeded()) return fail(error);
            if (ptrace(PTRACE_DETACH, _child.pid, nullptr, nullptr) < 0) return fail({-errno});
            observedWaitStatus = _heldStatus;
            _attached = false; _retired = true; _held = false; _stopped = false;
            return {};
        } catch (const std::bad_alloc&) { return fail({-ENOMEM}); }
    }
    // Bind an already held reservation to an enclosing service's independent
    // record. This is not a tracer-number exception to generic inspection.
    int validateHeldForLaunch(const Generation& generation, const LaunchBinding& launch) const {
        if (!ownerThread()) return -EPERM;
        if (_retired || !_attached) return -EPIPE;
        if (!heldGeneration(generation)) return -ESTALE;
        if (!_captureIdentity || launch.child != _child.pid) return -ESTALE;
        const auto& recorded = *_captureIdentity;
        const auto& selected = launch.identity;
        if (recorded.uid != selected.uid || recorded.gid != selected.gid || recorded.groups != selected.groups ||
                recorded.singleTask != selected.singleTask ||
                launch.launcher.uid != selected.uid || launch.launcher.gid != selected.gid) return -ESTALE;
        if (int error = ExecNativeObservers::matchProcessPins(_parent.fd(), launch.parentPin, launch.launcher.pid)) return error;
        if (int error = ExecNativeObservers::matchProcessPins(_child.lifetime.fd(), launch.childPin, launch.child)) return error;
        if (int error = ExecNativeObservers::Detail::inspectTask(launch.parentPin, launch.launcher.pid, 0,
                ExecNativeObservers::ThreadPolicy::Server)) return error;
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
    int validateIssuedPair(const Generation& generation, const MemoryPair& pair) const noexcept {
        if (!ownerThread()) return -EPERM;
        if (_retired || !_attached) return -EPIPE;
        if (!heldGeneration(generation) || _capturedEvent != _event ||
                pair._generation._session != _session || pair._generation._event != _event ||
                pair._generation._hold != _holdVersion || pair.writer() < 3 || pair.reader() < 3) return -ESTALE;
        return 0;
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
            candidate._writer = FD(openat(directory.fd(), "mem", O_WRONLY | O_NOFOLLOW | O_CLOEXEC));
            if (candidate.writer() < 0) return fail({-errno});
            if (int error = moveAboveStdio(candidate._writer)) return fail({error});
            if (int error = NativeImageMemory::validate(candidate.writer(), O_WRONLY)) return fail({error});
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            candidate._reader = FD(openat(directory.fd(), "mem", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
            if (candidate.reader() < 0) return fail({-errno});
            if (int error = moveAboveStdio(candidate._reader)) return fail({error});
            if (int error = NativeImageMemory::validate(candidate.reader(), O_RDONLY)) return fail({error});
            struct stat writer{}, reader{};
            if (fstat(candidate.writer(), &writer) || fstat(candidate.reader(), &reader)) return fail({-errno});
            if (writer.st_dev != reader.st_dev || writer.st_ino != reader.st_ino) return fail({-ESTALE});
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
        if (!_attached) return;
        if (!_stopped && !_child.terminal && !_exitPendingReap) _untrackedCreation = true;
        _retired = true;
        _held = false;
        issueKills();
    }
    NativeWorkOutcome retire(const NativeWorkContext& context = {}) {
        if (!ownerThread()) return {-EPERM};
        if (!_attached) return {_child.terminal ? 0 : -EPIPE};
        beginRetirement();
        const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + std::chrono::seconds(5));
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
                    if (&subject == &_child && _interruptPending && !_killIssued)
                        _untrackedCreation = true;
                } else if (waited == subject.pid && WIFSTOPPED(status)) {
                    if (WSTOPSIG(status) == SIGTRAP && static_cast<unsigned>(status) >> 16 == PTRACE_EVENT_EXIT) {
                        // A cancellation can leave a kernel exit stop queued.
                        // This event cannot return to user space.
                        if (ptrace(PTRACE_CONT, subject.pid, nullptr, nullptr) < 0 && errno != ESRCH) return -errno;
                        if (&subject == &_child) {
                            _interruptPending = _stopped = false;
                            _exitPendingReap = true;
                        }
                    } else if (&subject == &_child) {
                        _stopped = true;
                        _interruptPending = false;
                        const int creation = recordCreation(static_cast<unsigned>(status) >> 16);
                        if (creation && creation != -EOPNOTSUPP) _untrackedCreation = true;
                        issueKills();
                    } else {
                        // Cancellation can leave the pinned child's initial
                        // auto-attach stop queued. It is not a further birth.
                        const auto event = static_cast<unsigned>(status) >> 16;
                        if (event && !(event == PTRACE_EVENT_STOP && WSTOPSIG(status) == SIGTRAP))
                            _untrackedCreation = true;
                        kill(subject);
                    }
                }
                if (!subject.terminal) complete = false;
                return 0;
            };
            if (int error = drain(_child)) return {error};
            if (_offspring) if (int error = drain(*_offspring)) return {error};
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
