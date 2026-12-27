// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <darlingserver/native-work.hpp>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <limits>
#include <optional>

namespace DarlingServer {
// The launch owner must hold a private pre-exec gate until prepare succeeds.
// This object owns wait/ptrace on one worker thread. No other reaper may
// consume these events, including preinspection through seize. The trusted
// gate/reap owner must prevent exit/reap/PID reuse during numeric seize.
// It provides event evidence, never image authority.
class NativeExecGenerationObserver final {
    struct Session {};
public:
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
private:
    struct Subject { pid_t pid; FD lifetime; bool terminal = false; };
    Subject _child;
    FD _parent;
    const pid_t _ownerProcess;
    const pid_t _ownerThread;
    const std::shared_ptr<const Session> _session;
    std::optional<Subject> _unexpected;
    bool _untrackedCreation = false;
    bool _attached = false, _retired = false, _held = false, _stopped = false;
    bool _interruptPending = false, _killIssued = false;
    uint64_t _event = 0;
    uint64_t _holdVersion = 0, _lastResumed = 0;
    NativeExecGenerationObserver(FD child, pid_t pid, FD parent):
        _child{pid, std::move(child), false}, _parent(std::move(parent)),
        _ownerProcess(getpid()), _ownerThread(static_cast<pid_t>(syscall(SYS_gettid))),
        _session(std::make_shared<Session>()) {}
    bool ownerThread() const noexcept { return getpid() == _ownerProcess && syscall(SYS_gettid) == _ownerThread; }
    static void kill(Subject& subject) noexcept {
        if (!subject.terminal && subject.lifetime.fd() >= 0)
            (void)syscall(SYS_pidfd_send_signal, subject.lifetime.fd(), SIGKILL, nullptr, 0);
    }
    NativeWorkOutcome fail(NativeWorkOutcome error) noexcept {
        beginRetirement();
        return error;
    }
    int recordCreation(unsigned event) noexcept {
        if (event != PTRACE_EVENT_CLONE && event != PTRACE_EVENT_FORK && event != PTRACE_EVENT_VFORK) return 0;
        _untrackedCreation = true;
        if (_unexpected) return -EUCLEAN;
        unsigned long created = 0;
        if (ptrace(PTRACE_GETEVENTMSG, _child.pid, nullptr, &created) < 0) return -errno;
        if (created <= 1 || created > static_cast<unsigned long>(std::numeric_limits<pid_t>::max())) return -EPROTO;
        FD pin(static_cast<int>(syscall(SYS_pidfd_open, static_cast<pid_t>(created), 0)));
        if (pin.fd() < 0) return -errno;
        if (int error = moveAboveStdio(pin)) return error;
        _unexpected.emplace(Subject{static_cast<pid_t>(created), std::move(pin), false});
        _untrackedCreation = false;
        return -EOPNOTSUPP;
    }
    void issueKills() noexcept {
        _killIssued = true;
        kill(_child);
        if (_unexpected) kill(*_unexpected);
    }
    void beginRetirement() noexcept {
        if (_retired || !_attached) return;
        _retired = true;
        _held = false;
        if (_child.terminal) return;
        if (_stopped) { issueKills(); return; }
        if (_interruptPending) return;
        // Stop first so a queued creation event cannot be lost behind our kill.
        if (ptrace(PTRACE_INTERRUPT, _child.pid, nullptr, nullptr) == 0) _interruptPending = true;
        else { _untrackedCreation = true; issueKills(); }
    }
    int imageStatus(int expected) const noexcept {
        struct stat selected{}, actual{};
        if (fstat(expected, &selected)) return -errno;
        if (!S_ISREG(selected.st_mode)) return -EINVAL;
        char path[64];
        const int size = snprintf(path, sizeof(path), "/proc/%d/exe", _child.pid);
        if (size < 0 || static_cast<size_t>(size) >= sizeof(path)) return -EOVERFLOW;
        FD image(open(path, O_PATH | O_CLOEXEC));
        if (image.fd() < 0) return -errno;
        if (fstat(image.fd(), &actual)) return -errno;
        if (selected.st_dev != actual.st_dev || selected.st_ino != actual.st_ino) return -ESTALE;
        if (int error = processLifetimeStatus(_parent.fd())) return error;
        return processLifetimeStatus(_child.lifetime.fd());
    }
    NativeWorkOutcome nextEvent(const NativeWorkContext& budget, int& status) {
        for (;;) {
            if (auto error = budget.checkpoint(); !error.succeeded()) return error;
            if (int error = processLifetimeStatus(_parent.fd())) return {error};
            const pid_t waited = waitpid(_child.pid, &status, __WALL | __WNOTHREAD | WNOHANG);
            if (waited < 0) {
                if (errno == EINTR) continue;
                return {-errno};
            }
            if (waited == _child.pid) return {};
            pollfd lifetime{_child.lifetime.fd(), POLLIN, 0};
            if (poll(&lifetime, 1, budget.pollTimeoutMilliseconds()) < 0 && errno != EINTR) return {-errno};
        }
    }
    NativeWorkOutcome publishHold(Generation& output) {
        if (_holdVersion == UINT64_MAX) return fail({-EOVERFLOW});
        ++_holdVersion;
        _held = true;
        output = Generation(_session, _event, _holdVersion);
        return {};
    }
public:
    NativeExecGenerationObserver(const NativeExecGenerationObserver&) = delete;
    NativeExecGenerationObserver& operator=(const NativeExecGenerationObserver&) = delete;
    // Destruction requests termination only. The worker must explicitly
    // retire/drain first, or exit so EXITKILL also covers unknown descendants.
    ~NativeExecGenerationObserver() { requestRetirement(); }

    // Inputs belong to the independent launch record. Inspection rejects
    // visible observers; it cannot establish historical launch confinement.
    static int prepare(FD childPin, pid_t child, FD parentPin, pid_t parent,
            std::unique_ptr<NativeExecGenerationObserver>& output) {
        if (output) return -EBUSY;
        if (child <= 1 || child == getpid() || parent <= 0) return -EINVAL;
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
        try { owned.reset(new NativeExecGenerationObserver(std::move(childPin), child, std::move(parentPin))); }
        catch (const std::bad_alloc&) { return -ENOMEM; }
        const unsigned long options = PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL |
            PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK;
        if (ptrace(PTRACE_SEIZE, child, nullptr, options) < 0) return -errno;
        owned->_attached = true;
        // A refusal after seize requests SIGKILL; it does not report a reap.
        // The launch owner retains cleanup responsibility on its worker.
        if (int error = processLifetimeStatus(owned->_parent.fd())) return error;
        if (int error = ExecNativeObservers::lifetimePid(owned->_child.lifetime.fd(), actual, parent)) return error;
        if (actual != child) return -ESTALE;
        output = std::move(owned);
        return 0;
    }
    NativeWorkOutcome waitExec(const NativeWorkContext& context, int expectedImage, Generation& output) {
        if (!ownerThread()) return {-EPERM};
        if (!_attached || _retired) return {-EPIPE};
        if (_held) return {-EBUSY};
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
            if (int error = imageStatus(expectedImage)) return fail({error});
            if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
            if (_event == UINT64_MAX) return fail({-EOVERFLOW});
            ++_event;
            return publishHold(output);
        }
    }
    // Reacquire a stop for the exact last resumed exec generation. The
    // worker must keep this stop held throughout any later reviewed capture.
    NativeWorkOutcome hold(const NativeWorkContext& context, const Generation& resumed,
            int expectedImage, Generation& output) {
        if (!ownerThread()) return {-EPERM};
        if (!_attached || _retired) return {-EPIPE};
        if (_held) return {-EBUSY};
        if (!resumed._event || resumed._session != _session || resumed._event != _event ||
                resumed._hold != _lastResumed) return {-ESTALE};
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
        if (int error = imageStatus(expectedImage)) return fail({error});
        if (auto error = budget.checkpoint(); !error.succeeded()) return fail(error);
        return publishHold(output);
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
    // May request termination from another thread after external serialization.
    // Sending SIGKILL is not confirmation that events were drained/reaped.
    void requestRetirement() noexcept {
        // A forked copy closes its inherited handles but does not own cleanup.
        if (getpid() != _ownerProcess) return;
        if (!_attached) return;
        if (!_stopped && !_child.terminal) _untrackedCreation = true;
        _retired = true;
        _held = false;
        issueKills();
    }
    NativeWorkOutcome retire(const NativeWorkContext& context = {}) {
        if (!ownerThread()) return {-EPERM};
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
                    if (&subject == &_child) {
                        _stopped = true;
                        _interruptPending = false;
                        const int creation = recordCreation(static_cast<unsigned>(status) >> 16);
                        if (creation && creation != -EOPNOTSUPP) _untrackedCreation = true;
                        issueKills();
                    } else {
                        if ((static_cast<unsigned>(status) >> 16) != 0) _untrackedCreation = true;
                        kill(subject);
                    }
                }
                if (!subject.terminal) complete = false;
                return 0;
            };
            if (int error = drain(_child)) return {error};
            if (_unexpected) if (int error = drain(*_unexpected)) return {error};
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
