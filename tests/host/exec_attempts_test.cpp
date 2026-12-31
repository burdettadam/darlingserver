// SPDX-License-Identifier: GPL-3.0-or-later
// Executes actual Process checkout/cancellation/check-in/death and Checkout RPC
// bodies with native pipes and controlled monitor dispatch. The task/thread
// adapters observe lifecycle effects; they do not qualify guest credentials.
#include "../../internal-include/darlingserver/native-context-owners.hpp"
#include "../../internal-include/darlingserver/exec-replacement-admission.hpp"
#include "../../include/darlingserver/exec-transition.h"
#include <darlingserver/exec-routing.hpp>
#include <darlingserver/exec-publication.hpp>
#include <darlingserver/exec-transaction.hpp>
#include <darlingserver/supervisor-memory-protocol.hpp>
#include <condition_variable>
#include <chrono>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <unistd.h>
#include "../../internal-include/darlingserver/blocking-work.hpp"
#include "../../internal-include/darlingserver/native-work.hpp"
#include "../../internal-include/darlingserver/prepared-kernel-work.hpp"
#include "process-filesystem-stubs/darlingserver/observed-lock.hpp"
#if EXEC_READABLE_OBJECT
#include <darlingserver/readable-object.hpp>
#include <darlingserver/exec-registration.hpp>
#endif

#if EXEC_SELECTED_CHECKOUT_RENAMED
#define noteExecCheckout noteSelectedExecCheckout
#endif

thread_local unsigned processLockDepth = 0, threadLockDepth = 0, credentialLockDepth = 0;
static thread_local std::function<void()> duringCaptureStatus;
struct ExecObservedMutex: DarlingServer::ObservedMutex {
    using ObservedMutex::ObservedMutex;
    void observe() {
        if (processLockDepth && threadLockDepth && duringCaptureStatus) duringCaptureStatus();
    }
    void lock_shared() { ObservedMutex::lock_shared(); observe(); }
    bool try_lock_shared() {
        if (!ObservedMutex::try_lock_shared()) return false;
        observe(); return true;
    }
};

static std::atomic<bool> failAllocation{false};
static std::atomic<unsigned> allocationFailureCountdown{0};
static thread_local std::function<void()>* allocationObserver = nullptr;
__attribute__((noinline)) void* operator new(std::size_t size) {
    if (auto* observer = std::exchange(allocationObserver, nullptr)) (*observer)();
    if (failAllocation.exchange(false)) throw std::bad_alloc();
    if (allocationFailureCountdown != 0 && allocationFailureCountdown.fetch_sub(1) == 1)
        throw std::bad_alloc();
    if (void* memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* pointer) noexcept { std::free(pointer); }
__attribute__((noinline)) void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }

#if EXEC_READABLE_OBJECT
static int observedCloseFD = -1;
static std::function<void()> duringObservedClose;
extern "C" int __real_close(int);
extern "C" int __wrap_close(int descriptor) {
    if (descriptor == observedCloseFD && duringObservedClose) {
        observedCloseFD = -1;
        auto observe = std::move(duringObservedClose);
        duringObservedClose = {};
        observe();
    }
    return __real_close(descriptor);
}
#endif

struct dtape_credentials_t {
    uint32_t real_uid = 1001, effective_uid = 1001, saved_uid = 1001;
    uint32_t real_gid = 1001, effective_gid = 1001, saved_gid = 1001;
};
static constexpr unsigned dtape_exec_credential_policy_ordinary = 1, dtape_exec_credential_policy_trusted_set_id = 2;
struct dtape_exec_credential_plan_t {
    unsigned selected = 0, policy = dtape_exec_credential_policy_ordinary;
    bool operator==(const dtape_exec_credential_plan_t& other) const noexcept {
        return selected == other.selected && policy == other.policy;
    }
};
enum dtape_credential_status_t {
    dtape_credential_success, dtape_credential_invalid,
    dtape_credential_denied, dtape_credential_unsupported
};
static constexpr uint32_t dserver_credential_get = 0, dserver_credential_seteuid = 2;
static constexpr unsigned DSERVER_GROUPS_MAX = 16;
struct dtape_task_t {
    void* context = nullptr;
    unsigned generation = 0;
    dtape_credentials_t ids;
    bool tainted = true, blocked = false, locked = false;
    unsigned ordinaryExecCommits = 0, planned = 0, waits = 0, retains = 0, releases = 0;
    unsigned ipcRetirements = 0;
};
struct dtape_thread_t { unsigned retains = 0, releases = 0; void* context = nullptr; };
struct dtape_semaphore_t { std::atomic<unsigned> wakes{0}; unsigned destroys = 0; };
using dserver_rpc_architecture_t = int;
static std::vector<std::unique_ptr<dtape_task_t>> tasks;
static std::vector<std::unique_ptr<dtape_thread_t>> threads;
static std::vector<std::unique_ptr<dtape_semaphore_t>> semaphores;
static std::function<void()> duringTaskRelease;
static std::function<void()> duringCredentialWait;
static std::function<void(const char*)> duringNativeCreate;
static std::function<void(const char*)> duringNativeDispose;
static unsigned nativeCreateCalls = 0, failNativeCreateAt = 0;
static bool retainCreatedContexts = false;
#if EXEC_PROTOCOL
static void disposeThreadContext(void*, dtape_thread_t*);
#endif
static bool nativeCreationFails(const char* kind) {
    ++nativeCreateCalls;
    if (duringNativeCreate) duringNativeCreate(kind);
    return failNativeCreateAt != 0 && nativeCreateCalls == failNativeCreateAt;
}
static dtape_task_t* dtape_task_create(dtape_task_t* parent, int, void* context, int) {
    if (nativeCreationFails("task")) return nullptr;
    tasks.push_back(std::make_unique<dtape_task_t>());
    tasks.back()->context = context;
    if (retainCreatedContexts) ++tasks.back()->retains;
    tasks.back()->generation = parent ? parent->generation + 1 : 0;
    if (parent) { tasks.back()->ids = parent->ids; tasks.back()->tainted = parent->tainted; }
    return tasks.back().get();
}
// Only the protected publication control may request isolated construction.
static bool expectIsolation = false;
[[maybe_unused]] static dtape_task_t* dtape_task_create_restricted_exec(dtape_task_t* parent, int pid, void* context, int arch) {
    if (!expectIsolation) std::abort();
    expectIsolation = false;
    return dtape_task_create(parent, pid, context, arch);
}
// Observe calls into the ordinary credential effect. This adapter deliberately
// does not reimplement saved-ID or taint rules; task-credentials has its own tests.
static bool dtape_task_apply_exec_credentials_locked(dtape_task_t*,
        const dtape_exec_credential_plan_t*, bool*) {
    std::abort(); // The fixture refuses selected admission before application.
}
static void dtape_task_credentials_on_exec_locked(dtape_task_t* task) {
    if (!task->locked) std::abort();
    ++task->ordinaryExecCommits;
}
static void dtape_task_credentials_on_exec(dtape_task_t* task) { ++task->ordinaryExecCommits; }
static void dtape_task_retain(dtape_task_t* task) { ++task->retains; }
static bool dtape_task_try_lock_credentials(dtape_task_t* task) {
    if (task->blocked || task->locked) return false;
    task->locked = true;
    return true;
}
static void dtape_task_unlock_credentials(dtape_task_t* task) { task->locked = false; }
static void dtape_task_wait_for_credentials(dtape_task_t* task) {
    ++task->waits;
    if (!duringCredentialWait) std::abort();
    auto callback = std::move(duringCredentialWait);
    duringCredentialWait = {};
    callback();
}
static dtape_credential_status_t dtape_task_credentials_locked(dtape_task_t* task,
        uint32_t operation, uint32_t first, uint32_t, dtape_credentials_t* output, bool* publish) {
    if (!task->locked) std::abort();
    *publish = false;
    if (operation == dserver_credential_seteuid) task->ids.effective_uid = first;
    else if (operation != dserver_credential_get) return dtape_credential_unsupported;
    *output = task->ids;
    return dtape_credential_success;
}
// Controlled planning seam for selected checkout sequencing only. Real
// executable authority and credential policy have their own component tests.
static bool dtape_task_plan_exec_credentials_locked(dtape_task_t* task,
        uint32_t, uint32_t, uint32_t, unsigned policy, dtape_exec_credential_plan_t* output) {
    if (!task->locked) std::abort();
    output->policy = policy;
    output->selected = ++task->planned;
    return true;
}
static bool dtape_task_is_tainted_locked(dtape_task_t* task) { return task->tainted; }
static void dtape_task_publish_credentials(dtape_task_t*) {}
static dtape_thread_t* dtape_thread_create(dtape_task_t*, int, void* context) {
    if (nativeCreationFails("thread")) return nullptr;
    threads.push_back(std::make_unique<dtape_thread_t>());
    threads.back()->context = context;
    if (retainCreatedContexts) ++threads.back()->retains;
    return threads.back().get();
}
static dtape_semaphore_t* dtape_semaphore_create(dtape_task_t*, int) {
    if (nativeCreationFails("semaphore")) return nullptr;
    semaphores.push_back(std::make_unique<dtape_semaphore_t>());
    return semaphores.back().get();
}
static void dtape_semaphore_destroy(dtape_semaphore_t* semaphore) {
    if (!semaphore) return;
    if (duringNativeDispose) duringNativeDispose("semaphore");
    ++semaphore->destroys;
}
static void dtape_semaphore_up(dtape_semaphore_t* semaphore) { ++semaphore->wakes; }
static void dtape_thread_retain(dtape_thread_t* thread) { ++thread->retains; }
static void dtape_thread_release(dtape_thread_t* thread) {
    if (!thread) return;
    if (duringNativeDispose) duringNativeDispose("thread");
    ++thread->releases;
#if EXEC_PROTOCOL
    if (thread->context && thread->releases == thread->retains + 1)
        disposeThreadContext(thread->context, thread);
#endif
}
static void dtape_task_dying(dtape_task_t* task) { ++task->ipcRetirements; }
static void dtape_task_release(dtape_task_t* task) {
    if (duringNativeDispose) duringNativeDispose("task");
    ++task->releases;
    if (duringTaskRelease) {
        auto callback = std::move(duringTaskRelease);
        duringTaskRelease = {};
        callback();
    }
}
static constexpr unsigned NOTE_EXEC = 1, NOTE_EXIT = 2, NOTE_FORK = 3, NOTE_EXITSTATUS = 4;
struct Log {
    int endLog = 0;
    Log& info() { return *this; }
    Log& debug() { return *this; }
    template<class T> Log& operator<<(const T&) { return *this; }
};
static Log processLog;
#if EXEC_PROTOCOL
static Log threadLog;
#endif

#ifdef EXEC_SPAWN_OPTIONS_INC
using dtape_spawn_port_actions_t = int;
static void dtape_spawn_port_actions_destroy(int* actions) { if (actions) ++*actions; }
#endif
namespace DarlingServer {
using EternalID = uint64_t;
static constexpr EternalID EternalIDInvalid = std::numeric_limits<EternalID>::max();
static EternalID nextIdentity = 100;
struct Process;
// Ordinary lifecycle controls have no selected memory transport. Keep that
// boundary explicit when compiling the production replacement body here.
struct ExecSupervisor {
    ExecActivation::Gate gate;
    static int bindEscrow(const std::shared_ptr<FD>&, pid_t, uint64_t, uint64_t,
            const std::shared_ptr<class ReplacementImageMemoryCapture>&,
            const std::shared_ptr<FD>&, std::shared_ptr<const ExecSupervisor>&) {
        std::abort(); // This ordinary fixture has no escrow authority.
    }
    static inline int failure = 0;
    static int capture(const std::shared_ptr<FD>&, pid_t, uint64_t, uint64_t,
            std::shared_ptr<const ExecSupervisor>& output) {
        if (processLockDepth || threadLockDepth) std::abort();
        if (failure) return failure;
        output = std::make_shared<ExecSupervisor>();
        return 0;
    }
    bool matches(const std::shared_ptr<FD>&, uint64_t, uint64_t) const { return true; }
    template<class T> int verify(const ExecActivation& activation, const T&) const {
        if (!activation.owns(gate)) std::abort();
        if (processLockDepth || threadLockDepth) std::abort();
        return failure;
    }
};
struct ExecStandardPlan {
    int verifySourceFlags() const noexcept { return -EOPNOTSUPP; }
};
class RetainedImageMemory {
public:
    const SupervisorMemoryMode _mode = SupervisorMemoryMode::WriteOnly;
    struct CaptureBinding {
        uint32_t format;
        int32_t nativeProcess;
        uint64_t processIdentity, imageSequence;
    };
    bool matches(uint64_t, uint64_t) const noexcept { return false; }
};
class ReplacementImageMemoryCapture {
public:
    bool standardPlanEscrowEnabled() const noexcept { return false; }
    bool holdsCompletion() const noexcept { return false; }
    const SupervisorMemoryMode _mode = SupervisorMemoryMode::WriteOnly;
    static inline thread_local unsigned calls = 0;
    static inline thread_local std::function<NativeWorkOutcome(const NativeWorkContext&)> duringCapture;
    int capture(const RetainedImageMemory::CaptureBinding&, int,
        std::shared_ptr<const RetainedImageMemory>&) { return -EOPNOTSUPP; }
    NativeWorkOutcome capture(const NativeWorkContext& context, const RetainedImageMemory::CaptureBinding&, int,
        std::shared_ptr<const RetainedImageMemory>&) {
        ++calls;
        return duringCapture ? duringCapture(context) : NativeWorkOutcome{-EOPNOTSUPP};
    }
};
struct KernelAsyncRunner;
#if !EXEC_READABLE_OBJECT
struct FD {
    int value;
    explicit FD(int fd): value(fd) {}
    ~FD() { close(value); }
    int fd() const { return value; }
};
#endif
class Thread: public std::enable_shared_from_this<Thread> {
public:
    int _nstid = 7;
    const EternalID _eid = nextIdentity++;
    bool _dead = false, _releaseScheduled = false;
    std::shared_ptr<Process> _process;
    std::shared_ptr<Thread> _selfReference;
    std::shared_ptr<KernelAsyncRunner> _kernelAsyncRunner;
    std::shared_ptr<struct ImpersonationWake> _impersonationWake;
    bool _impersonationWorkPending = false, _impersonationWakePosted = false;
    std::condition_variable_any _runningCondvar;
    std::unique_ptr<PreparedKernelWork> _primaryRelease;
    dtape_thread_t* _dtapeThread = nullptr;
    NativeContextOwners<dtape_thread_t, Thread> _nativeThreadContexts;
    uintptr_t _cancelMarkedAddress = 1;
    size_t _s2cPins = 0;
    unsigned breakpointClears = 0;
    void clearHardwareBreakpoints() { ++breakpointClears; }
    dtape_semaphore_t *_s2cPerformSempahore = nullptr, *_s2cReplySempahore = nullptr;
    dtape_semaphore_t *_s2cInterruptEnterSemaphore = nullptr, *_s2cInterruptExitSemaphore = nullptr;
    ExecObservedMutex _rwlock{true};
    std::optional<int> _s2cReply;
    bool _s2cCallInFlight = false, _s2cSendFailed = false;
    int _s2cSendFailedErrno = 0;
    bool _s2cInterruptEntered = false;
    unsigned _s2cInterruptAbandoned = 0;
    std::vector<int> _s2cStaleCalls, _s2cStaleMappings, _s2cReusableStaleMappings;
    unsigned deaths = 0, deactivations = 0;
    std::function<void()> onDeath;
    std::shared_ptr<Process> process() { return _process; }
    int nsid() const { return _nstid; }
    EternalID eternalID() const { return _eid; }
    void notifyDead() { _dead = true; ++deaths; if (onDeath) onDeath(); }
    void _dispose(dtape_thread_t*);
    template<class T> void deactivateCall(T) { ++deactivations; }
    static void kernelAsync(std::function<void()> function) { function(); }
    static std::shared_ptr<void> runBlocking(std::function<void()> function) {
        auto work = std::make_shared<std::function<void()>>(std::move(function));
        (*work)();
        return work;
    }
    // This lifecycle fixture is synchronous, but retains the actual control,
    // token and captures through the returned production completion owner.
    static BlockingCompletion runBlocking(BlockingWorkOptions options,
            std::function<void(const BlockingCancellation&)> function) {
        return std::move(submitBlocking(std::move(options), std::move(function))).completion();
    }
    static inline thread_local std::function<void(const std::shared_ptr<BlockingWorkControl>&)> beforeBlockingSubmission;
    static inline thread_local std::weak_ptr<BlockingWorkControl> observedBlockingControl;
    static inline thread_local bool cancellationObserved = false;
    static BlockingSubmission submitBlocking(BlockingWorkOptions options,
            std::function<void(const BlockingCancellation&)> function) {
        auto state = std::make_shared<BlockingWorkState>();
        state->control = std::make_shared<BlockingWorkControl>(std::move(options));
        state->function = std::move(function);
        observedBlockingControl = state->control;
        cancellationObserved = false;
        if (beforeBlockingSubmission) beforeBlockingSubmission(state->control);
        const auto admission = state->control->tryEnroll();
        if (admission != BlockingWorkAdmission::Accepted)
            return BlockingSubmission(admission, std::move(state));
        state->control->execution.store(BlockingWorkExecution::Running, std::memory_order_release);
        BlockingCancellation cancellation(state->control);
        try { state->function(cancellation); }
        catch (...) {
            state->control->finishEnrolled();
            state->control->execution.store(BlockingWorkExecution::Completed, std::memory_order_release);
            cancellationObserved = state->control->cancellationObserved.load();
            throw;
        }
        state->control->finishEnrolled();
        state->control->execution.store(BlockingWorkExecution::Completed, std::memory_order_release);
        cancellationObserved = state->control->cancellationObserved.load();
        return BlockingSubmission(admission, std::move(state));
    }
    static std::unique_ptr<PreparedKernelWork> prepareKernelCleanup(std::function<void()> function) {
        return std::make_unique<PreparedKernelWork>(std::move(function));
    }
    static void postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept {
        if (!work) return;
        // The optional detached slot models a cleanup lane, not native scheduling.
        if (work->_next) std::terminate();
        if (cleanupPosted) cleanupPosted();
        if (deferKernelCleanup) {
            if (pendingKernelCleanup) std::terminate();
            pendingKernelCleanup = std::move(work);
            return;
        }
        work->_function();
    }
    static inline thread_local bool deferKernelCleanup = false, runningKernelCleanup = false;
    static inline thread_local std::unique_ptr<PreparedKernelWork> pendingKernelCleanup;
    static inline thread_local std::function<void()> cleanupPosted;
    static void drainKernelCleanup() {
        auto work = std::move(pendingKernelCleanup);
        if (!work || work->_next) std::terminate();
        runningKernelCleanup = true;
        work->_function();
        runningKernelCleanup = false;
    }
};
namespace CodeSigning {
static unsigned darlingFlagsKeptAcrossExec(unsigned flags) { return flags; }
}
namespace Filesystem {
class ReadableObject;
enum class ExecutablePrivilegePolicy { OrdinaryOnly };
// This fixture observes exec sequencing. Actual managed table retirement is
// covered with the same extracted completion body in process_filesystem_test.
struct ProcessState { struct RetiredEntries {}; };
}
// Inject admission failure after planning to exercise publication rollback.
struct ExecImageAuthority {
    template<class Backend, class Image, class Credentials>
    static int planForImage(const Backend& backend, const Image& image, const Credentials& credentials,
            const std::vector<uint32_t>& groups, dtape_exec_credential_plan_t& plan) {
        if (!image.source() || credentials.supplementaryGroups != groups) return -ESTALE;
        const auto policy = credentialPolicy(image.policy(), image.metadata());
        if (!policy) return -EOPNOTSUPP;
        return backend.prepare(image.metadata(), *policy, plan);
    }
    template<class Metadata>
    static std::optional<unsigned> credentialPolicy(Filesystem::ExecutablePrivilegePolicy, const Metadata& image) {
        if (image.mode & 06000) return std::nullopt;
        return dtape_exec_credential_policy_ordinary;
    }
};
struct ExecAdmission {
    static std::optional<ExecAdmission> prepare(uint64_t, uint64_t, const dtape_exec_credential_plan_t&) {
        return ExecAdmission{};
    }
    template<class Metadata>
    static int ordinaryExecutableStatus(Filesystem::ExecutablePrivilegePolicy, const Metadata& image,
                                        const dtape_exec_credential_plan_t&) {
        return image.admissionStatus;
    }
};
struct IOSurfaceRegistry {
    static IOSurfaceRegistry& sharedInstance() { static IOSurfaceRegistry registry; return registry; }
    void forgetProcess(int) {}
};
struct Process: std::enable_shared_from_this<Process> {
    using ExecAttemptID = uint64_t;
#ifdef EXEC_SPAWN_OPTIONS_INC
#include EXEC_SPAWN_OPTIONS_INC
    std::weak_ptr<Process> _responsibleProcess;
    std::optional<SpawnExecOptions> _execSpawnOptions;
    uint64_t _execGeneration = 0, _execSpawnAttempt = 0;
    unsigned _nativeExecsInFlight = 0;
    bool _spawnPortsEligible = false;
    dtape_spawn_port_actions_t* _discardSpawnExecOptionsLocked();
    bool bindSpawnExecAttempt(uint64_t, ExecAttemptID);
    std::optional<uint64_t> noteSpawnExecCheckout(bool, std::optional<SpawnExecOptions>);
    void noteSpawnExecFailed(uint64_t, bool);
    void cancelSpawnExec(uint64_t);
#endif
#if EXEC_AUTHORITY_EXECUTABLE
    using ExecSource = const Filesystem::ReadableObject;
#else
    using ExecSource = Filesystem::ReadableObject;
#endif
    enum class Architecture { Invalid, i386, x86_64, ARM32, ARM64, Native = x86_64 };
    ExecObservedMutex _rwlock;
    int _nspid = 7;
    std::unordered_map<uint64_t, std::weak_ptr<Thread>> _threads;
    Architecture _architecture = Architecture::Native;
    dtape_task_t* _dtapeTask = dtape_task_create(nullptr, 7, this, 0);
    NativeContextOwners<dtape_task_t, Process> _nativeTaskContexts;
    uint64_t _forkWaitGeneration = 0, _forkParentWaitGeneration = 0, _ordinaryForkOperation = 0;
    std::shared_ptr<void> _ordinaryForks;
    std::unordered_map<uint64_t, int> _selectedForkChannels;
    dtape_semaphore_t* _dtapeForkWaitSemaphore = dtape_semaphore_create(_dtapeTask, 0);
    std::array<uint8_t, 16> _executableUuid{};
    static constexpr unsigned dserver_cs_status_valid = 1, CS_VALID = 1;
    struct { unsigned darling_flags = 0, status = 0, flags = 0, generation = 1; } _csState;
    std::shared_ptr<const int> _csImage;
    bool _csMayRegister = false, _forkParentGone = false, _dead = false;
    enum class ForkCheckinState { NotForkChild, Pending, Complete };
    ForkCheckinState _forkCheckinState = ForkCheckinState::NotForkChild;
#ifdef EXEC_FORK_CHECKIN_INC
#include EXEC_FORK_CHECKIN_INC
#endif
    const EternalID _eid = nextIdentity++;
    std::weak_ptr<Process> _parentProcess;
    std::shared_ptr<Process> _selfReference;
    std::unique_ptr<PreparedKernelWork> _primaryRelease;
    std::vector<int> _kqchannels;
    ExecAttemptID _lastExecAttempt = 0;
    ExecAttemptID _execImageSequence = 0;
    ExecAttemptID _activeExecAttempt = 0;
    std::shared_ptr<BlockingCancellationDomain> _blockingImageLifetime =
        std::make_shared<BlockingCancellationDomain>();
    std::shared_ptr<BlockingCancellationDomain> _blockingImageDomain =
        std::make_shared<BlockingCancellationDomain>(_blockingImageLifetime);
    bool _execReplacementReady = false;
    std::shared_ptr<const ExecPublication> _execPublication;
    std::weak_ptr<Process> _tracerProcess;
    bool _publicationAcceptedLocked() const;
    std::shared_ptr<Filesystem::ProcessState> _developmentFilesystem;
    std::shared_ptr<const RetainedImageMemory> _imageMemory;
    SupervisorMemoryMode _memoryMode = SupervisorMemoryMode::WriteOnly;
    std::shared_ptr<ReplacementImageMemoryCapture> _replacementImageMemoryCapture;
    // Explicit metadata/admission seams let the actual selected checkout body
    // exercise lineage publication. They do not authenticate a guest image;
    // selected replacement/completion authority remains closed in this fixture.
    struct PreparedExec {
        std::shared_ptr<const ExecStandardPlan> standardPlan;
        std::shared_ptr<const struct ExecStandardConfirmation> standardConfirmation;
        std::shared_ptr<const ExecSupervisor> supervisor;
        std::optional<ExecAdmission> publishedAdmission;
        std::weak_ptr<const int> registeredImage;
        unsigned signingGeneration = 0;
        ExecAttemptID attempt = 0;
        std::shared_ptr<ExecSource> image;
        struct ExecutableControl {
            std::shared_ptr<ExecSource> image;
            struct Metadata { uint32_t uid = 1001, gid = 1001, mode = 0755; int admissionStatus = 0; } value;
            const std::shared_ptr<ExecSource>& source() const { return image; }
            Filesystem::ExecutablePrivilegePolicy policy() const { return Filesystem::ExecutablePrivilegePolicy::OrdinaryOnly; }
            const Metadata& metadata() const { return value; }
        };
        std::shared_ptr<ExecutableControl> executable;
        std::weak_ptr<Thread> thread;
        uint64_t threadIdentity = 0, execSequence = 0, imageSequence = 0;
        struct Credentials {
            uint32_t realUid = 1001, effectiveUid = 1001, realGid = 1001, effectiveGid = 1001;
            std::vector<uint32_t> supplementaryGroups;
        } credentials;
        std::shared_ptr<Filesystem::ProcessState> session;
        std::shared_ptr<BlockingCancellationDomain> blockingDomain =
            std::make_shared<BlockingCancellationDomain>();
        std::shared_ptr<BlockingCancellationDomain> bindBlockingDomain =
            std::make_shared<BlockingCancellationDomain>(blockingDomain);
        std::optional<dtape_exec_credential_plan_t> credentialPlan;
        bool predecessorIPCRetired = false;
        bool startup = false;
    };
    std::shared_ptr<PreparedExec> _preparedExec;
    std::shared_ptr<PreparedExec> _pendingSelectedExec, _activeSelectedExec, _publishedExec;
    std::shared_ptr<FD> _pidfd, _execPidfd;
    // Closed-condition seam only; this fixture creates no selected authority.
    bool selectedStartupFilesystem = false;
    bool selectedAdmissionControl = false;
    bool selectedReplacementPreflightControl = false;
    bool _hasSelectedStartupFilesystemLocked() const noexcept { return selectedStartupFilesystem; }
    int _selectedExecAdmissionStatusLocked() const {
        if (!selectedStartupFilesystem || !selectedAdmissionControl) return -EOPNOTSUPP;
        if (_dead || !_dtapeTask) return -ESRCH;
        if (!_pendingExecAttempts.empty() || _activeExecAttempt) return -EBUSY;
        return 0;
    }
    // No authenticated fork origin exists in this legacy sequencing fixture.
    int _inheritedExecSourceStatusLocked(const PreparedExec&) const { return 0; }
    int _selectedExecStartupStatusLocked(const PreparedExec&) const {
        return selectedReplacementPreflightControl ? 0 : -EOPNOTSUPP;
    }
    int _execPreparationStatusLocked(ExecAttemptID id) const { return _execCompletionStatusLocked(id); }
    int _execCompletionStatusLocked(ExecAttemptID) const { return -EOPNOTSUPP; }
    void _completeDevelopmentFilesystemExecLocked(Filesystem::ProcessState::RetiredEntries&) noexcept {}
#if EXEC_IMAGE_PROTOCOL
    std::unordered_map<ExecAttemptID, std::shared_ptr<ExecSource>> _pendingExecAttempts;
    std::shared_ptr<ExecSource> _activeExecImage;
#else
    std::unordered_set<ExecAttemptID> _pendingExecAttempts;
#endif
    std::vector<uint32_t> _groups = {1001, 20};
    unsigned int _execsInFlight = 0;
    unsigned execNotifications = 0, exitNotifications = 0;
    std::atomic<unsigned> forkNotifications{0};
#if EXEC_PROTOCOL
    int notifyCheckin(Architecture, bool, bool);
#if EXEC_IMAGE_PROTOCOL
    int beginExecReplacement(Architecture, bool, uint64_t, ExecAttemptID, int = -1);
#else
    int beginExecReplacement(Architecture, bool, uint64_t, ExecAttemptID);
#endif
    struct ExecRepairWork {
        template<class T, class A, class P, class F> int run(T&, dtape_task_t*, A, P, F) { std::abort(); }
    };
    int completeExecReplacement(uint64_t, ExecAttemptID, ExecRepairWork* = nullptr);
    int dispatchExecCompletion(std::shared_ptr<Thread> thread, uint64_t identity, ExecAttemptID attempt) {
        if (!thread || thread->nsid() != nsid()) return -EPERM;
        return completeExecReplacement(identity, attempt);
    }
#else
    void notifyCheckin(Architecture, bool, bool);
#endif
    int credentials(uint32_t, uint32_t, uint32_t, dtape_credentials_t&, bool* = nullptr);
    int setGroups(std::vector<uint32_t>);
    static int _nativeWorkStatus(const NativeWorkOutcome&, int) noexcept;
    bool _filesystemThreadMatchesLocked(const std::shared_ptr<Thread>&, uint64_t) const;
#if defined(EXEC_REPLACEMENT_CAPTURE_INC)
    int captureReplacementControl(std::shared_ptr<Thread>, BlockingWorkOptions, int);
#endif
#if EXEC_ATTEMPTS_LEGACY
    void noteExecCheckout();
    void noteExecFailed();
#else
#if EXEC_IMAGE_PROTOCOL
#if EXEC_MANAGED_CHECKOUT
#if EXEC_CHECKOUT_DISPOSITION
    int noteExecCheckout(ExecAttemptID&, int = -1, Thread* = nullptr, bool* = nullptr);
    int _noteSelectedExecCheckout(Thread*, ExecAttemptID&, int, bool*);
#else
    int noteExecCheckout(ExecAttemptID&, int = -1, Thread* = nullptr);
    int _noteSelectedExecCheckout(Thread*, ExecAttemptID&, int);
#endif
	void _completeSpawnExecCheckoutLocked(ExecAttemptID) {}
#else
    int noteExecCheckout(ExecAttemptID&, int = -1);
#endif
#else
    int noteExecCheckout(ExecAttemptID&);
#endif
    void noteExecFailed(ExecAttemptID);
    int cancelExecCheckout(uint64_t, ExecAttemptID);
#endif
    void notifyDead();
    void _dispose(dtape_task_t*);
    void _releasePrimaryResources();
    static const char* architectureToString(Architecture) { return "native"; }
    int id() const { return _nspid; }
    int nsid() const { return _nspid; }
    EternalID eternalID() const { return _eid; }
    // Synthetic tasks have no native wait status at exit.
    int _exitWaitStatus() const { return -1; }
    void _closeMapsDescriptor() {}
    void _closeSmapsDescriptor() {}
    std::atomic<bool> _smapsStale{false};
    void _resetCodeSigningState() { _csState.darling_flags = 0; }
    void _notifyListeningKqchannels(unsigned event, int, uint64_t generation = 0) {
        if (event == NOTE_EXEC && (!generation || generation != _forkWaitGeneration)) std::abort();
        if (event == NOTE_EXEC) ++execNotifications;
        if (event == NOTE_EXIT) ++exitNotifications;
        if (event == NOTE_FORK) ++forkNotifications;
    }
    const char* executablePath() const { return "/unused"; }
    void setExecutablePath(const char*) {}
    std::array<uint8_t, 16> executableUuid() const { return {}; }
    void setExecutableUuid(std::array<uint8_t, 16>) {}
};
struct Registry { void unregisterEntry(std::shared_ptr<Process>) {} };
static Registry& processRegistry() { static Registry registry; return registry; }
static bool failMonitorConstruction = false;
struct Monitor {
    enum class Event { HangUp };
    std::shared_ptr<FD> descriptor;
    std::function<void(std::shared_ptr<Monitor>, Event)> callback;
    Monitor(std::shared_ptr<FD> fd, Event, bool, bool,
            std::function<void(std::shared_ptr<Monitor>, Event)> function):
            descriptor(fd), callback(std::move(function)) {
        if (failMonitorConstruction) throw std::bad_alloc();
    }
};
struct StartupFilesystem {
    using Source = ExecRouting::Source;
    Source selected = Source::Legacy;
    std::shared_ptr<const ExecPublication> publication;
    int execPublication(int, std::shared_ptr<const ExecPublication>& out) const {
        out = publication;
        return 0;
    }
    Source source() const { return selected; }
};
struct Server {
    bool failRegistration = false;
    int startupFilesystemError = 0;
    unsigned startupFilesystemCalls = 0;
    std::weak_ptr<Thread> startupFilesystemThread;
    std::vector<std::shared_ptr<Monitor>> monitors;
    StartupFilesystem startup;
    static Server& sharedInstance() { static Server server; return server; }
    const StartupFilesystem& startupFilesystem() const { return startup; }
    int attachStartupFilesystem(const std::shared_ptr<Thread>& thread) {
        ++startupFilesystemCalls;
        startupFilesystemThread = thread;
        return startupFilesystemError;
    }
    void addMonitor(std::shared_ptr<Monitor> monitor) {
        if (failRegistration) throw std::system_error(EPERM, std::generic_category());
        monitors.push_back(std::move(monitor));
    }
    void retireMonitor(std::shared_ptr<Monitor> monitor) { removeMonitor(std::move(monitor)); }
    void removeMonitor(std::shared_ptr<Monitor> monitor) {
        monitors.erase(std::remove(monitors.begin(), monitors.end(), monitor), monitors.end());
    }
};
struct Call {
    struct Checkout: std::enable_shared_from_this<Checkout> {
        std::weak_ptr<Thread> _thread;
        struct { int exec_listener_pipe = -1; bool executing_macho = false; int image_fd = -1; } _body;
        int reply = 1;
        uint64_t replyAttempt = 0, replyIdentity = 0;
        unsigned replies = 0;
        void processCall();
        void _sendReply(int code) { reply = code; ++replies; }
        void _sendReply(int code, uint64_t attempt, uint64_t identity) {
            reply = code; replyAttempt = attempt; replyIdentity = identity; ++replies;
        }
    };
#if EXEC_PROTOCOL
    struct Checkin {
        std::weak_ptr<Thread> _thread;
        struct { int architecture = static_cast<int>(Process::Architecture::Native); } _header;
        struct { bool is_fork = false; } _body;
        int reply = 1;
        void processCall();
        void _sendReply(int code) { reply = code; }
    };
    struct ExecCheckin {
        std::weak_ptr<Thread> _thread;
        struct { int architecture = static_cast<int>(Process::Architecture::Native); } _header;
        struct { uint64_t process_identity = 0, exec_attempt = 0, stack_hint = 0; int image_fd = -1; } _body;
        int reply = 1;
        void processCall();
        void _sendReply(int code) { reply = code; }
    };
    struct ExecCancel {
        std::weak_ptr<Thread> _thread;
        struct { uint64_t process_identity = 0, exec_attempt = 0; } _body;
        int reply = 1;
        std::function<void()> onReply;
        void processCall();
        void _sendReply(int code) { if (onReply) onReply(); reply = code; }
    };
    struct ExecComplete {
        std::weak_ptr<Thread> _thread;
        struct { uint64_t process_identity = 0, exec_attempt = 0; } _body;
        int reply = 1;
        void processCall();
        void _sendReply(int code) { reply = code; }
    };
#endif
};
}

#if EXEC_PROTOCOL
static void disposeThreadContext(void* context, dtape_thread_t* thread) {
    static_cast<DarlingServer::Thread*>(context)->_dispose(thread);
}
#endif

#include EXEC_PROCESS_INC
#ifdef EXEC_SPAWN_OPTIONS_INC
static int interruptListener = -1;
static ssize_t readListener(int fd, void* data, size_t size) {
    if (fd >= 0 && fd == interruptListener) {
        interruptListener = -1;
        errno = EINTR;
        return -1;
    }
    return ::read(fd, data, size);
}
// Limit fault injection to the extracted checkout callbacks.
#define read readListener
#endif
#include EXEC_CHECKOUT_INC
#ifdef EXEC_SPAWN_OPTIONS_INC
#undef read
#endif

#if defined(EXEC_REPLACEMENT_CAPTURE_INC)
static int capturedPresentedDescriptor = -1;
// The production selected-startup admission remains closed above. This wrapper
// supplies the already-selected inputs to the exact capture block only.
int DarlingServer::Process::captureReplacementControl(std::shared_ptr<Thread> mainThread,
        BlockingWorkOptions captureOptions, int sourceFD) {
    using TaskOwner = std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)>;
    using TaskContext = NativeContextOwners<dtape_task_t, Process>::Entry;
    using ThreadContext = NativeContextOwners<dtape_thread_t, Thread>::Entry;
    auto selection = _activeSelectedExec;
    auto memoryCapture = _replacementImageMemoryCapture;
    auto memoryFilesystem = _developmentFilesystem;
    auto memoryLifetime = _pidfd;
    const auto processIdentity = eternalID(), attempt = _activeExecAttempt;
    auto* expectedThread = mainThread->_dtapeThread;
    auto candidateTaskContext = std::make_unique<TaskContext>(shared_from_this());
    auto candidateThreadContext = std::make_unique<ThreadContext>(mainThread);
    Filesystem::ReadableObject presentedImage;
    if (int error = Filesystem::ReadableObject::pin(sourceFD, presentedImage)) return error;
    capturedPresentedDescriptor = presentedImage.descriptor();
    dtape_task_retain(_dtapeTask);
    TaskOwner retainedTask(_dtapeTask, dtape_task_release);
    std::shared_ptr<const RetainedImageMemory> replacementMemory;
#include EXEC_REPLACEMENT_CAPTURE_INC
    return -EIO;
}
#endif

using namespace DarlingServer;
static unsigned checks = 0, failures = 0;
#define CHECK(condition, message) do { ++checks; bool ok = (condition); \
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", message); failures += !ok; } while (0)

struct Fixture {
    std::shared_ptr<Process> process = std::make_shared<Process>();
    std::shared_ptr<Thread> main = std::make_shared<Thread>();
    explicit Fixture(bool forkChild = false) {
        if (forkChild) process->_forkCheckinState = Process::ForkCheckinState::Pending;
        main->_process = process;
        main->_selfReference = main;
        main->_dtapeThread = dtape_thread_create(process->_dtapeTask, 7, main.get());
        process->_threads[main->nsid()] = main;
    }
    ~Fixture() {
        Server::sharedInstance().startup.selected = StartupFilesystem::Source::Legacy;
        duringTaskRelease = {};
        duringCredentialWait = {};
        duringNativeCreate = {};
        duringNativeDispose = {};
        failNativeCreateAt = 0;
        allocationFailureCountdown = 0;
        allocationObserver = nullptr;
        retainCreatedContexts = false;
#if EXEC_READABLE_OBJECT
        observedCloseFD = -1;
        duringObservedClose = {};
#endif
        // Native task resources in this fixture record releases without
        // implementing XNU's final task-reference graph. Complete their exact
        // context callbacks after the case's observations, while these strong
        // fixture owners remain, so registration pins cannot leak into a later
        // independent case. Duplicate callbacks remain harmless.
        for (const auto& native : threads)
            if (native->context == main.get()) main->_dispose(native.get());
        for (const auto& native : tasks)
            if (native->context == process.get()) process->_dispose(native.get());
        main->_selfReference.reset();
        process->_selfReference.reset();
        Server::sharedInstance().monitors.clear();
    }
    unsigned generation() const { return process->_dtapeTask->generation; }
    int checkin(bool fork = false, bool mainThread = true) {
#if EXEC_PROTOCOL
        return process->notifyCheckin(Process::Architecture::Native, fork, mainThread);
#else
        process->notifyCheckin(Process::Architecture::Native, fork, mainThread);
        return 0;
#endif
    }
};
static int activate(Process& process, uint64_t identity, Process::ExecAttemptID attempt,
        bool mainThread = true, Process::Architecture architecture = Process::Architecture::Native,
        int imageFD = -1) {
#if EXEC_IMAGE_PROTOCOL
    return process.beginExecReplacement(architecture, mainThread, identity, attempt, imageFD);
#elif EXEC_PROTOCOL
    return process.beginExecReplacement(architecture, mainThread, identity, attempt);
#else
    // Historical API adapter only. The actual old check-in chooses its own
    // pending cohort, so the new identity and phase checks fail against it.
    (void)identity; (void)attempt;
    process.notifyCheckin(architecture, false, mainThread);
    return 0;
#endif
}
static int complete(Process& process, uint64_t identity, Process::ExecAttemptID attempt) {
#if EXEC_PROTOCOL
    return process.completeExecReplacement(identity, attempt);
#else
    // The old production body already committed during check-in.
    (void)process; (void)identity; (void)attempt;
    return 0;
#endif
}
static int replace(Fixture& fixture, Process::ExecAttemptID attempt) {
    int status = activate(*fixture.process, fixture.process->eternalID(), attempt);
    return status ? status : complete(*fixture.process, fixture.process->eternalID(), attempt);
}
static size_t pending(Process& process) {
#if EXEC_ATTEMPTS_LEGACY
    return process._execsInFlight;
#else
    return process._pendingExecAttempts.size();
#endif
}
static int begin(Process& process, Process::ExecAttemptID& attempt, int imageFD = -1) {
#if EXEC_ATTEMPTS_LEGACY
    process.noteExecCheckout();
    attempt = ++process._lastExecAttempt;
    return 0;
#elif EXEC_IMAGE_PROTOCOL
    return process.noteExecCheckout(attempt, imageFD);
#else
    return process.noteExecCheckout(attempt);
#endif
}
static void cancel(Process& process, Process::ExecAttemptID attempt) {
#if EXEC_ATTEMPTS_LEGACY
    process.noteExecFailed();
#else
    process.noteExecFailed(attempt);
#endif
}
struct Attempt {
    std::shared_ptr<Call::Checkout> call;
    std::shared_ptr<Monitor> monitor;
    int writer = -1;
    uint64_t identity = 0;
    Process::ExecAttemptID id = 0;
    Attempt(Fixture& fixture, bool managed = true, int imageFD = -1): call(std::make_shared<Call::Checkout>()) {
        int descriptors[2];
        if (pipe2(descriptors, O_CLOEXEC)) std::abort();
        writer = descriptors[1];
        call->_thread = fixture.main;
        call->_body = {descriptors[0], managed, imageFD};
        try { call->processCall(); }
        catch (...) {
            close(writer); writer = -1;
            throw;
        }
        if (call->reply == 0) {
            monitor = Server::sharedInstance().monitors.back();
#if EXEC_PROTOCOL
            id = call->replyAttempt;
            identity = call->replyIdentity;
#else
            id = fixture.process->_lastExecAttempt;
            identity = fixture.process->eternalID();
#endif
        }
        else if (call->_body.exec_listener_pipe >= 0) close(call->_body.exec_listener_pipe);
    }
    ~Attempt() { if (writer >= 0) close(writer); }
    void returnedFailure() {
        if (write(writer, "\1", 1) != 1) std::abort();
        close(writer); writer = -1;
    }
    void replaced() { close(writer); writer = -1; }
    void dispatch() {
        struct pollfd event{monitor->descriptor->fd(), POLLIN | POLLHUP, 0};
        if (poll(&event, 1, 0) != 1 || !(event.revents & POLLHUP)) std::abort();
        monitor->callback(monitor, Monitor::Event::HangUp);
    }
};

static void delayedFailureAcrossReplacement() {
    Fixture fixture;
    Attempt a(fixture);
    a.returnedFailure(); // Native failure is complete; its monitor is delayed.
    Attempt b(fixture);
    b.replaced();
    replace(fixture, b.id); // New image can complete before either monitor runs.
    CHECK(fixture.generation() == 1 && pending(*fixture.process) == 0,
        "B check-in replaces once and retires the old image's cohort");
    Attempt c(fixture);
    a.dispatch();
    CHECK(pending(*fixture.process) == 1,
        "A's delayed failure cannot consume C's checkout");
    c.replaced();
    replace(fixture, c.id);
    CHECK(fixture.generation() == 2 && fixture.process->execNotifications == 2,
        "C still completes its own replacement and emits its normal exec notification");
    b.dispatch(); c.dispatch();
    fixture.checkin(false, false);
    CHECK(fixture.generation() == 2 && pending(*fixture.process) == 0,
        "late managed EOF callbacks and worker check-in cannot repeat replacement");
}

static void currentAndRetiredTokens() {
    Fixture fixture;
    Process::ExecAttemptID a = 0, b = 0, c = 0;
    CHECK(begin(*fixture.process, a) == 0 && begin(*fixture.process, b) == 0 && a != b,
        "simultaneous pending attempts have distinct identities");
    cancel(*fixture.process, a);
    CHECK(pending(*fixture.process) == 1, "cancellation removes only its own current attempt");
    cancel(*fixture.process, a); cancel(*fixture.process, 0);
    CHECK(pending(*fixture.process) == 1, "duplicate and unknown cancellation preserve the other attempt");
    begin(*fixture.process, c);
    replace(fixture, b);
    CHECK(pending(*fixture.process) == 0, "successful replacement retires every old-image attempt");
    Process::ExecAttemptID d = 0;
    begin(*fixture.process, d);
    cancel(*fixture.process, b); cancel(*fixture.process, c);
    CHECK(pending(*fixture.process) == 1, "all retired cohort callbacks leave the new cohort untouched");
    cancel(*fixture.process, d);
    auto generation = fixture.generation();
    fixture.checkin();
    CHECK(fixture.generation() == generation, "a fully cancelled cohort cannot trigger replacement");
}

static void replacementUnlockWindow() {
    Fixture fixture;
    Process::ExecAttemptID old = 0, next = 0;
    begin(*fixture.process, old);
    bool oldRetired = false;
    int preparedDuringCleanup = 0;
    duringTaskRelease = [&] {
        oldRetired = pending(*fixture.process) == 0;
        // The production task-release hook runs outside the Process lock.
        preparedDuringCleanup = begin(*fixture.process, next);
        cancel(*fixture.process, old);
    };
    replace(fixture, old);
    CHECK(oldRetired, "replacement retires its cohort before unlocked old-task cleanup");
#if EXEC_PROTOCOL
    CHECK(preparedDuringCleanup == -EBUSY && next == 0,
        "active replacement explicitly refuses a new checkout during unlocked cleanup");
    begin(*fixture.process, next);
#else
    CHECK(preparedDuringCleanup == 0,
        "the historical unlocked cleanup creates its next checkout through the actual body");
#endif
    cancel(*fixture.process, old);
    CHECK(next != old && pending(*fixture.process) == 1,
        "a subsequent checkout survives old-image cleanup and delayed cancellation");
    replace(fixture, next);
    CHECK(fixture.generation() == 2, "the preserved checkout can complete afterward");
}

static void threadRetirementUnlockWindow() {
    Fixture fixture;
    auto worker = std::make_shared<Thread>();
    worker->_nstid = 8;
    worker->_process = fixture.process;
    fixture.process->_threads[8] = worker;
    Process::ExecAttemptID old = 0, next = 0;
    begin(*fixture.process, old);
    bool oldRetired = false;
    int preparedDuringCleanup = 0;
    worker->onDeath = [&] {
        oldRetired = pending(*fixture.process) == 0;
        preparedDuringCleanup = begin(*fixture.process, next);
        cancel(*fixture.process, old);
    };
    replace(fixture, old);
    CHECK(oldRetired && worker->deaths == 1,
        "old attempts are retired before unlocked worker-thread retirement");
#if EXEC_PROTOCOL
    CHECK(preparedDuringCleanup == -EBUSY && next == 0,
        "active replacement refuses a new checkout during worker retirement");
    begin(*fixture.process, next);
#else
    CHECK(preparedDuringCleanup == 0,
        "the historical worker-retirement window runs the actual next-checkout body");
#endif
    cancel(*fixture.process, old);
    CHECK(pending(*fixture.process) == 1 && next != old,
        "later accounting survives callbacks from every replacement cleanup unlock");
}

static void registrationAndForkClassification() {
    Fixture parent;
    Fixture child(true);
    child.process->_parentProcess = parent.process;
    parent.checkin();
    CHECK(parent.generation() == 0, "initial main-thread registration does not replace a task");
    Process::ExecAttemptID attempt = 0;
    begin(*parent.process, attempt);
    parent.checkin(false, false);
    CHECK(pending(*parent.process) == 1 && parent.generation() == 0,
        "worker registration cannot consume a pending managed exec");
    child.checkin(true);
    CHECK(child.generation() == 0 && pending(*child.process) == 0 && pending(*parent.process) == 1 &&
        parent.process->_dtapeForkWaitSemaphore->wakes == 1 && parent.process->forkNotifications == 1,
        "fork-child registration wakes its parent without consuming either process's exec state");
}

static void forkCheckinLifecycle() {
#if EXEC_PROTOCOL
    using State = Process::ForkCheckinState;
    Fixture parent;
    Fixture child(true);
    child.process->_parentProcess = parent.process;
    auto worker = std::make_shared<Thread>();
    worker->_nstid = 8;
    worker->_process = child.process;
    Call::Checkin arrival;
    arrival._thread = child.main;
    arrival._body.is_fork = true;
    auto& server = Server::sharedInstance();
    const auto startupCalls = server.startupFilesystemCalls;
    server.startupFilesystemError = -EOPNOTSUPP;
    arrival.processCall();
    CHECK(arrival.reply == -EOPNOTSUPP && child.process->_forkCheckinState == State::Pending &&
        parent.process->_dtapeForkWaitSemaphore->wakes == 0 && parent.process->forkNotifications == 0,
        "startup filesystem refusal precedes consuming fork check-in and waking its parent");
    CHECK(server.startupFilesystemCalls == startupCalls + 1 && server.startupFilesystemThread.lock() == child.main,
        "the actual Checkin handler supplies its registered Thread to the Server-owned selection");
    arrival._thread.reset();
    arrival.processCall();
    CHECK(arrival.reply == -ESRCH && server.startupFilesystemCalls == startupCalls + 1,
        "an expired Checkin caller never reaches startup filesystem selection");
    server.startupFilesystemError = 0;
    arrival._thread = worker;
    arrival._body.is_fork = true;
    arrival.processCall();
    CHECK(arrival.reply == -EPROTO && child.process->_forkCheckinState == State::Pending &&
        parent.process->_dtapeForkWaitSemaphore->wakes == 0 && parent.process->forkNotifications == 0,
        "the actual Checkin handler refuses a worker's fork announcement without consuming the transition");
    arrival._body.is_fork = false;
    arrival.processCall();
    CHECK(arrival.reply == 0 && child.process->_forkCheckinState == State::Pending,
        "ordinary worker registration leaves the child's main-thread transition available");
#ifdef EXEC_FORK_CHECKIN_INC
    auto checkinComplete = [](const Fixture& fixture) {
        std::shared_lock lock(fixture.process->_rwlock);
        return fixture.process->_execForkCheckinCompleteLocked();
    };
    CHECK(checkinComplete(parent), "ordinary process needs no fork check-in before exec");
    CHECK(!checkinComplete(child), "worker registration cannot satisfy the pending child's exec check-in");
#endif
    arrival._thread = child.main;
    arrival._body.is_fork = true;
    arrival.processCall();
    CHECK(arrival.reply == 0 && child.process->_forkCheckinState == State::Complete &&
        parent.process->_dtapeForkWaitSemaphore->wakes == 1 && parent.process->forkNotifications == 1,
        "the actual main-thread Checkin handler completes the constructor-bound fork once");
#ifdef EXEC_FORK_CHECKIN_INC
    CHECK(checkinComplete(child), "main-thread fork check-in satisfies the child's exec check-in");
#endif
    arrival.processCall();
    CHECK(arrival.reply == 0 && parent.process->_dtapeForkWaitSemaphore->wakes == 1 &&
        parent.process->forkNotifications == 1,
        "repeated main-thread acknowledgement cannot wake a future fork waiter or emit another NOTE_FORK");
    arrival._thread = worker;
    arrival.processCall();
    CHECK(arrival.reply == -EPROTO && parent.process->forkNotifications == 1,
        "a completed transition does not turn worker fork announcements into valid replays");

    Fixture ordinary;
    ordinary.process->_parentProcess = parent.process;
    CHECK(ordinary.checkin(true) == -EPROTO && parent.process->forkNotifications == 1,
        "a Process constructed through ordinary registration cannot invent a fork notification");

    Fixture concurrent(true);
    concurrent.process->_parentProcess = parent.process;
    int first = 1, second = 1;
    std::thread a([&] { first = concurrent.checkin(true); });
    std::thread b([&] { second = concurrent.checkin(true); });
    a.join(); b.join();
    CHECK(first == 0 && second == 0 && parent.process->_dtapeForkWaitSemaphore->wakes == 2 &&
        parent.process->forkNotifications == 2,
        "concurrent duplicate arrivals acknowledge one transition and publish only one parent notification");

    Fixture isolatedParent, correlatedChild(true);
    correlatedChild.process->_parentProcess = isolatedParent.process;
    correlatedChild.process->_ordinaryForkOperation = 23;
    CHECK(correlatedChild.checkin(true) == 0 && isolatedParent.process->forkNotifications == 1 &&
        isolatedParent.process->_dtapeForkWaitSemaphore->wakes == 0,
        "a correlated child emits NOTE_FORK without waking a legacy waiter");

    Fixture orphan(true);
    orphan.process->_parentProcess = parent.process;
    orphan.process->_forkParentGone = true;
    CHECK(orphan.checkin(true) == 0 && orphan.process->_forkCheckinState == State::Complete &&
        parent.process->_dtapeForkWaitSemaphore->wakes == 2 && parent.process->forkNotifications == 2,
        "an orphan completes its transition without notifying the recorded reaper");

    Fixture disappeared(true);
    CHECK(disappeared.checkin(true) == 0 && disappeared.process->_forkCheckinState == State::Complete,
        "a child whose parent is unavailable still consumes its own transition");
    disappeared.process->_parentProcess = parent.process;
    CHECK(disappeared.checkin(true) == 0 && parent.process->forkNotifications == 2,
        "a duplicate after parent disappearance cannot manufacture a delayed parent notification");

    Process::ExecAttemptID attempt = 0;
    begin(*child.process, attempt);
    CHECK(child.checkin(true) == -EPROTO && child.process->_forkCheckinState == State::Complete,
        "pending managed exec takes precedence over a completed fork replay");
    CHECK(replace(child, attempt) == 0 && child.process->_forkCheckinState == State::NotForkChild &&
        child.checkin(true) == -EPROTO && parent.process->forkNotifications == 2,
        "a registered replacement retires the old image's fork-check-in classification");

    child.process->_dead = true;
    CHECK(child.checkin(true) == -ESRCH && parent.process->forkNotifications == 2,
        "death takes precedence over every fork-check-in phase");

    Fixture replacing, delayed(true), current(true);
    replacing.process->_ordinaryForks = std::make_shared<int>(1);
    delayed.process->_parentProcess = replacing.process;
    Process::ExecAttemptID replacement = 0;
    CHECK(begin(*replacing.process, replacement) == 0, "prepare parent replacement before child check-in");
    bool selected = false;
    duringNativeCreate = [&](const char*) {
        if (selected) return;
        selected = true;
        delayed.process->_forkParentWaitGeneration = replacing.process->_forkWaitGeneration;
    };
    const int result = replace(replacing, replacement);
    duringNativeCreate = {};
    CHECK(!replacing.process->_ordinaryForks, "successful exec retires pending ordinary fork operations");
    CHECK(result == 0 && selected && replacing.process->_forkWaitGeneration == replacement &&
        delayed.process->_forkParentWaitGeneration == 0,
        "only publication of the new task and semaphore changes the fork waiter generation");
    CHECK(delayed.checkin(true) == 0 && delayed.checkin(true) == 0 &&
        replacing.process->_dtapeForkWaitSemaphore->wakes == 0 && replacing.process->forkNotifications == 1,
        "a late child still emits NOTE_FORK once without waking the replacement image");
    current.process->_parentProcess = replacing.process;
    current.process->_forkParentWaitGeneration = replacing.process->_forkWaitGeneration;
    Process::ExecAttemptID cancelled = 0;
    CHECK(begin(*replacing.process, cancelled) == 0 &&
        replacing.process->cancelExecCheckout(replacing.process->eternalID(), cancelled) == 0 &&
        current.checkin(true) == 0 && replacing.process->_dtapeForkWaitSemaphore->wakes == 1 &&
        replacing.process->forkNotifications == 2,
        "cancelled checkout keeps the current parent's fork waiter and notification intact");
#endif
}

static void monitorSetupAndExit() {
#ifdef EXEC_SPAWN_OPTIONS_INC
    for (bool failed : {true, false}) {
        Fixture current;
        Attempt attempt(current);
        if (failed) attempt.returnedFailure();
        else attempt.replaced();
        interruptListener = attempt.monitor->descriptor->fd();
        bool threw = false;
        try { attempt.dispatch(); }
        catch (const std::system_error&) { threw = true; }
        CHECK(interruptListener == -1 && !threw && pending(*current.process) == (failed ? 0u : 1u),
            "interrupted listener retries before distinguishing failed exec from successful EOF");
        if (!failed) replace(current, attempt.id);
        CHECK(pending(*current.process) == 0 && current.generation() == (failed ? 0 : 1),
            "interrupted failure retires its attempt and only successful check-in replaces");
    }
#endif
    Fixture fixture;
    Process::ExecAttemptID prior = 0;
    begin(*fixture.process, prior);
#ifdef EXEC_SPAWN_OPTIONS_INC
    for (bool bound : {false, true}) {
        int destroyed = 0;
        Fixture dying;
        Process::ExecAttemptID attempt = 0;
        CHECK(!begin(*dying.process, attempt), "prepare exiting spawn");
        Process::SpawnExecOptions options;
        options.portActions = &destroyed;
        auto generation = dying.process->noteSpawnExecCheckout(true, std::move(options));
        CHECK(generation && (!bound || dying.process->bindSpawnExecAttempt(*generation, attempt)),
            "exit before or after binding spawn");
        dying.process->notifyDead();
        CHECK(destroyed == 1 && !dying.process->_execSpawnOptions && !dying.process->_execSpawnAttempt &&
            !dying.process->_execsInFlight && !pending(*dying.process), "exit retires pending spawn actions");
        dying.process->notifyDead();
        dying.process->noteSpawnExecFailed(generation.value(), true);
        dying.process->cancelSpawnExec(generation.value());
        CHECK(destroyed == 1, "late callbacks cannot release spawn actions twice");
    }
    auto& server = Server::sharedInstance();
    for (auto [failure, exactCancel] : {std::pair{ENOMEM, false}, {EPERM, false}, {ESTALE, false},
            {0, false}, {0, true}}) {
        Process::ExecAttemptID attempt = 0;
        CHECK(!begin(*fixture.process, attempt), "prepare independent spawn checkout");
        if (failure == ESTALE) cancel(*fixture.process, attempt);
        int fds[2], destroyed = 0;
        if (pipe2(fds, O_CLOEXEC)) std::abort();
        std::optional<FD> writer(std::in_place, fds[1]);
        SpawnPorts actions(&destroyed, dtape_spawn_port_actions_destroy);
        Process::SpawnExecOptions options;
        options.portActions = actions.get();
        options.launchRequirement = {1, 2};
        uint64_t generation = 0;
        failMonitorConstruction = failure == ENOMEM;
        server.failRegistration = failure == EPERM;
        int code = watchExecCheckout(fixture.process, fds[0], attempt, std::move(options), generation, actions);
        server.failRegistration = failMonitorConstruction = false;
        CHECK(code == -failure && fds[0] == -1 && !actions, "spawn transfers the listener and actions once");
        if (!failure) {
            CHECK(server.monitors.size() == 1 && !destroyed && fixture.process->_execSpawnAttempt == attempt,
                "retry binds a fresh spawn attempt");
            if (!exactCancel) {
                fixture.process->cancelSpawnExec(generation);
                server.removeMonitor(server.monitors.front());
            } else {
                auto monitor = server.monitors.front();
                CHECK(fixture.process->cancelExecCheckout(fixture.process->eternalID(), attempt) == 0 &&
                    destroyed == 1, "exact cancellation releases bound actions before writer close");
                auto retry = fixture.process->noteSpawnExecCheckout(true, Process::SpawnExecOptions{});
                CHECK(retry && *retry != generation, "immediate retry before delayed spawn hangup");
                CHECK(write(fds[1], "x", 1) == 1, "report delayed spawn failure");
                writer.reset();
                monitor->callback(monitor, Monitor::Event::HangUp);
                fixture.process->cancelSpawnExec(generation);
                CHECK(fixture.process->_execSpawnOptions && destroyed == 1,
                    "stale listener and explicit spawn cancellation preserve retry");
                if (retry) fixture.process->cancelSpawnExec(*retry);
            }
        }
        CHECK(server.monitors.empty() && destroyed == 1 && !fixture.process->_execSpawnOptions &&
            !fixture.process->_execsInFlight && pending(*fixture.process) == 1,
            "spawn rollback preserves unrelated attempts and releases actions before writer close");
    }
#endif
    failMonitorConstruction = true;
    try { Attempt attempt(fixture); CHECK(false, "construction fault is reached"); }
    catch (const std::bad_alloc&) {}
    failMonitorConstruction = false;
    CHECK(pending(*fixture.process) == 1 && Server::sharedInstance().monitors.empty(),
        "monitor construction failure rolls back only its new checkout");
    Server::sharedInstance().failRegistration = true;
    try { Attempt attempt(fixture); CHECK(false, "registration fault is reached"); }
    catch (const std::system_error&) {}
    Server::sharedInstance().failRegistration = false;
    CHECK(pending(*fixture.process) == 1 && Server::sharedInstance().monitors.empty(),
        "monitor registration failure cannot leave a phantom managed checkout");
    Attempt failedNative(fixture, false);
    failedNative.returnedFailure(); failedNative.dispatch();
    CHECK(!fixture.process->_dead && pending(*fixture.process) == 1,
        "returning non-managed exec failure leaves managed accounting unchanged");
    Attempt native(fixture, false);
    native.replaced(); native.dispatch();
    CHECK(fixture.process->_dead && fixture.process->exitNotifications == 1 && pending(*fixture.process) == 0,
        "non-managed exec keeps the existing death path and retires pending attempts");
    Process::ExecAttemptID untouched = 900;
    CHECK(begin(*fixture.process, untouched) == -ESRCH && untouched == 900,
        "a dead Process cannot allocate a new attempt or modify its output");
    cancel(*fixture.process, prior);
    CHECK(pending(*fixture.process) == 0, "cancellation after death is harmless");
}

static void allocationAndOverflow() {
#if !EXEC_ATTEMPTS_LEGACY
    Fixture fixture;
    Process::ExecAttemptID first = 0, output = 900;
    begin(*fixture.process, first);
    auto last = fixture.process->_lastExecAttempt;
    failAllocation = true;
    int result = begin(*fixture.process, output);
    failAllocation = false;
    CHECK(result == -ENOMEM && output == 900 && pending(*fixture.process) == 1 &&
        fixture.process->_lastExecAttempt == last,
        "attempt allocation failure preserves pending records, ID sequence and output");
    fixture.process->_lastExecAttempt = std::numeric_limits<Process::ExecAttemptID>::max() - 1;
    CHECK(begin(*fixture.process, output) == 0 && output == std::numeric_limits<Process::ExecAttemptID>::max(),
        "the last representable identity is usable without wrap");
    output = 901;
    CHECK(begin(*fixture.process, output) == -EOVERFLOW && output == 901 && pending(*fixture.process) == 2,
        "identity exhaustion fails explicitly without reusing a retired ID");
#endif
}

static bool sameIDs(const dtape_credentials_t& left, const dtape_credentials_t& right) {
    return left.real_uid == right.real_uid && left.effective_uid == right.effective_uid &&
        left.saved_uid == right.saved_uid && left.real_gid == right.real_gid &&
        left.effective_gid == right.effective_gid && left.saved_gid == right.saved_gid;
}

static void exactReplacementSelection() {
    const char* descriptions[] = {
        "zero Process identity cannot select a pending replacement",
        "zero attempt cannot select a pending replacement",
        "another Process incarnation cannot select this pending replacement",
        "unknown attempt cannot select an unrelated pending replacement",
        "a worker check-in cannot select even the correct replacement tuple",
        "invalid architecture is rejected before task or registration mutation",
        "an unknown architecture value is rejected before task or registration mutation"
    };
    const int errors[] = {-EINVAL, -EINVAL, -ESRCH, -ESTALE, -EPERM, -EINVAL, -EINVAL};
    for (unsigned test = 0; test < 7; ++test) {
        Fixture fixture;
        Process::ExecAttemptID attempt = 0;
        begin(*fixture.process, attempt);
        auto task = fixture.process->_dtapeTask;
        auto identity = fixture.process->eternalID();
        auto presented = attempt;
        if (test == 0) identity = 0;
        if (test == 1) presented = 0;
        if (test == 2) ++identity;
        if (test == 3) ++presented;
        auto architecture = Process::Architecture::Native;
        if (test == 5) architecture = Process::Architecture::Invalid;
        if (test == 6) architecture = static_cast<Process::Architecture>(99);
        int status = activate(*fixture.process, identity, presented, test != 4, architecture);
        CHECK(status == errors[test] && fixture.process->_dtapeTask == task &&
            pending(*fixture.process) == 1 && !fixture.process->_csMayRegister &&
            fixture.process->execNotifications == 0 && fixture.process->_activeExecAttempt == 0,
            descriptions[test]);
    }
}

static void validationThenCompletion() {
#if EXEC_IMAGE_PROTOCOL
    {
        Fixture f;
        auto& process = *f.process;
        auto& startup = Server::sharedInstance().startup;
        startup.publication = std::make_shared<const ExecPublication>();
        FD image(open("/proc/self/exe", O_RDONLY | O_CLOEXEC));
        Process::ExecAttemptID id = 0;
        CHECK(image.fd() >= 0 && !begin(process, id, image.fd()), "protected replacement checkout");
        duringNativeCreate = [&](const char* kind) {
            if (!std::strcmp(kind, "task"))
                process._execPublication = std::make_shared<const ExecPublication>(*startup.publication);
        };
        expectIsolation = true;
        int status = activate(process, process.eternalID(), id, true, Process::Architecture::Native, image.fd());
        duringNativeCreate = {};
        startup.publication.reset();
        CHECK(status == -ESTALE && !process._execReplacementReady && !process.execNotifications,
            "a different publication with identical fields cannot finish replacement");
    }
    {
        Fixture protectedFixture;
        auto& process = *protectedFixture.process;
        auto& startup = Server::sharedInstance().startup;
        startup.publication = std::make_shared<const ExecPublication>();
        FD image(open("/proc/self/exe", O_RDONLY | O_CLOEXEC));
        Process::ExecAttemptID id = 0;
        const auto identity = process.eternalID();
        auto* previous = process._dtapeTask;
        dtape_task_retain(previous);
        process._tracerProcess = protectedFixture.process;
        CHECK(image.fd() >= 0 && !begin(process, id, image.fd()) &&
            activate(process, identity, id, true, Process::Architecture::Native, image.fd()) == -EPERM &&
            !process._activeExecAttempt && !previous->ipcRetirements && !process._execPublication,
            "existing tracer prevents protected task publication without retiring the old IPC space");
        process._tracerProcess.reset();
        ExecSupervisor::failure = -EPERM;
        CHECK(activate(process, identity, id, true, Process::Architecture::Native, image.fd()) == -EPERM &&
            !process._activeExecAttempt && !previous->ipcRetirements, "supervisor refusal preserves predecessor");
        ExecSupervisor::failure = 0;
        auto oldDomain = process._blockingImageDomain;
        CHECK(oldDomain->tryEnroll() == BlockingWorkAdmission::Accepted &&
            activate(process, identity, id, true, Process::Architecture::Native, image.fd()) == -EBUSY &&
            !process._publishedExec && !process._activeExecAttempt && !previous->ipcRetirements,
            "an enrolled predecessor callback leaves the protected attempt pending");
        oldDomain->finishEnrolled();
        expectIsolation = true;
        CHECK(!activate(process, identity, id, true, Process::Architecture::Native, image.fd()) &&
            !expectIsolation && previous->ipcRetirements == 1 &&
            process._execPublication == startup.publication,
            "replacement pins the protected declaration to the exact attempt");
        CHECK(oldDomain->tryEnroll() == BlockingWorkAdmission::Sealed &&
            process._publishedExec && process._publishedExec->predecessorIPCRetired &&
            process._publishedExec->credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id,
            "retained predecessor domains stay sealed and the task plan survives replacement");
        dtape_task_release(previous);
        startup.publication.reset();
        CHECK(complete(process, identity, id) == -EPERM && process._activeExecAttempt == id &&
            !process.execNotifications && process._dtapeTask->ordinaryExecCommits == 0,
            "unsigned publication cannot commit credentials or emit NOTE_EXEC");
        ExecRegistration observed{7, id, id, 1, false, true, process._activeExecImage, process._execPublication};
        auto replaced = observed;
        CHECK(observed.current(replaced), "the exact registration is current");
        replaced.publication = std::shared_ptr<const ExecPublication>(observed.source, observed.publication.get());
        CHECK(!observed.current(replaced), "registration refuses an aliased publication from another owner");
        replaced = observed;
        replaced.source = decltype(observed.source)(observed.publication, observed.source.get());
        CHECK(!observed.current(replaced), "registration refuses an aliased image from another owner");
        process._csImage = std::make_shared<const int>(1);
        process._csState.status = Process::dserver_cs_status_valid;
        process._csState.flags = Process::CS_VALID;
        CHECK(complete(process, identity, id) == -EPERM && !process.execNotifications,
            "pending registration excludes publication even with valid flags");
        process._csMayRegister = false;
        process._csState.flags = 0;
        CHECK(complete(process, identity, id) == -EPERM && !process.execNotifications,
            "invalid signature flags cannot satisfy publication");
        process._csState.flags = Process::CS_VALID;
        CHECK(complete(process, identity, id) == -EPERM, "a valid flag cannot replace registration ownership");
        process._publishedExec->registeredImage = process._csImage;
        CHECK(complete(process, identity, id) == -EPERM, "stale signing generation cannot publish");
        process._publishedExec->signingGeneration = process._csState.generation;
        process._dtapeTask->blocked = true;
        CHECK(complete(process, identity, id) == -EAGAIN && !process._dtapeTask->waits &&
            process._execPublication && !process.execNotifications && !process._dtapeTask->ordinaryExecCommits,
            "a protected attempt returns busy without waiting or committing ordinary IDs");
        process._dtapeTask->blocked = false;
        ExecSupervisor::failure = -ESTALE;
        CHECK(complete(process, identity, id) == -ESTALE && !process.execNotifications &&
            !process._dtapeTask->ordinaryExecCommits, "changed kernel observation prevents credential publication");
        ExecSupervisor::failure = 0;
        process._groups.push_back(123);
        CHECK(complete(process, identity, id) == -EPERM, "a changed group baseline invalidates publication");
        process._groups.pop_back();
        CHECK(complete(process, identity, id) == -EOPNOTSUPP && process._execPublication &&
            !process.execNotifications && !process._dtapeTask->ordinaryExecCommits,
            "signed retry without descriptor authority cannot fall back to ordinary execution");
    }
#endif
    Fixture fixture;
    fixture.process->_dtapeTask->ids.effective_uid = 0;
    fixture.process->_dtapeTask->ids.saved_uid = 42;
    const auto original = fixture.process->_dtapeTask->ids;
    const auto groups = fixture.process->_groups;
    Process::ExecAttemptID attempt = 0;
    begin(*fixture.process, attempt);
    const auto identity = fixture.process->eternalID();
    CHECK(fixture.checkin() == -EPROTO && fixture.generation() == 0 && pending(*fixture.process) == 1,
        "an unversioned main check-in cannot consume a pending exact attempt");
    int premature = 0;
    duringTaskRelease = [&] { premature = complete(*fixture.process, identity, attempt); };
    int status = activate(*fixture.process, identity, attempt);
    CHECK(status == 0 && fixture.generation() == 1 &&
        fixture.process->_activeExecAttempt == attempt && fixture.process->_execReplacementReady &&
        fixture.process->_dtapeTask->ordinaryExecCommits == 0 && fixture.process->execNotifications == 0,
        "matching begin establishes the new task without committing credentials or NOTE_EXEC");
    CHECK(premature == -EBUSY,
        "completion during unlocked task preparation is explicitly refused");
    dtape_credentials_t observed;
    bool tainted = false;
    CHECK(fixture.process->credentials(dserver_credential_get, 0, 0, observed, &tainted) == 0 &&
        sameIDs(observed, original) && tainted && fixture.process->_groups == groups,
        "reads during active replacement preserve all copied IDs, taint and groups");
    CHECK(fixture.process->setGroups({0, 22}) == -EBUSY && fixture.process->_groups == groups,
        "group publication cannot cross an active replacement even for an authorized adapter");
    const auto untouched = observed;
    CHECK(fixture.process->credentials(dserver_credential_seteuid, 2002, 0, observed) == -EBUSY &&
        sameIDs(observed, untouched) && sameIDs(fixture.process->_dtapeTask->ids, original),
        "credential writers fail unchanged while replacement is active");
    Process::ExecAttemptID output = 999;
    CHECK(begin(*fixture.process, output) == -EBUSY && output == 999,
        "active replacement refuses a second checkout without publishing an identity");
    CHECK(activate(*fixture.process, identity, attempt) == -EBUSY && fixture.generation() == 1,
        "duplicate begin cannot replace the prepared task again");
    CHECK(fixture.checkin() == -EPROTO && fixture.checkin(true) == -EPROTO &&
        fixture.process->_activeExecAttempt == attempt,
        "legacy main and fork check-ins cannot disturb an active replacement");
    cancel(*fixture.process, attempt);
    CHECK(fixture.process->_activeExecAttempt == attempt,
        "a late cancellation cannot erase an attempt already selected by the new image");
    CHECK(complete(*fixture.process, 0, attempt) == -EINVAL &&
        complete(*fixture.process, identity + 1, attempt) == -ESRCH &&
        complete(*fixture.process, identity, attempt + 1) == -ESTALE &&
        fixture.process->_dtapeTask->ordinaryExecCommits == 0 && fixture.process->execNotifications == 0,
        "invalid completion tuples cannot commit credentials or emit NOTE_EXEC");
    CHECK(complete(*fixture.process, identity, attempt) == 0 &&
        fixture.process->_dtapeTask->ordinaryExecCommits == 1 &&
        fixture.process->_activeExecAttempt == 0 && !fixture.process->_execReplacementReady &&
        fixture.process->execNotifications == 1,
        "the matching completion commits exactly one ordinary exec effect and notification");
    CHECK(complete(*fixture.process, identity, attempt) == -ESTALE &&
        fixture.process->_dtapeTask->ordinaryExecCommits == 1 && fixture.process->execNotifications == 1,
        "replayed completion cannot repeat the credential effect or notification");
    CHECK(fixture.process->setGroups({0, 22}) == 0 &&
        fixture.process->credentials(dserver_credential_seteuid, 2002, 0, observed) == 0,
        "ordinary group and credential paths resume after matching completion");
}

static void checkoutAndCheckinRPCs() {
#if EXEC_PROTOCOL
    Fixture fixture;
    Attempt attempt(fixture);
    CHECK(attempt.call->reply == 0 && attempt.id != 0 &&
        attempt.identity == fixture.process->eternalID(),
        "the actual Checkout handler replies with its Process and attempt identities");
    Call::Checkin legacy;
    legacy._thread = fixture.main;
    legacy.processCall();
    CHECK(legacy.reply == -EPROTO && pending(*fixture.process) == 1,
        "the actual legacy Checkin handler propagates unmatched replacement refusal");
    Call::ExecCheckin enter;
    enter._thread = fixture.main;
    enter._body = {attempt.identity + 1, attempt.id, 0};
    enter.processCall();
    CHECK(enter.reply == -ESRCH && fixture.generation() == 0,
        "the actual ExecCheckin handler preserves Process-incarnation rejection");
    enter._body.process_identity = attempt.identity;
    enter.processCall();
    CHECK(enter.reply == 0 && fixture.generation() == 1 &&
        fixture.process->_dtapeTask->ordinaryExecCommits == 0,
        "the actual ExecCheckin handler establishes only the selected ordinary task");
    auto worker = std::make_shared<Thread>();
    worker->_nstid = 8; worker->_process = fixture.process;
    Call::ExecComplete finish;
    finish._thread = worker;
    finish._body = {attempt.identity, attempt.id};
    finish.processCall();
    CHECK(finish.reply == -EPERM && fixture.process->_activeExecAttempt == attempt.id,
        "the actual ExecComplete handler refuses a worker's completion");
    finish._thread = fixture.main;
    finish.processCall();
    CHECK(finish.reply == 0 && fixture.process->execNotifications == 1,
        "the actual main-thread completion handler commits the selected attempt");
    finish.processCall();
    CHECK(finish.reply == -ESTALE && fixture.process->execNotifications == 1,
        "the actual completion handler propagates replay refusal");
    attempt.replaced(); attempt.dispatch();
#else
    CHECK(false, "the historical RPC has no exact managed-exec check-in/completion protocol");
#endif
}

static void selectedTransportExecRefusals() {
#if EXEC_PROTOCOL && EXEC_IMAGE_PROTOCOL
    Fixture fixture;
    fixture.process->selectedStartupFilesystem = true;
    Process::ExecAttemptID untouched = 99;
    failAllocation = true;
    int result = fixture.process->noteExecCheckout(untouched, -1);
    bool stillArmed = failAllocation.exchange(false);
    CHECK(result == -EOPNOTSUPP && untouched == 99 && fixture.process->_lastExecAttempt == 0 &&
        pending(*fixture.process) == 0 && stillArmed,
        "selected Process refuses exec before allocation epoch publication or output mutation");
    fixture.process->selectedStartupFilesystem = false; // Exercise the pre-attachment Server boundary.
    Server::sharedInstance().startup.selected = StartupFilesystem::Source::Composefs;
    for (bool macho : {false, true}) {
        int descriptors[2];
        if (pipe2(descriptors, O_CLOEXEC) != 0) std::abort();
        FD reader(descriptors[0]), writer(descriptors[1]);
        const int originalFlags = fcntl(reader.fd(), F_GETFL);
        Call::Checkout call;
        call._thread = fixture.main;
        call._body = {reader.fd(), macho, -1};
        call.replyAttempt = call.replyIdentity = 77;
        call.processCall();
        CHECK(call.reply == -EOPNOTSUPP && call.replies == 1 && call.replyAttempt == 0 && call.replyIdentity == 0 &&
            call._body.exec_listener_pipe == reader.fd() && fcntl(reader.fd(), F_GETFL) == originalFlags &&
            Server::sharedInstance().monitors.empty() && pending(*fixture.process) == 0 && fixture.generation() == 0,
            "immutable selected Server refuses native and Mach-O checkout before listener mutation or ownership transfer");
    }
    auto exit = std::make_shared<Call::Checkout>();
    exit->_thread = fixture.main;
    exit->_body = {-1, false, -1};
    exit->processCall();
    CHECK(exit->reply == 0 && fixture.main->deaths == 1 && fixture.process->_lastExecAttempt == 0,
        "selected Server still accepts ordinary thread-exit checkout without an exec listener");
#endif
}

static void completionOwnerChanges() {
#if EXEC_PROTOCOL && EXEC_MANAGED_CHECKOUT
    for (unsigned row = 0; row < 4; ++row) {
        Fixture fixture;
        auto& process = *fixture.process;
        Process::ExecAttemptID attempt = 0;
        if (begin(process, attempt) || activate(process, process.eternalID(), attempt)) std::abort();
        auto session = std::make_shared<Filesystem::ProcessState>();
        auto other = std::make_shared<Filesystem::ProcessState>();
        process._developmentFilesystem = session;
        auto selection = std::make_shared<Process::PreparedExec>();
        selection->attempt = attempt;
        selection->session = session;
        bool changedOutsideLock = false;
        std::function<void()> change = [&] {
            changedOutsideLock = !processLockDepth;
            if (row == 0) process._developmentFilesystem = other;
            if (row == 1) process._developmentFilesystem.reset();
            if (row == 2) process._activeSelectedExec = selection;
        };
        if (row == 3) {
            process._activeSelectedExec = selection;
            process._dtapeTask->blocked = true;
        } else {
            allocationObserver = &change;
        }
        int result = complete(process, process.eternalID(), attempt);
        allocationObserver = nullptr;
        CHECK(result == -ESTALE && (row == 3 || changedOutsideLock) &&
            process._activeExecAttempt == attempt && process._execReplacementReady &&
            !process._dtapeTask->ordinaryExecCommits && !process.execNotifications,
            "completion rejects changed filesystem or selected owner without ordinary fallback");
        process._dtapeTask->blocked = false;
        process._developmentFilesystem = session;
        process._activeSelectedExec.reset();
        CHECK(complete(process, process.eternalID(), attempt) == 0 &&
            process._dtapeTask->ordinaryExecCommits == 1 && process.execNotifications == 1,
            "unchanged ordinary completion remains available exactly once");
    }
#endif
}

static void completionContentionAndDeath() {
#if EXEC_PROTOCOL
    Fixture fixture;
    Process::ExecAttemptID attempt = 0;
    begin(*fixture.process, attempt);
    activate(*fixture.process, fixture.process->eternalID(), attempt);
    auto old = fixture.process->_dtapeTask;
    old->blocked = true;
    bool outsideLock = false;
    Process::ExecAttemptID next = 0;
    duringCredentialWait = [&] {
        std::thread observer([&] {
            outsideLock = fixture.process->_rwlock.try_lock();
            if (outsideLock) fixture.process->_rwlock.unlock();
        });
        observer.join();
        old->blocked = false;
        if (complete(*fixture.process, fixture.process->eternalID(), attempt) != 0) std::abort();
        if (begin(*fixture.process, next) != 0 ||
            activate(*fixture.process, fixture.process->eternalID(), next) != 0) std::abort();
    };
    int result = complete(*fixture.process, fixture.process->eternalID(), attempt);
    CHECK(outsideLock && old->waits == 1 && old->retains == old->releases - 1,
        "completion waits on a retained task outside the native Process lock");
    CHECK(result == -ESTALE && fixture.process->_activeExecAttempt == next &&
        fixture.process->_dtapeTask->ordinaryExecCommits == 0 && old->ordinaryExecCommits == 1,
        "a resumed completion reselects the active tuple instead of committing a retired task");

    Fixture dying;
    Process::ExecAttemptID doomed = 0;
    begin(*dying.process, doomed);
    activate(*dying.process, dying.process->eternalID(), doomed);
    auto task = dying.process->_dtapeTask;
    task->blocked = true;
    duringCredentialWait = [&] { dying.process->notifyDead(); task->blocked = false; };
    result = complete(*dying.process, dying.process->eternalID(), doomed);
    CHECK(result == -ESRCH && dying.process->_activeExecAttempt == 0 &&
        task->ordinaryExecCommits == 0 && dying.process->execNotifications == 0,
        "death during credential-lock contention prevents any delayed completion");
#endif
}

static void deathDuringReplacementCleanup() {
#if EXEC_PROTOCOL
    Fixture fixture;
    Process::ExecAttemptID attempt = 0;
    begin(*fixture.process, attempt);
    duringTaskRelease = [&] { fixture.process->notifyDead(); };
    int result = activate(*fixture.process, fixture.process->eternalID(), attempt);
    CHECK(result == -ESRCH && fixture.process->_dead && fixture.process->_activeExecAttempt == 0 &&
        !fixture.process->_execReplacementReady && fixture.process->execNotifications == 0,
        "death during unlocked old-task cleanup cannot publish a ready replacement");

    Fixture retiring;
    auto worker = std::make_shared<Thread>();
    worker->_nstid = 8; worker->_process = retiring.process;
    retiring.process->_threads[8] = worker;
    bool notified = false;
    worker->onDeath = [&] {
        if (!notified) { notified = true; retiring.process->notifyDead(); }
    };
    begin(*retiring.process, attempt);
    result = activate(*retiring.process, retiring.process->eternalID(), attempt);
    CHECK(result == -ESRCH && retiring.process->_dead && retiring.generation() == 0 &&
        retiring.process->_activeExecAttempt == 0 && !retiring.process->_execReplacementReady,
        "death during unlocked worker retirement cannot create a replacement task");
#endif
}

static void stagedResourceFailures() {
#if EXEC_PROTOCOL
    // The production body allocates one task, one thread and five semaphores.
    // Fail each actual call site with a null result, not a C++ allocation throw.
    for (unsigned failedCall = 1; failedCall <= 7; ++failedCall) {
        Fixture fixture;
        Process::ExecAttemptID attempt = 0;
        begin(*fixture.process, attempt);
        auto oldTask = fixture.process->_dtapeTask;
        auto oldThread = fixture.main->_dtapeThread;
        auto oldSemaphore = fixture.process->_dtapeForkWaitSemaphore;
        auto oldGroups = fixture.process->_groups;
        const auto firstTask = tasks.size(), firstThread = threads.size();
        const auto firstSemaphore = semaphores.size();
        bool outsideLocks = true;
        auto checkLocks = [&](const char*) {
            // A separate native thread tests the locks, avoiding recursive
            // try-lock behavior when the implementation accidentally holds one.
            bool processAvailable = false, threadAvailable = false;
            std::thread observer([&] {
                processAvailable = fixture.process->_rwlock.try_lock();
                if (processAvailable) fixture.process->_rwlock.unlock();
                threadAvailable = fixture.main->_rwlock.try_lock();
                if (threadAvailable) fixture.main->_rwlock.unlock();
            });
            observer.join();
            outsideLocks &= processAvailable && threadAvailable;
        };
        duringNativeCreate = checkLocks;
        duringNativeDispose = checkLocks;
        nativeCreateCalls = 0;
        failNativeCreateAt = failedCall;
        int result = activate(*fixture.process, fixture.process->eternalID(), attempt);
        failNativeCreateAt = 0;
        duringNativeCreate = {};
        duringNativeDispose = {};
        CHECK(result == -ENOMEM && outsideLocks &&
            fixture.process->_dtapeTask == oldTask && fixture.main->_dtapeThread == oldThread &&
            fixture.process->_dtapeForkWaitSemaphore == oldSemaphore &&
            fixture.main->_selfReference == fixture.main &&
            fixture.process->_groups == oldGroups && oldTask->ordinaryExecCommits == 0 &&
            fixture.process->_activeExecAttempt == attempt && !fixture.process->_execReplacementReady &&
            fixture.process->execNotifications == 0,
            "a null native staging allocation leaves committed state and completion unchanged");
        bool disposed = oldTask->retains == oldTask->releases && oldThread->releases == 0 &&
            oldSemaphore->destroys == 0;
        for (auto index = firstTask; index < tasks.size(); ++index)
            disposed &= tasks[index]->releases == tasks[index]->retains + 1;
        for (auto index = firstThread; index < threads.size(); ++index)
            disposed &= threads[index]->releases == threads[index]->retains + 1;
        for (auto index = firstSemaphore; index < semaphores.size(); ++index)
            disposed &= semaphores[index]->destroys == 1;
        CHECK(disposed, "each unpublished staged resource is disposed exactly once outside native locks");
    }
#endif
}

static void threadDisposalIdentity() {
#if EXEC_PROTOCOL
    Fixture fixture;
    auto current = fixture.main->_dtapeThread;
    auto unpublished = dtape_thread_create(fixture.process->_dtapeTask, 7, fixture.main.get());
    dtape_thread_release(unpublished);
    CHECK(fixture.main->_selfReference == fixture.main && fixture.main->_dtapeThread == current,
        "disposing an unpublished native thread preserves the current Thread context");
    Process::ExecAttemptID attempt = 0;
    begin(*fixture.process, attempt);
    int result = activate(*fixture.process, fixture.process->eternalID(), attempt);
    CHECK(result == 0 && current->releases == 1 && fixture.main->_selfReference == fixture.main,
        "disposing the retired native thread preserves the replacement context");

    bool destroyed = false, outsideLock = false;
    auto observed = std::shared_ptr<Thread>(new Thread, [&](Thread* thread) {
        std::thread observer([&] {
            outsideLock = thread->_rwlock.try_lock();
            if (outsideLock) thread->_rwlock.unlock();
        });
        observer.join();
        destroyed = true;
        delete thread;
    });
    observed->_dtapeThread = dtape_thread_create(nullptr, 7, observed.get());
    observed->_selfReference = observed;
    auto native = observed->_dtapeThread;
    observed.reset();
    dtape_thread_release(native);
    CHECK(destroyed && outsideLock,
        "disposing the exact current native thread releases its final reference outside the Thread lock");
#endif
}

// The native adapters retain their allocations for accounting. For these
// controls, a final task release invokes the actual Process disposal hook just
// as the existing thread adapter invokes the actual Thread hook. No callback
// runs after its weak C++ context has expired on the historical source.
static void finishTaskContext(dtape_task_t* task) {
    auto* context = static_cast<Process*>(task->context);
    dtape_task_release(task);
    if (task->releases == task->retains + 1) context->_dispose(task);
}

struct ContextDestruction {
    bool process = false, thread = false, outsideLocks = true;
    template<class Context>
    void destroy(Context* value, bool& observed) {
        bool unlocked = false;
        std::thread check([&] {
            unlocked = value->_rwlock.try_lock();
            if (unlocked) value->_rwlock.unlock();
        });
        check.join();
        outsideLocks &= unlocked;
        observed = true;
        delete value;
    }
};

static void retainedNativeContexts() {
#if EXEC_PROTOCOL
    for (bool currentFirst : {true, false}) {
        ContextDestruction destroyed;
        auto process = std::shared_ptr<Process>(new Process, [&](Process* value) {
            destroyed.destroy(value, destroyed.process);
        });
        auto thread = std::shared_ptr<Thread>(new Thread, [&](Thread* value) {
            destroyed.destroy(value, destroyed.thread);
        });
        process->_selfReference = process;
        thread->_selfReference = thread;
        thread->_process = process;
        thread->_dtapeThread = dtape_thread_create(process->_dtapeTask, 7, thread.get());
        process->_threads[7] = thread;
        std::array<dtape_task_t*, 2> previousTasks{};
        std::array<dtape_thread_t*, 2> previousThreads{};
        for (unsigned i = 0; i < previousTasks.size(); ++i) {
            previousTasks[i] = process->_dtapeTask;
            previousThreads[i] = thread->_dtapeThread;
            dtape_task_retain(previousTasks[i]);
            dtape_thread_retain(previousThreads[i]);
            Process::ExecAttemptID attempt = 0;
            CHECK(begin(*process, attempt) == 0 &&
                activate(*process, process->eternalID(), attempt) == 0 &&
                complete(*process, process->eternalID(), attempt) == 0,
                "each ordinary replacement preserves an independently retained predecessor");
            CHECK(previousTasks[i]->ipcRetirements == 0,
                "ordinary replacement never uses restricted predecessor IPC retirement");
        }
        auto* currentTask = process->_dtapeTask;
        auto* currentThread = thread->_dtapeThread;
        std::weak_ptr<Process> processOwner = process;
        std::weak_ptr<Thread> threadOwner = thread;
        process.reset();
        thread.reset();
        auto finishCurrent = [&] {
            if (auto owner = threadOwner.lock()) dtape_thread_release(currentThread);
            if (auto owner = processOwner.lock()) finishTaskContext(currentTask);
        };
        auto finishPrevious = [&](unsigned index) {
            if (auto owner = threadOwner.lock()) dtape_thread_release(previousThreads[index]);
            if (auto owner = processOwner.lock()) finishTaskContext(previousTasks[index]);
        };
        if (currentFirst) finishCurrent(); else finishPrevious(0);
        CHECK(!processOwner.expired() && !threadOwner.expired(),
            "one native generation can dispose first without releasing another generation's callback contexts");
        dtape_task_t foreignTask;
        dtape_thread_t foreignThread;
        if (auto owner = processOwner.lock()) {
            owner->_dispose(&foreignTask);
            owner->_dispose(currentFirst ? currentTask : previousTasks[0]);
        }
        if (auto owner = threadOwner.lock()) {
            owner->_dispose(&foreignThread);
            owner->_dispose(currentFirst ? currentThread : previousThreads[0]);
        }
        CHECK(!processOwner.expired() && !threadOwner.expired(),
            "foreign and duplicate disposal callbacks cannot consume a different generation's context pin");
        if (currentFirst) finishPrevious(0); else finishCurrent();
        CHECK(!processOwner.expired() && !threadOwner.expired(),
            "the final retained predecessor keeps both callback contexts after current disposal");
        finishPrevious(1);
        CHECK(processOwner.expired() && threadOwner.expired() && destroyed.process && destroyed.thread &&
            destroyed.outsideLocks,
            "all exact native disposals release every context pin outside Process and Thread locks");
    }
#endif
}

static void rejectedNativeContextLifetime() {
#if EXEC_PROTOCOL
    ContextDestruction destroyed;
    auto process = std::shared_ptr<Process>(new Process, [&](Process* value) {
        destroyed.destroy(value, destroyed.process);
    });
    auto thread = std::shared_ptr<Thread>(new Thread, [&](Thread* value) {
        destroyed.destroy(value, destroyed.thread);
    });
    process->_selfReference = process;
    thread->_selfReference = thread;
    thread->_process = process;
    thread->_dtapeThread = dtape_thread_create(process->_dtapeTask, 7, thread.get());
    process->_threads[7] = thread;
    auto* originalTask = process->_dtapeTask;
    auto* originalThread = thread->_dtapeThread;
    Process::ExecAttemptID attempt = 0;
    CHECK(begin(*process, attempt) == 0, "prepare staged-candidate ownership refusal");
    const auto taskIndex = tasks.size(), threadIndex = threads.size();
    nativeCreateCalls = 0;
    failNativeCreateAt = 3; // Task and Thread exist; the first semaphore refuses.
    retainCreatedContexts = true;
    int result = activate(*process, process->eternalID(), attempt);
    retainCreatedContexts = false;
    failNativeCreateAt = 0;
    CHECK(result == -ENOMEM && process->_dtapeTask == originalTask &&
        thread->_dtapeThread == originalThread && tasks.size() == taskIndex + 1 &&
        threads.size() == threadIndex + 1,
        "late staging refusal preserves current identity and releases only the candidate's owned references");
    std::weak_ptr<Process> processOwner = process;
    std::weak_ptr<Thread> threadOwner = thread;
    process.reset();
    thread.reset();
    if (auto owner = threadOwner.lock()) dtape_thread_release(originalThread);
    if (auto owner = processOwner.lock()) finishTaskContext(originalTask);
    CHECK(!processOwner.expired() && !threadOwner.expired(),
        "independently retained rejected candidates preserve their raw callback recipients after current disposal");
    if (auto owner = threadOwner.lock()) dtape_thread_release(threads[threadIndex].get());
    if (auto owner = processOwner.lock()) finishTaskContext(tasks[taskIndex].get());
    CHECK(processOwner.expired() && threadOwner.expired() && destroyed.process && destroyed.thread &&
        destroyed.outsideLocks,
        "rejected candidates retire their exact context pins on final native disposal without leaking owners");
#endif
}

static void contextRegistrationAllocationFailure() {
#if EXEC_PROTOCOL
    for (unsigned failure = 1; failure <= 6; ++failure) {
        Fixture fixture;
        Process::ExecAttemptID attempt = 0;
        CHECK(begin(*fixture.process, attempt) == 0, "prepare context-owner allocation refusal");
        auto* task = fixture.process->_dtapeTask;
        auto* thread = fixture.main->_dtapeThread;
        const auto processOwners = fixture.process.use_count(), threadOwners = fixture.main.use_count();
        const auto creates = nativeCreateCalls;
        allocationFailureCountdown = failure;
        int result = -EIO;
        try { result = activate(*fixture.process, fixture.process->eternalID(), attempt); }
        catch (const std::bad_alloc&) { result = -ENOMEM; }
        allocationFailureCountdown = 0;
        CHECK(result == -ENOMEM && fixture.process->_activeExecAttempt == 0 &&
            fixture.process->_execImageSequence == 0 && fixture.process->_dtapeTask == task &&
            fixture.main->_dtapeThread == thread && nativeCreateCalls == creates &&
            fixture.process.use_count() == processOwners && fixture.main.use_count() == threadOwners,
            "context-owner allocation refusal precedes image selection and native creation and leaves no owner pin");
    }
#endif
}

#if EXEC_READABLE_OBJECT
static void requireNative(bool condition, const char* operation) {
    if (!condition) {
        std::fprintf(stderr, "BLOCKED: %s: %s\n", operation, std::strerror(errno));
        std::exit(2);
    }
}

static unsigned nativeFDCount() {
    DIR* directory = opendir("/proc/self/fd");
    requireNative(directory != nullptr, "count native descriptors");
    unsigned count = 0;
    while (readdir(directory)) ++count;
    closedir(directory);
    return count;
}

struct ImageFiles {
    std::string path;
    FD directory, writer, first, second;
    ImageFiles() {
        char pattern[] = "/tmp/darling-exec-images.XXXXXX";
        char* result = mkdtemp(pattern);
        requireNative(result != nullptr, "create private image directory");
        path = result;
        directory = FD(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        requireNative(directory.fd() >= 0, "open private image directory");
        writer = FD(openat(directory.fd(), "image", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600));
        requireNative(writer.fd() >= 0 && write(writer.fd(), "original", 8) == 8, "write source fixture");
        FD other(openat(directory.fd(), "other", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600));
        requireNative(other.fd() >= 0 && write(other.fd(), "different", 9) == 9, "write different fixture");
        first = FD(openat(directory.fd(), "image", O_RDONLY | O_CLOEXEC));
        second = FD(openat(directory.fd(), "other", O_RDONLY | O_CLOEXEC));
        requireNative(first.fd() >= 0 && second.fd() >= 0, "open read-only fixtures");
        requireNative(linkat(directory.fd(), "image", directory.fd(), "alias", 0) == 0, "link source alias");
        Filesystem::ReadableObject support;
        int error = Filesystem::ReadableObject::pin(first.fd(), support);
        if (error < 0) errno = -error;
        requireNative(error == 0, "required readable-object metadata support");
    }
    ~ImageFiles() {
        for (const char* name : {"image", "other", "alias", "moved"}) unlinkat(directory.fd(), name, 0);
        rmdir(path.c_str());
    }
};

#if defined(EXEC_REPLACEMENT_CAPTURE_INC)
static void captureCheck(bool condition, const char* name, const char* claim) {
    ++checks;
    std::printf("%s: replacement capture %s: %s\n", condition ? "PASS" : "FAIL", name, claim);
    failures += !condition;
}

// Supplies already-selected inputs to the extracted capture boundary. Native
// task retain/release and the detached cleanup slot are observations of models;
// the readable descriptor and production submission/domain objects are real.
struct ReplacementCaptureProbe {
    ImageFiles files;
    std::shared_ptr<Process> process = std::make_shared<Process>();
    std::shared_ptr<Thread> main = std::make_shared<Thread>();
    std::shared_ptr<BlockingCancellationDomain> domain = std::make_shared<BlockingCancellationDomain>();
    std::shared_ptr<BlockingWorkControl> control; // Does not retain the callable or its owners.
    std::weak_ptr<Process> weakProcess;
    std::weak_ptr<Thread> weakThread;
    std::weak_ptr<Filesystem::ProcessState> weakFilesystem;
    std::weak_ptr<ReplacementImageMemoryCapture> weakCapture;
    std::weak_ptr<FD> weakLifetime;
    dtape_task_t* task = process->_dtapeTask;
    dtape_thread_t* nativeThread = nullptr;
    unsigned statuses = 0, cleanupPosts = 0;
    bool ownersAtStatus = true, descriptorAtStatus = true, cleanupUnlocked = true;
    bool taskReleaseUnlocked = false, taskReleaseOnCleanupLane = false;
    bool descriptorClosed = false, descriptorCloseUnlocked = false;
    std::function<void()> beforeRelease, afterRelease, duringStatus;
    int result = 1234567;
    enum class Exception { None, Logic, Runtime, Other } exception = Exception::None;
    std::string message;

    ReplacementCaptureProbe() {
        requireNative(!Thread::pendingKernelCleanup, "empty modeled cleanup slot");
        process->_activeExecAttempt = process->_execImageSequence = 3;
        process->selectedStartupFilesystem = true;
        process->_activeSelectedExec = std::make_shared<Process::PreparedExec>();
        process->_activeSelectedExec->attempt = 3;
        process->_lastExecAttempt = 5;
        process->_developmentFilesystem = std::make_shared<Filesystem::ProcessState>();
        process->_replacementImageMemoryCapture = std::make_shared<ReplacementImageMemoryCapture>();
        process->_pidfd = std::make_shared<FD>(dup(files.first.fd()));
        requireNative(process->_pidfd->fd() >= 0, "duplicate capture lifetime descriptor");
        main->_process = process;
        main->_dtapeThread = nativeThread = dtape_thread_create(task, main->nsid(), main.get());
        process->_threads[main->nsid()] = main;
        weakProcess = process; weakThread = main;
        weakFilesystem = process->_developmentFilesystem;
        weakCapture = process->_replacementImageMemoryCapture;
        weakLifetime = process->_pidfd;
        ReplacementImageMemoryCapture::calls = 0;
        ReplacementImageMemoryCapture::duringCapture = {};
        Thread::deferKernelCleanup = true;
        Thread::beforeBlockingSubmission = [this](const auto& selected) {
            control = selected;
            observedCloseFD = capturedPresentedDescriptor;
            duringObservedClose = [this] {
                descriptorClosed = true;
                descriptorCloseUnlocked = !processLockDepth && !threadLockDepth;
            };
            if (beforeRelease) beforeRelease();
            // No external strong Process/Thread/input owner masks the capture
            // or prepared job during recheck, unwind, and explicit cleanup.
            process.reset(); main.reset(); domain.reset();
            if (afterRelease) afterRelease();
        };
        duringCaptureStatus = [this] {
            ++statuses;
            ownersAtStatus &= ownersAlive();
            descriptorAtStatus &= fcntl(capturedPresentedDescriptor, F_GETFD) >= 0;
            if (duringStatus) duringStatus();
        };
        Thread::cleanupPosted = [this] {
            ++cleanupPosts;
            cleanupUnlocked &= !processLockDepth && !threadLockDepth;
        };
        duringTaskRelease = [this] {
            taskReleaseUnlocked = !processLockDepth && !threadLockDepth;
            taskReleaseOnCleanupLane = Thread::runningKernelCleanup;
        };
    }
    bool ownersAlive() const {
        return !weakProcess.expired() && !weakThread.expired() && !weakFilesystem.expired() &&
            !weakCapture.expired() && !weakLifetime.expired();
    }
    bool ownersExpired() const {
        return weakProcess.expired() && weakThread.expired() && weakFilesystem.expired() &&
            weakCapture.expired() && weakLifetime.expired();
    }
    void invoke() {
        BlockingWorkOptions options;
        options.cancellationDomain = domain;
        options.provenance = {process->eternalID(), main->eternalID(), process->_execImageSequence,
            process->_lastExecAttempt, process->_activeExecAttempt,
            BlockingWorkPhase::ReplacementCapture, BlockingWorkKind::CaptureMemory};
        auto* receiver = process.get();
        try { result = receiver->captureReplacementControl(main, std::move(options), files.first.fd()); }
        catch (const std::logic_error& error) { exception = Exception::Logic; message = error.what(); }
        catch (const std::runtime_error& error) { exception = Exception::Runtime; message = error.what(); }
        catch (...) { exception = Exception::Other; }
    }
    bool queuedAfterUnlock() const {
        return cleanupPosts == 1 && cleanupUnlocked && Thread::pendingKernelCleanup &&
            task->retains == 1 && task->releases == 0 && ownersAlive() && !descriptorClosed;
    }
    bool drainAfterUnlock() {
        if (!Thread::pendingKernelCleanup) return false;
        Thread::drainKernelCleanup();
        return task->releases == 1 && taskReleaseOnCleanupLane && taskReleaseUnlocked &&
            ownersExpired() && descriptorClosed && descriptorCloseUnlocked;
    }
    bool completedRecovery() const {
        return cleanupPosts == 0 && !Thread::pendingKernelCleanup && task->retains == 1 &&
            task->releases == 1 && !taskReleaseOnCleanupLane && taskReleaseUnlocked &&
            ownersExpired() && descriptorClosed && descriptorCloseUnlocked;
    }
    ~ReplacementCaptureProbe() {
        if (Thread::pendingKernelCleanup) Thread::drainKernelCleanup();
        Thread::beforeBlockingSubmission = {}; Thread::cleanupPosted = {};
        Thread::deferKernelCleanup = false; Thread::observedBlockingControl.reset();
        duringCaptureStatus = {}; duringTaskRelease = {};
        ReplacementImageMemoryCapture::duringCapture = {};
        observedCloseFD = -1; duringObservedClose = {};
        // Model storage outlives these C++ owners; it grants no native retain.
        task->context = nullptr; nativeThread->context = nullptr;
    }
};

enum class CaptureSelection { Current, DeadAndStale, ThreadDeadAndStale, StaleAttempt, StaleLifetime, SwappedSelection, SwapDuringCapture };
static void alterCaptureSelection(ReplacementCaptureProbe& probe, CaptureSelection selection) {
    if (selection == CaptureSelection::SwapDuringCapture) return;
    if (selection == CaptureSelection::SwappedSelection) {
        probe.process->_activeSelectedExec = std::make_shared<Process::PreparedExec>();
        probe.process->_activeSelectedExec->attempt = probe.process->_activeExecAttempt;
        return;
    }
    if (selection == CaptureSelection::DeadAndStale) probe.process->_dead = true;
    if (selection == CaptureSelection::ThreadDeadAndStale) probe.main->_dead = true;
    if (selection != CaptureSelection::Current && selection != CaptureSelection::StaleLifetime)
        ++probe.process->_activeExecAttempt;
    if (selection == CaptureSelection::StaleLifetime)
        probe.process->_pidfd = std::make_shared<FD>(dup(probe.files.first.fd()));
}

static void replacementCaptureRefusals() {
    struct Case { const char* name; CaptureSelection selection; bool cancel; int expected; };
    const Case cases[] = {
        {"sealed current", CaptureSelection::Current, false, 0},
        {"sealed cancellation only", CaptureSelection::Current, true, 0},
        {"sealed dead plus stale", CaptureSelection::DeadAndStale, true, -ESRCH},
        {"sealed thread dead plus stale", CaptureSelection::ThreadDeadAndStale, true, -ESRCH},
        {"sealed stale attempt", CaptureSelection::StaleAttempt, true, -ESTALE},
        {"sealed swapped selection", CaptureSelection::SwappedSelection, false, -ESTALE},
        {"sealed stale lifetime", CaptureSelection::StaleLifetime, false, -ESTALE},
    };
    for (const auto& item : cases) {
        ReplacementCaptureProbe probe;
        probe.beforeRelease = [&] {
            alterCaptureSelection(probe, item.selection);
            if (item.cancel) {
                for (auto reason : {BlockingCancellationReason::StackRetired,
                        BlockingCancellationReason::ThreadDied, BlockingCancellationReason::OriginUnavailable})
                    probe.control->requestCancellation(reason);
            }
            requireNative(probe.domain->trySealIdle(), "seal idle capture domain");
        };
        probe.invoke();
        const bool expected = item.expected ?
            probe.exception == ReplacementCaptureProbe::Exception::None && probe.result == item.expected :
            probe.exception == ReplacementCaptureProbe::Exception::Logic &&
                probe.message == "Blocking work domain is permanently sealed";
        captureCheck(expected && ReplacementImageMemoryCapture::calls == 0, item.name,
            "existing status or compatibility exception wins without capture");
        captureCheck(probe.statuses == 1 && probe.ownersAtStatus && probe.descriptorAtStatus &&
            !probe.control->cancellationObserved.load() && probe.queuedAfterUnlock(), item.name,
            "locked recheck retains inputs, omits cancellation, and queues cleanup after unlock");
        captureCheck(probe.drainAfterUnlock(), item.name,
            "modeled cleanup lane releases the retained task and inputs after unlock");
    }
}

static void replacementCaptureAccepted() {
    using Reason = BlockingCancellationReason;
    struct Case {
        const char* name; CaptureSelection selection; Reason reason; bool injectUnderLocks;
        NativeWorkOutcome outcome; bool staleAfterCapture; bool useCheckpoint;
        int expected; unsigned calls; bool observed;
    };
    const Case cases[] = {
        {"accepted stack retirement", CaptureSelection::Current, Reason::StackRetired, false, {}, false, false, -ESRCH, 0, true},
        {"accepted thread death", CaptureSelection::Current, Reason::ThreadDied, false, {}, false, false, -ESRCH, 0, true},
        {"accepted missing origin", CaptureSelection::Current, Reason::OriginUnavailable, false, {}, false, false, -ESRCH, 0, true},
        {"accepted dead plus stale", CaptureSelection::DeadAndStale, Reason::StackRetired, false, {}, false, false, -ESRCH, 0, false},
        {"accepted swapped selection", CaptureSelection::SwappedSelection, Reason::None, false, {}, false, false, -ESTALE, 0, false},
        {"accepted stale identity", CaptureSelection::StaleAttempt, Reason::StackRetired, false, {}, false, false, -ESTALE, 0, false},
        {"cancellation sampled under locks", CaptureSelection::Current, Reason::StackRetired, true, {}, false, false, -ESRCH, 0, true},
        {"selection changed during capture", CaptureSelection::SwapDuringCapture, Reason::None, false, {}, false, false, -ESTALE, 1, false},
        {"native unsupported", CaptureSelection::Current, Reason::None, false, {-EOPNOTSUPP}, false, false, -EOPNOTSUPP, 1, false},
        {"native error before later stale", CaptureSelection::Current, Reason::None, false, {-EACCES}, true, false, -EACCES, 1, false},
        {"successful native model then stale", CaptureSelection::Current, Reason::None, false, {}, true, false, -ESTALE, 1, false},
        {"retirement context fallback", CaptureSelection::Current, Reason::ImageRetired, false, {}, false, true, -EIO, 1, true},
        {"native timeout", CaptureSelection::Current, Reason::None, false, {0, NativeWorkStop::TimedOut}, false, false, -ETIMEDOUT, 1, false},
        {"empty native model cannot publish", CaptureSelection::Current, Reason::None, false, {}, false, false, -ESTALE, 1, false},
    };
    for (const auto& item : cases) {
        ReplacementCaptureProbe probe;
        probe.beforeRelease = [&] {
            alterCaptureSelection(probe, item.selection);
            if (!item.injectUnderLocks) probe.control->requestCancellation(item.reason);
        };
        probe.duringStatus = [&] {
            if (item.injectUnderLocks) probe.control->requestCancellation(item.reason);
        };
        ReplacementImageMemoryCapture::duringCapture = [&](const NativeWorkContext& context) {
            if (item.selection == CaptureSelection::SwapDuringCapture) {
                auto process = probe.weakProcess.lock();
                auto replacement = std::make_shared<Process::PreparedExec>();
                replacement->attempt = process->_activeExecAttempt;
                process->_activeSelectedExec = replacement;
            }
            if (item.staleAfterCapture) ++probe.weakProcess.lock()->_activeExecAttempt;
            return item.useCheckpoint ? context.checkpoint() : item.outcome;
        };
        probe.invoke();
        captureCheck(probe.exception == ReplacementCaptureProbe::Exception::None && probe.result == item.expected &&
            ReplacementImageMemoryCapture::calls == item.calls &&
            probe.control->cancellationObserved.load() == item.observed, item.name,
            "accepted status order, cancellation observation, and native-error precedence are preserved");
        captureCheck(probe.statuses == 1 + item.calls && probe.ownersAtStatus && probe.descriptorAtStatus &&
            probe.completedRecovery(), item.name,
            "completed owner recovery cancels queued cleanup and releases outside locks");
    }
}

static void replacementCaptureExceptions() {
    for (bool callback : {false, true}) {
        for (unsigned kind = 0; kind != 3; ++kind) {
            const char* names[] = {"bad allocation", "system error", "other exception"};
            std::string name = std::string(callback ? "callback " : "before outcome ") + names[kind];
            ReplacementCaptureProbe probe;
            auto fail = [kind] {
                if (kind == 0) throw std::bad_alloc();
                if (kind == 1) throw std::system_error(EACCES, std::generic_category());
                throw std::runtime_error("capture exception control");
            };
            if (callback) ReplacementImageMemoryCapture::duringCapture = [&](const NativeWorkContext&) -> NativeWorkOutcome { fail(); return {}; };
            else probe.afterRelease = fail;
            probe.invoke();
            const bool expected = kind == 2 ? probe.exception == ReplacementCaptureProbe::Exception::Runtime &&
                probe.message == "capture exception control" : probe.exception == ReplacementCaptureProbe::Exception::None &&
                probe.result == (kind == 0 ? -ENOMEM : -EACCES);
            captureCheck(expected && ReplacementImageMemoryCapture::calls == unsigned(callback) &&
                probe.statuses == unsigned(callback) && probe.ownersAtStatus && probe.descriptorAtStatus,
                name.c_str(), "narrow exception translation does not become a refused or completed result");
            captureCheck(probe.queuedAfterUnlock() && probe.drainAfterUnlock(), name.c_str(),
                "exception unwind preserves inputs until modeled cleanup after unlock");
        }
    }
}

static void replacementCaptureControls() {
    const auto before = nativeFDCount();
    replacementCaptureRefusals();
    replacementCaptureAccepted();
    replacementCaptureExceptions();
    captureCheck(nativeFDCount() == before, "descriptor lifetime", "all focused controls restore the real host descriptor count");
    std::puts("UNREACHED: real replacement capture transport, selected-startup authority, native task lifetime, native kernel cleanup scheduling, and whole exec replacement are not qualified by these block controls");
}
#endif

// A real host callback stays enrolled through the existing synchronous adapter
// until released. Its Process/native scheduling is deliberately not modeled.
class HeldImageCallback {
    std::mutex mutex;
    std::condition_variable condition;
    bool entered = false, released = false;
    std::thread worker;
public:
    explicit HeldImageCallback(std::shared_ptr<BlockingCancellationDomain> domain):
        worker([this, domain = std::move(domain)] {
            BlockingWorkOptions options; options.cancellationDomain = domain;
            Thread::runBlocking(std::move(options), [this](const BlockingCancellation&) {
                std::unique_lock lock(mutex);
                entered = true; condition.notify_all();
                condition.wait(lock, [this] { return released; });
            });
        }) {
        std::unique_lock lock(mutex);
        if (!condition.wait_for(lock, std::chrono::seconds(5), [this] { return entered; })) std::abort();
    }
    void finish() {
        if (!worker.joinable()) return;
        { std::lock_guard lock(mutex); released = true; }
        condition.notify_all();
        worker.join();
    }
    ~HeldImageCallback() { finish(); }
};

#if EXEC_PROTOCOL && EXEC_MANAGED_CHECKOUT
static std::shared_ptr<Process::PreparedExec> selectedAccountingPreparation(Fixture& fixture, int descriptor) {
    Filesystem::ReadableObject image;
    if (Filesystem::ReadableObject::pin(descriptor, image)) std::abort();
    auto prepared = std::make_shared<Process::PreparedExec>();
    prepared->image = std::make_shared<Process::ExecSource>(std::move(image));
    prepared->executable = std::make_shared<Process::PreparedExec::ExecutableControl>();
    prepared->executable->image = prepared->image;
    if (!fixture.process->_developmentFilesystem)
        fixture.process->_developmentFilesystem = std::make_shared<Filesystem::ProcessState>();
    prepared->session = fixture.process->_developmentFilesystem;
    prepared->thread = fixture.main; prepared->threadIdentity = fixture.main->eternalID();
    prepared->imageSequence = fixture.process->_execImageSequence;
    prepared->execSequence = fixture.process->_lastExecAttempt;
    prepared->credentials.supplementaryGroups = fixture.process->_groups;
    fixture.process->_preparedExec = prepared;
    fixture.process->selectedStartupFilesystem = true;
    fixture.process->selectedAdmissionControl = true;
    return prepared;
}
#endif

#if EXEC_PROTOCOL && EXEC_MANAGED_CHECKOUT && EXEC_CANCEL_PROTOCOL
static void selectedReplacementPreflightRefusals() {
    ImageFiles files;
    // Stub only the selected authority status, never a successful replacement
    // or credential commit. Run the real beginExecReplacement refusal paths.
    for (unsigned row = 0; row != 11; ++row) {
        Fixture fixture;
        auto prepared = selectedAccountingPreparation(fixture, files.first.fd());
        Process::ExecAttemptID attempt = 0;
        if (fixture.process->noteExecCheckout(attempt, files.first.fd(), fixture.main.get()) != 0)
            std::abort();
        auto& process = *fixture.process;
        process.selectedReplacementPreflightControl = true;
        auto imageLifetime = process._blockingImageLifetime;
        auto imageDomain = process._blockingImageDomain;
        auto* task = process._dtapeTask;
        auto sequence = process._execImageSequence;
        auto architecture = Process::Architecture::Native;
        if (row == 0) architecture = Process::Architecture::i386;
        if (row == 1) architecture = Process::Architecture::ARM32;
        if (row == 2) architecture = Process::Architecture::ARM64;
        if (row != 3) process._replacementImageMemoryCapture = std::make_shared<ReplacementImageMemoryCapture>();
        if (row != 4) process._pidfd = std::make_shared<FD>(dup(files.first.fd()));
        // Change one binding during unlocked allocation. A replacement
        // owner may look usable but cannot inherit the old selection.
        auto otherCapture = std::make_shared<ReplacementImageMemoryCapture>();
        auto otherLifetime = std::make_shared<FD>(dup(files.first.fd()));
        auto otherSession = std::make_shared<Filesystem::ProcessState>();
        std::function<void()> revoke = [&] {
            if (row == 5) process._replacementImageMemoryCapture.reset();
            if (row == 6) process._replacementImageMemoryCapture = otherCapture;
            if (row == 7) process._pidfd = otherLifetime;
            if (row == 8) process.selectedStartupFilesystem = false;
            if (row == 9) prepared->session = process._developmentFilesystem = otherSession;
            if (row == 10) process._memoryMode = SupervisorMemoryMode::IndependentReadWrite;
        };
        if (row >= 5) allocationObserver = &revoke;
        int result = activate(process, process.eternalID(), attempt, true, architecture, files.first.fd());
        allocationObserver = nullptr;
        CHECK(result == (row >= 6 ? -ESTALE : row == 4 ? -ESRCH : -EOPNOTSUPP) &&
            process._dtapeTask == task && process._execImageSequence == sequence &&
            process._activeExecAttempt == 0 && process._pendingSelectedExec == prepared &&
            !process._activeSelectedExec && pending(process) == 1 &&
            process._blockingImageLifetime == imageLifetime && process._blockingImageDomain == imageDomain &&
            !imageLifetime->cancellationRequested() && !imageDomain->cancellationRequested(),
            "unsupported selected replacement leaves predecessor, prepared plan and pending attempt intact");
    }
}

static void imageActivityAcrossAdmissions() {
    ImageFiles files;
    for (bool selected : {false, true}) {
        Fixture fixture;
        auto parent = fixture.process->_blockingImageLifetime;
        auto original = fixture.process->_blockingImageDomain;
        HeldImageCallback first(original);
        Process::ExecAttemptID attempt = 0;
        std::shared_ptr<Process::PreparedExec> prepared;
        if (selected) {
            prepared = selectedAccountingPreparation(fixture, files.first.fd());
            prepared->executable->value.admissionStatus = -EOPNOTSUPP;
            CHECK(fixture.process->noteExecCheckout(attempt, files.first.fd(), fixture.main.get()) == -EOPNOTSUPP &&
                !attempt && !prepared->attempt && !prepared->credentialPlan &&
                fixture.process->_pendingExecAttempts.empty() && fixture.process->_blockingImageDomain == original &&
                !original->cancellationRequested(), "refused admission publishes no plan and preserves the image domain");
            prepared->executable->value.admissionStatus = 0;
        }
        int result = selected ? fixture.process->noteExecCheckout(attempt, files.first.fd(), fixture.main.get()) :
            begin(*fixture.process, attempt);
        CHECK(result == 0 && fixture.process->_blockingImageLifetime == parent && parent->activity().outstanding == 1,
            selected ? "selected checkout retains its busy image parent" : "legacy checkout retains its busy image parent");
        auto next = fixture.process->_blockingImageDomain;
        CHECK(next != original && original->cancellationRequested() && !next->cancellationRequested() &&
            !parent->cancellationRequested() && !parent->activity().sealed,
            "rotated admission domains are independent siblings, not children of the canceled epoch");
        fixture.process->noteExecFailed(attempt);
        HeldImageCallback second(next);
        CHECK(parent->activity().outstanding == 2 && fixture.process->_execImageSequence == 0,
            "a returning checkout failure keeps old and new callbacks in the same native-image aggregate");
        if (selected) prepared = selectedAccountingPreparation(fixture, files.first.fd());
        result = selected ? fixture.process->noteExecCheckout(attempt, files.first.fd(), fixture.main.get()) :
            begin(*fixture.process, attempt);
        CHECK(result == 0 && fixture.process->cancelExecCheckout(fixture.process->eternalID(), attempt) == 0 &&
            fixture.process->_blockingImageDomain->activity().outstanding == 0 && parent->activity().outstanding == 2,
            "current-epoch idle does not erase callbacks from multiple canceled checkout epochs");
        HeldImageCallback late(original);
        CHECK(parent->activity().outstanding == 3,
            "late enrollment through a retained retired selection reaches the same image parent");
        if (prepared) {
            HeldImageCallback transition(prepared->blockingDomain), bind(prepared->bindBlockingDomain);
            CHECK(prepared->blockingDomain->activity().outstanding == 2 && parent->activity().outstanding == 3,
                "exact-attempt and Bind callbacks remain outside predecessor-image accounting");
        }
        first.finish(); second.finish();
        CHECK(parent->activity().outstanding == 1, "canceled callbacks leave the aggregate only after actual return");
        late.finish();
        CHECK(parent->activity().outstanding == 0 && !parent->activity().sealed,
            "callback completion leaves the image aggregate open without a production seal");
    }
}
#endif

#if EXEC_PROTOCOL && EXEC_CANCEL_PROTOCOL
static void imageParentReplacementAndDeath() {
    Fixture fixture;
    auto oldParent = fixture.process->_blockingImageLifetime;
    auto oldSelection = fixture.process->_blockingImageDomain;
    HeldImageCallback old(oldSelection);
    Process::ExecAttemptID attempt = 0;
    CHECK(begin(*fixture.process, attempt) == 0 && replace(fixture, attempt) == 0,
        "actual replacement selects a new image while old callback ownership remains independent");
    auto currentParent = fixture.process->_blockingImageLifetime;
    auto currentSelection = fixture.process->_blockingImageDomain;
    HeldImageCallback current(currentSelection);
    CHECK(currentParent != oldParent && oldParent->activity().outstanding == 1 &&
        currentParent->activity().outstanding == 1 && oldSelection->cancellationReasons() &
            static_cast<uint32_t>(BlockingCancellationReason::ImageRetired),
        "replacement publishes a new image parent and retires all old admission siblings");
    CHECK(begin(*fixture.process, attempt) == 0 && fixture.process->cancelExecCheckout(fixture.process->eternalID(), attempt) == 0,
        "prepare a canceled admission epoch of the current replacement image");
    auto latest = fixture.process->_blockingImageDomain;
    HeldImageCallback later(latest);
    auto transition = std::make_shared<Process::PreparedExec>();
    fixture.process->_preparedExec = transition;
    HeldImageCallback bind(transition->bindBlockingDomain);
    fixture.process->notifyDead();
    const auto death = static_cast<uint32_t>(BlockingCancellationReason::ProcessDied);
    CHECK(fixture.process->_dead && !fixture.process->_blockingImageLifetime && !fixture.process->_blockingImageDomain &&
        (currentSelection->cancellationReasons() & death) && (latest->cancellationReasons() & death) &&
        currentParent->activity().outstanding == 2,
        "Process death invalidates and retires every current-image epoch without finishing callbacks");
    CHECK(!(oldSelection->cancellationReasons() & death) && oldParent->activity().outstanding == 1 &&
        (transition->bindBlockingDomain->cancellationReasons() & death) && transition->blockingDomain->activity().outstanding == 1,
        "older images retain image retirement while independently owned transition work receives death cancellation");
    old.finish(); current.finish(); later.finish(); bind.finish();
    CHECK(oldParent->activity().outstanding == 0 && currentParent->activity().outstanding == 0 &&
        transition->blockingDomain->activity().outstanding == 0,
        "each retained image and attempt lineage reaches zero only after its callbacks return");

    Fixture releases;
    std::weak_ptr<BlockingCancellationDomain> retiredParent = releases.process->_blockingImageLifetime;
    CHECK(begin(*releases.process, attempt) == 0, "prepare unretained image-parent release control");
    std::weak_ptr<BlockingCancellationDomain> retiredChild = releases.process->_blockingImageDomain;
    bool observed = false, releasedBeforeNativeWork = true;
    duringNativeCreate = [&](const char*) {
        observed = true;
        releasedBeforeNativeWork &= retiredParent.expired() && retiredChild.expired();
    };
    CHECK(replace(releases, attempt) == 0 && observed && releasedBeforeNativeWork,
        "retired image parent and child owners are gone before legacy replacement native creation begins");
    duringNativeCreate = {};
}
#endif

#if EXEC_PROTOCOL && EXEC_MANAGED_CHECKOUT
static void imageParentAdmissionFailuresAndRaces() {
    ImageFiles files;
    for (unsigned failAt = 1; failAt <= 3; ++failAt) {
        Fixture fixture;
        auto prepared = selectedAccountingPreparation(fixture, files.first.fd());
        auto parent = fixture.process->_blockingImageLifetime, child = fixture.process->_blockingImageDomain;
        Process::ExecAttemptID output = 999;
        allocationFailureCountdown = failAt;
        const int result = fixture.process->noteExecCheckout(output, files.first.fd(), fixture.main.get());
        allocationFailureCountdown = 0;
        CHECK(result == -ENOMEM && output == 999 && fixture.process->_preparedExec == prepared &&
            fixture.process->_blockingImageLifetime == parent && fixture.process->_blockingImageDomain == child &&
            !child->cancellationRequested() && pending(*fixture.process) == 0 && !prepared->credentialPlan &&
            fixture.process->_dtapeTask->planned == 0 && fixture.process->_lastExecAttempt == 0,
            "selected sibling/map allocation failure preserves preparation, parent, credentials and attempt output");
    }
    {
        Fixture fixture;
        auto prepared = selectedAccountingPreparation(fixture, files.first.fd());
        auto child = fixture.process->_blockingImageDomain;
        fixture.process->_dtapeTask->blocked = true;
        Process::ExecAttemptID output = 999;
        CHECK(fixture.process->noteExecCheckout(output, files.first.fd(), fixture.main.get()) == -EAGAIN &&
            output == 999 && fixture.process->_preparedExec == prepared && fixture.process->_blockingImageDomain == child &&
            !prepared->credentialPlan && fixture.process->_dtapeTask->waits == 0,
            "selected credential contention keeps its existing refusal without consuming preparation or waiting");
    }
    for (bool selected : {false, true}) {
        Fixture fixture;
        Process::ExecAttemptID replacing = 0, output = 999;
        std::shared_ptr<Process::PreparedExec> prepared;
        if (selected) prepared = selectedAccountingPreparation(fixture, files.first.fd());
        else CHECK(begin(*fixture.process, replacing) == 0, "prepare an intervening legacy replacement");
        auto oldParent = fixture.process->_blockingImageLifetime;
        bool transitioned = false;
        std::function<void()> between = [&] {
            // Explicit fixture admission seam only: execute the actual legacy
            // transition, then restore the selected gate before its recheck.
            fixture.process->selectedStartupFilesystem = false;
            if (selected && begin(*fixture.process, replacing)) std::abort();
            transitioned = replace(fixture, replacing) == 0;
            fixture.process->selectedStartupFilesystem = selected;
        };
        allocationObserver = &between;
        const int result = selected ? fixture.process->noteExecCheckout(output, files.first.fd(), fixture.main.get()) :
            begin(*fixture.process, output, files.first.fd());
        allocationObserver = nullptr;
        CHECK(transitioned && fixture.process->_blockingImageLifetime != oldParent,
            "actual replacement can intervene while an incoming checkout prepares outside the final lock");
        if (selected) {
            CHECK(result == -ESTALE && output == 999 && fixture.process->_preparedExec == prepared &&
                fixture.process->_dtapeTask->planned == 0 && pending(*fixture.process) == 0,
                "selected parent/image revalidation uses its existing stale result before credential planning");
        } else {
            HeldImageCallback callback(fixture.process->_blockingImageDomain);
            CHECK(result == 0 && oldParent->activity().outstanding == 0 &&
                fixture.process->_blockingImageLifetime->activity().outstanding == 1,
                "legacy admission prepares its child from the current image after the intervening replacement");
        }
    }
    {
        Fixture fixture;
        bool observed = false, lockHeld = false;
        std::function<void()> duringChild = [&] {
            observed = true;
            std::thread probe([&] {
                const bool acquired = fixture.process->_rwlock.try_lock();
                lockHeld = !acquired;
                if (acquired) fixture.process->_rwlock.unlock();
            });
            probe.join();
        };
        Process::ExecAttemptID output = 0;
        allocationObserver = &duringChild;
        const int result = begin(*fixture.process, output);
        allocationObserver = nullptr;
        CHECK(result == 0 && observed && lockHeld,
            "legacy sibling preparation and publication share the final Process lock without a credential lock");
    }
}
#endif

static std::shared_ptr<const Filesystem::ReadableObject> pendingImage(Process& process, Process::ExecAttemptID attempt) {
#if EXEC_IMAGE_PROTOCOL
    auto found = process._pendingExecAttempts.find(attempt);
    return found == process._pendingExecAttempts.end() ? nullptr : found->second;
#else
    (void)process; (void)attempt;
    return nullptr;
#endif
}

static std::shared_ptr<const Filesystem::ReadableObject> activeImage(Process& process) {
#if EXEC_IMAGE_PROTOCOL
    return process._activeExecImage;
#else
    (void)process;
    return nullptr;
#endif
}

static bool originalBytes(const std::shared_ptr<const Filesystem::ReadableObject>& image) {
    if (!image) return false;
    char bytes[16]{};
    size_t count = 0;
    return image->readAt(bytes, sizeof(bytes), 0, count) == 0 && count == 8 &&
        !std::memcmp(bytes, "original", 8);
}

static int activateImage(Fixture& fixture, Process::ExecAttemptID attempt, int descriptor) {
    return activate(*fixture.process, fixture.process->eternalID(), attempt, true,
        Process::Architecture::Native, descriptor);
}

static void watchImageClose(Fixture& fixture, int descriptor, bool& observed, bool& outsideLocks) {
    observedCloseFD = descriptor;
    duringObservedClose = [&fixture, &observed, &outsideLocks] {
        observed = true;
        bool processAvailable = false, threadAvailable = false;
        std::thread observer([&] {
            processAvailable = fixture.process->_rwlock.try_lock();
            if (processAvailable) fixture.process->_rwlock.unlock();
            threadAvailable = fixture.main->_rwlock.try_lock();
            if (threadAvailable) fixture.main->_rwlock.unlock();
        });
        observer.join();
        outsideLocks = processAvailable && threadAvailable;
    };
}

static void imageIdentityAndCompletion() {
    ImageFiles files;
    Fixture fixture;
    Process::ExecAttemptID attempt = 0;
    const int caller = files.first.fd();
    const int flags = fcntl(caller, F_GETFL);
    int result = begin(*fixture.process, attempt, caller);
    auto held = pendingImage(*fixture.process, attempt);
    CHECK(result == 0 && held && held->descriptor() != caller && originalBytes(held) &&
        (fcntl(held->descriptor(), F_GETFD) & FD_CLOEXEC) && fcntl(caller, F_GETFL) == flags,
        "checkout pins the actual readable source independently of its borrowed descriptor");
    const int heldFD = held ? held->descriptor() : -1;
    std::weak_ptr<const Filesystem::ReadableObject> lifetime = held;
    held.reset();
    int reused = files.first.extract();
    close(reused);
    requireNative(dup2(files.second.fd(), reused) == reused, "reuse caller descriptor number");
    FD reusedSlot(reused);
    auto oldTask = fixture.process->_dtapeTask;
    result = activateImage(fixture, attempt, reusedSlot.fd());
    CHECK(result == -ESTALE && fixture.process->_dtapeTask == oldTask &&
        pending(*fixture.process) == 1 && fixture.process->_activeExecAttempt == 0 &&
        originalBytes(pendingImage(*fixture.process, attempt)),
        "reusing the caller FD for a different object cannot select or retarget the held source");

    requireNative(renameat(files.directory.fd(), "image", files.directory.fd(), "moved") == 0,
        "rename held source");
    FD replacement(openat(files.directory.fd(), "image", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600));
    requireNative(replacement.fd() >= 0, "replace source pathname");
    FD alias(openat(files.directory.fd(), "alias", O_RDONLY | O_CLOEXEC));
    requireNative(alias.fd() >= 0, "open independent hard-link description");
    requireNative(unlinkat(files.directory.fd(), "moved", 0) == 0 &&
        unlinkat(files.directory.fd(), "alias", 0) == 0, "unlink original names");
    result = activateImage(fixture, attempt, alias.fd());
    CHECK(result == 0 && fixture.generation() == 1 && pending(*fixture.process) == 0 &&
        activeImage(*fixture.process) == lifetime.lock() && originalBytes(activeImage(*fixture.process)) &&
        fixture.process->_dtapeTask->ordinaryExecCommits == 0,
        "an independent hard-link FD selects the same held object after rename and unlink");
    bool observed = false, outsideLocks = false;
    watchImageClose(fixture, heldFD, observed, outsideLocks);
    result = complete(*fixture.process, fixture.process->eternalID(), attempt);
    CHECK(result == 0 && !activeImage(*fixture.process) && lifetime.expired() && observed && outsideLocks &&
        fcntl(heldFD, F_GETFD) < 0 && errno == EBADF && fixture.process->execNotifications == 1,
        "matching completion retires the actual source FD outside Process and Thread locks");
}

static void imageRefusalAndAllocation() {
    ImageFiles files;
    FD pathOnly(openat(files.directory.fd(), "image", O_PATH | O_CLOEXEC));
    requireNative(pathOnly.fd() >= 0, "open path-only source");
    int pipefds[2];
    requireNative(pipe2(pipefds, O_CLOEXEC) == 0, "open nonregular source control");
    FD pipeRead(pipefds[0]), pipeWrite(pipefds[1]);
    int closed = dup(files.first.fd());
    requireNative(closed >= 0, "create closed-descriptor control");
    close(closed);
    const int inputs[] = {-2, closed, files.writer.fd(), pathOnly.fd(), files.directory.fd(), pipeRead.fd()};
    const int errors[] = {-EINVAL, -EBADF, -EINVAL, -EINVAL, -EINVAL, -EINVAL};
    for (unsigned index = 0; index < 6; ++index) {
        Fixture fixture;
        Process::ExecAttemptID output = 999;
        const auto descriptors = nativeFDCount();
        int result = begin(*fixture.process, output, inputs[index]);
        CHECK(result == errors[index] && output == 999 && fixture.process->_lastExecAttempt == 0 &&
            pending(*fixture.process) == 0 && nativeFDCount() == descriptors,
            "invalid, closed, writable, path-only and nonregular checkout sources fail without publication or FD leaks");
    }
    const int presented[] = {-2, -1, closed, files.writer.fd(), pathOnly.fd(), files.directory.fd(), files.second.fd()};
    const int refused[] = {-EINVAL, -EINVAL, -EBADF, -EINVAL, -EINVAL, -EINVAL, -ESTALE};
    for (unsigned index = 0; index < 7; ++index) {
        Fixture fixture;
        Process::ExecAttemptID attempt = 0;
        begin(*fixture.process, attempt, files.first.fd());
        int input = presented[index];
        if (index == 2) {
            // The held pin may legitimately reuse the earlier closed number.
            // Create this invalid descriptor after checkout has pinned its FD.
            input = dup(files.first.fd());
            requireNative(input >= 0, "create post-checkout invalid descriptor");
            close(input);
        }
        auto task = fixture.process->_dtapeTask;
        const auto descriptors = nativeFDCount();
        int result = activateImage(fixture, attempt, input);
        CHECK(result == refused[index] && fixture.process->_dtapeTask == task &&
            fixture.process->_activeExecAttempt == 0 && pending(*fixture.process) == 1 &&
            nativeFDCount() == descriptors && fixture.process->execNotifications == 0,
            "missing, invalid or mismatched check-in sources cannot select or partially publish a replacement");
    }
    Fixture script;
    Process::ExecAttemptID scriptAttempt = 0;
    begin(*script.process, scriptAttempt);
    CHECK(activateImage(script, scriptAttempt, files.first.fd()) == -EINVAL &&
        pending(*script.process) == 1 && script.generation() == 0,
        "an unbound script attempt cannot acquire a source object at check-in");
    for (unsigned failedAllocation : {1U, 2U, 3U}) {
        Fixture fixture;
        Process::ExecAttemptID output = 999;
        const auto descriptors = nativeFDCount();
        allocationFailureCountdown = failedAllocation;
        int result = begin(*fixture.process, output, files.first.fd());
        allocationFailureCountdown = 0;
        CHECK(result == -ENOMEM && output == 999 && pending(*fixture.process) == 0 &&
            fixture.process->_lastExecAttempt == 0 && nativeFDCount() == descriptors,
            "image-owner, cancellation-domain or pending-map allocation failure closes the unpublished pin and preserves the output");
    }
}

static void imageRetirementAndRPC() {
    ImageFiles files;
    Fixture fixture;
    Process::ExecAttemptID first = 0, second = 0;
    begin(*fixture.process, first, files.first.fd());
    begin(*fixture.process, second, files.second.fd());
    std::weak_ptr<const Filesystem::ReadableObject> firstLife = pendingImage(*fixture.process, first);
    std::weak_ptr<const Filesystem::ReadableObject> secondLife = pendingImage(*fixture.process, second);
    auto firstObject = firstLife.lock();
    const int firstFD = firstObject ? firstObject->descriptor() : -1;
    firstObject.reset();
    bool observed = false, outsideLocks = false;
    watchImageClose(fixture, firstFD, observed, outsideLocks);
    cancel(*fixture.process, first);
    CHECK(firstLife.expired() && !secondLife.expired() && pending(*fixture.process) == 1 && observed && outsideLocks,
        "cancellation retires only its own real source reference outside native locks");
    cancel(*fixture.process, first);
    CHECK(!secondLife.expired() && pending(*fixture.process) == 1,
        "duplicate source cancellation preserves the other pending reference");
    begin(*fixture.process, first, files.first.fd());
    firstLife = pendingImage(*fixture.process, first);
    firstObject = firstLife.lock();
    watchImageClose(fixture, firstObject ? firstObject->descriptor() : -1, observed, outsideLocks);
    firstObject.reset(); observed = false; outsideLocks = false;
    int result = activateImage(fixture, second, files.second.fd());
    CHECK(result == 0 && firstLife.expired() && !secondLife.expired() && observed && outsideLocks,
        "selecting one source retires its old-image peers outside native locks");
    cancel(*fixture.process, second);
    CHECK(!secondLife.expired() && activeImage(*fixture.process) == secondLife.lock(),
        "a delayed cancellation cannot retire the active selected source");
    auto active = secondLife.lock();
    watchImageClose(fixture, active ? active->descriptor() : -1, observed, outsideLocks);
    active.reset(); observed = false; outsideLocks = false;
    auto filesystemRetirement = std::make_shared<std::pair<bool, bool>>(false, false);
    auto watchedProcess = fixture.process.get();
    fixture.process->_developmentFilesystem = std::shared_ptr<Filesystem::ProcessState>(
        new Filesystem::ProcessState(), [filesystemRetirement, watchedProcess](Filesystem::ProcessState* state) {
            filesystemRetirement->first = true;
            filesystemRetirement->second = watchedProcess->_rwlock.try_lock();
            if (filesystemRetirement->second) watchedProcess->_rwlock.unlock();
            delete state;
        });
    fixture.process->notifyDead();
    CHECK(secondLife.expired() && observed && outsideLocks && !activeImage(*fixture.process),
        "Process death retires the active source outside native locks");
    CHECK(!fixture.process->_developmentFilesystem && filesystemRetirement->first && filesystemRetirement->second,
        "Process death withdraws its managed filesystem attachment and retires it outside the Process lock");

    Fixture rpc;
    Attempt attempt(rpc, true, files.first.fd());
    CHECK(attempt.call->reply == 0 && originalBytes(pendingImage(*rpc.process, attempt.id)),
        "the actual Checkout handler binds its received source descriptor to the replied attempt");
    Call::ExecCheckin checkin;
    checkin._thread = rpc.main;
    checkin._body = {attempt.identity, attempt.id, 0, files.second.fd()};
    checkin.processCall();
    CHECK(checkin.reply == -ESTALE && rpc.generation() == 0 && pending(*rpc.process) == 1,
        "the actual ExecCheckin handler propagates received-object mismatch");
    checkin._body.image_fd = files.first.fd();
    checkin.processCall();
    CHECK(checkin.reply == 0 && originalBytes(activeImage(*rpc.process)) &&
        rpc.process->_dtapeTask->ordinaryExecCommits == 0,
        "the actual ExecCheckin handler establishes only its descriptor-matched ordinary replacement");
    complete(*rpc.process, attempt.identity, attempt.id);
    attempt.replaced(); attempt.dispatch();
    for (bool managed : {false, true}) {
        auto rejected = std::make_shared<Call::Checkout>();
        rejected->_thread = rpc.main;
        rejected->_body = {-1, managed, files.first.fd()};
        rejected->processCall();
        CHECK(rejected->reply == -EINVAL && rpc.main->deaths == 0,
            "an image-bearing teardown or nonmanaged checkout cannot kill the calling thread");
    }
}
#endif

static void acknowledgedCancellation() {
#if EXEC_CANCEL_PROTOCOL
    for (bool monitorFirst : {false, true}) {
        Fixture fixture;
        Attempt first(fixture), peer(fixture);
        const auto task = fixture.process->_dtapeTask;
        const auto ids = task->ids;
        const auto groups = fixture.process->_groups;
        first.returnedFailure();
        if (monitorFirst) first.dispatch();
        Call::ExecCancel cancelCall;
        cancelCall._thread = fixture.main;
        cancelCall._body = {first.identity, first.id};
        bool absentAtReply = false;
        cancelCall.onReply = [&] {
            absentAtReply = fixture.process->_pendingExecAttempts.count(first.id) == 0;
        };
        cancelCall.processCall();
        CHECK(cancelCall.reply == 0 && absentAtReply && pending(*fixture.process) == 1,
            "cancellation acknowledges absence of its attempt before or after the pipe monitor runs");
        CHECK(fixture.process->_dtapeTask == task && sameIDs(task->ids, ids) &&
            fixture.process->_groups == groups && task->ordinaryExecCommits == 0 &&
            fixture.process->execNotifications == 0 && fixture.generation() == 0,
            "acknowledged returning failure preserves the current task, all IDs, groups and event state");
        cancelCall.processCall();
        if (!monitorFirst) first.dispatch();
        CHECK(cancelCall.reply == 0 && pending(*fixture.process) == 1,
            "a duplicate acknowledgement and delayed pipe callback preserve a concurrent checkout");
        peer.replaced();
        CHECK(replace(fixture, peer.id) == 0 && fixture.process->execNotifications == 1,
            "the remaining checkout can still replace and complete normally");
        peer.dispatch();
        cancelCall._body.exec_attempt = peer.id;
        cancelCall.processCall();
        CHECK(cancelCall.reply == 0 && fixture.generation() == 1 && fixture.process->execNotifications == 1,
            "acknowledging an older issued ID never rolls back an already completed image");
    }

    Fixture fixture;
    Process::ExecAttemptID attempt = 0;
    begin(*fixture.process, attempt);
    const auto identity = fixture.process->eternalID();
    const uint64_t identities[] = {0, identity, identity + 1, identity};
    const uint64_t attempts[] = {attempt, 0, attempt, attempt + 1};
    const int expected[] = {-EINVAL, -EINVAL, -ESRCH, -ESTALE};
    for (unsigned index = 0; index < 4; ++index) {
        int result = fixture.process->cancelExecCheckout(identities[index], attempts[index]);
        CHECK(result == expected[index] && pending(*fixture.process) == 1 && fixture.generation() == 0,
            "zero, foreign-incarnation and unissued cancellation tuples leave pending state intact");
    }
    int duringPreparation = 0;
    duringNativeCreate = [&](const char*) {
        duringPreparation = fixture.process->cancelExecCheckout(identity, attempt);
    };
    CHECK(activate(*fixture.process, identity, attempt) == 0 && duringPreparation == -EBUSY &&
        fixture.process->_activeExecAttempt == attempt,
        "cancellation cannot undo the selected attempt while native replacement preparation runs unlocked");
    duringNativeCreate = {};
    CHECK(fixture.process->cancelExecCheckout(identity, attempt) == -EBUSY &&
        fixture.process->_execReplacementReady && fixture.process->_dtapeTask->ordinaryExecCommits == 0,
        "an active ready replacement refuses cancellation without committing or restoring an image");
    complete(*fixture.process, identity, attempt);
    begin(*fixture.process, attempt);
    auto worker = std::make_shared<Thread>();
    worker->_nstid = 8; worker->_process = fixture.process;
    Call::ExecCancel cancelCall;
    cancelCall._thread = worker;
    cancelCall._body = {identity, attempt};
    cancelCall.processCall();
    CHECK(cancelCall.reply == 0 && pending(*fixture.process) == 0,
        "returning failure from an authenticated worker can retire its Process checkout");
    Fixture foreign;
    begin(*foreign.process, attempt);
    cancelCall._body = {foreign.process->eternalID(), attempt};
    cancelCall.processCall();
    CHECK(cancelCall.reply == -ESRCH && pending(*foreign.process) == 1,
        "the supplied identity cannot select another Process through the cancellation handler");
    cancelCall._thread.reset();
    cancelCall.processCall();
    CHECK(cancelCall.reply == -ESRCH && pending(*foreign.process) == 1,
        "a missing caller cannot acknowledge cancellation");
    foreign.process->notifyDead();
    CHECK(foreign.process->cancelExecCheckout(foreign.process->eternalID(), attempt) == -ESRCH,
        "a dead Process cannot issue a successful cancellation acknowledgement");
#else
    CHECK(false, "the historical protocol lacks acknowledged exact-attempt cancellation");
#endif
}

static void acknowledgedImageRetirement() {
#if EXEC_CANCEL_PROTOCOL && EXEC_READABLE_OBJECT
    ImageFiles files;
    Fixture fixture;
    Attempt attempt(fixture, true, files.first.fd());
    std::weak_ptr<const Filesystem::ReadableObject> life = pendingImage(*fixture.process, attempt.id);
    auto image = life.lock();
    const int heldFD = image ? image->descriptor() : -1;
    image.reset();
    bool closed = false, outsideLocks = false, releasedAtReply = false;
    watchImageClose(fixture, heldFD, closed, outsideLocks);
    Call::ExecCancel cancelCall;
    cancelCall._thread = fixture.main;
    cancelCall._body = {attempt.identity, attempt.id};
    cancelCall.onReply = [&] { releasedAtReply = life.expired() && closed && outsideLocks; };
    cancelCall.processCall();
    CHECK(cancelCall.reply == 0 && releasedAtReply && pending(*fixture.process) == 0,
        "the source reference closes outside native locks before cancellation acknowledgement is sent");
    CHECK(fcntl(files.first.fd(), F_GETFD) == FD_CLOEXEC,
        "retiring the server source keeps the independently owned caller descriptor intact");
    attempt.returnedFailure(); attempt.dispatch();
    CHECK(life.expired() && pending(*fixture.process) == 0,
        "a later pipe callback cannot revive or close an already retired source again");
#endif
}

static void currentImageSequence() {
    Fixture fixture;
    const auto identity = fixture.process->eternalID();
    Process::ExecAttemptID failed = 0, cancelled = 0, selected = 0, peer = 0;
    CHECK(begin(*fixture.process, failed) == 0 && failed == 1 && fixture.process->_execImageSequence == 0,
        "issuing an attempt leaves the initial native image identity unchanged");
    cancel(*fixture.process, failed);
    CHECK(pending(*fixture.process) == 0 && fixture.process->_lastExecAttempt == failed &&
        fixture.process->_execImageSequence == 0,
        "a returning-failure callback preserves image identity without reusing its issued attempt");
    CHECK(begin(*fixture.process, cancelled) == 0 &&
        fixture.process->cancelExecCheckout(identity, cancelled) == 0 &&
        fixture.process->_execImageSequence == 0 && fixture.process->_lastExecAttempt == cancelled,
        "acknowledged cancellation preserves the current image identity");
    CHECK(activate(*fixture.process, identity, cancelled) == -ESTALE && fixture.process->_execImageSequence == 0,
        "a cancelled check-in cannot advance native image identity");
    CHECK(begin(*fixture.process, selected) == 0 && begin(*fixture.process, peer) == 0 && peer > selected,
        "two independently issued attempts retain distinct monotonic IDs");
    CHECK(activate(*fixture.process, identity + 1, selected) == -ESRCH && fixture.process->_execImageSequence == 0,
        "an identity-mismatched check-in preserves the prior image identity");
    CHECK(activate(*fixture.process, identity, selected) == 0 &&
        fixture.process->_execImageSequence == selected && fixture.process->_lastExecAttempt == peer,
        "replacement selects its own attempt as image identity even when a newer peer was issued");
    CHECK(complete(*fixture.process, identity, selected) == 0 && fixture.process->_execImageSequence == selected,
        "loader completion retains the image identity selected at replacement");
    Process::ExecAttemptID next = 0;
    CHECK(begin(*fixture.process, next) == 0 && fixture.process->cancelExecCheckout(identity, next) == 0 &&
        fixture.process->_execImageSequence == selected && fixture.process->_lastExecAttempt == next,
        "a later cancelled checkout preserves the replacement image identity");

    Fixture preparationFailure;
    Process::ExecAttemptID replacement = 0;
    CHECK(begin(*preparationFailure.process, replacement) == 0, "prepare failed native-replacement boundary");
    failNativeCreateAt = nativeCreateCalls + 1;
    CHECK(activate(*preparationFailure.process, preparationFailure.process->eternalID(), replacement) == -ENOMEM &&
        preparationFailure.process->_execImageSequence == replacement &&
        preparationFailure.process->_activeExecAttempt == replacement && !preparationFailure.process->_execReplacementReady,
        "failure after irreversible replacement selection cannot relabel the old native image as current");
    failNativeCreateAt = 0;
}

static void s2cGenerationAtReplacement() {
    for (bool pinDuringPreparation : {false, true}) {
        Fixture fixture;
        auto* oldTask = fixture.process->_dtapeTask;
        auto* oldThread = fixture.main->_dtapeThread;
        fixture.main->_s2cPerformSempahore = dtape_semaphore_create(oldTask, 1);
        fixture.main->_s2cReplySempahore = dtape_semaphore_create(oldTask, 0);
        fixture.main->_s2cInterruptEnterSemaphore = dtape_semaphore_create(oldTask, 0);
        fixture.main->_s2cInterruptExitSemaphore = dtape_semaphore_create(oldTask, 0);
        std::array<dtape_semaphore_t*, 4> oldSemaphores {fixture.main->_s2cPerformSempahore,
            fixture.main->_s2cReplySempahore, fixture.main->_s2cInterruptEnterSemaphore,
            fixture.main->_s2cInterruptExitSemaphore};
        Process::ExecAttemptID attempt = 0;
        CHECK(begin(*fixture.process, attempt) == 0, "S2C overlap control selects an ordinary exec attempt");
        if (pinDuringPreparation) {
            duringNativeCreate = [&](const char* kind) {
                if (std::strcmp(kind, "thread") == 0) fixture.main->_s2cPins = 1;
            };
        } else fixture.main->_s2cPins = 1;
        const int result = activate(*fixture.process, fixture.process->eternalID(), attempt);
        duringNativeCreate = {};
        CHECK(result == -EBUSY && fixture.process->_dtapeTask == oldTask && fixture.main->_dtapeThread == oldThread &&
            !fixture.process->_execReplacementReady && fixture.main->breakpointClears == 0 &&
            fixture.main->_s2cPerformSempahore == oldSemaphores[0] && fixture.main->_s2cReplySempahore == oldSemaphores[1] &&
            fixture.main->_s2cInterruptEnterSemaphore == oldSemaphores[2] && fixture.main->_s2cInterruptExitSemaphore == oldSemaphores[3],
            pinDuringPreparation ? "a caller pin acquired during native preparation prevents generation publication" :
                "an outstanding S2C caller prevents generation publication without replacing native identity or debug state");
        CHECK(std::all_of(oldSemaphores.begin(), oldSemaphores.end(), [](const auto* semaphore) { return semaphore->destroys == 0; }),
            "refused replacement preserves every semaphore still owned by the admitted caller");
        fixture.main->_s2cPins = 0;
    }
    Fixture fixture;
    Process::ExecAttemptID attempt = 0;
    CHECK(begin(*fixture.process, attempt) == 0 && replace(fixture, attempt) == 0 && fixture.main->breakpointClears == 1,
        "a replacement with no outstanding S2C caller publishes and clears the old image's hardware breakpoints once");
}

int main() {
    alarm(15);
#if defined(EXEC_REPLACEMENT_CAPTURE_ONLY)
    replacementCaptureControls();
#elif defined(EXEC_IMAGE_SEQUENCE_ONLY)
    currentImageSequence();
#else
    delayedFailureAcrossReplacement();
    currentAndRetiredTokens();
    replacementUnlockWindow();
    threadRetirementUnlockWindow();
    registrationAndForkClassification();
    forkCheckinLifecycle();
    monitorSetupAndExit();
    allocationAndOverflow();
    exactReplacementSelection();
    validationThenCompletion();
    checkoutAndCheckinRPCs();
    selectedTransportExecRefusals();
    completionOwnerChanges();
    completionContentionAndDeath();
    deathDuringReplacementCleanup();
    stagedResourceFailures();
    threadDisposalIdentity();
    retainedNativeContexts();
    rejectedNativeContextLifetime();
    contextRegistrationAllocationFailure();
    s2cGenerationAtReplacement();
    acknowledgedCancellation();
    currentImageSequence();
#if EXEC_READABLE_OBJECT && EXEC_PROTOCOL
    const unsigned beforeImages = nativeFDCount();
#if EXEC_MANAGED_CHECKOUT && EXEC_CANCEL_PROTOCOL
    selectedReplacementPreflightRefusals();
    imageActivityAcrossAdmissions();
#endif
#if EXEC_CANCEL_PROTOCOL
    imageParentReplacementAndDeath();
#endif
#if EXEC_MANAGED_CHECKOUT
    imageParentAdmissionFailuresAndRaces();
#endif
    imageIdentityAndCompletion();
    imageRefusalAndAllocation();
    imageRetirementAndRPC();
    acknowledgedImageRetirement();
    CHECK(nativeFDCount() == beforeImages, "all connected image controls restore their native descriptor count");
#endif
#if defined(EXEC_REPLACEMENT_CAPTURE_INC)
    replacementCaptureControls();
#endif
#endif
    std::printf("exec attempt controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
