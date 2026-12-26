// Whole production Thread registration and retirement bodies with actual
// Registry, native procfs discovery and C++ ownership. dtape resources,
// cleanup dispatch, Process and StackPool storage are controlled stand-ins.
#include "../../internal-include/darlingserver/native-context-owners.hpp"
#include <condition_variable>
#include <darlingserver/registry.hpp>
#include <darlingserver/prepared-kernel-work.hpp>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <new>
#include <signal.h>
#include <system_error>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned failAllocation = 0;
void* operator new(std::size_t size) {
	if (failAllocation && --failAllocation == 0) throw std::bad_alloc();
	if (auto* value = std::malloc(size ? size : 1)) return value;
	throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }
void operator delete[](void* value) noexcept { std::free(value); }
void operator delete[](void* value, std::size_t) noexcept { std::free(value); }

namespace DarlingServer { class Thread; }
struct dtape_thread_t {
	bool active = false;
	unsigned references = 0;
	DarlingServer::Thread* context = nullptr;
	std::weak_ptr<DarlingServer::Thread> owner;
	uint64_t identity = UINT64_MAX;
};
struct dtape_semaphore_t { bool active = false; int initial = -1; };
static std::array<dtape_thread_t, 256> nativeThreads;
static std::array<dtape_semaphore_t, 1024> nativeSemaphores;
static size_t threadCursor = 0, semaphoreCursor = 0;
static unsigned threadCreates = 0, semaphoreCreates = 0, semaphoreDestroys = 0;
static bool refuseThread = false, refuseCleanup = false, failCreationLog = false, failProcessSlot = false;
static unsigned refuseSemaphore = 0;
static bool ownedAtCreation = true, ownedAtDisposal = true, releaseAfterSemaphores = true;
static bool onKernelThread = false;
static dtape_thread_t* lastCreated = nullptr;
static void dtape_thread_release(dtape_thread_t* thread);
static void dtape_thread_inherit_debug_state(dtape_thread_t*) {}
static void dtape_semaphore_up(dtape_semaphore_t* semaphore) {
	if (!onKernelThread || !semaphore || !semaphore->active) std::abort();
}
static dtape_thread_t* dtape_thread_create(void*, uint64_t, void*);
static dtape_semaphore_t* dtape_semaphore_create(void*, int initial) {
	if (++semaphoreCreates == refuseSemaphore) return nullptr;
	auto& semaphore = nativeSemaphores.at(semaphoreCursor++);
	semaphore = {true, initial};
	if (failProcessSlot && semaphoreCreates == 4) failAllocation = 1;
	return &semaphore;
}
static void dtape_semaphore_destroy(dtape_semaphore_t* semaphore) {
	if (!onKernelThread || !semaphore || !semaphore->active) std::abort();
	semaphore->active = false;
	++semaphoreDestroys;
}
struct LogStub {
	static constexpr const char* endLog = "";
	LogStub& info() { return *this; }
	LogStub& debug() { return *this; }
	template<class T> LogStub& operator<<(const T&) { return *this; }
	LogStub& operator<<(const char* message) {
		if (failCreationLog && std::strcmp(message, "New thread created with ID ") == 0) {
			failCreationLog = false;
			throw std::runtime_error("injected creation logging failure");
		}
		return *this;
	}
};
static LogStub threadLog;

namespace DarlingServer {
struct KernelAsyncRunner {
	std::unique_ptr<PreparedKernelWork> cleanup;
};
struct StackPool {
	struct Stack { bool isValid() const { return false; } };
	void free(Stack&) { std::abort(); }
};
struct Process {
	std::shared_mutex _rwlock;
	std::unordered_map<uint64_t, std::weak_ptr<Thread>> _threads;
	void* _dtapeTask = this;
	unsigned deaths = 0;
	bool _dead = false;
	pid_t id() const { return getpid(); }
	pid_t nsid() const { return getpid(); }
	void notifyDead() { ++deaths; }
	void _retireSelectedForkChannels(uint64_t) noexcept {}
};
class Thread: public std::enable_shared_from_this<Thread> {
public:
	using ID = pid_t;
	using NSID = pid_t;
	pid_t _tid = -1, _nstid;
	EternalID _eid = EternalIDInvalid;
	std::shared_ptr<Process> _process;
	std::shared_mutex _rwlock;
	StackPool::Stack _stack, _preparedStartupStack;
	static StackPool stackPool;
	dtape_thread_t* _dtapeThread = nullptr;
	NativeContextOwners<dtape_thread_t, Thread> _nativeThreadContexts;
	dtape_semaphore_t *_s2cPerformSempahore = nullptr, *_s2cReplySempahore = nullptr;
	dtape_semaphore_t *_s2cInterruptEnterSemaphore = nullptr, *_s2cInterruptExitSemaphore = nullptr;
	bool _registeredWithProcess = false, _dead = false, _terminating = false;
	std::shared_ptr<Thread> _selfReference;
	std::shared_ptr<KernelAsyncRunner> _kernelAsyncRunner;
	std::shared_ptr<struct ImpersonationWake> _impersonationWake;
	bool _impersonationWorkPending = false, _impersonationWakePosted = false;
	std::condition_variable_any _runningCondvar;
	std::unique_ptr<PreparedKernelWork> _primaryRelease;
	std::unique_ptr<PreparedKernelWork> _s2cDeathWake;
	bool _primaryReleasePrepared = false;
	bool _running = false, _deathNotificationPending = false, _releaseDeferred = false, _releaseScheduled = false;
	class PendingRegistration {
		friend class Thread;
		std::shared_ptr<Thread> _thread;
		std::unique_ptr<PreparedKernelWork> _cleanup;
		bool _initializationAttempted = false;
		bool _initializationComplete = false, _committed = false;
		void _rollback() noexcept;
	public:
		PendingRegistration() = default;
		PendingRegistration(PendingRegistration&&) noexcept = default;
		PendingRegistration& operator=(PendingRegistration&&) noexcept;
		PendingRegistration(const PendingRegistration&) = delete;
		PendingRegistration& operator=(const PendingRegistration&) = delete;
		~PendingRegistration();
		const std::shared_ptr<Thread>& thread() const { return _thread; }
		void initialize(EternalID);
		void commit() noexcept;
	};
	Thread(std::shared_ptr<Process>, NSID, void*);
	~Thread() noexcept(false);
	static PendingRegistration prepare(std::shared_ptr<Process>, NSID, void* = nullptr);
	void _initialize();
	void registerWithProcess();
	void _dispose(dtape_thread_t*);
	void _scheduleRelease();
	void _releasePrimaryResources();
	int* _takeSpawnPortsLocked() { return nullptr; }
	static void dtape_spawn_port_actions_destroy(int*) { std::abort(); }
	bool _s2cPin(bool); void _s2cUnpin(); void _s2cRetire(); void _s2cWakeForDeath();
	size_t _s2cPins = 0; bool _s2cRetired = false;
	void _setEternalID(EternalID id) { _eid = id; }
	EternalID eternalID() const { return _eid; }
	pid_t id() const { return _tid; }
	pid_t nsid() const { return _nstid; }
	static std::unique_ptr<PreparedKernelWork> prepareKernelCleanup(std::function<void()> function) {
		if (refuseCleanup) throw std::system_error(EAGAIN, std::generic_category());
		return std::make_unique<PreparedKernelWork>(std::move(function));
	}
	inline static PreparedKernelWork* first = nullptr;
	inline static PreparedKernelWork* last = nullptr;
	inline static unsigned posts = 0;
	static void postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept {
		if (!work) return;
		auto* item = work.release();
		if (last) last->_next = item; else first = item;
		last = item;
		++posts;
	}
	static void drain() {
		onKernelThread = true;
		while (first) {
			std::unique_ptr<PreparedKernelWork> item(first);
			first = item->_next;
			if (!first) last = nullptr;
			item->_function();
		}
		onKernelThread = false;
	}
	static void kernelAsync(std::function<void()> function) {
		onKernelThread = true;
		function();
		onKernelThread = false;
	}
};
StackPool Thread::stackPool;
static Registry<Thread> registry;
Registry<Thread>& threadRegistry() { return registry; }
}

static pid_t findThreadByStackHint(const std::vector<pid_t>&, void*, bool&) {
	throw std::logic_error("This fixture must use its native procfs identity; fallback has a separate test");
}
static dtape_thread_t* dtape_thread_create(void*, uint64_t, void* context) {
	++threadCreates;
	if (refuseThread) return nullptr;
	auto* owner = static_cast<DarlingServer::Thread*>(context);
	auto& thread = nativeThreads.at(threadCursor++);
	thread = {true, 1, owner, owner->weak_from_this(), owner->eternalID()};
	ownedAtCreation &= !thread.owner.expired();
	lastCreated = &thread;
	return &thread;
}
static void dtape_thread_release(dtape_thread_t* thread) {
	if (!onKernelThread || !thread || !thread->active || !thread->references) std::abort();
	for (auto* semaphore : {thread->context->_s2cPerformSempahore, thread->context->_s2cReplySempahore,
		thread->context->_s2cInterruptEnterSemaphore, thread->context->_s2cInterruptExitSemaphore}) {
		releaseAfterSemaphores &= !semaphore || !semaphore->active;
	}
	if (--thread->references) return;
	ownedAtDisposal &= !thread->context->weak_from_this().expired();
	thread->active = false;
	thread->context->_dispose(thread);
}

#include THREAD_REGISTRATION_INC

using DarlingServer::Thread;
using DarlingServer::Process;
using DarlingServer::registry;
using DarlingServer::EternalID;
static unsigned checks = 0, failures = 0;
static void check(bool condition, const char* description) {
	++checks;
	if (!condition) ++failures;
	std::printf("%s %s\n", condition ? "PASS" : "FAIL", description);
	std::fflush(stdout);
}
static size_t activeThreads() {
	size_t count = 0;
	for (auto& thread : nativeThreads) count += thread.active;
	return count;
}
static size_t activeSemaphores() {
	size_t count = 0;
	for (auto& semaphore : nativeSemaphores) count += semaphore.active;
	return count;
}

#if !THREAD_TWO_PHASE
// Adapt the old one-phase entry API only. Keep failed shared owners for
// explicit fixture recovery after recording their missing cleanup; do not
// give the old constructor or destructor the proposed behavior.
static std::array<std::shared_ptr<Thread>, 128> abandonedOwners;
static size_t abandonedCount = 0;
Thread::PendingRegistration Thread::prepare(std::shared_ptr<Process> process, NSID nsid, void* hint) {
	PendingRegistration pending;
	pending._thread = std::shared_ptr<Thread>(new Thread(std::move(process), nsid, hint));
	return pending;
}
void Thread::PendingRegistration::_rollback() noexcept {
	if (_thread && !_initializationAttempted) abandonedOwners.at(abandonedCount++) = std::move(_thread);
	_thread.reset();
}
Thread::PendingRegistration::~PendingRegistration() { _rollback(); }
Thread::PendingRegistration& Thread::PendingRegistration::operator=(PendingRegistration&& other) noexcept {
	if (this != &other) { _rollback(); _thread = std::move(other._thread); _initializationAttempted = other._initializationAttempted; }
	return *this;
}
void Thread::PendingRegistration::initialize(EternalID identity) { _thread->_setEternalID(identity); _thread->registerWithProcess(); }
void Thread::PendingRegistration::commit() noexcept { _initializationAttempted = true; }
#endif

static void recoverHistoricalLeaks() {
#if !THREAD_TWO_PHASE
	for (auto& thread : nativeThreads) {
		if (!thread.active) continue;
		thread.active = false;
		// A failed old constructor has no live C++ callback context.
		if (auto owner = thread.owner.lock()) owner->_dtapeThread = nullptr;
	}
	for (auto& owner : abandonedOwners) {
		if (owner) owner->_dtapeThread = nullptr;
		owner.reset();
	}
	abandonedCount = 0;
	for (auto& semaphore : nativeSemaphores) semaphore.active = false;
#endif
}
static void reset() {
	failAllocation = 0;
	refuseThread = refuseCleanup = failCreationLog = failProcessSlot = false;
	refuseSemaphore = 0;
	Thread::drain();
	recoverHistoricalLeaks();
	if (activeThreads() || activeSemaphores() || registry.size()) std::abort();
	threadCreates = semaphoreCreates = semaphoreDestroys = Thread::posts = 0;
	ownedAtCreation = ownedAtDisposal = releaseAfterSemaphores = true;
	lastCreated = nullptr;
}
static std::shared_ptr<Thread> registerThread(const std::shared_ptr<Process>& process,
	unsigned registryAllocationFailure = 0) {
	Thread::PendingRegistration pending;
	auto thread = registry.registerIfAbsent(getpid(), [&] {
		pending = Thread::prepare(process, getpid());
		failAllocation = registryAllocationFailure;
		return pending.thread();
	}, [&](const std::shared_ptr<Thread>&, EternalID identity) { pending.initialize(identity); });
	pending.commit();
	return thread;
}
static void retire(std::shared_ptr<Thread>& thread) {
	registry.unregisterEntry(thread);
	thread->_dead = true;
	thread->_selfReference = thread;
	thread->_scheduleRelease();
	thread.reset();
	Thread::drain();
}
template<class Function> static bool rejects(Function function, int expected) {
	try { function(); return false; }
	catch (const std::system_error& error) { return error.code().value() == expected; }
	catch (...) { return false; }
}

static void creationControls() {
	reset();
	auto process = std::make_shared<Process>();
	refuseCleanup = true;
	check(rejects([&] { auto pending = Thread::prepare(process, getpid()); }, EAGAIN) && threadCreates == 0,
		"unavailable cleanup preparation acquires no native thread or semaphore");
	reset();
	refuseThread = true;
	std::shared_ptr<Thread> unexpected;
	check(rejects([&] { unexpected = registerThread(process); }, ENOMEM) && process->_threads.empty() && registry.size() == 0,
		"NULL native thread creation refuses registration before Process publication");
#if !THREAD_TWO_PHASE
	if (unexpected) { registry.unregisterEntry(unexpected); unexpected->_dtapeThread = nullptr; unexpected.reset(); }
#endif
	check(activeThreads() == 0 && activeSemaphores() == 0, "NULL native thread creation leaves no semaphore resources");
	reset();
	for (unsigned position = 1; position <= 4; ++position) {
		refuseSemaphore = position;
		std::shared_ptr<Thread> admitted;
		bool refused = rejects([&] { admitted = registerThread(process); }, ENOMEM);
		check(refused && registry.size() == 0 && process->_threads.empty(),
			"each partial semaphore acquisition refuses both public registries");
		check(activeThreads() == 1 && semaphoreCreates == position && Thread::posts == 1,
			"partial initialization preserves its raw context until queued cleanup executes");
#if !THREAD_TWO_PHASE
		if (admitted) retire(admitted);
#endif
		Thread::drain();
		check(activeThreads() == 0 && activeSemaphores() == 0 && ownedAtDisposal && releaseAfterSemaphores,
			"cleanup releases only acquired semaphores before final native thread disposal");
		reset();
	}
	failCreationLog = true;
	bool threw = false;
	try { auto thread = registerThread(process); }
	catch (const std::runtime_error&) { threw = true; }
	check(threw && registry.size() == 0 && process->_threads.empty(), "a late initialization exception leaves no published owner");
	Thread::drain();
	check(activeThreads() == 0 && activeSemaphores() == 0, "a late initialization exception retires its entire native resource set");
	reset();
}

#if THREAD_TWO_PHASE
static void allocationAndRetryControls() {
	auto process = std::make_shared<Process>();
	// Warm the three hash bucket arrays; each new candidate then allocates
	// exactly one node per registry index before initialization.
	reset();
	auto warm = registerThread(process);
	retire(warm);
	for (unsigned failure = 1; failure <= 3; ++failure) {
		reset();
		bool refused = false;
		try { auto thread = registerThread(process, failure); }
		catch (const std::bad_alloc&) { refused = true; }
		failAllocation = 0;
		check(refused && threadCreates == 0 && registry.size() == 0 && process->_threads.empty(),
			"each registry index allocation fails before native acquisition and permits retry");
	}
	reset();
	failProcessSlot = true;
	bool refused = false;
	try { auto thread = registerThread(process); }
	catch (const std::bad_alloc&) { refused = true; }
	failAllocation = 0;
	check(refused && registry.size() == 0 && process->_threads.empty() && Thread::posts == 1,
		"Process-list allocation failure keeps the unpublished native owner on prepared cleanup");
	auto* oldNative = lastCreated;
	std::weak_ptr<Thread> failedOwner = oldNative->owner;
	++oldNative->references;
	failProcessSlot = false;
	auto replacement = registerThread(process);
	check(replacement->eternalID() != oldNative->identity && ownedAtCreation && registry.size() == 1,
		"same native thread retries with a distinct reserved identity while failed cleanup is outstanding");
	Thread::drain();
	check(!failedOwner.expired() && oldNative->active && oldNative->references == 1 &&
		process->_threads.at(getpid()).lock() == replacement,
		"first cleanup release keeps an extra-retained context alive and leaves its successor registered");
	onKernelThread = true;
	dtape_thread_release(oldNative);
	onKernelThread = false;
	check(failedOwner.expired() && process->_threads.at(getpid()).lock() == replacement,
		"final failed-context disposal cannot remove the retry's Process slot");
	retire(replacement);
	check(activeThreads() == 0 && activeSemaphores() == 0 && process->_threads.empty(),
		"retry and failed predecessor both release all of their resources");
	reset();

	// Move assignment must retire an already-initialized pending owner without
	// allocating. Fail after native acquisition but before Process registration.
	auto first = Thread::prepare(process, getpid());
	failCreationLog = true;
	try { first.initialize(9000); } catch (const std::runtime_error&) {}
	auto second = Thread::prepare(process, getpid());
	failAllocation = 1;
	first = std::move(second);
	bool untouchedAllocation = failAllocation == 1;
	failAllocation = 0;
	check(untouchedAllocation && Thread::posts == 1, "pending move assignment posts previous cleanup without allocating");
	Thread::drain();
	check(activeThreads() == 0 && activeSemaphores() == 0 && !second.thread(), "pending move leaves one new owner and retires the old native context");
	first = Thread::PendingRegistration();
	reset();
}
#endif

static void retirementControls() {
	reset();
	auto process = std::make_shared<Process>();
	auto thread = registerThread(process);
	check(thread->id() == static_cast<pid_t>(syscall(SYS_gettid)) && ownedAtCreation &&
		lastCreated->identity == thread->eternalID(), "native procfs identity is preserved and the callback context is owned before creation");
	check(activeSemaphores() == 4 && thread->_s2cPerformSempahore->initial == 1 && thread->_s2cReplySempahore->initial == 0 &&
		thread->_s2cInterruptEnterSemaphore->initial == 0 && thread->_s2cInterruptExitSemaphore->initial == 0,
		"all four ordinary semaphores retain their established initial counts");
	auto* native = thread->_dtapeThread;
	std::weak_ptr<Thread> owner = thread;
	++native->references;
	retire(thread);
	check(!owner.expired() && native->active && native->references == 1,
		"scheduled release retains its context while an independent native reference remains");
	onKernelThread = true;
	dtape_thread_release(native);
	onKernelThread = false;
	check(owner.expired() && process->_threads.empty(), "actual final disposal releases the scheduled owner's self reference");
#if !THREAD_TWO_PHASE
	if (auto leaked = owner.lock()) { leaked->_dtapeThread = nullptr; leaked->_selfReference.reset(); }
#endif
	reset();
	thread = registerThread(process);
	auto* current = thread->_dtapeThread;
	dtape_thread_t older;
	thread->_selfReference = thread;
	thread->_dispose(&older);
	check(thread->_dtapeThread == current && thread->_selfReference == thread,
		"stale native disposal cannot clear a replacement pointer or its owning context");
	thread->_selfReference.reset();
	retire(thread);
	reset();
}

static bool replacementRetirement(bool successorFirst) {
	pid_t child = fork();
	if (!child) {
		alarm(5);
		struct rlimit noCore = {0, 0};
		if (setrlimit(RLIMIT_CORE, &noCore)) std::_Exit(1);
		auto process = std::make_shared<Process>();
		auto previous = registerThread(process);
		registry.unregisterEntry(previous);
		auto next = registerThread(process);
		bool result;
		if (successorFirst) {
			retire(next);
			unsigned deaths = process->deaths;
			retire(previous);
			result = process->_threads.empty() && process->deaths == deaths;
		} else {
			retire(previous);
			result = process->_threads.at(getpid()).lock() == next && process->deaths == 0;
			retire(next);
		}
		std::_Exit(result && !activeThreads() && !activeSemaphores() ? 0 : 1);
	}
	if (child < 0) return false;
	int status = 0;
	pid_t result;
	do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
	return result == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main() {
	alarm(20);
	creationControls();
#if THREAD_TWO_PHASE
	allocationAndRetryControls();
#endif
	retirementControls();
	check(replacementRetirement(false), "a retired predecessor cannot erase its still-registered successor's Process membership");
	check(replacementRetirement(true), "a predecessor retiring after its successor accepts an absent slot without a second death notification");
	check(activeThreads() == 0 && activeSemaphores() == 0 && registry.size() == 0,
		"the parent fixture ends without native resources or registry entries");
	std::printf("%u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
