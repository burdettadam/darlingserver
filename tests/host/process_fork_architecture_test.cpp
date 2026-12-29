// A fork child's task keeps its parent's architecture, whatever architecture the child reports.
// The Process constructor is the real one, cut out of src/process.cpp by tests/host/process-ctor-inc.sh
// into the file named by PROCESS_CTOR_INC; Process's other members, the registry and duct-tape are stand-ins.
// The parent is found the way the server finds it: through the PPid line of /proc/<pid>/status.
#include "../../internal-include/darlingserver/native-context-owners.hpp"
#include <cerrno>
#include <array>
#include <algorithm>
#include <cstdlib>
#include <cstdint>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <new>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <new>
#include <mutex>
#include <optional>
#include <ostream>
#include <shared_mutex>
#include <string>
#include <system_error>
#include <vector>
#include <sys/syscall.h>
#include <unistd.h>
#include <darlingserver/utility.hpp>
#include "../../internal-include/darlingserver/prepared-kernel-work.hpp"
#include "../../src/linux-syscalls.h"

static bool failNextAllocation = false;
static bool allocationFailureObserved = false;
void* operator new(std::size_t length) {
	if (failNextAllocation) { failNextAllocation = false; allocationFailureObserved = true; throw std::bad_alloc(); }
	if (void* memory = std::malloc(length ? length : 1)) return memory;
	throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

typedef int dserver_rpc_architecture_t;
typedef struct { uint32_t darling_flags; } dserver_cs_state_t;
namespace DarlingServer { struct Process; }
struct dtape_task_t {
	dserver_rpc_architecture_t architecture;
	unsigned int references = 1;
	dtape_task_t* parent = nullptr;
	dtape_task_t* dyld_parent = nullptr;
	void* context = nullptr;
	std::weak_ptr<DarlingServer::Process> contextOwner;
	uint64_t cachedIdentity = UINT64_MAX;
	bool contextWasOwned = false;
};
struct dtape_semaphore_t { bool alive = true; };

static std::vector<std::unique_ptr<dtape_task_t>> tasks;
static std::function<void()> beforeTaskCreate;
static std::vector<std::unique_ptr<dtape_semaphore_t>> semaphores;
static bool failTaskCreate = false, failSemaphoreCreate = false, failCleanupPrepare = false, failCreationLog = false;
static bool disposalHadOwner = true;
static std::function<void(dtape_task_t*)> afterSemaphoreCreate;
static struct {
	std::vector<std::function<void()>> legacy;
	DarlingServer::PreparedKernelWork* first = nullptr;
	DarlingServer::PreparedKernelWork* last = nullptr;
	bool empty() const { return legacy.empty() && !first; }
} kernelWork;
static void runKernelWork();
static void dtape_task_retain(dtape_task_t* task) { ++task->references; }
static void dtape_task_release(dtape_task_t* task);
static void dtape_task_dying(dtape_task_t* task) { if (!task->references) std::abort(); }
static dtape_task_t* dtape_task_create(dtape_task_t* parent, int, void* context, dserver_rpc_architecture_t architecture);
static dtape_semaphore_t* dtape_semaphore_create(dtape_task_t* task, int) {
	if (failSemaphoreCreate) return nullptr;
	semaphores.push_back(std::make_unique<dtape_semaphore_t>());
	if (afterSemaphoreCreate) afterSemaphoreCreate(task);
	return semaphores.back().get();
}
static void dtape_semaphore_destroy(dtape_semaphore_t* semaphore) {
	if (!semaphore->alive) throw std::runtime_error("double semaphore destruction");
	semaphore->alive = false;
}
static void dtape_task_inherit_dyld_info(dtape_task_t* task, dtape_task_t* parent) {
	if (!parent->references) throw std::runtime_error("inheriting dyld info from a retired task");
	task->dyld_parent = parent;
}

struct NullBuf : std::streambuf { int overflow(int c) override { return c; } };
static NullBuf nullBuf;
static std::ostream nullStream(&nullBuf);
static struct {
	std::ostream& info() const {
		if (failCreationLog) throw std::runtime_error("creation logging failure");
		return nullStream;
	}
} processLog;

namespace DarlingServer {
	struct Thread {
		static void kernelAsync(std::function<void()> work) { kernelWork.legacy.push_back(std::move(work)); }
		static std::unique_ptr<PreparedKernelWork> prepareKernelCleanup(std::function<void()> work) {
			if (failCleanupPrepare) throw std::bad_alloc();
			return std::make_unique<PreparedKernelWork>(std::move(work));
		}
		static void postKernelCleanup(std::unique_ptr<PreparedKernelWork> work) noexcept {
			if (!work) return;
			auto* node = work.release();
			if (kernelWork.last) kernelWork.last->_next = node;
			else kernelWork.first = node;
			kernelWork.last = node;
		}
		static void drain() {
			while (kernelWork.first) {
				std::unique_ptr<PreparedKernelWork> work(kernelWork.first);
				kernelWork.first = work->_next;
				if (!kernelWork.first) kernelWork.last = nullptr;
				work->_function();
			}
		}
	};

	namespace CodeSigning {
		struct Image {};
		static uint32_t darlingFlagsInheritedByFork(uint32_t flags) { return flags; }
	}

	using EternalID = uint64_t;
	struct Process: std::enable_shared_from_this<Process> {
		struct ForkParentGone : std::exception {};
		enum class Architecture { Invalid = 0, i386, x86_64, ARM32, ARM64 };
		using ID = pid_t;
		using NSID = ID;
		EternalID _eid = UINT64_MAX;
		void _setEternalID(EternalID id) { _eid = id; }
		std::shared_ptr<Process> _selfReference;
		std::unique_ptr<PreparedKernelWork> _primaryRelease;

		ID _pid;
		NSID _nspid;
		std::shared_ptr<FD> _pidfd, _execPidfd;
		FD _procDirectory;
		mutable std::shared_mutex _rwlock;
		std::string _cachedVchrootPath;
		std::shared_ptr<FD> _vchrootDescriptor;
		dtape_task_t* _dtapeTask = nullptr;
		NativeContextOwners<dtape_task_t, Process> _nativeTaskContexts;
		bool _dead = false;
		bool _spawnPortsEligible = false;
		std::weak_ptr<Process> _parentProcess;
		std::weak_ptr<Process> _responsibleProcess;
		bool _forkParentGone = false;
		uint64_t _forkWaitGeneration = 0, _forkParentWaitGeneration = 0;
		enum class ForkCheckinState { NotForkChild, Pending, Complete };
		ForkCheckinState _forkCheckinState = ForkCheckinState::NotForkChild;
		std::string _executablePath;
		std::array<uint8_t, 16> _executableUuid{};
		dtape_semaphore_t* _dtapeForkWaitSemaphore = nullptr;
		Architecture _architecture;
		std::vector<uint32_t> _groups;
		bool _materializeDatalessFiles = true;
		dserver_cs_state_t _csState {};
		std::shared_ptr<const CodeSigning::Image> _csImage;
		bool _csMayRegister = false;
		void _resetCodeSigningState() {}

#if PROCESS_OWNS_LIFETIME_FD
		using Lifetime = FD;
#else
		using Lifetime = int;
#endif
		Process(ID id, NSID nsid, Architecture architecture, Lifetime pipe = -1, bool forkChild = false, NSID forkParentNSID = 0);
#if PROCESS_TWO_PHASE
		class PendingRegistration {
			friend struct Process;
			std::shared_ptr<Process> _process;
			std::unique_ptr<PreparedKernelWork> _cleanup;
			bool _forkChild = false;
			NSID _forkParentNSID = 0;
			bool _initializationAttempted = false;
			bool _initializationComplete = false, _committed = false;
			void _rollback() noexcept;
		public:
			PendingRegistration() = default;
			PendingRegistration(PendingRegistration&&) noexcept = default;
			PendingRegistration& operator=(PendingRegistration&&) noexcept;
			~PendingRegistration();
			const std::shared_ptr<Process>& process() const { return _process; }
			void initialize(EternalID);
			void commit() noexcept;
		};
		static PendingRegistration prepare(ID, NSID, Architecture, FD pipe = FD(), bool forkChild = false, NSID forkParentNSID = 0);
		void _initialize(bool, NSID);
		void _dispose(dtape_task_t*);
		void _releasePrimaryResources();
		int* _discardSpawnExecOptionsLocked() { return nullptr; }
		static void dtape_spawn_port_actions_destroy(int*) { std::abort(); }
#endif
	};

	static struct {
		std::map<pid_t, std::shared_ptr<Process>> m;
		std::optional<std::shared_ptr<Process>> lookupEntryByID(pid_t id) {
			if (m.count(id)) return m[id];
			return std::nullopt;
		}
		std::optional<std::shared_ptr<Process>> lookupEntryByNSID(pid_t nsid) {
			for (auto& [id, p] : m) if (p->_nspid == nsid) return p;
			return std::nullopt;
		}
	} registry;
	static decltype(registry)& processRegistry() { return registry; }
}

static void runKernelWork() {
	while (!kernelWork.legacy.empty()) {
		auto work = std::move(kernelWork.legacy.back());
		kernelWork.legacy.pop_back();
		work();
	}
	DarlingServer::Thread::drain();
}

static void dtape_task_release(dtape_task_t* task) {
	if (!task->references) throw std::runtime_error("double task release");
	if (--task->references == 0 && task->context) {
		auto owner = task->contextOwner.lock();
		disposalHadOwner = disposalHadOwner && !!owner;
#if PROCESS_TWO_PHASE
		if (owner) owner->_dispose(task);
#endif
	}
}

static dtape_task_t* dtape_task_create(dtape_task_t* parent, int, void* context, dserver_rpc_architecture_t architecture) {
	if (beforeTaskCreate) {
		auto callback = std::move(beforeTaskCreate);
		beforeTaskCreate = nullptr;
		callback();
	}
	if (failTaskCreate) return nullptr;
	if (parent && !parent->references) throw std::runtime_error("inheriting from a retired task");
	tasks.push_back(std::make_unique<dtape_task_t>(dtape_task_t{architecture}));
	auto* task = tasks.back().get();
	task->parent = parent;
	task->context = context;
	if (context) {
		auto* process = static_cast<DarlingServer::Process*>(context);
		task->contextOwner = process->weak_from_this();
		task->contextWasOwned = !task->contextOwner.expired();
		task->cachedIdentity = process->_eid;
	}
	return task;
}

#include PROCESS_CTOR_INC

using namespace DarlingServer;
using Arch = Process::Architecture;
static uint64_t nextFixtureIdentity = 10;
static std::shared_ptr<Process> create(pid_t id, pid_t nsid, Arch architecture, Process::Lifetime pipe = -1, bool forkChild = false, pid_t parent = 0) {
#if PROCESS_TWO_PHASE
	auto pending = Process::prepare(id, nsid, architecture, std::move(pipe), forkChild, parent);
	pending.initialize(nextFixtureIdentity++);
	auto process = pending.process();
	pending.commit();
#else
	auto process = std::make_shared<Process>(id, nsid, architecture, std::move(pipe), forkChild, parent);
	process->_setEternalID(nextFixtureIdentity++);
#endif
	if (process->_dtapeTask) process->_dtapeTask->contextOwner = process;
	return process;
}
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static bool hasArchitecture(const Process& p, Arch a) {
	return p._architecture == a && p._dtapeTask && p._dtapeTask->architecture == static_cast<dserver_rpc_architecture_t>(a);
}

static Process::Lifetime transfer(FD& descriptor) {
#if PROCESS_OWNS_LIFETIME_FD
	return std::move(descriptor);
#else
	return descriptor.extract();
#endif
}

static std::vector<int> descriptors() {
	auto closeDirectory = [](DIR* value) { closedir(value); };
	std::unique_ptr<DIR, decltype(closeDirectory)> directory(opendir("/proc/self/fd"), closeDirectory);
	if (!directory) throw std::runtime_error("enumerate native descriptors");
	std::vector<int> result;
	for (;;) {
		errno = 0;
		dirent* entry = readdir(directory.get());
		if (!entry) {
			if (errno) throw std::system_error(errno, std::generic_category(), "read native descriptors");
			break;
		}
		char* end = nullptr;
		long value = std::strtol(entry->d_name, &end, 10);
		if (end && !*end && value >= 0 && value != dirfd(directory.get())) result.push_back(value);
	}
	if (closedir(directory.release()) != 0) throw std::runtime_error("close descriptor enumeration");
	std::sort(result.begin(), result.end());
	return result;
}

static void descriptorOwnership() {
	const auto before = descriptors();
	bool failed = false;
	allocationFailureObserved = false;
	failNextAllocation = true;
	try { Process child(getpid(), 2, Arch::x86_64); }
	catch (const std::bad_alloc&) { failed = true; }
	failNextAllocation = false;
	const auto after = descriptors();
	CHECK(failed && allocationFailureObserved && before == after, "pidfd shared-owner allocation failure closes the just-opened native descriptor");
	// The historical constructor leaks this descriptor. Keep its regression
	// failure isolated instead of carrying that resource into later controls.
	for (int fd : after) if (std::find(before.begin(), before.end(), fd) == before.end()) close(fd);

	int nativePipe[2];
	if (pipe(nativePipe) != 0) throw std::runtime_error("native lifetime pipe");
	FD reader(nativePipe[0]), writer(nativePipe[1]);
	FD supplied(dup(reader.fd()));
	int submitted = supplied.fd();
	if (submitted < 0) throw std::runtime_error("duplicate lifetime input");
	failed = false;
	allocationFailureObserved = false;
	failNextAllocation = true;
	try { Process child(getpid(), 2, Arch::x86_64, transfer(supplied)); }
	catch (const std::bad_alloc&) { failed = true; }
	failNextAllocation = false;
	bool closed = fcntl(submitted, F_GETFD) < 0 && errno == EBADF;
	CHECK(failed && allocationFailureObserved && supplied.fd() == -1 && closed, "supplied lifetime descriptor stays owned across shared-owner allocation failure");
	CHECK(fcntl(reader.fd(), F_GETFD) >= 0, "failed lifetime adoption preserves the independent caller descriptor");
	if (!closed) close(submitted);

	supplied = FD(dup(reader.fd()));
	submitted = supplied.fd();
	if (submitted < 0) throw std::runtime_error("duplicate successful lifetime input");
	{
		Process child(getpid(), 2, Arch::x86_64, transfer(supplied));
		CHECK(child._execPidfd && child._execPidfd != child._pidfd && child._execPidfd->fd() >= 0,
			"a supplied lifetime pipe retains a separate kernel process handle");
		CHECK(supplied.fd() == -1 && child._pidfd->fd() == submitted && fcntl(submitted, F_GETFD) >= 0,
			"successful construction transfers the same native lifetime descriptor without duplicating it");
	}
	CHECK(fcntl(submitted, F_GETFD) < 0 && errno == EBADF, "destroying the constructed owner closes its lifetime descriptor");

	supplied = FD(dup(reader.fd()));
	submitted = supplied.fd();
	if (submitted < 0) throw std::runtime_error("duplicate failing lifetime input");
	bool reachedTaskCreate = false;
	beforeTaskCreate = [&] { reachedTaskCreate = true; throw std::runtime_error("constructor failure after lifetime adoption"); };
	failed = false;
	try { auto child = create(getpid(), 2, Arch::x86_64, transfer(supplied)); }
	catch (const std::runtime_error&) { failed = true; }
	beforeTaskCreate = nullptr;
	CHECK(failed && reachedTaskCreate && fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"a later constructor exception releases the adopted lifetime descriptor");
}

static void initializationOwnership() {
	runKernelWork();
	const auto beforeDescriptors = descriptors();
	const auto beforeTasks = tasks.size();
	bool failed = false;
	failCleanupPrepare = true;
	std::shared_ptr<Process> historical;
	try { historical = create(getpid(), 42, Arch::x86_64); }
	catch (const std::bad_alloc&) { failed = true; }
	failCleanupPrepare = false;
	CHECK(failed && tasks.size() == beforeTasks && beforeDescriptors == descriptors(),
		"cleanup preparation failure happens before task acquisition and closes the lifetime descriptor");
	if (historical && historical->_dtapeTask) {
		dtape_semaphore_destroy(historical->_dtapeForkWaitSemaphore);
		dtape_task_release(historical->_dtapeTask);
	}
	historical.reset();

	failTaskCreate = true;
	failed = false;
	try { historical = create(getpid(), 42, Arch::x86_64); }
	catch (const std::system_error& error) { failed = error.code().value() == ENOMEM; }
	failTaskCreate = false;
	CHECK(failed && kernelWork.empty(), "a NULL task refuses registration without scheduling a nonexistent resource");
	if (historical && historical->_dtapeForkWaitSemaphore) dtape_semaphore_destroy(historical->_dtapeForkWaitSemaphore);
	historical.reset();

	for (bool extraRetain : {false, true}) {
		failed = false;
		disposalHadOwner = true;
		if (!extraRetain) failSemaphoreCreate = true;
		else afterSemaphoreCreate = [](dtape_task_t* task) { dtape_task_retain(task); failCreationLog = true; };
		try { historical = create(getpid(), 42, Arch::x86_64); }
		catch (const std::exception&) { failed = true; }
		failSemaphoreCreate = false;
		failCreationLog = false;
		afterSemaphoreCreate = nullptr;
		auto* task = tasks.back().get();
		auto context = task->contextOwner;
		CHECK(failed && task->contextWasOwned && !context.expired() && !kernelWork.empty(),
			"a post-task failure retains its already-owned callback context until queued cleanup");
		runKernelWork();
		if (extraRetain) {
			CHECK(task->references == 1 && !context.expired(),
				"cleanup callback return preserves the Process while an extra dtape reference remains");
			// Historical construction left a dangling raw context. Do not call
			// it merely to reproduce a use-after-free in this boundary fixture.
			if (context.expired()) task->context = nullptr;
			if (task->references) dtape_task_release(task);
			CHECK(task->references == 0 && context.expired() && disposalHadOwner,
				"actual final disposal releases the retained Process exactly once");
			CHECK(!semaphores.back()->alive, "rollback destroys an acquired fork semaphore before releasing its task");
		} else {
			CHECK(task->references == 0 && context.expired() && disposalHadOwner,
				"fork semaphore acquisition failure releases its task and callback context in kernel work");
		}
		// Isolate historical leaked fixture resources after recording failure.
		task->context = nullptr;
		task->references = 0;
		if (extraRetain) semaphores.back()->alive = false;
		historical.reset();
	}

	auto initialized = create(getpid(), 42, Arch::x86_64);
	CHECK(initialized->_dtapeTask->contextWasOwned && initialized->_dtapeTask->cachedIdentity == initialized->_eid,
		"task creation sees both its shared Process owner and its reserved eternal identity");
	dtape_semaphore_destroy(initialized->_dtapeForkWaitSemaphore);
	dtape_task_release(initialized->_dtapeTask);

#if PROCESS_TWO_PHASE
	std::weak_ptr<Process> context;
	dtape_task_t* discarded = nullptr;
	{
		auto pending = Process::prepare(getpid(), 43, Arch::x86_64);
		CHECK(!pending.process()->_dtapeTask, "preparation alone acquires no task before registry slots are ready");
		pending.initialize(nextFixtureIdentity++);
		context = pending.process();
		discarded = pending.process()->_dtapeTask;
		failNextAllocation = true;
	}
	bool noAllocation = failNextAllocation;
	failNextAllocation = false;
	CHECK(noAllocation && !context.expired(), "pending-registration rollback posts its prepared owner without allocating");
	runKernelWork();
	CHECK(discarded->references == 0 && context.expired(), "abandoning an initialized unpublished Process performs final cleanup");
	{
		auto first = Process::prepare(getpid(), 44, Arch::x86_64);
		first.initialize(nextFixtureIdentity++);
		context = first.process();
		auto second = Process::prepare(getpid(), 45, Arch::x86_64);
		second.initialize(nextFixtureIdentity++);
		auto replacement = second.process();
		first = std::move(second);
		runKernelWork();
		CHECK(context.expired() && first.process() == replacement && !second.process(),
			"move assignment retires the old pending Process and transfers one new rollback owner");
		first.commit();
		CHECK(kernelWork.empty(), "commit disarms the prepared rollback without releasing a published task");
		dtape_semaphore_destroy(replacement->_dtapeForkWaitSemaphore);
		dtape_task_release(replacement->_dtapeTask);
	}
#endif
}

int main(int, char**) {
	descriptorOwnership();
	initializationOwnership();
	// this process stands in for the child, its parent for the parent the server already knows
	{
		auto orphan = create(getpid(), 2, Arch::x86_64, -1, true);
		CHECK(hasArchitecture(*orphan, Arch::x86_64), "a fork child without a known parent keeps the reported architecture");
	}

	registry.m[getppid()] = create(getppid(), 1, Arch::ARM64, -1, false);

	auto child = create(getpid(), 2, Arch::x86_64, -1, true);
	CHECK(child->_parentProcess.lock() == registry.m[getppid()], "the parent is found through PPid");
	CHECK(hasArchitecture(*child, Arch::ARM64), "a fork child's task takes its parent's architecture, not the reported one");
	CHECK(child->_forkCheckinState == Process::ForkCheckinState::Pending,
		"construction reserves one fork notification only for the fork child");

	auto execd = create(getpid(), 2, Arch::x86_64, -1, false);
	CHECK(hasArchitecture(*execd, Arch::x86_64), "a process that is no fork child keeps the reported architecture");
	CHECK(execd->_forkCheckinState == Process::ForkCheckinState::NotForkChild,
		"ordinary construction cannot later announce itself as a fork child");

	// the process that called fork() died before the child checked in, so PPid names the reaper, not the forker
	{
		auto reaper = registry.m[getppid()];
		const auto priorTasks = tasks.size();
		const auto priorDescriptors = descriptors();
		bool refused = false;
		try { (void)create(getpid(), 2, Arch::x86_64, -1, true, 77); }
		catch (const Process::ForkParentGone&) { refused = true; }
		CHECK(refused && tasks.size() == priorTasks, "a missing named parent cannot provide the reaper's task or credentials");
		CHECK(descriptors() == priorDescriptors, "refusing orphan inheritance releases the pending lifetime and proc descriptors");

		auto forker = create(getpid(), 77, Arch::i386, -1, false);
		registry.m[4242] = forker;
		bool mismatched = false;
		try { (void)create(getpid(), 2, Arch::x86_64, -1, true, 77); }
		catch (const Process::ForkParentGone&) { mismatched = true; }
		CHECK(mismatched, "a named parent different from the native parent cannot supply inherited state");

		auto unnamed = create(getpid(), 2, Arch::x86_64, -1, true);
		CHECK(!unnamed->_forkParentGone && unnamed->_parentProcess.lock() == reaper, "a fork child that names no parent keeps the PPid lookup");
	}

	runKernelWork();
	{
		auto parent = registry.m[getppid()];
		auto oldTask = parent->_dtapeTask;
		parent->_forkWaitGeneration = 17;
		parent->_executablePath = "/before-selection";
		parent->_executableUuid.fill(0x24);
		beforeTaskCreate = [parent, oldTask] {
			// Model an exec after the constructor's parent snapshot. Replacing the
			// Process's reference must not retire the task while inheritance uses it.
			std::unique_lock parentLock(parent->_rwlock);
			parent->_dtapeTask = dtape_task_create(nullptr, 1, nullptr, static_cast<int>(Arch::x86_64));
			parent->_forkWaitGeneration = 18;
			parent->_executablePath = "/after-selection";
			parent->_executableUuid.fill(0x42);
			dtape_task_release(oldTask);
		};
		auto overlappingExec = create(getpid(), 2, Arch::x86_64, -1, true);
		CHECK(overlappingExec->_dtapeTask->parent == oldTask && overlappingExec->_dtapeTask->dyld_parent == oldTask,
			"task and dyld inheritance use the same retained parent across a parent exec");
		CHECK(overlappingExec->_forkParentWaitGeneration == 17 && parent->_forkWaitGeneration == 18,
			"child records the fork waiter selected together with its parent task");
		CHECK(overlappingExec->_executablePath == "/before-selection" &&
			overlappingExec->_executableUuid.front() == 0x24 && overlappingExec->_executableUuid.back() == 0x24,
			"fork image path and UUID use the same parent-state selection before a later parent exec");
		CHECK(oldTask->references == 1, "the inherited task stays live until kernel work releases it");
		runKernelWork();
		CHECK(oldTask->references == 0, "the inherited parent task is released in the queued kernel work");

		auto currentTask = parent->_dtapeTask;
		auto rejectsRetiredParent = [] {
			try { auto retired = create(getpid(), 2, Arch::x86_64, -1, true); }
			catch (const std::system_error& error) { return error.code().value() == ESRCH; }
			return false;
		};
		auto rejectsNamedParent = [] {
			try { (void)create(getpid(), 2, Arch::x86_64, -1, true, 1); }
			catch (const Process::ForkParentGone&) { return true; }
			return false;
		};
		// notifyDead marks the Process before releasing its task; _dispose clears
		// the pointer after teardown. Neither state is safe to retain from.
		parent->_dead = true;
		CHECK(rejectsNamedParent(), "a named parent marked dead produces an explicit check-in refusal");
		CHECK(rejectsRetiredParent() && currentTask->references == 1 && kernelWork.empty(),
			"an exited parent is rejected through the existing registration failure path");
		parent->_dead = false;
		parent->_dtapeTask = nullptr;
		CHECK(rejectsNamedParent(), "a named parent with no task produces an explicit check-in refusal");
		CHECK(rejectsRetiredParent() && kernelWork.empty(), "a parent without a task is rejected before inheritance");
		parent->_dtapeTask = currentTask;

		beforeTaskCreate = [] { throw std::runtime_error("task creation fixture failure"); };
		bool failed = false;
		try { auto failing = create(getpid(), 2, Arch::x86_64, -1, true); }
		catch (const std::runtime_error&) { failed = true; }
		CHECK(failed && currentTask->references == 2, "failed construction schedules its parent task release");
		std::weak_ptr<Process> context = parent;
		registry.m.erase(getppid());
		parent.reset();
		CHECK(!context.expired(), "queued task release keeps the parent Process context alive");
		runKernelWork();
		CHECK(currentTask->references == 1 && context.expired(),
			"queued cleanup releases both the retained task and Process after a construction failure");
	}

	std::printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
	return fails != 0;
}
