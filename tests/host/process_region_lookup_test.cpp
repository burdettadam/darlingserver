// A lookup of an address that no region covers (the normal case when a caller walks the address space) must be
// answered by PROCMAP_QUERY alone, without reading the `/proc/<pid>/maps` text: that read costs time in proportion
// to the number of mappings and is paid on the server's call loop.
//
// Process's region lookup and residency bodies are the real ones, cut out of src/process.cpp by
// tests/host/extract-static.sh into the file named by REGION_LOOKUP_INC; the helpers they call come from the same
// file (PROCESS_MAPS_INC), and Process itself and the log are stand-ins. The process looked up is this one.
// The bytes the lookups read from procfs are taken from `rchar` in /proc/self/io.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <limits>
#include <optional>
#include <ostream>
#include <sstream>
#include <shared_mutex>
#include <string>
#include <system_error>
#include <vector>
#include <unordered_map>
#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "procmap-query.h"
#include "../../internal-include/darlingserver/blocking-work.hpp"
#include "../../internal-include/darlingserver/native-work.hpp"

static std::atomic<bool> procmapQueryUnsupported(false);
#include REGION_CONSTS_INC
#include PROCESS_MAPS_INC

struct NullBuf : std::streambuf { int overflow(int c) override { return c; } };
static NullBuf nullBuf;
static std::ostream nullStream(&nullBuf);
static struct {
	int endLog = 0;
	std::ostream& warning() const { return nullStream; }
} processLog;

namespace DarlingServer {
	constexpr uint64_t EternalIDInvalid = std::numeric_limits<uint64_t>::max();
	// Native locks with a one-shot observation at the selection recheck. This
	// is fixture state, not a production Process or scheduler implementation.
	class SelectionMutex {
		std::shared_mutex _mutex;
	public:
		static inline thread_local unsigned held = 0;
		static inline std::function<void()> afterSharedLock;
		void lock() { _mutex.lock(); ++held; }
		void unlock() { --held; _mutex.unlock(); }
		void lock_shared() {
			_mutex.lock_shared();
			++held;
			if (auto observe = std::exchange(afterSharedLock, {})) observe();
		}
		void unlock_shared() { --held; _mutex.unlock_shared(); }
	};
	// the blocking work runs right on the calling thread here, as it does in the server outside a microthread;
	// real enrollment, control and retained owners surround that explicit seam.
	class Thread {
	public:
		struct ProtectionCall { uintptr_t address; size_t pages; int protection; };
		static inline std::vector<ProtectionCall> protectionCalls;
		static inline std::weak_ptr<Thread> selectedS2CThread;
		static inline std::weak_ptr<BlockingWorkState> lastWork;
		static inline bool completedWorkCrossedS2C = false;
		static inline int blockingRuns = 0;
		static inline int invokedCallbacks = 0;
		static inline std::function<void()> beforeBlocking;
		static inline std::function<void(BlockingWorkControl&)> beforeWork, afterWork;
		static inline std::shared_ptr<BlockingWorkControl> lastControl;
		static std::shared_ptr<Thread> currentThread() { return {}; }
		uint64_t eternalID() const { return 1; }
		void changeProtection(uintptr_t address, size_t pages, int protection) {
			// The actual Process planner runs above this S2C boundary. Keep
			// the native mappings intact so later controls inspect the same VMAs.
			completedWorkCrossedS2C |= !lastWork.expired() || SelectionMutex::held != 0;
			protectionCalls.push_back({address, pages, protection});
		}
		static BlockingCompletion runBlocking(std::function<void()> fn) {
			++blockingRuns;
			fn();
			return BlockingCompletion(std::move(fn));
		}
		static BlockingCompletion runBlocking(BlockingWorkOptions options,
			std::function<void(const BlockingCancellation&)> fn) {
			return std::move(submitBlocking(std::move(options), std::move(fn))).completion();
		}
		static BlockingSubmission submitBlocking(BlockingWorkOptions options,
			std::function<void(const BlockingCancellation&)> fn) {
			++blockingRuns;
			auto work = std::make_shared<BlockingWorkState>();
			lastWork = work;
			work->control = std::make_shared<BlockingWorkControl>(std::move(options));
			lastControl = work->control;
			work->function = std::move(fn);
			if (auto before = std::exchange(beforeBlocking, {})) before();
			const auto admission = work->control->tryEnroll();
			if (admission != BlockingWorkAdmission::Accepted) return BlockingSubmission(admission, std::move(work));
			work->control->execution.store(BlockingWorkExecution::Running, std::memory_order_release);
			BlockingCancellation cancellation(work->control);
			try {
				if (auto before = std::exchange(beforeWork, {})) before(*work->control);
				++invokedCallbacks;
				work->function(cancellation);
				if (auto after = std::exchange(afterWork, {})) after(*work->control);
			}
			catch (...) {
				work->control->finishEnrolled();
				work->control->execution.store(BlockingWorkExecution::Completed, std::memory_order_release);
				throw;
			}
			work->control->finishEnrolled();
			work->control->execution.store(BlockingWorkExecution::Completed, std::memory_order_release);
			return BlockingSubmission(admission, std::move(work));
		}
	};

	class Process: public std::enable_shared_from_this<Process> {
	public:
		enum class Selection { Current, Dead, Pending, Active, Image, Exec, Identity, DeadAndStale };
		static inline bool destroyedUnderLock = false;
		struct MemoryRegionInfo {
			uintptr_t startAddress;
			uint64_t pageCount;
			int protection;
			uint64_t mapOffset;
			uint64_t device;
			uint64_t inode;
			bool shared;
		};

		Process(): _pid(getpid()) {}
		~Process() {
			destroyedUnderLock |= SelectionMutex::held != 0;
			if (_mapsFd >= 0) {
				close(_mapsFd);
			}
			if (_smaps.fd >= 0) close(_smaps.fd);
		}

		MemoryRegionInfo memoryRegionInfo(uintptr_t address) const;
		uintptr_t getNextRegion(uintptr_t address) const;
		bool regionResidency(uintptr_t startAddress, uint64_t& privatePages, uint64_t& sharedPages) const;
		void changeProtection(uintptr_t address, size_t pageCount, int protection, bool keepExecutable);
		uint64_t eternalID() const { return _identity; }
		void changeSelectionForControl(Selection selection) {
			std::unique_lock lock(_rwlock);
			switch (selection) {
				case Selection::Current: break;
				case Selection::Dead: _dead = true; break;
				case Selection::Pending: _pendingExecAttempts.emplace(1, 1); break;
				case Selection::Active: _activeExecAttempt = 1; break;
				case Selection::Image: ++_execImageSequence; break;
				case Selection::Exec: ++_lastExecAttempt; break;
				case Selection::Identity: ++_identity; break;
				case Selection::DeadAndStale: _dead = true; ++_execImageSequence; break;
			}
		}
		void retireImageForControl() {
			auto parent = std::make_shared<BlockingCancellationDomain>();
			auto next = std::make_shared<BlockingCancellationDomain>(parent);
			std::unique_lock lock(_rwlock);
			++_execImageSequence;
			auto previousParent = std::exchange(_blockingImageLifetime, std::move(parent));
			auto previous = std::exchange(_blockingImageDomain, std::move(next));
			previousParent->requestCancellation(BlockingCancellationReason::ImageRetired);
		}

	private:
		pid_t _pid;
		mutable SelectionMutex _rwlock;
		uint64_t _identity = 1;
		bool _dead = false, _execReplacementReady = false;
		uint64_t _execImageSequence = 0, _lastExecAttempt = 0, _activeExecAttempt = 0;
		std::unordered_map<uint64_t, unsigned> _pendingExecAttempts;
		std::shared_ptr<BlockingCancellationDomain> _blockingImageLifetime = std::make_shared<BlockingCancellationDomain>();
		std::shared_ptr<BlockingCancellationDomain> _blockingImageDomain = std::make_shared<BlockingCancellationDomain>(_blockingImageLifetime);
		mutable std::timed_mutex _mapsMutex;
		mutable int _mapsFd = -1;
		struct SmapsCursor {
			int fd = -1;
			std::string pending;
			bool haveRegion = false;
			uintptr_t regionStart = 0;
			uint64_t privateKiB = 0, sharedKiB = 0;
			bool regionComplete = false, regionServed = false;
		};
		mutable std::timed_mutex _smapsMutex;
		mutable SmapsCursor _smaps;
		mutable std::atomic<bool> _smapsStale{false};
		bool _scanSmaps(const BlockingCancellation&, uintptr_t, uint64_t&, uint64_t&, bool&) const;
		bool isDead() const { return false; }
		std::shared_ptr<Thread> _pickS2CThread() const {
			auto thread = std::make_shared<Thread>();
			Thread::selectedS2CThread = thread;
			return thread;
		}
		enum class RegionQuery { found, absent, unavailable };
		int _selectBlockingImageWork(BlockingWorkKind, BlockingWorkOptions&) const;
		bool _blockingImageWorkCurrentLocked(const BlockingWorkProvenance&) const noexcept;
		RegionQuery _queryRegion(const BlockingCancellation&, uintptr_t address, bool coveringOrNext, uintptr_t& start, uintptr_t& end, int& protection, bool& shared, uint64_t& offset, uint64_t* device = nullptr, uint64_t* inode = nullptr) const;
		friend std::ostream& operator<<(std::ostream& out, const Process&) { return out << "process"; }
	};
}

#include REGION_LOOKUP_INC

static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static long long procReadBytes() {
	std::ifstream io("/proc/self/io");
	std::string key;
	long long value;
	while (io >> key >> value) {
		if (key == "rchar:") {
			return value;
		}
	}
	return -1;
}

struct Region {
	uintptr_t start;
	uintptr_t end;
};

static std::vector<Region> ownRegions() {
	std::vector<Region> regions;
	std::ifstream file("/proc/self/maps");
	std::string line;
	while (std::getline(file, line)) {
		uintptr_t start = 0, end = 0, offset = 0;
		char perms[8];
		if (parseMapsLine(line, start, end, perms, offset) && line.find("[vsyscall]") == std::string::npos) {
			regions.push_back({start, end});
		}
	}
	return regions;
}

static bool isEfault(const DarlingServer::Process& process, uintptr_t address) {
	try {
		process.memoryRegionInfo(address);
	} catch (const std::system_error& error) {
		return error.code().value() == EFAULT;
	}
	return false;
}

enum class MemoryConsumer { Residency, Region, Next, Protection };
struct MemoryOutcome {
	bool returned = false, resident = false, logicError = false, otherException = false;
	int error = 0;
	uint64_t privatePages = 71, sharedPages = 73;
	uintptr_t next = 79;
	DarlingServer::Process::MemoryRegionInfo info{83, 89, 0, 0, 0, 0, false};
};

static MemoryOutcome invokeMemory(MemoryConsumer consumer, DarlingServer::Process& process,
	uintptr_t mapped, uintptr_t precedingHole) {
	MemoryOutcome outcome;
	try {
		switch (consumer) {
			case MemoryConsumer::Residency:
				outcome.resident = process.regionResidency(mapped, outcome.privatePages, outcome.sharedPages);
				break;
			case MemoryConsumer::Region: outcome.info = process.memoryRegionInfo(mapped); break;
			case MemoryConsumer::Next: outcome.next = process.getNextRegion(precedingHole); break;
			case MemoryConsumer::Protection: process.changeProtection(mapped, 1, PROT_READ, true); break;
		}
		outcome.returned = true;
	} catch (const std::system_error& error) { outcome.error = error.code().value(); }
	catch (const std::logic_error&) { outcome.logicError = true; }
	catch (...) { outcome.otherException = true; }
	return outcome;
}

static bool unavailableOutcome(MemoryConsumer consumer, const MemoryOutcome& outcome, bool dead) {
	if (outcome.logicError || outcome.otherException || outcome.privatePages != 71 || outcome.sharedPages != 73 ||
		outcome.info.startAddress != 83 || outcome.info.pageCount != 89) return false;
	if (consumer == MemoryConsumer::Residency) return outcome.returned && !outcome.resident && !outcome.error;
	if (consumer == MemoryConsumer::Next && !dead) return outcome.returned && !outcome.error && outcome.next == 0;
	return !outcome.returned && outcome.error == (dead ? ESRCH : EFAULT);
}

// The four extracted consumers share native queries, but not their failure
// contracts. A real idle-domain seal refuses the callable before invocation;
// modeled target changes then select each consumer's existing unavailable/error
// path. In particular, zero does not establish that the target has no region.
static void submissionControls(uintptr_t mapped, uintptr_t precedingHole) {
	using namespace DarlingServer;
	using Selection = Process::Selection;
	const std::pair<MemoryConsumer, const char*> consumers[] = {
		{MemoryConsumer::Residency, "residency"}, {MemoryConsumer::Region, "region"},
		{MemoryConsumer::Next, "next-region"}, {MemoryConsumer::Protection, "protection"},
	};
	const std::pair<Selection, const char*> selections[] = {
		{Selection::Current, "current selection preserves its compatibility exception"},
		{Selection::Dead, "dead selection preserves its unavailable/ESRCH contract"},
		{Selection::Pending, "pending exec refuses result publication"},
		{Selection::Active, "unready active exec refuses result publication"},
		{Selection::Image, "changed image refuses result publication"},
		{Selection::Exec, "changed exec sequence refuses result publication"},
		{Selection::Identity, "changed target identity refuses result publication"},
		{Selection::DeadAndStale, "death keeps precedence over a stale image"},
	};
	for (auto [consumer, name]: consumers) {
		for (auto [selection, description]: selections) {
			auto process = std::make_shared<Process>();
			auto* target = process.get();
			std::weak_ptr<Process> observedProcess = process;
			Process::destroyedUnderLock = false;
			Thread::protectionCalls.clear();
			const int callbacks = Thread::invokedCallbacks;
			bool sealed = false, retainedAtRecheck = false;
			Thread::beforeBlocking = [&] {
				sealed = Thread::lastControl->cancellationDomain->trySealIdle();
				process->changeSelectionForControl(selection);
				process.reset();
				SelectionMutex::afterSharedLock = [&] {
					retainedAtRecheck = !observedProcess.expired() && !Thread::lastWork.expired();
				};
			};
			const auto outcome = invokeMemory(consumer, *target, mapped, precedingHole);
			SelectionMutex::afterSharedLock = {};
			const bool dead = selection == Selection::Dead || selection == Selection::DeadAndStale;
			const bool current = selection == Selection::Current;
			const bool expected = current ? outcome.logicError && !outcome.returned && !outcome.error &&
				!outcome.otherException && outcome.privatePages == 71 && outcome.sharedPages == 73 &&
				outcome.info.startAddress == 83 && outcome.next == 79 : unavailableOutcome(consumer, outcome, dead);
			const bool owners = observedProcess.expired() && Thread::lastWork.expired() &&
				Thread::selectedS2CThread.expired() && !Process::destroyedUnderLock;
			const bool uninvoked = Thread::invokedCallbacks == callbacks && Thread::lastControl &&
				Thread::lastControl->execution.load() == BlockingWorkExecution::Queued &&
				!Thread::lastControl->cancellationObserved.load() &&
				Thread::lastControl->cancellationDomain->activity().outstanding == 0;
			CHECK(sealed && expected && owners && uninvoked && Thread::protectionCalls.empty() &&
				retainedAtRecheck, (std::string("refused ") + name + ": " + description).c_str());
		}

		// These accepted controls keep the pre-existing post-work death check
		// and exception propagation distinct from a refused submission.
		for (bool after: {false, true}) {
			auto process = std::make_shared<Process>();
			Thread::protectionCalls.clear();
			auto die = [&](BlockingWorkControl&) { process->changeSelectionForControl(Selection::Dead); };
			if (after) Thread::afterWork = die; else Thread::beforeWork = die;
			const auto outcome = invokeMemory(consumer, *process, mapped, precedingHole);
			CHECK(unavailableOutcome(consumer, outcome, true) && Thread::protectionCalls.empty() &&
				Thread::lastWork.expired() && Thread::lastControl->cancellationDomain->activity().outstanding == 0,
				(std::string("accepted ") + name + (after ? ": death after native work retains its contract" :
				": death before native work retains its contract")).c_str());
		}
		for (bool after: {false, true}) {
			auto process = std::make_shared<Process>();
			Thread::protectionCalls.clear();
			if (after) Thread::afterWork = [](BlockingWorkControl&) { throw std::runtime_error("controlled worker failure"); };
			else Thread::beforeBlocking = [] { throw std::runtime_error("controlled submission failure"); };
			const auto outcome = invokeMemory(consumer, *process, mapped, precedingHole);
			CHECK(outcome.otherException && !outcome.returned && !outcome.error && !outcome.logicError &&
				outcome.privatePages == 71 && outcome.sharedPages == 73 && outcome.info.startAddress == 83 &&
				outcome.next == 79 && Thread::protectionCalls.empty() && Thread::lastWork.expired() &&
				Thread::lastControl->cancellationDomain->activity().outstanding == 0,
				(std::string("exception ") + name + (after ? ": worker seam failure remains an exception" :
				": pre-outcome failure remains an exception")).c_str());
		}
	}
}

// Explicit requests are observations, not an invalidation of a live image or
// caller. Exercise both worker entry and the completed-result publication edge
// against the actual mapping/residency bodies and this process's native maps.
static void cancellationControls(const std::shared_ptr<DarlingServer::Process>& process,
	uintptr_t mapped, uintptr_t precedingHole, long page) {
	using namespace DarlingServer;
	auto requestAt = [](bool after) {
		auto request = [](BlockingWorkControl& work) {
			work.requestCancellation(BlockingCancellationReason::ExplicitRequest);
		};
		if (after) Thread::afterWork = request;
		else Thread::beforeWork = request;
	};
	auto observedExplicitOnly = [] {
		return Thread::lastControl && Thread::lastControl->cancellationObserved.load() &&
			Thread::lastControl->cancellationReasons() ==
				static_cast<uint32_t>(BlockingCancellationReason::ExplicitRequest);
	};
	{
		auto work = std::make_shared<BlockingWorkState>();
		work->control = std::make_shared<BlockingWorkControl>(BlockingWorkOptions{});
		work->control->execution.store(BlockingWorkExecution::Completed);
		work->control->requestCancellation(BlockingCancellationReason::ExplicitRequest);
		auto control = work->control;
		BlockingCompletion completed(std::move(work));
		CHECK(completed.cancellationRequested() && !completed.retirementRequested() && completed.retirementReasons() == 0,
			"completed ownership observes an explicit request without treating it as retirement");
		control->requestCancellation(BlockingCancellationReason::ThreadDied);
		CHECK(completed.retirementRequested() && completed.retirementReasons() ==
			static_cast<uint32_t>(BlockingCancellationReason::ThreadDied) && completed.cancellationReasons() ==
			(static_cast<uint32_t>(BlockingCancellationReason::ExplicitRequest) |
			static_cast<uint32_t>(BlockingCancellationReason::ThreadDied)),
			"completed ownership preserves every reason while selecting lifecycle retirement");
	}
	for (bool after: {false, true}) {
		for (bool text: {false, true}) {
			procmapQueryUnsupported = text;
			requestAt(after);
			bool mappedCorrectly = false;
			try {
				const auto info = process->memoryRegionInfo(mapped);
				mappedCorrectly = info.startAddress == mapped && info.pageCount == 1 &&
					(info.protection & (PROT_READ | PROT_WRITE)) == (PROT_READ | PROT_WRITE);
			} catch (const std::system_error&) {
			}
			CHECK(mappedCorrectly && observedExplicitOnly(), after ?
				"an explicit completion request preserves the current mapping result" :
				"an explicit worker request preserves a current native/text mapping");
			requestAt(after);
			CHECK(process->getNextRegion(precedingHole) == mapped && observedExplicitOnly(), after ?
				"an explicit completion request preserves the next-region result" :
				"an explicit worker request preserves native/text next-region lookup");
		}
		uint64_t privatePages = 71, sharedPages = 73;
		requestAt(after);
		CHECK(process->regionResidency(mapped, privatePages, sharedPages) &&
			privatePages + sharedPages == 1 && observedExplicitOnly(), after ?
			"an explicit completion request preserves complete residency counts" :
			"an explicit worker request preserves a live residency scan");
	}
	procmapQueryUnsupported = false;

	// A real image-generation invalidation after native work still forbids
	// publication. Do not conflate this with the explicit-only observations.
	Thread::afterWork = [process](BlockingWorkControl&) { process->retireImageForControl(); };
	CHECK(isEfault(*process, mapped), "image retirement after native lookup refuses its completed mapping");
	Thread::afterWork = [process](BlockingWorkControl&) { process->retireImageForControl(); };
	CHECK(process->getNextRegion(precedingHole) == 0,
		"image retirement after native lookup refuses its completed next region");
	for (bool after: {false, true}) {
		uint64_t privatePages = 71, sharedPages = 73;
		if (after) Thread::afterWork = [process](BlockingWorkControl&) { process->retireImageForControl(); };
		else Thread::beforeBlocking = [process] { process->retireImageForControl(); };
		CHECK(!process->regionResidency(mapped, privatePages, sharedPages) && privatePages == 71 && sharedPages == 73,
			after ? "image retirement after a scan preserves both caller residency outputs" :
			"image retirement before a scan preserves both caller residency outputs");
	}
	CHECK(process->memoryRegionInfo(mapped).pageCount == 1 && process->getNextRegion(precedingHole) == precedingHole + page,
		"fresh mapping admission remains usable after retirement controls");
}

// Use the actual changeProtection planner and actual native VMA queries. Only
// the outgoing Thread/S2C calls are recorded, rather than changing this process.
static void protectionControls(const std::shared_ptr<DarlingServer::Process>& process, long page) {
	using namespace DarlingServer;
	char* area = static_cast<char*>(mmap(nullptr, 5 * page, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
	CHECK(area != MAP_FAILED, "[setup] map protection-control range");
	if (area == MAP_FAILED) return;
	const int executable = mprotect(area + 2 * page, page, PROT_READ | PROT_EXEC);
	CHECK(executable == 0, "[setup] give the middle page executable protection");
	if (executable != 0) { munmap(area, 5 * page); return; }
	const auto address = reinterpret_cast<uintptr_t>(area + page);
	auto splitCorrectly = [&] {
		const auto& calls = Thread::protectionCalls;
		return calls.size() == 3 && calls[0].address == address && calls[0].pages == 1 &&
			calls[0].protection == PROT_READ && calls[1].address == address + page && calls[1].pages == 1 &&
			calls[1].protection == (PROT_READ | PROT_EXEC) && calls[2].address == address + 2 * page &&
			calls[2].pages == 1 && calls[2].protection == PROT_READ;
	};
	for (bool after: {false, true}) {
		Thread::protectionCalls.clear();
		Thread::completedWorkCrossedS2C = false;
		auto request = [](BlockingWorkControl& work) {
			work.requestCancellation(BlockingCancellationReason::ExplicitRequest);
		};
		if (after) Thread::afterWork = request;
		else Thread::beforeWork = request;
		const int runs = Thread::blockingRuns;
		process->changeProtection(address, 3, PROT_READ, true);
		CHECK(splitCorrectly() && Thread::blockingRuns == runs + 1 && Thread::lastControl &&
			Thread::lastControl->cancellationObserved.load() && Thread::lastControl->cancellationReasons() ==
				static_cast<uint32_t>(BlockingCancellationReason::ExplicitRequest) &&
			Thread::selectedS2CThread.expired(), after ?
			"an explicit completion request preserves exact executable spans and releases the S2C owner" :
			"an explicit worker request preserves exact executable spans through one owned scan");
		CHECK(!Thread::completedWorkCrossedS2C,
			"completed scan ownership is released before every outgoing S2C protection call");
	}
	for (bool after: {false, true}) {
		Thread::protectionCalls.clear();
		if (after) Thread::afterWork = [process](BlockingWorkControl&) { process->retireImageForControl(); };
		else Thread::beforeBlocking = [process] { process->retireImageForControl(); };
		bool refused = false;
		try { process->changeProtection(address, 3, PROT_READ, true); }
		catch (const std::system_error& error) { refused = error.code().value() == EFAULT; }
		CHECK(refused && Thread::protectionCalls.empty() && Thread::selectedS2CThread.expired(), after ?
			"image retirement after span collection refuses every S2C protection call" :
			"image retirement before span collection refuses every S2C protection call");
	}
	Thread::protectionCalls.clear();
	Thread::afterWork = [](BlockingWorkControl& work) {
		work.requestCancellation(BlockingCancellationReason::ThreadDied);
	};
	bool refused = false;
	try { process->changeProtection(address, 3, PROT_READ, true); }
	catch (const std::system_error& error) { refused = error.code().value() == EFAULT; }
	CHECK(refused && Thread::protectionCalls.empty(), "caller retirement after span collection refuses every S2C protection call");
	Thread::protectionCalls.clear();
	const int runs = Thread::blockingRuns;
	process->changeProtection(address, 3, PROT_READ, false);
	process->changeProtection(address, 3, PROT_READ | PROT_EXEC, true);
	CHECK(Thread::blockingRuns == runs && Thread::protectionCalls.size() == 2 &&
		Thread::protectionCalls[0].address == address && Thread::protectionCalls[0].pages == 3 &&
		Thread::protectionCalls[0].protection == PROT_READ &&
		Thread::protectionCalls[1].protection == (PROT_READ | PROT_EXEC),
		"ordinary and already-executable protection changes retain their direct S2C behavior");
	munmap(area, 5 * page);
}

int main() {
	alarm(45);
	const long page = sysconf(_SC_PAGESIZE);
	const size_t pairs = 8000;

	// `pairs` single-page mappings with a one-page hole after each
	char* area = (char*)mmap(nullptr, 2 * pairs * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(area != MAP_FAILED, "[setup] map the area");
	std::vector<uintptr_t> holes;
	for (size_t i = 0; i < pairs; i++) {
		char* hole = area + (2 * i + 1) * page;
		if (munmap(hole, page) != 0) {
			std::printf("FAIL [setup] unmap page %zu\n", i);
			return 1;
		}
		holes.push_back((uintptr_t)hole);
	}
	submissionControls(holes.front() + page, holes.front());
	auto regions = ownRegions();
	std::printf("setup: %zu mappings, %zu holes\n", regions.size(), holes.size());
	CHECK(regions.size() > pairs, "[setup] the process has thousands of mappings");

	auto processReference = std::make_shared<DarlingServer::Process>();
	const DarlingServer::Process& process = *processReference;
	using DarlingServer::Thread;
	// Fault in this isolated page so its complete smaps counts are observable.
	area[2 * page] = 73;
	cancellationControls(processReference, holes.front() + page, holes.front(), page);
	{
		int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
		struct procmap_query query;
		int error = procmapQuery(fd, (uintptr_t)area, 0, query);
		close(fd);
		if (error == ENOTTY || error == EINVAL) {
			std::printf("SKIP the running kernel has no PROCMAP_QUERY\n");
			return fails ? 1 : 0;
		}
	}
	// every mapped address is reported as the text of /proc/self/maps lists it
	bool sameAsText = true;
	size_t checked = 0;
	for (const auto& region: regions) {
		if (checked++ % 7 != 0) {
			continue;
		}
		for (uintptr_t address: {region.start, region.end - 1}) {
			auto info = process.memoryRegionInfo(address);
			if (info.startAddress != region.start || info.pageCount != (region.end - region.start) / page) {
				std::printf("  mismatch at %#lx: start %#lx pages %lu\n", (unsigned long)address, (unsigned long)info.startAddress, (unsigned long)info.pageCount);
				sameAsText = false;
			}
		}
	}
	CHECK(sameAsText, "a mapped address is reported with its region's start and size");

	// an address in a hole is EFAULT, as before
	CHECK(isEfault(process, holes[0]) && isEfault(process, holes[holes.size() / 2]) && isEfault(process, holes.back()),
		"an address in a hole is reported as EFAULT");

	// ... and is answered without reading the maps text
	const long long before = procReadBytes();
	if (before < 0) {
		std::printf("SKIP /proc/self/io is not readable: cannot count the bytes read\n");
	} else {
		const size_t lookups = 400;
		const int runsBefore = Thread::blockingRuns;
		auto t0 = std::chrono::steady_clock::now();
		bool allEfault = true;
		for (size_t i = 0; i < lookups; i++) {
			allEfault &= isEfault(process, holes[(i * 19) % holes.size()]);
		}
		auto t1 = std::chrono::steady_clock::now();
		const long long readBytes = procReadBytes() - before;
		std::printf("hole lookups: %zu in %.1f ms (%.1f us each), %lld bytes read from procfs\n", lookups,
			std::chrono::duration<double, std::milli>(t1 - t0).count(),
			std::chrono::duration<double, std::micro>(t1 - t0).count() / lookups, readBytes);
		CHECK(allEfault, "every hole lookup is EFAULT");
		CHECK(readBytes < 4096, "hole lookups read no maps text");
		CHECK(Thread::blockingRuns == runsBefore + static_cast<int>(lookups),
			"each PROCMAP_QUERY hole lookup uses one owned worker without a maps-text fallback");
	}

	// where PROCMAP_QUERY is not available, the text still answers (found and not found)
	procmapQueryUnsupported = true;
	int runsBefore = Thread::blockingRuns;
	bool textSame = true;
	for (size_t i = 0; i < regions.size(); i += 97) {
		auto info = process.memoryRegionInfo(regions[i].start);
		textSame &= info.startAddress == regions[i].start && info.pageCount == (regions[i].end - regions[i].start) / page;
	}
	CHECK(textSame, "without PROCMAP_QUERY a mapped address is still found in the text");
	CHECK(Thread::blockingRuns > runsBefore, "the maps text is read through runBlocking()");
	CHECK(isEfault(process, holes[1]), "without PROCMAP_QUERY a hole is still EFAULT");
	procmapQueryUnsupported = false;

	// an address in the top half of the address space is looked up in the text too (the gate area is only there)
	{
		const long long beforeGate = procReadBytes();
		CHECK(isEfault(process, (uintptr_t)1 << 63), "an address in the top half that nothing maps is EFAULT");
		if (beforeGate >= 0) {
			CHECK(procReadBytes() - beforeGate > 4096, "an address in the top half is still looked up in the maps text");
		}
	}

	// the next region after a hole comes from PROCMAP_QUERY; past the last region, from the text, through runBlocking()
	runsBefore = Thread::blockingRuns;
	CHECK(process.getNextRegion(holes[0]) == holes[0] + page, "the region after a hole is the next mapping");
	CHECK(Thread::blockingRuns == runsBefore + 1,
		"a next-region lookup answered by PROCMAP_QUERY uses one owned worker");
	{
		uintptr_t textNext = 0;
		std::ifstream file("/proc/self/maps");
		std::string line;
		while (std::getline(file, line)) {
			uintptr_t start = 0, end = 0, offset = 0;
			char perms[8];
			if (parseMapsLine(line, start, end, perms, offset) && start > regions.back().start) {
				textNext = start;
				break;
			}
		}
		CHECK(process.getNextRegion(regions.back().start) == textNext, "past the last region, the text answers");
		CHECK(Thread::blockingRuns > runsBefore, "the next-region text lookup is handed to runBlocking()");
	}

	Thread::beforeBlocking = [&] { processReference->retireImageForControl(); };
	CHECK(isEfault(process, regions.front().start),
		"a region selected before image retirement cannot publish a mapping from its worker");
	Thread::beforeBlocking = [&] { processReference->retireImageForControl(); };
	CHECK(process.getNextRegion(holes.front()) == 0,
		"next-region work selected before image retirement preserves the unavailable result");
	CHECK(process.memoryRegionInfo(regions.front().start).startAddress == regions.front().start,
		"fresh admission after retirement uses the new image domain");
	// These controls allocate a new native range and change its permissions.
	// Finish comparisons with the earlier maps snapshot before changing VMAs.
	protectionControls(processReference, page);

	std::printf("%s\n", fails ? "FAILED" : "all checks passed");
	return fails ? 1 : 0;
}
