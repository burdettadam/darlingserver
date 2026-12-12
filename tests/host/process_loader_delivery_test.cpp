// SPDX-License-Identifier: GPL-3.0-or-later
// The loader body is extracted verbatim on each build. Initial readonly/exec
// admission and publication status are explicit model seams, not selected
// startup authority. Shared Thread ownership and native image delivery are real.
#include <darlingserver/process.hpp>
#include <darlingserver/readonly-filesystem-protocol.h>
#include "retained-image-memory-fixture.hpp"
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <functional>
#include <new>
#include <stdexcept>
#include <string>
#include <sys/mman.h>
#include <system_error>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

thread_local unsigned processLockDepth, threadLockDepth, credentialLockDepth;
std::atomic<unsigned> lockedAllocations{0}, lockedNativeCalls{0}, lockedReleases{0}, lockedWaits{0};
static const void* watchedPath;
static bool pathReleased;
static unsigned pathReleases;
__attribute__((noinline)) void* operator new(std::size_t size) {
	if (void* pointer = std::malloc(size ? size : 1)) return pointer;
	throw std::bad_alloc();
}
static void releaseAllocation(void* pointer) noexcept {
	if (pointer && pointer == watchedPath) {
		pathReleased = true; ++pathReleases;
		if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedReleases;
	}
	std::free(pointer);
}
__attribute__((noinline)) void operator delete(void* pointer) noexcept { releaseAllocation(pointer); }
__attribute__((noinline)) void operator delete(void* pointer, std::size_t) noexcept { releaseAllocation(pointer); }

static unsigned checks, failures;
static void check(bool condition, const char* label) {
	++checks;
	if (!condition) ++failures;
	std::printf("%s: %s\n", condition ? "PASS" : "FAIL", label);
}
static void require(bool condition, const char* label) {
	if (!condition) throw std::runtime_error(label);
}

// These three methods are the only Process policy model. They supply the
// outcome of admission and publication after selecting the real operation's
// Thread, image/admission sequences and domain. No startup identity, namespace
// grant, credential transition or native origin validation is manufactured.
static int selectionStatus, execAdmissionStatus, publicationStatus;
static unsigned selections, execAdmissions, publications, submissions, callbacks;
static bool selectorArguments, publicationLocks, operationRetained;
static std::weak_ptr<Thread> selectedThread;
static std::weak_ptr<BlockingCancellationDomain> selectedDomain;
static std::function<void()> beforeSubmission, duringPublication;
int Process::_selectReadonlyFilesystem(const std::shared_ptr<Thread>& thread,
	const InertPipe::WriterIdentity* writer, ProcessOperation& output, bool directory, bool wait) {
	++selections;
	selectorArguments = thread && !writer && directory && !wait;
	if (selectionStatus) return selectionStatus;
	ProcessOperation operation;
	operation.thread = thread;
	operation.threadIdentity = thread->eternalID();
	operation.imageSequence = _execImageSequence;
	operation.execSequence = _lastExecAttempt;
	operation.blockingDomain = _blockingImageDomain;
	selectedThread = thread;
	selectedDomain = _blockingImageDomain;
	output = std::move(operation);
	return 0;
}
int Process::_selectedExecAdmissionStatusLocked() const {
	++execAdmissions;
	return execAdmissionStatus;
}
int Process::_readonlyFilesystemPublicationStatusLocked(const ProcessOperation& operation) const {
	++publications;
	publicationLocks = processLockDepth && threadLockDepth;
	operationRetained = operation.thread == selectedThread.lock() &&
		operation.blockingDomain == selectedDomain.lock() && operation.threadIdentity == 11 &&
		operation.imageSequence == 0 && operation.execSequence == 0;
	if (duringPublication) duringPublication();
	return publicationStatus;
}

// Reuse the common v42 retained-submission adapter. This component runs its
// accepted callable synchronously; real microthread admission, preparation,
// registration, wake and discarded-stack behavior belong to blocking_offload.
void Thread::checkBlockingSubmission() {
	++submissions;
	if (auto action = std::move(beforeSubmission)) action();
}
BlockingCompletion Thread::runBlocking(std::function<void()> work) {
	++callbacks;
	work();
	return BlockingCompletion(std::move(work));
}

static int memoryDescriptor = -1, injectedDeliveryError;
static bool injectedZeroDelivery;
static size_t nativeDeliveryLimit = SIZE_MAX;
static unsigned deliveryCalls, nativeDeliveries;
extern "C" ssize_t __real_pwrite(int, const void*, size_t, off_t);
extern "C" ssize_t __wrap_pwrite(int descriptor, const void* bytes, size_t size, off_t offset) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedNativeCalls;
	if (descriptor == memoryDescriptor) {
		++deliveryCalls;
		if (injectedDeliveryError) { errno = injectedDeliveryError; return -1; }
		if (injectedZeroDelivery) return 0;
		size = std::min(size, nativeDeliveryLimit);
		++nativeDeliveries;
	}
	return __real_pwrite(descriptor, bytes, size, offset);
}
extern "C" int __real_close(int);
extern "C" int __wrap_close(int descriptor) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedReleases;
	return __real_close(descriptor);
}

// Includes the actual source's mask and entire method, not a test copy.
#include PROCESS_LOADER_DELIVERY

namespace {
struct Fixture {
	dtape_task_t task{};
	std::shared_ptr<Process> process = std::make_shared<Process>(&task);
	std::shared_ptr<Thread> thread = process->addThread();
	std::shared_ptr<const RetainedImageMemory> image;
	Fixture() {
		selectionStatus = execAdmissionStatus = publicationStatus = 0;
		selections = execAdmissions = publications = submissions = callbacks = 0;
		selectorArguments = publicationLocks = operationRetained = false;
		beforeSubmission = {}; duringPublication = {};
		deliveryCalls = nativeDeliveries = 0;
		injectedDeliveryError = 0; injectedZeroDelivery = false; nativeDeliveryLimit = SIZE_MAX;
		watchedPath = nullptr; pathReleased = false; pathReleases = 0;
		process->nativeID = getpid(); thread->nativeID = getpid();
		FD directory(open("/proc/self", O_DIRECTORY | O_RDONLY | O_CLOEXEC));
		require(directory.fd() >= 0 && RetainedImageMemoryFixture::capture(*process, directory.fd(), image) == 0,
			"capture the fixture's own unchanged native address space");
		process->_imageMemory = image;
		memoryDescriptor = RetainedImageMemoryFixture::descriptor(image);
	}
	~Fixture() {
		beforeSubmission = {}; duringPublication = {}; watchedPath = nullptr;
		memoryDescriptor = -1;
	}
};

template<size_t Size>
uint64_t address(std::array<unsigned char, Size>& bytes) { return reinterpret_cast<uintptr_t>(bytes.data()); }
template<size_t Size>
bool untouched(const std::array<unsigned char, Size>& bytes, size_t start = 0) {
	return std::all_of(bytes.begin() + start, bytes.end(), [](unsigned char value) { return value == 0x5a; });
}

void validation() {
	Fixture fixture;
	std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
	for (auto entry : {std::make_pair(std::string{}, -EINVAL),
		std::make_pair(std::string("relative"), -EINVAL),
		std::make_pair(std::string("/a\0b", 4), -EINVAL),
		std::make_pair(std::string("/") + std::string(DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY - 1, 'a'), -ENAMETOOLONG)}) {
		const auto original = entry.first;
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, std::move(entry.first), address(bytes), bytes.size()) == entry.second &&
			entry.first == original && selections == 0 && submissions == 0 && deliveryCalls == 0 && untouched(bytes),
			"loader input refusal preserves path and destination before selection");
	}
	std::string path = "/loader";
	check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, std::move(path), address(bytes), 0) == -EINVAL &&
		path == "/loader" && selections == 0 && submissions == 0 && deliveryCalls == 0 && untouched(bytes),
		"zero loader capacity refuses before path consumption or selection");
	for (int status : {-ESRCH, -EBUSY, -EOPNOTSUPP}) {
		selectionStatus = status; path = "/loader";
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, std::move(path), address(bytes), bytes.size()) == status &&
			path == "/loader" && selectorArguments && execAdmissions == 0 && submissions == 0 && untouched(bytes),
			"modeled initial readonly refusal precedes exec admission and submission");
	}
	selectionStatus = 0; execAdmissionStatus = -ESTALE; path = "/loader";
	check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, std::move(path), address(bytes), 1) == -ESTALE &&
		path == "/loader" && execAdmissions == 1 && publications == 0 && submissions == 0 && untouched(bytes),
		"modeled initial exec refusal precedes truncation and path ownership transfer");
}

void acceptedDelivery() {
	for (size_t capacity : {size_t{32}, size_t{13}, size_t{5}, size_t{1}}) {
		Fixture fixture;
		std::string path = "/system/mldr";
		const std::string expected = path.substr(0, capacity - 1);
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		const int result = fixture.process->readonlyFilesystemMldrPath(fixture.thread, std::move(path), address(bytes), capacity);
		check(result == 0 && path.empty() && selectorArguments && publications == 1 && publicationLocks && operationRetained &&
			callbacks == 1 && deliveryCalls == 1 && nativeDeliveries == 1 &&
			std::memcmp(bytes.data(), expected.c_str(), expected.size() + 1) == 0 && untouched(bytes, expected.size() + 1),
			"accepted loader delivers exact full or capacity-truncated bytes and one NUL");
	}
	{
		Fixture fixture;
		std::string path = "/" + std::string(DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY - 2, 'a');
		const auto expected = path;
		std::array<unsigned char, DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY + 1> bytes; bytes.fill(0x5a);
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, std::move(path), address(bytes), bytes.size()) == 0 &&
			path.empty() && std::memcmp(bytes.data(), expected.c_str(), expected.size() + 1) == 0 && bytes.back() == 0x5a,
			"largest valid loader path keeps its terminator and destination suffix");
	}
	{
		Fixture fixture; nativeDeliveryLimit = 3;
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr", address(bytes), bytes.size()) == -EFAULT &&
			deliveryCalls == 1 && nativeDeliveries == 1 && std::memcmp(bytes.data(), "/sy", 3) == 0 && untouched(bytes, 3),
			"positive shortened native loader write leaves its real prefix and reports EFAULT");
	}
	for (int error : {EIO, EBADF}) {
		Fixture fixture; injectedDeliveryError = error;
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr", address(bytes), bytes.size()) ==
			(error == EIO ? -EFAULT : -error) && deliveryCalls == 1 && nativeDeliveries == 0 && untouched(bytes),
			"injected native loader failure retains the image delivery error contract");
	}
	{
		Fixture fixture; injectedZeroDelivery = true;
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr", address(bytes), bytes.size()) == -ESRCH &&
			deliveryCalls == 1 && nativeDeliveries == 0 && untouched(bytes),
			"injected zero native loader transfer preserves image-owner ESRCH");
	}
	{
		Fixture fixture;
		const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
		auto* memory = static_cast<unsigned char*>(mmap(nullptr, page * 2, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
		require(memory != MAP_FAILED && munmap(memory + page, page) == 0, "create owned unmapped loader destination suffix");
		std::memset(memory + page - 4, 0x5a, 4);
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr",
			reinterpret_cast<uintptr_t>(memory + page - 4), 32) == -EFAULT &&
			deliveryCalls == 1 && nativeDeliveries == 1 && std::memcmp(memory + page - 4, "/sys", 4) == 0,
			"real unmapped suffix keeps the native loader prefix and reports short-delivery EFAULT");
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr",
			reinterpret_cast<uintptr_t>(memory + page), 32) == -EFAULT && deliveryCalls == 2 && nativeDeliveries == 2,
			"real unmapped first loader destination preserves memory-fault translation");
		require(munmap(memory, page) == 0, "retire owned loader destination mapping");
	}
}

void acceptedRechecks() {
	for (int status : {-ESRCH, -ESTALE, -EBUSY, -EOPNOTSUPP}) {
		Fixture fixture;
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		beforeSubmission = [&] {
			publicationStatus = status;
			fixture.process->_imageMemory.reset();
			fixture.process->_blockingImageDomain->requestCancellation(BlockingCancellationReason::StackRetired);
		};
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr", address(bytes), bytes.size()) == status &&
			selections == 1 && execAdmissions == 1 && publications == 1 && publicationLocks && operationRetained &&
			callbacks == 1 && deliveryCalls == 0 && untouched(bytes),
			"accepted loader status after initial admission precedes owner mismatch and cancellation");
	}
	{
		Fixture fixture;
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		std::shared_ptr<const RetainedImageMemory> replacement;
		FD directory(open("/proc/self", O_DIRECTORY | O_RDONLY | O_CLOEXEC));
		require(RetainedImageMemoryFixture::capture(*fixture.process, directory.fd(), replacement) == 0,
			"capture independent same-binding image owner");
		beforeSubmission = [&] {
			fixture.process->_imageMemory = replacement;
			fixture.process->_blockingImageDomain->requestCancellation(BlockingCancellationReason::ThreadDied);
		};
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr", address(bytes), bytes.size()) == -ESTALE &&
			publications == 1 && callbacks == 1 && deliveryCalls == 0 && untouched(bytes),
			"accepted loader rejects a different same-binding image owner before cancellation");
	}
	{
		Fixture fixture;
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		beforeSubmission = [&] { ++fixture.process->identity; };
		check(fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr", address(bytes), bytes.size()) == -ESTALE &&
			publications == 1 && callbacks == 1 && deliveryCalls == 0 && untouched(bytes),
			"accepted loader enforces retained native image binding after modeled publication success");
	}
	for (auto reason : {BlockingCancellationReason::StackRetired, BlockingCancellationReason::ThreadDied,
		BlockingCancellationReason::ExplicitRequest}) {
		Fixture fixture;
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		beforeSubmission = [&] { fixture.process->_blockingImageDomain->requestCancellation(reason); };
		const int result = fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr", address(bytes), bytes.size());
		const bool retired = reason != BlockingCancellationReason::ExplicitRequest;
		check(result == (retired ? -ESRCH : 0) && publications == 1 && callbacks == 1 &&
			deliveryCalls == (retired ? 0U : 1U) && (!retired || untouched(bytes)),
			"accepted loader preserves retired-caller and explicit-only cancellation behavior");
	}
}

void refusedRechecks() {
	struct Case { int status; bool clearImage, changeBinding; BlockingCancellationReason reason; };
	for (auto entry : {Case{0, false, false, BlockingCancellationReason::None},
		Case{0, false, false, BlockingCancellationReason::ExplicitRequest},
		Case{0, false, false, BlockingCancellationReason::StackRetired},
		Case{-ESRCH, true, false, BlockingCancellationReason::ThreadDied},
		Case{-ESTALE, true, false, BlockingCancellationReason::StackRetired},
		Case{-EBUSY, true, false, BlockingCancellationReason::ThreadDied},
		Case{-EOPNOTSUPP, true, false, BlockingCancellationReason::StackRetired},
		Case{0, true, false, BlockingCancellationReason::StackRetired},
		Case{0, false, true, BlockingCancellationReason::ThreadDied}}) {
		Fixture fixture;
		std::array<unsigned char, 256> bytes; bytes.fill(0x5a);
		std::string path = "/" + std::string(180, 'l');
		const std::string expected = path;
		watchedPath = path.data();
		const auto weakProcess = std::weak_ptr<Process>(fixture.process);
		const auto weakThread = std::weak_ptr<Thread>(fixture.thread);
		const auto weakImage = std::weak_ptr<const RetainedImageMemory>(fixture.image);
		const auto weakDomain = std::weak_ptr<BlockingCancellationDomain>(fixture.process->_blockingImageDomain);
		const auto weakParent = std::weak_ptr<BlockingCancellationDomain>(fixture.process->_blockingImageLifetime);
		bool retainedAtCheck = false, sealedAtCheck = false, movedAtSubmission = false;
		duringPublication = [&] {
			retainedAtCheck = !weakProcess.expired() && !weakThread.expired() && !weakImage.expired() &&
				!weakDomain.expired() && !weakParent.expired() && !pathReleased &&
				std::memcmp(watchedPath, expected.c_str(), expected.size() + 1) == 0;
			const auto domain = weakDomain.lock(), parent = weakParent.lock();
			sealedAtCheck = domain && parent && domain->activity().sealed && !domain->activity().outstanding &&
				!parent->activity().outstanding;
		};
		beforeSubmission = [&] {
			require(selections == 1 && execAdmissions == 1 && publications == 0,
				"refusal control changes state strictly after initial admission");
			movedAtSubmission = path.empty() && !pathReleased;
			require(fixture.process->_blockingImageDomain->trySealIdle(), "seal idle loader component domain");
			fixture.process->_blockingImageDomain->requestCancellation(entry.reason);
			publicationStatus = entry.status;
			if (entry.clearImage) fixture.process->_imageMemory.reset();
			if (entry.changeBinding) ++fixture.process->identity;
			fixture.process->_blockingImageDomain.reset(); fixture.process->_blockingImageLifetime.reset();
			fixture.image.reset(); fixture.thread.reset(); fixture.process.reset();
		};
		int status = 99; bool compatibilityThrow = false;
		try { status = fixture.process->readonlyFilesystemMldrPath(fixture.thread, std::move(path), address(bytes), bytes.size()); }
		catch (const std::logic_error& error) {
			compatibilityThrow = std::strcmp(error.what(), "Blocking work domain is permanently sealed") == 0;
		}
		const int expectedStatus = entry.status ? entry.status : entry.clearImage || entry.changeBinding ? -ESTALE : 0;
		check(expectedStatus ? status == expectedStatus && !compatibilityThrow : compatibilityThrow && status == 99,
			"refused loader returns modeled authoritative status or the unchanged current-selection exception");
		check(publications == 1 && publicationLocks && operationRetained && retainedAtCheck && sealedAtCheck && movedAtSubmission,
			"refused loader retains moved path image Process Thread and domain through its locked recheck");
		check(submissions == 1 && callbacks == 0 && deliveryCalls == 0 && nativeDeliveries == 0 && untouched(bytes),
			"refused loader invokes no callback and writes no destination bytes");
		check(weakProcess.expired() && weakThread.expired() && weakImage.expired() && weakDomain.expired() && weakParent.expired() &&
			pathReleased && pathReleases == 1 && processLockDepth == 0 && threadLockDepth == 0 && lockedReleases == 0,
			"returned or throwing loader refusal retires final captures after native locks release");
		watchedPath = nullptr;
	}
}

void exceptionSurface() {
	for (unsigned kind = 0; kind < 4; ++kind) {
		Fixture fixture;
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		beforeSubmission = [kind] {
			if (kind == 0) throw std::bad_alloc();
			if (kind == 1) throw std::logic_error("modeled invalid origin");
			if (kind == 2) throw std::overflow_error("modeled origin identifier exhaustion");
			throw std::system_error(EIO, std::generic_category());
		};
		bool sameException = false;
		try { fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr", address(bytes), bytes.size()); }
		catch (const std::bad_alloc&) { sameException = kind == 0; }
		catch (const std::overflow_error& error) { sameException = kind == 2 && std::strcmp(error.what(), "modeled origin identifier exhaustion") == 0; }
		catch (const std::logic_error& error) { sameException = kind == 1 && std::strcmp(error.what(), "modeled invalid origin") == 0; }
		catch (const std::system_error& error) { sameException = kind == 3 && error.code().value() == EIO; }
		check(sameException && publications == 0 && callbacks == 0 && deliveryCalls == 0 && untouched(bytes) &&
			!fixture.process->_blockingImageDomain->activity().outstanding,
			"modeled pre-outcome failures propagate without errno translation or callback delivery");
	}
	{
		Fixture fixture;
		std::array<unsigned char, 32> bytes; bytes.fill(0x5a);
		duringPublication = [] { throw std::runtime_error("modeled callback failure"); };
		bool propagated = false;
		try { fixture.process->readonlyFilesystemMldrPath(fixture.thread, "/system/mldr", address(bytes), bytes.size()); }
		catch (const std::runtime_error& error) { propagated = std::strcmp(error.what(), "modeled callback failure") == 0; }
		check(propagated && callbacks == 1 && publications == 1 && deliveryCalls == 0 && untouched(bytes) &&
			!fixture.process->_blockingImageDomain->activity().outstanding && processLockDepth == 0 && threadLockDepth == 0,
			"modeled accepted callback exception propagates after activity and lock cleanup");
	}
}
}

int main() {
	alarm(30);
	std::puts("loader_delivery: actual extracted consumer; handle-independent selection/status model; synchronous shared Thread adapter");
	try {
		validation(); acceptedDelivery(); acceptedRechecks(); refusedRechecks(); exceptionSurface();
	} catch (const std::exception& error) {
		std::fprintf(stderr, "FAIL: loader fixture setup: %s\n", error.what()); return 2;
	}
	check(lockedNativeCalls == 0 && lockedReleases == 0 && processLockDepth == 0 && threadLockDepth == 0,
		"loader native writes and final resource release occur outside Process and Thread locks");
	std::printf("process_loader_delivery: %u/%u passed\n", checks - failures, checks);
	return failures ? 1 : 0;
}
