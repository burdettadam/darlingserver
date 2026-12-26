// SPDX-License-Identifier: GPL-3.0-or-later
// Exact initial-capture work/checker/try block and shared submission adapter.
// Admission, thread selection and capture outcomes are explicit models. This
// supplies no StartupFilesystem identity or real initial-capture authority.
#include <darlingserver/process.hpp>
#include <cstdio>
#include <cstring>
#include <functional>
#include <new>
#include <pthread.h>
#include <system_error>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

thread_local unsigned processLockDepth, threadLockDepth, credentialLockDepth;
std::atomic<unsigned> lockedAllocations{0}, lockedNativeCalls{0}, lockedReleases{0}, lockedWaits{0};
static unsigned checks, failures, submissions, callbacks, statuses, threadChecks, captures;
static int admission;
static bool threadMatches, statusLocks, retained, captureArguments, recovered;
static NativeWorkOutcome captureOutcome;
static std::function<void()> beforeSubmission, duringStatus, duringCapture, acquiredLock;
static void check(bool condition, const char* label) {
	++checks; if (!condition) ++failures;
	std::printf("%s: %s\n", condition ? "PASS" : "FAIL", label);
}
static void require(bool condition, const char* label) {
	if (!condition) throw std::runtime_error(label);
}
extern "C" int __real_close(int);
extern "C" int __wrap_close(int descriptor) {
	if (processLockDepth || threadLockDepth) ++lockedReleases;
	return __real_close(descriptor);
}
extern "C" int __real_pthread_rwlock_rdlock(pthread_rwlock_t*);
extern "C" int __wrap_pthread_rwlock_rdlock(pthread_rwlock_t* lock) {
	const auto result = __real_pthread_rwlock_rdlock(lock);
	if (!result && acquiredLock) { auto action = std::move(acquiredLock); acquiredLock = {}; action(); }
	return result;
}

int Process::_filesystemAdmissionStatusLocked() const {
	++statuses; statusLocks = processLockDepth && threadLockDepth;
	if (duringStatus) duringStatus();
	return admission;
}
bool Process::_filesystemThreadMatchesLocked(const std::shared_ptr<Thread>& thread, uint64_t identity) const {
	++threadChecks;
	return threadMatches && thread && thread->eternalID() == identity;
}
void Thread::checkBlockingSubmission() {
	++submissions;
	if (auto action = std::move(beforeSubmission)) action();
}
BlockingCompletion Thread::runBlocking(std::function<void()> work) {
	++callbacks; work(); return BlockingCompletion(std::move(work));
}
#include PROCESS_NATIVE_WORK_STATUS

// This explicitly modeled operation has the same call shape. Its outcome is
// never described as an InitialImageMemoryCapture transport result. It owns
// a real descriptor solely to observe retention and unlocked final release.
struct CaptureModel {
	FD owned{open("/dev/null", O_RDONLY | O_CLOEXEC)};
	NativeWorkOutcome capture(const NativeWorkContext& context,
		const RetainedImageMemory::CaptureBinding& binding, int lifetime,
		std::shared_ptr<const RetainedImageMemory>& image) {
		++captures;
		captureArguments = binding.format == 1 && binding.nativeProcess == getpid() &&
			binding.processIdentity == 7 && !binding.imageSequence &&
			fcntl(lifetime, F_GETFD) >= 0 && !image && !processLockDepth && !threadLockDepth;
		if (auto stopped = context.checkpoint(); !stopped.succeeded()) return stopped;
		if (duringCapture) duringCapture();
		return captureOutcome;
	}
};

struct Case {
	std::shared_ptr<Process> process = std::make_shared<Process>();
	std::shared_ptr<Thread> thread = process->addThread();
	std::shared_ptr<ProcessState> candidate;
	std::shared_ptr<CaptureModel> capture = std::make_shared<CaptureModel>();
	std::shared_ptr<FD> lifetime = process->_pidfd;
	std::shared_ptr<std::array<std::shared_ptr<NativePipe>, 3>> pipes;
	std::weak_ptr<Process> weakProcess = process;
	std::weak_ptr<Thread> weakThread = thread;
	std::weak_ptr<ProcessState> weakCandidate;
	std::weak_ptr<CaptureModel> weakCapture = capture;
	std::weak_ptr<FD> weakLifetime = lifetime;
	std::weak_ptr<NativePipe> weakPipe;
	std::weak_ptr<BlockingCancellationDomain> weakDomain = process->_blockingImageDomain;
	std::weak_ptr<BlockingCancellationDomain> weakParent = process->_blockingImageLifetime;
	std::weak_ptr<std::array<std::shared_ptr<NativePipe>, 3>> weakPipes;
	bool releasedOutsideLocks = true;
	Case() {
		submissions = callbacks = statuses = threadChecks = captures = 0;
		admission = 0; threadMatches = true;
		statusLocks = retained = captureArguments = recovered = false;
		captureOutcome = {-ENOSYS};
		beforeSubmission = {}; duringStatus = {}; duringCapture = {}; acquiredLock = {};
		lockedReleases = 0;
		process->nativeID = getpid(); thread->nativeID = getpid();
		FD reader, writer;
		auto pin = NativePipe::create(reader, writer);
		weakPipe = pin;
		pipes = std::make_shared<std::array<std::shared_ptr<NativePipe>, 3>>();
		(*pipes)[0] = pin; weakPipes = pipes;
		// Model only the candidate-to-channel ownership edge. The real empty
		// ProcessState has no admitted context, handle or startup identity.
		candidate = std::shared_ptr<ProcessState>(new ProcessState,
			[this, pin = std::move(pin)](ProcessState* state) mutable {
				releasedOutsideLocks = !processLockDepth && !threadLockDepth;
				pin.reset(); delete state;
			});
		weakCandidate = candidate;
		duringStatus = [this] {
			retained = !weakProcess.expired() && !weakThread.expired() && !weakCandidate.expired() &&
				!weakCapture.expired() && !weakLifetime.expired() && !weakPipe.expired() &&
				!weakDomain.expired() && !weakParent.expired() && !weakPipes.expired();
		};
	}
	~Case() { beforeSubmission = {}; duringStatus = {}; duringCapture = {}; acquiredLock = {}; }
	void dropExternalOwners() {
		process->_blockingImageDomain.reset(); process->_blockingImageLifetime.reset();
		thread.reset(); process.reset();
	}
	bool released() const {
		return weakCandidate.expired() && weakCapture.expired() && weakPipe.expired() &&
			releasedOutsideLocks && !lockedReleases && !processLockDepth && !threadLockDepth;
	}
};

static int exercise(Case& fixture) {
	// The only substituted type in the verbatim block is its native operation.
	using InitialImageMemoryCapture = CaptureModel;
	auto thread = fixture.thread;
	auto candidate = std::move(fixture.candidate);
	struct Inventory {
		std::shared_ptr<InitialImageMemoryCapture> initial;
		decltype(fixture.pipes) pipes;
	};
	auto resources = std::make_shared<const Inventory>(Inventory{
		std::move(fixture.capture), std::move(fixture.pipes)});
	auto lifetime = std::move(fixture.lifetime);
	const uint64_t threadIdentity = thread->eternalID(), execSequence = fixture.process->_lastExecAttempt,
		imageSequence = fixture.process->_execImageSequence;
	BlockingWorkOptions captureOptions;
	captureOptions.cancellationDomain = fixture.process->_blockingImageDomain;
	captureOptions.provenance = {fixture.process->eternalID(), threadIdentity, imageSequence, execSequence};
	captureOptions.provenance.phase = BlockingWorkPhase::InitialCapture;
	captureOptions.provenance.kind = BlockingWorkKind::CaptureMemory;
	std::shared_ptr<const RetainedImageMemory> imageMemory;
	auto shared_from_this = [&] { return fixture.process; };
	auto id = [&] { return fixture.process->id(); };
	auto eternalID = [&] { return fixture.process->eternalID(); };
#include PROCESS_INITIAL_CAPTURE
	// Observation after the extracted completion scope, before any production
	// image check/child check/attachment. This is not successful attachment.
	recovered = thread && candidate && !imageMemory;
	return imageMemory ? 0 : -EIO;
}

static void refusals() {
	for (unsigned selection = 0; selection < 6; ++selection) {
		Case fixture;
		beforeSubmission = [&] {
			require(fixture.process->_blockingImageDomain->trySealIdle(), "seal idle component domain");
			fixture.process->_blockingImageDomain->requestCancellation(BlockingCancellationReason::StackRetired);
			// Combined invalidations establish admission, then Thread, then
			// epoch/lifetime precedence; cancellation cannot translate refusal.
			if (selection == 1) admission = -EBUSY;
			if (selection <= 2 && selection) threadMatches = false;
			if (selection <= 3 && selection) ++fixture.process->_lastExecAttempt;
			if (selection == 4) ++fixture.process->_execImageSequence;
			if (selection == 5) fixture.process->_pidfd = std::make_shared<FD>(open("/dev/null", O_RDONLY | O_CLOEXEC));
			fixture.dropExternalOwners();
		};
		int status = 99; bool compatibility = false;
		try { status = exercise(fixture); }
		catch (const std::logic_error& error) { compatibility = std::strcmp(error.what(), "Blocking work domain is permanently sealed") == 0; }
		const int expected = selection == 1 ? -EBUSY : selection == 2 ? -ESRCH : -ESTALE;
		check(selection ? status == expected && !compatibility : status == 99 && compatibility,
			"sealed initial capture preserves authoritative status precedence or current-selection exception");
		check(submissions == 1 && statuses == 1 && statusLocks && retained && !callbacks && !captures && !recovered &&
			fixture.released() && fixture.weakProcess.expired() && fixture.weakThread.expired() &&
			fixture.weakLifetime.expired() && fixture.weakDomain.expired() && fixture.weakParent.expired(),
			"refused work retains every modeled owner through locked recheck then releases outside locks");
	}
	Case fixture;
	beforeSubmission = [&] { require(fixture.process->_blockingImageDomain->trySealIdle(), "seal current uncancelled domain"); };
	bool compatibility = false;
	try { exercise(fixture); } catch (const std::logic_error&) { compatibility = true; }
	check(compatibility && !callbacks && !captures && !recovered && retained && fixture.released(),
		"uncancelled current refusal keeps exception and never recovers default result owners");
}

static void accepted() {
	for (auto reason : {BlockingCancellationReason::ExplicitRequest, BlockingCancellationReason::StackRetired,
		BlockingCancellationReason::OriginUnavailable, BlockingCancellationReason::ThreadDied}) {
		Case fixture;
		beforeSubmission = [&] { fixture.process->_blockingImageDomain->requestCancellation(reason); };
		const bool unavailable = reason == BlockingCancellationReason::StackRetired || reason == BlockingCancellationReason::OriginUnavailable;
		const int expected = unavailable ? -ESRCH : reason == BlockingCancellationReason::ThreadDied ? -EIO : -ENOSYS;
		check(exercise(fixture) == expected && callbacks == 1 && captures == (unavailable ? 0U : 1U) &&
			statuses == (unavailable ? 1U : 2U) && retained && !recovered && fixture.released(),
			"accepted path preserves initial-capture cancellation mask and retirement fallback");
	}
	{
		Case fixture;
		beforeSubmission = [&] { acquiredLock = [&] {
			fixture.process->_blockingImageDomain->requestCancellation(BlockingCancellationReason::StackRetired);
		}; };
		check(exercise(fixture) == -ESRCH && captures == 1 && statuses == 2 && captureArguments && fixture.released(),
			"accepted checker snapshots cancellation before native Process lock acquisition");
	}
	for (int nativeError : {-ENOSYS, 0}) {
		Case fixture; captureOutcome = {nativeError};
		duringCapture = [&] { ++fixture.process->_execImageSequence; };
		check(exercise(fixture) == (nativeError ? nativeError : -ESTALE) && captureArguments && statuses == 2 &&
			!recovered && fixture.released(), "native modeled error precedes later epoch invalidation; success defers to status");
	}
	{
		Case fixture; captureOutcome = {};
		check(exercise(fixture) == -EIO && recovered && captures == 1 && statuses == 2 && fixture.released(),
			"only completed modeled work recovers Thread and candidate; missing image remains an error");
	}
}

static void exceptions() {
	for (bool callback : {false, true}) for (unsigned kind = 0; kind < 3; ++kind) {
		Case fixture;
		auto failure = [kind] {
			if (kind == 0) throw std::bad_alloc();
			if (kind == 1) throw std::system_error(EACCES, std::generic_category());
			throw std::logic_error("component exception");
		};
		if (callback) duringCapture = failure; else beforeSubmission = failure;
		int status = 99; bool propagated = false;
		try { status = exercise(fixture); }
		catch (const std::logic_error& error) { propagated = std::strcmp(error.what(), "component exception") == 0; }
		check((kind == 2 ? propagated && status == 99 : status == (kind ? -EACCES : -ENOMEM)) &&
			callbacks == (callback ? 1U : 0U) && !recovered && fixture.released() &&
			!fixture.process->_blockingImageDomain->activity().outstanding,
			"pre-outcome and callback exceptions retain existing translation and unlocked release");
	}
}

int main() {
	alarm(30);
	std::puts("initial_capture: exact extracted work block; modeled admission/thread/capture outcome and candidate-channel edge; shared synchronous Thread adapter");
	refusals(); accepted(); exceptions();
	std::puts("UNREACHED: real InitialImageMemoryCapture exchange, selected startup admission and complete attachment publication");
	std::printf("process_initial_capture: %u/%u passed\n", checks - failures, checks);
	return failures ? 1 : 0;
}
