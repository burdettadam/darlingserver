// SPDX-License-Identifier: GPL-3.0-or-later
// Exact extracted PrepareExec with the existing retained-submission adapter.
// Selection and publication status are explicit models. The actual resolver
// and development authority run, but cannot supply immutable startup authority
// or a successful executable image. That positive publication tail is untested.
#include <darlingserver/process.hpp>
#include <darlingserver/readonly-filesystem-protocol.h>
#include "filesystem_authority_support.hpp"
#include <functional>
#include <new>
#include <system_error>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;
using namespace ComponentTest;

thread_local unsigned processLockDepth, threadLockDepth, credentialLockDepth;
std::atomic<unsigned> lockedAllocations{0}, lockedNativeCalls{0}, lockedReleases{0}, lockedWaits{0};
static const void* watchedPath;
static const void* watchedCredentials;
static unsigned pathReleases, credentialReleases;
__attribute__((noinline)) void* operator new(std::size_t size) {
	if (void* pointer = std::malloc(size ? size : 1)) return pointer;
	throw std::bad_alloc();
}
static void releaseAllocation(void* pointer) noexcept {
	if (pointer && (pointer == watchedPath || pointer == watchedCredentials)) {
		if (pointer == watchedPath) ++pathReleases;
		if (pointer == watchedCredentials) ++credentialReleases;
		if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedReleases;
	}
	std::free(pointer);
}
__attribute__((noinline)) void operator delete(void* pointer) noexcept { releaseAllocation(pointer); }
__attribute__((noinline)) void operator delete(void* pointer, std::size_t) noexcept { releaseAllocation(pointer); }
extern "C" int __real_close(int);
extern "C" int __wrap_close(int descriptor) {
	if (processLockDepth || threadLockDepth || credentialLockDepth) ++lockedReleases;
	return __real_close(descriptor);
}

// Only these two Process methods are policy models. They join real component
// context/credentials with the real operation, Thread and domain owners; no
// selected startup identity or native privilege transition is constructed.
static FilesystemAuthority* selectedAuthority;
static PathContext* selectedContext;
static int selectionStatus, publicationStatus;
static unsigned selections, publications, submissions, callbacks;
static bool selectorArguments, publicationLocks, retainedOperation;
static std::weak_ptr<ProcessState> selectedSession;
static std::weak_ptr<Thread> selectedThread;
static std::weak_ptr<BlockingCancellationDomain> selectedDomain;
static std::function<void()> beforeSubmission, duringPublication;
int Process::_selectReadonlyFilesystemPathQuery(const std::shared_ptr<Thread>& thread,
	const std::string& path, const int* directory, FD& captured, ProcessOperation& output, bool wait) {
	++selections;
	selectorArguments = thread && !path.empty() && !directory && captured.fd() == -1 && !wait;
	if (selectionStatus) return selectionStatus;
	auto session = std::make_shared<ProcessState>();
	session->authority = *selectedAuthority;
	session->context = *selectedContext;
	ProcessOperation operation;
	operation.session = session;
	operation.context = *selectedContext;
	operation.credentials = {101, 101, 201, 201, {301, 401}, 0022};
	operation.thread = thread;
	operation.threadIdentity = thread->eternalID();
	operation.imageSequence = _execImageSequence;
	operation.execSequence = _lastExecAttempt;
	operation.blockingDomain = _blockingImageDomain;
	selectedSession = session; selectedThread = thread; selectedDomain = _blockingImageDomain;
	watchedCredentials = operation.credentials.supplementaryGroups.data();
	output = std::move(operation);
	return 0;
}
int Process::_readonlyFilesystemPublicationStatusLocked(const ProcessOperation& operation) const {
	++publications;
	publicationLocks = processLockDepth && threadLockDepth;
	retainedOperation = operation.session == selectedSession.lock() &&
		operation.thread == selectedThread.lock() && operation.blockingDomain == selectedDomain.lock() &&
		operation.threadIdentity == 11 && operation.imageSequence == 0 && operation.execSequence == 0 &&
		operation.credentials.effectiveUid == 101 && operation.credentials.effectiveGid == 201 &&
		operation.credentials.supplementaryGroups.size() == 2 &&
		operation.credentials.supplementaryGroups[0] == 301 && !credentialReleases;
	if (duringPublication) duringPublication();
	return publicationStatus;
}

// This development-only fixture never supplies authenticated native birth.
int Process::_inheritedExecSourceStatusLocked(const PreparedExec& selected) const {
    return selected.inheritedFork ? -EOPNOTSUPP : 0;
}
int Process::_selectedExecAdmissionStatusLocked() const { return -EOPNOTSUPP; }

// Same v42 synchronous component seam as the loader companion. Actual Thread
// origin validation, suspension and registration belong to blocking_offload.
void Thread::checkBlockingSubmission() {
	++submissions;
	if (auto action = std::move(beforeSubmission)) action();
}
BlockingCompletion Thread::runBlocking(std::function<void()> work) {
	++callbacks; work(); return BlockingCompletion(std::move(work));
}

#include PROCESS_NATIVE_WORK_STATUS
#include PROCESS_PREPARE_EXEC

namespace {
struct Case {
	ComponentTest::Fixture native;
	FilesystemAuthority authority;
	PathContext context;
	std::shared_ptr<Process> process = std::make_shared<Process>();
	std::shared_ptr<Thread> thread = process->addThread();
	FD image{open("/dev/null", O_RDONLY | O_CLOEXEC)};
	const int originalFD = image.fd();
	uint64_t size = 0x5a5a;
	const Process::PreparedExec* originalPrepared;
	Case(const std::string& base): native(base, "prepare-exec") {
		selectionStatus = publicationStatus = 0;
		selections = publications = submissions = callbacks = 0;
		selectorArguments = publicationLocks = retainedOperation = false;
		beforeSubmission = {}; duringPublication = {};
		watchedPath = watchedCredentials = nullptr; pathReleases = credentialReleases = 0;
		native.file("program", "ordinary development payload", metadata(Kind::Regular, 101, 201, 0755));
		auto configuration = volume(true); configuration.handleProfile = NativeHandleProfile::IdentityOnly;
		okay(native.admit(authority, {}, configuration), "actual development authority");
		okay(PathContext::create(authority, context), "actual resolver context");
		selectedAuthority = &authority; selectedContext = &context;
		process->nativeID = getpid(); thread->nativeID = getpid();
		process->_preparedExec = std::make_shared<Process::PreparedExec>();
		originalPrepared = process->_preparedExec.get();
		require(originalFD >= 0, "caller output descriptor sentinel");
	}
	~Case() {
		beforeSubmission = {}; duringPublication = {};
		watchedPath = watchedCredentials = nullptr;
	}
	bool unchanged() const {
		return image.fd() == originalFD && fcntl(originalFD, F_GETFD) >= 0 && size == 0x5a5a &&
			(!process || process->_preparedExec.get() == originalPrepared);
	}
};

void initialRefusal(const std::string& base) {
	Case fixture(base); selectionStatus = -ESRCH;
	std::string path = "/program";
	check(fixture.process->readonlyFilesystemPrepareExec(fixture.thread, std::move(path), fixture.image, fixture.size) == -ESRCH &&
		path == "/program" && selectorArguments && !submissions && fixture.unchanged(),
		"modeled initial selection refusal preserves caller inputs before submission");
	selectionStatus = 0; fixture.process->_architecture = Process::Architecture::i386;
	check(fixture.process->readonlyFilesystemPrepareExec(fixture.thread, std::move(path), fixture.image, fixture.size) == -EOPNOTSUPP &&
		path == "/program" && !submissions && fixture.unchanged(),
		"actual architecture guard still refuses before path ownership transfer");
}

void acceptedFailures(const std::string& base) {
	for (bool missing : {false, true}) {
		Case fixture(base);
		std::string path = missing ? "/missing" : "/program";
		const int status = fixture.process->readonlyFilesystemPrepareExec(fixture.thread, std::move(path), fixture.image, fixture.size);
		check(status == (missing ? -ENOENT : -EOPNOTSUPP) && path.empty() && callbacks == 1 &&
			publications == (missing ? 2U : 3U) && publicationLocks && retainedOperation && fixture.unchanged(),
			missing ? "actual resolver ENOENT preserves previous FD size and preparation" :
			"actual development authority refuses executable image publication without immutable authority");
	}
	for (unsigned checkpoint : {1U, 2U, 3U}) {
		Case fixture(base);
		duringPublication = [checkpoint] { if (publications == checkpoint) publicationStatus = -ESTALE; };
		const int status = fixture.process->readonlyFilesystemPrepareExec(fixture.thread,
			checkpoint == 2 ? "/missing" : "/program", fixture.image, fixture.size);
		check(status == (checkpoint == 1 ? -ESTALE : checkpoint == 2 ? -ENOENT : -EOPNOTSUPP) &&
			callbacks == 1 && publications == checkpoint && fixture.unchanged(),
			"accepted native error keeps precedence over later modeled publication refusal");
	}
	for (auto reason : {BlockingCancellationReason::ExplicitRequest, BlockingCancellationReason::StackRetired,
		BlockingCancellationReason::ThreadDied, BlockingCancellationReason::ImageRetired}) {
		Case fixture(base);
		beforeSubmission = [&] { fixture.process->_blockingImageDomain->requestCancellation(reason); };
		const int expected = reason == BlockingCancellationReason::ExplicitRequest ? -EOPNOTSUPP :
			reason == BlockingCancellationReason::ImageRetired ? -EIO : -ESRCH;
		check(fixture.process->readonlyFilesystemPrepareExec(fixture.thread, "/program", fixture.image, fixture.size) == expected &&
			callbacks == 1 && publicationLocks && retainedOperation && fixture.unchanged(),
			"accepted cancellation preserves explicit-only retired-caller and current-selection stop behavior");
	}
	{
		Case fixture(base);
		beforeSubmission = [&] {
			publicationStatus = -ESTALE;
			fixture.process->_blockingImageDomain->requestCancellation(BlockingCancellationReason::ThreadDied);
		};
		check(fixture.process->readonlyFilesystemPrepareExec(fixture.thread, "/program", fixture.image, fixture.size) == -ESTALE &&
			callbacks == 1 && publications == 1 && fixture.unchanged(),
			"accepted publication invalidation precedes retired-caller cancellation after initial admission");
	}
}

void refused(const std::string& base, int invalidation, BlockingCancellationReason reason, bool dropOwners) {
	Case fixture(base);
	std::string path = "/" + std::string(180, 'p');
	const std::string expectedPath = path;
	watchedPath = path.data();
	const auto process = std::weak_ptr<Process>(fixture.process);
	const auto thread = std::weak_ptr<Thread>(fixture.thread);
	const auto domain = std::weak_ptr<BlockingCancellationDomain>(fixture.process->_blockingImageDomain);
	const auto parent = std::weak_ptr<BlockingCancellationDomain>(fixture.process->_blockingImageLifetime);
	const auto prepared = std::weak_ptr<Process::PreparedExec>(fixture.process->_preparedExec);
	bool moved = false, retained = false, sealed = false, previousUnchanged = false;
	duringPublication = [&] {
		const auto heldProcess = process.lock();
		const auto heldDomain = domain.lock(), heldParent = parent.lock();
		retained = heldProcess && !thread.expired() && heldDomain && heldParent &&
			!selectedSession.expired() && !pathReleases && !credentialReleases &&
			std::memcmp(watchedPath, expectedPath.c_str(), expectedPath.size() + 1) == 0;
		sealed = heldDomain && heldParent && heldDomain->activity().sealed &&
			!heldDomain->activity().outstanding && !heldParent->activity().outstanding;
		previousUnchanged = heldProcess && heldProcess->_preparedExec.get() == fixture.originalPrepared && fixture.unchanged();
	};
	beforeSubmission = [&] {
		require(selections == 1 && !publications, "mutate model only after initial admission");
		moved = path.empty() && !pathReleases;
		require(fixture.process->_blockingImageDomain->trySealIdle(), "seal component domain before invocation");
		fixture.process->_blockingImageDomain->requestCancellation(reason);
		publicationStatus = invalidation;
		if (dropOwners) {
			fixture.process->_blockingImageDomain.reset(); fixture.process->_blockingImageLifetime.reset();
			fixture.context = {}; fixture.authority = {};
			fixture.thread.reset(); fixture.process.reset();
		}
	};
	int status = 99; bool compatibilityThrow = false;
	try { status = fixture.process->readonlyFilesystemPrepareExec(fixture.thread, std::move(path), fixture.image, fixture.size); }
	catch (const std::logic_error& error) {
		compatibilityThrow = std::strcmp(error.what(), "Blocking work domain is permanently sealed") == 0;
	}
	check(invalidation ? status == invalidation && !compatibilityThrow : compatibilityThrow && status == 99,
		"sealed PrepareExec returns modeled authoritative status or unchanged current-selection exception");
	check(publications == 1 && publicationLocks && retainedOperation && moved && retained && sealed && previousUnchanged &&
		submissions == 1 && callbacks == 0 && fixture.unchanged() && pathReleases == 1 && credentialReleases == 1 &&
		lockedReleases == 0 && !processLockDepth && !threadLockDepth,
		"refusal keeps moved inputs through locked recheck without callback output or default image publication");
	if (dropOwners) check(process.expired() && thread.expired() && domain.expired() && parent.expired() &&
		prepared.expired() && selectedSession.expired() && !lockedReleases,
		"final Process Thread domain session and prior-preparation owners retire outside locks");
}

void exceptionSurface(const std::string& base) {
	for (bool beforeOutcome : {false, true}) for (unsigned kind = 0; kind < 4; ++kind) {
		Case fixture(base);
		auto failure = [kind] {
			if (kind == 0) throw std::bad_alloc();
			if (kind == 1) throw std::system_error(ENOSPC, std::generic_category());
			if (kind == 2) throw std::overflow_error("modeled identifier exhaustion");
			throw std::logic_error("modeled invalid origin or callback");
		};
		if (beforeOutcome) beforeSubmission = failure; else duringPublication = failure;
		int status = 99; bool propagated = false;
		try { status = fixture.process->readonlyFilesystemPrepareExec(fixture.thread, "/program", fixture.image, fixture.size); }
		catch (const std::bad_alloc&) { propagated = kind == 0; }
		catch (const std::system_error& error) { propagated = kind == 1 && error.code().value() == ENOSPC; }
		catch (const std::overflow_error&) { propagated = kind == 2; }
		catch (const std::logic_error&) { propagated = kind == 3; }
		const int expected = kind == 0 ? -ENOMEM : kind == 1 ? -ENOSPC : -EIO;
		check((beforeOutcome ? propagated && status == 99 && callbacks == 0 && publications == 0 :
			!propagated && status == expected && callbacks == 1 && publications == 1) && fixture.unchanged() &&
			!fixture.process->_blockingImageDomain->activity().outstanding && !processLockDepth && !threadLockDepth,
			beforeOutcome ? "pre-outcome exceptions propagate without a callback or inferred errno" :
			"accepted callback exceptions retain existing error translation and preserve prior outputs");
	}
}
}

int main(int argc, char** argv) {
	if (argc != 2) return 2;
	alarm(30);
	std::puts("prepare_exec: actual extracted consumer/resolver/development authority; modeled selection/status; shared synchronous Thread adapter");
	try {
		initialRefusal(argv[1]); acceptedFailures(argv[1]);
		for (auto reason : {BlockingCancellationReason::None, BlockingCancellationReason::ExplicitRequest,
			BlockingCancellationReason::StackRetired, BlockingCancellationReason::ThreadDied}) refused(argv[1], 0, reason, false);
		for (int status : {-ESRCH, -ESTALE, -EBUSY, -EOPNOTSUPP})
			refused(argv[1], status, BlockingCancellationReason::ThreadDied, false);
		refused(argv[1], 0, BlockingCancellationReason::StackRetired, true);
		refused(argv[1], -ESTALE, BlockingCancellationReason::ThreadDied, true);
		exceptionSurface(argv[1]);
	} catch (const std::exception& error) {
		std::fprintf(stderr, "FAIL: PrepareExec fixture setup: %s\n", error.what()); return 2;
	}
	check(!lockedReleases && !processLockDepth && !threadLockDepth,
		"observed final path credential and native descriptor releases stay outside Process and Thread locks");
	std::puts("UNREACHED: immutable valid-image preparation and successful final publication; no selected startup authority in this fixture");
	return finish("process_prepare_exec");
}
