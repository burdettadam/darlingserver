// SPDX-License-Identifier: GPL-3.0-or-later
// Full production consumer, actual descriptor work and shared submission model.
// Admission/credential gates are explicit models. The reused capture fixture
// models completed replacement with this test's own memory, never native exec.
#include <darlingserver/process.hpp>
#include <darlingserver/config.hpp>
#include <darlingserver/exec-standard-plan.hpp>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <functional>
#include <linux/memfd.h>
#include <pthread.h>
#include <set>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <thread>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;
thread_local unsigned processLockDepth, threadLockDepth, credentialLockDepth;
std::atomic<unsigned> lockedAllocations{0}, lockedNativeCalls{0}, lockedReleases{0}, lockedWaits{0};
static unsigned checks, failures, submissions, callbacks, statuses, finalGates, observations;
static int gateError, nativeError;
static bool lockedStatuses, watching;
static std::function<void()> beforeSubmission, duringStatus, acquiredLock, afterObservation, afterWorker;
struct TrackedDescriptor { int descriptor; bool closed = false; };
static std::vector<TrackedDescriptor> tracked;
static std::set<int> initialDescriptors;
static void require(bool condition, const char* label) {
	if (!condition) throw std::runtime_error(label);
}
static void check(bool condition, const char* label) {
	++checks; if (!condition) ++failures;
	std::printf("%s: %s\n", condition ? "PASS" : "FAIL", label);
}
extern "C" int __real_close(int);
extern "C" int __wrap_close(int descriptor) {
	if (processLockDepth || threadLockDepth) ++lockedReleases;
	for (auto& item : tracked) if (item.descriptor == descriptor) item.closed = true;
	return __real_close(descriptor);
}
extern "C" int __real_fstat(int, struct stat*);
extern "C" int __wrap_fstat(int descriptor, struct stat* output) {
	if (watching && callbacks) {
		++observations;
		if (processLockDepth || threadLockDepth) ++lockedNativeCalls;
		if (afterObservation) afterObservation();
		if (nativeError) { errno = nativeError; return -1; }
	}
	return __real_fstat(descriptor, output);
}
extern "C" int __real_pthread_rwlock_rdlock(pthread_rwlock_t*);
extern "C" int __wrap_pthread_rwlock_rdlock(pthread_rwlock_t* lock) {
	const int result = __real_pthread_rwlock_rdlock(lock);
	if (!result && acquiredLock) { auto action = std::move(acquiredLock); acquiredLock = {}; action(); }
	return result;
}
static std::set<int> descriptors() {
	DIR* directory = opendir("/proc/self/fd"); require(directory, "descriptor inventory");
	std::set<int> result;
	while (auto entry = readdir(directory)) {
		char* end = nullptr; const long value = std::strtol(entry->d_name, &end, 10);
		if (*entry->d_name && !*end && value != dirfd(directory)) result.insert(static_cast<int>(value));
	}
	closedir(directory); return result;
}
void Thread::checkBlockingSubmission() {
	++submissions;
	for (int descriptor : descriptors())
		if (!initialDescriptors.count(descriptor)) tracked.push_back({descriptor});
	if (auto action = std::move(beforeSubmission)) action();
}
BlockingCompletion Thread::runBlocking(std::function<void()> work) {
	++callbacks; work();
	if (auto action = std::move(afterWorker)) action();
	return BlockingCompletion(std::move(work));
}

// These gates model selection and deliberately refuse the final credential
// transaction. No selected StartupFilesystem, executable grant or admission is
// created. Every operation between these gates is the extracted consumer.
int Process::_execStartupStatusLocked(const std::shared_ptr<Thread>& thread,
	uint64_t processIdentity, ExecAttemptID attempt, uint32_t phase,
	const std::shared_ptr<PreparedExec>& selected) const {
	++statuses; lockedStatuses = lockedStatuses && processLockDepth && threadLockDepth;
	if (duringStatus) duringStatus();
	if (gateError) return gateError;
	if (processIdentity != eternalID() || !thread || thread->_dead ||
		thread->eternalID() != selected->threadIdentity) return -ESRCH;
	if (selected->attempt != attempt || selected != (phase == dserver_exec_startup_bind ?
		_pendingSelectedExec : _activeSelectedExec)) return -ESTALE;
	return 0;
}
int Process::_execStartupCredentialsLocked(const PreparedExec&) { ++finalGates; return -EOPNOTSUPP; }
int Process::_captureExecStandardDescriptorsLocked(const ExecStandardDescriptors::Observation&,
	ExecAttemptID, ExecStandardDescriptors&) const noexcept { return -EOPNOTSUPP; }
namespace DarlingServer::Config {
// The shared Config model always refuses a loader override. This fallback is
// never a trusted runtime root; the actual helper is still compiled unchanged.
inline std::string defaultMldrPath() { return {}; }
}
#include PROCESS_EXEC_STARTUP

static FD inputFile() {
	FD writer(static_cast<int>(syscall(SYS_memfd_create, "exec-startup-control", MFD_CLOEXEC | MFD_ALLOW_SEALING)));
	require(writer.fd() >= 0, "native input memfd");
	std::array<uint8_t, DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE> bytes{};
	require(dserver_exec_environment_encode(bytes.data(), bytes.size(), 0, 0), "canonical environment header");
	require(write(writer.fd(), bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()), "native input bytes");
	require(fcntl(writer.fd(), F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0,
		"sealed native input");
	FD reader(open(("/proc/self/fd/" + std::to_string(writer.fd())).c_str(), O_RDONLY | O_CLOEXEC));
	require(reader.fd() >= 0, "readonly native input"); return reader;
}
struct Case {
	std::shared_ptr<Process> process = std::make_shared<Process>();
	std::shared_ptr<Thread> thread = process->addThread();
	std::shared_ptr<Process::PreparedExec> selected = std::make_shared<Process::PreparedExec>();
	std::shared_ptr<Process::ExecStartup> startup = std::make_shared<Process::ExecStartup>();
	std::shared_ptr<ExecStandardDescriptors> standards = std::make_shared<ExecStandardDescriptors>();
	std::shared_ptr<Process::ExecStandardConfirmation> confirmation;
	std::shared_ptr<const SupervisorStandardObservation> observer;
	FD image = inputFile(), environment = inputFile(), standardReader, standardWriter;
	uint32_t phase, version = 91, disposition = 92, planKind = 93, planMask = 94;
	std::string root = "unchanged";
	std::array<FD, 3> planDescriptors;
	std::weak_ptr<Process> weakProcess = process;
	std::weak_ptr<Thread> weakThread = thread;
	std::weak_ptr<Process::PreparedExec> weakSelected = selected;
	std::weak_ptr<Process::ExecStartup> weakStartup = startup;
	std::weak_ptr<ExecStandardDescriptors> weakStandards = standards;
	std::weak_ptr<Process::ExecStandardConfirmation> weakConfirmation;
	std::weak_ptr<ReplacementImageMemoryCapture> weakCapture;
	std::weak_ptr<const RetainedImageMemory> weakMemory;
	std::weak_ptr<FD> weakLifetime;
	std::weak_ptr<const SupervisorStandardObservation> weakObserver;
	std::weak_ptr<BlockingCancellationDomain> weakAttempt = selected->blockingDomain, weakBind = selected->bindBlockingDomain;
	bool retained = false, observeCapture = false, observeSupervisor = false;
	explicit Case(uint32_t selectedPhase = dserver_exec_startup_bind, bool capture = false): phase(selectedPhase) {
		submissions = callbacks = statuses = finalGates = observations = 0; gateError = nativeError = 0;
		lockedStatuses = true; watching = false; lockedReleases = lockedNativeCalls = 0;
		tracked.clear(); beforeSubmission = {}; duringStatus = {}; acquiredLock = {}; afterObservation = {};
		process->nativeID = thread->nativeID = getpid();
		process->_execImageSequence = phase == dserver_exec_startup_bind ? 2 : 3;
		process->_lastExecAttempt = process->_activeExecAttempt = selected->attempt = 3;
		selected->threadIdentity = thread->eternalID(); selected->thread = thread;
		ReadableObject pinnedImage, pinnedEnvironment;
		require(ReadableObject::pin(image.fd(), pinnedImage) == 0 &&
			ReadableObject::pin(environment.fd(), pinnedEnvironment) == 0, "real pinned inputs");
		selected->image = std::make_shared<ReadableObject>(std::move(pinnedImage));
		startup->environment = std::make_shared<ReadableObject>(std::move(pinnedEnvironment));
		startup->runtimeRoot = "/fixture";
		selected->credentialPlan = dtape_exec_credential_plan_t{{501, 502, 503, 504, 505, 506},
			501, 502, 0755, dtape_exec_credential_policy_ordinary, true};
		startup->admission = ExecAdmission::prepare(process->eternalID(), selected->attempt, *selected->credentialPlan);
		require(bool(startup->admission), "ordinary descriptor requirements");
		startup->standardDescriptors = standards; selected->startup = startup;
		selected->admittedStandardDescriptors = standards;
		if (phase == dserver_exec_startup_confirm) {
			confirmation = std::make_shared<Process::ExecStandardConfirmation>();
			confirmation->standards = standards; selected->standardConfirmation = confirmation;
			weakConfirmation = confirmation;
		}
		process->_pendingSelectedExec = process->_activeSelectedExec = selected;
		process->_imageMemory = RetainedImageMemoryFixture::image(process->eternalID(), process->_execImageSequence);
		process->_pidfd = std::make_shared<FD>(static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0)));
		require(process->_pidfd->fd() >= 0, "actual own-process lifetime");
		process->_replacementImageMemoryCapture = RetainedImageMemoryFixture::capture(FD(), capture,
			binding(), process->_imageMemory, capture);
		weakCapture = process->_replacementImageMemoryCapture; weakMemory = process->_imageMemory;
		weakLifetime = process->_pidfd; observeCapture = capture && phase != dserver_exec_startup_bind;
		int pipes[2]; require(pipe2(pipes, O_CLOEXEC) == 0, "actual standard input pipe");
		standardReader = FD(pipes[0]); standardWriter = FD(pipes[1]);
		duringStatus = [this] {
			if (!submissions) return;
			retained = !weakProcess.expired() && !weakThread.expired() && !weakSelected.expired() &&
				!weakStartup.expired() && !weakStandards.expired() && !weakAttempt.expired() && !weakBind.expired() &&
				(phase != dserver_exec_startup_confirm || !weakConfirmation.expired()) &&
				(!observeCapture || (!weakCapture.expired() && !weakMemory.expired() && !weakLifetime.expired())) &&
				(!observeSupervisor || !weakObserver.expired()) &&
				tracked.size() == 3 && std::none_of(tracked.begin(), tracked.end(), [](auto item) { return item.closed; });
		};
	}
	~Case() {
		watching = false; beforeSubmission = {}; duringStatus = {};
		acquiredLock = {}; afterObservation = {}; afterWorker = {};
	}
	SupervisorStandardObservation::Binding binding() const {
		return {3, getpid(), process->eternalID(), process->_execImageSequence, 3, phase, 0};
	}
	void admitObservation(bool reportReader = true) {
		require(phase == dserver_exec_startup_admit, "Admit observation fixture phase");
		int sockets[2]; require(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) == 0, "supervisor pair");
		process->_replacementImageMemoryCapture = RetainedImageMemoryFixture::capture(FD(sockets[0]), true,
			binding(), process->_imageMemory, true); weakCapture = process->_replacementImageMemoryCapture;
		struct stat metadata{};
		const int flags = fcntl(standardReader.fd(), F_GETFL);
		require(flags >= 0 && !fstat(standardReader.fd(), &metadata), "inspect actual standard reader");
		const SupervisorStandardObservation::Slot reader{1, 0, uint32_t(flags), metadata.st_mode,
			metadata.st_dev, metadata.st_ino, metadata.st_rdev};
		bool exchanged = false;
		std::thread supervisor([peer = FD(sockets[1]), &exchanged, reader, reportReader] {
			std::array<uint8_t, SupervisorStandardObservation::requestSize> request{};
			if (recv(peer.fd(), request.data(), request.size(), 0) != static_cast<ssize_t>(request.size())) return;
			std::array<uint8_t, SupervisorStandardObservation::responseSize> response{};
			std::memcpy(response.data(), request.data(), request.size());
			if (reportReader) std::memcpy(response.data() + request.size(), &reader, sizeof(reader));
			exchanged = send(peer.fd(), response.data(), response.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(response.size());
		});
		int status = process->_replacementImageMemoryCapture->observeStandards(binding(), process->_imageMemory,
			process->_pidfd->fd(), observer);
		supervisor.join(); require(exchanged && !status && observer, "actual bounded supervisor observation");
		selected->admittedSupervisorStandards = observer; selected->admittedSupervisorLifetime = process->_pidfd;
		weakObserver = observer; observeCapture = observeSupervisor = true;
	}
	void dropExternalOwners() {
		process.reset(); thread.reset(); selected.reset(); startup.reset(); standards.reset(); confirmation.reset(); observer.reset();
	}
	bool outputsUnchanged() const {
		return version == 91 && disposition == 92 && root == "unchanged" && planKind == 93 && planMask == 94 &&
			std::all_of(planDescriptors.begin(), planDescriptors.end(), [](const auto& fd) { return fd.fd() == -1; });
	}
	bool inputsReleased() const {
		return tracked.size() == 3 && std::all_of(tracked.begin(), tracked.end(), [](auto item) { return item.closed; }) &&
			!lockedReleases && !lockedNativeCalls && !processLockDepth && !threadLockDepth;
	}
	int run() {
		initialDescriptors = descriptors(); watching = true;
		return process->execStartup(thread, 7, 3, image.fd(), environment.fd(), {standardReader.fd(), -1, -1},
			{0, 0, 0}, phase, DSERVER_EXEC_STARTUP_ROOT_CAPACITY, version, disposition, root, planKind, planMask, planDescriptors);
	}
};

static void refusals() {
	const char* labels[] = {"current Bind", "admission before Thread", "exact Thread", "exact attempt",
		"startup owner", "Admit descriptor owner", "Confirm owner", "capture owner", "lifetime owner",
		"memory owner", "Admit observer owner", "Admit observer lifetime", "current Confirm"};
	for (unsigned row = 0; row < std::size(labels); ++row) {
		const uint32_t phase = row == 6 || row == 12 ? dserver_exec_startup_confirm :
			row >= 5 ? dserver_exec_startup_admit : dserver_exec_startup_bind;
		Case fixture(phase, phase != dserver_exec_startup_bind);
		if (row == 10 || row == 11) fixture.admitObservation();
		beforeSubmission = [&] {
			auto domain = phase == dserver_exec_startup_bind ? fixture.selected->bindBlockingDomain : fixture.selected->blockingDomain;
			require(domain->trySealIdle(), "seal selected phase domain");
			domain->requestCancellation(BlockingCancellationReason::StackRetired);
			if (row == 1) { gateError = -EBUSY; fixture.thread->_dead = true; fixture.selected->startup.reset(); }
			if (row == 2) { fixture.thread->_dead = true; fixture.selected->startup.reset(); }
			if (row == 3) ++fixture.selected->attempt;
			if (row == 4) fixture.selected->startup = std::make_shared<Process::ExecStartup>();
			if (row == 5) fixture.selected->admittedStandardDescriptors = std::make_shared<ExecStandardDescriptors>();
			if (row == 6) fixture.selected->standardConfirmation = std::make_shared<Process::ExecStandardConfirmation>();
			if (row == 7) fixture.process->_replacementImageMemoryCapture.reset();
			if (row == 8) fixture.process->_pidfd.reset();
			if (row == 9) fixture.process->_imageMemory.reset();
			if (row == 10) fixture.selected->admittedSupervisorStandards.reset();
			if (row == 11) fixture.selected->admittedSupervisorLifetime.reset();
			fixture.dropExternalOwners();
		};
		int status = 99; bool compatibility = false;
		try { status = fixture.run(); }
		catch (const std::logic_error& error) { compatibility = std::strcmp(error.what(), "Blocking work domain is permanently sealed") == 0; }
		const int expected = row == 1 ? -EBUSY : row == 2 ? -ESRCH : -ESTALE;
		const bool result = row == 0 || row == 12 ? status == 99 && compatibility : status == expected && !compatibility;
		check(result && submissions == 1 && statuses == 2 && !callbacks && !observations && !finalGates &&
			lockedStatuses && fixture.retained && fixture.inputsReleased() && fixture.outputsUnchanged() &&
			fixture.weakProcess.expired() && fixture.weakThread.expired() && fixture.weakSelected.expired() &&
			fixture.weakStartup.expired() && fixture.weakStandards.expired() && fixture.weakCapture.expired() &&
			fixture.weakMemory.expired() && fixture.weakLifetime.expired() && fixture.weakObserver.expired() &&
			fixture.weakAttempt.expired() && fixture.weakBind.expired(), labels[row]);
	}
}
template<class T> static void replaceOwner(std::shared_ptr<T>& owner) {
	require(bool(owner), "owner fixture must be populated");
	// Keep the actual object alive behind a distinct shared control block.
	owner = std::shared_ptr<T>(std::make_shared<std::shared_ptr<T>>(owner), owner.get());
}
static void foreignOwners() {
	auto verify = [](uint32_t phase, auto replace, const char* label) {
		for (bool publishing : {false, true}) {
			Case fixture(phase, phase == dserver_exec_startup_admit);
			if (phase == dserver_exec_startup_admit) fixture.admitObservation();
			auto& hook = publishing ? afterWorker : beforeSubmission;
			hook = [&] { replace(fixture); };
			const auto stage = std::string(label) + (publishing ? " at publication" : " at worker entry");
			check(fixture.run() == -ESTALE && callbacks == 1 && observations == unsigned(publishing) &&
				!finalGates && !fixture.selected->startupAdmitted && !fixture.selected->standardPlan &&
				fixture.inputsReleased() && fixture.outputsUnchanged(), stage.c_str());
		}
	};
	verify(dserver_exec_startup_bind, [](Case& f) { replaceOwner(f.process->_pendingSelectedExec); }, "foreign Bind attempt owner");
	verify(dserver_exec_startup_bind, [](Case& f) { replaceOwner(f.selected->startup); }, "foreign startup owner");
	verify(dserver_exec_startup_confirm, [](Case& f) { replaceOwner(f.selected->standardConfirmation); }, "foreign Confirm owner");
	verify(dserver_exec_startup_admit, [](Case& f) { replaceOwner(f.process->_activeSelectedExec); }, "foreign Admit attempt owner");
	verify(dserver_exec_startup_admit, [](Case& f) { replaceOwner(f.selected->admittedStandardDescriptors); }, "foreign descriptor owner");
	verify(dserver_exec_startup_admit, [](Case& f) { replaceOwner(f.selected->admittedSupervisorStandards); }, "foreign receipt owner");
	verify(dserver_exec_startup_admit, [](Case& f) { replaceOwner(f.selected->admittedSupervisorLifetime); }, "foreign receipt lifetime owner");
	verify(dserver_exec_startup_admit, [](Case& f) { replaceOwner(f.process->_replacementImageMemoryCapture); }, "foreign capture owner");
	verify(dserver_exec_startup_admit, [](Case& f) { replaceOwner(f.process->_pidfd); }, "foreign child lifetime owner");
	verify(dserver_exec_startup_admit, [](Case& f) { replaceOwner(f.process->_imageMemory); }, "foreign image owner");
}
static void accepted() {
	for (auto reason : {BlockingCancellationReason::None, BlockingCancellationReason::ExplicitRequest,
		BlockingCancellationReason::PhaseRetired, BlockingCancellationReason::StackRetired,
		BlockingCancellationReason::OriginUnavailable}) {
		Case fixture;
		beforeSubmission = [&] { fixture.selected->bindBlockingDomain->requestCancellation(reason); };
		const bool unavailable = reason == BlockingCancellationReason::StackRetired || reason == BlockingCancellationReason::OriginUnavailable;
		check(fixture.run() == (unavailable ? -ESRCH : -EOPNOTSUPP) && callbacks == 1 &&
			observations == (unavailable ? 0U : 1U) && finalGates == (unavailable ? 0U : 1U) &&
			fixture.outputsUnchanged() && fixture.inputsReleased() && lockedStatuses,
			"accepted callback preserves exact unavailable mask and real descriptor work before modeled final refusal");
	}
	{
		Case fixture;
		beforeSubmission = [&] { acquiredLock = [&] {
			fixture.selected->bindBlockingDomain->requestCancellation(BlockingCancellationReason::StackRetired); }; };
		check(fixture.run() == -ESRCH && callbacks == 1 && statuses == 2 && !observations && !finalGates &&
			fixture.outputsUnchanged() && fixture.inputsReleased(), "cancellation sampled after acquiring status locks");
	}
	{
		Case fixture;
		beforeSubmission = [&] { gateError = -EAGAIN;
			fixture.selected->bindBlockingDomain->requestCancellation(BlockingCancellationReason::StackRetired); };
		check(fixture.run() == -EAGAIN && !observations && !finalGates && fixture.outputsUnchanged(),
			"authoritative phase error precedes callback cancellation fallback");
	}
	{
		Case fixture;
		nativeError = EIO; afterObservation = [] { gateError = -ESRCH; };
		check(fixture.run() == -EIO && observations == 1 && statuses == 2 && !finalGates && fixture.outputsUnchanged(),
			"native observation error precedes later status invalidation");
	}
	{
		Case fixture; fixture.image = inputFile();
		check(fixture.run() == -ESTALE && observations == 1 && !finalGates && fixture.outputsUnchanged() && fixture.inputsReleased(),
			"separately pinned replacement image is refused before publication");
	}
	{
		Case fixture; fixture.environment = inputFile();
		check(fixture.run() == -ESTALE && observations == 1 && !finalGates && fixture.outputsUnchanged() && fixture.inputsReleased(),
			"actual environment identity mismatch refuses after retained descriptor inspection");
	}
	{
		Case fixture(dserver_exec_startup_admit, true);
		auto& plan = *fixture.selected->credentialPlan;
		plan.policy = dtape_exec_credential_policy_trusted_set_id;
		plan.executable_mode = 04755;
		fixture.startup->admission = ExecAdmission::prepare(fixture.process->eternalID(), fixture.selected->attempt, plan);
		check(fixture.startup->admission && fixture.run() == -EPROTO && !callbacks &&
			!finalGates && fixture.outputsUnchanged(), "restricted startup cannot synthesize a missing null owner");
	}
	{
		Case fixture(dserver_exec_startup_admit, true); fixture.admitObservation(false);
		check(fixture.run() == -ESTALE && callbacks == 1 && observations == 1 && !finalGates &&
			fixture.inputsReleased() && fixture.outputsUnchanged() && !fixture.selected->standardPlan,
			"missing supervisor slot refuses before credential handling and plan publication");
	}
	{
		Case fixture(dserver_exec_startup_admit, true); fixture.admitObservation();
		check(fixture.run() == -EOPNOTSUPP && callbacks == 1 && observations == 1 && finalGates == 1 &&
			fixture.inputsReleased() && fixture.outputsUnchanged() && !fixture.selected->standardPlan && !fixture.selected->startupAdmitted,
			"actual cached supervisor owner and temporary plan finish before modeled credential refusal, without publication");
	}
}
static void domainsAndExceptions() {
	{
		Case fixture(dserver_exec_startup_admit);
		require(fixture.selected->bindBlockingDomain->trySealIdle(), "seal independent Bind child");
		check(fixture.run() == -EOPNOTSUPP && callbacks == 1 && finalGates == 1 &&
			!fixture.selected->blockingDomain->activity().sealed && !fixture.selected->blockingDomain->activity().outstanding,
			"sealing Bind leaves the attempt domain available to Admit");
	}
	{
		Case fixture; fixture.selected->blockingDomain->requestCancellation(BlockingCancellationReason::OriginUnavailable);
		check(fixture.run() == -ESRCH && callbacks == 1 && !observations && fixture.inputsReleased(),
			"Bind still inherits attempt cancellation");
	}
	for (bool callback : {false, true}) for (unsigned kind = 0; kind < 3; ++kind) {
		Case fixture;
		auto throwError = [kind] {
			if (!kind) throw std::bad_alloc();
			if (kind == 1) throw std::system_error(EAGAIN, std::generic_category());
			throw std::logic_error("exec-startup-control");
		};
		if (callback) duringStatus = [&] { if (statuses == 2) throwError(); };
		else beforeSubmission = throwError;
		int status = 99; unsigned exception = 99;
		try { status = fixture.run(); }
		catch (const std::bad_alloc&) { exception = 0; }
		catch (const std::system_error& error) { if (error.code().value() == EAGAIN) exception = 1; }
		catch (const std::logic_error& error) { if (std::strcmp(error.what(), "exec-startup-control") == 0) exception = 2; }
		check((callback ? exception == 99 && status == (!kind ? -ENOMEM : kind == 1 ? -EAGAIN : -EIO) :
			exception == kind && status == 99) && callbacks == unsigned(callback) && !observations && !finalGates &&
			fixture.inputsReleased() && fixture.outputsUnchanged(),
			callback ? "callback exception retains existing errno translation" : "pre-outcome exception propagates unchanged");
	}
}
int main() {
	refusals(); foreignOwners(); accepted(); domainsAndExceptions();
	std::printf("UNREACHED: production ExecStartup admission, native exec/capture and final credential/descriptor publication; admission gates are models\n");
	std::printf("ExecStartup retained-submission controls: %u/%u passed\n", checks - failures, checks);
	return failures ? 1 : 0;
}
