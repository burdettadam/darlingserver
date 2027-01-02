// Compile the same completion and cancellation bodies as the filesystem suite.
// Synthetic owners exercise ordering only. No native or guest ID changes.
#include <darlingserver/duct-tape/credentials.h>
#include "../../internal-include/darlingserver/exec-publication.hpp"
#include "../../internal-include/darlingserver/exec-transaction.hpp"
#include <optional>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <cstdlib>
#define REQUIRE(expr) do { if (!(expr)) std::abort(); } while (0)
namespace DarlingServer {
struct Lock {
	bool held = false;
	void lock() { REQUIRE(!held); held = true; }
	void unlock() { REQUIRE(held); held = false; }
};
struct Task {
	Lock* owner;
	bool busy = false, locked = false;
	int applied = 0, error = 0, refs = 0, waits = 0, ordinary = 0, publications = 0;
};
using dtape_task_t = Task;
void dtape_task_retain(Task* t) { REQUIRE(t->owner->held); ++t->refs; }
void dtape_task_release(Task* t) { REQUIRE(!t->owner->held && !t->locked); --t->refs; }
bool dtape_task_try_lock_credentials(Task* t) {
	REQUIRE(t->owner->held && !t->locked);
	t->locked = !t->busy; return t->locked;
}
void dtape_task_unlock_credentials(Task* t) { REQUIRE(t->locked && t->owner->held); t->locked=false; }
void dtape_task_wait_for_credentials(Task* t) {
	REQUIRE(!t->owner->held && !t->locked && t->busy);
	t->busy=false; ++t->waits;
}
void dtape_task_credentials_on_exec_locked(Task* t) { REQUIRE(t->locked); ++t->ordinary; }
constexpr dtape_exec_credential_plan_t ordinaryPlan{
	{3, 3, 3, 3, 3, 3}, 3, 3, 0755, dtape_exec_credential_policy_ordinary, false
};
bool dtape_task_apply_exec_credentials_locked(Task* task, const dtape_exec_credential_plan_t* plan, bool* publish) {
	REQUIRE(ExecCredentials::sameCredentials(*plan, ordinaryPlan) && task->locked && task->owner->held);
	++task->applied;
	*publish = !task->error;
	return !task->error;
}
static std::function<void()> duringPublication;
void dtape_task_publish_credentials(Task* t) {
	REQUIRE(!t->locked && !t->owner->held);
	if (duringPublication) duringPublication();
	++t->publications;
}
namespace Filesystem {
struct ProcessState { struct RetiredEntries {}; };
struct ReadableObject { Lock* owner; ~ReadableObject() { REQUIRE(!owner->held); } };
}
struct Memory { bool matches(uint64_t id, uint64_t seq) { return id==7 && seq==3; } };
struct Domain : BlockingCancellationDomain {
	int cancellations = 0;
	void requestCancellation(BlockingCancellationReason) { ++cancellations; }
};
static std::function<void()> duringVerification;
struct ExecStandardPlan {
	Lock* owner;
	int error = 0;
	int verifySourceFlags() const {
		REQUIRE(!owner->held);
		if (duringVerification) duringVerification();
		return error;
	}
};
struct ExecStandardConfirmation {};
struct Supervisor {
	ExecActivation::Gate gate;
	int verify(const ExecActivation& activation, const std::shared_ptr<const ExecStandardPlan>& plan) const { REQUIRE(activation.owns(gate)); return plan ? plan->verifySourceFlags() : 0; }
};
struct PreparedExec {
	uint64_t attempt;
	std::shared_ptr<Domain> blockingDomain;
	std::shared_ptr<const ExecStandardPlan> standardPlan{};
	std::optional<dtape_exec_credential_plan_t> credentialPlan{ordinaryPlan};
	std::shared_ptr<const int> executable{}, image{};
	std::shared_ptr<const Supervisor> supervisor{};
	std::shared_ptr<const ExecStandardConfirmation> standardConfirmation{};
};
constexpr int NOTE_EXEC = 1;
struct Process {
	using ExecAttemptID = uint64_t;
	Lock _rwlock;
	uint64_t _terminalOwner = 0;
	std::shared_ptr<const std::pair<FD, unsigned>> _terminalPin;
	std::weak_ptr<const Memory> _terminalImage;
	bool _blockingImageWorkCurrentLocked(const BlockingWorkProvenance&) const noexcept;
	std::shared_ptr<BlockingCancellationDomain> _blockingImageLifetime = std::make_shared<BlockingCancellationDomain>();
	Task task{&_rwlock};
	Task* _dtapeTask = &task;
	bool _dead=false, _execReplacementReady=true, selected=false;
	std::shared_ptr<Filesystem::ProcessState> _developmentFilesystem = std::make_shared<Filesystem::ProcessState>();
	using dtape_spawn_port_actions_t = int;
	uint64_t _execSpawnAttempt = 0;
	int* _discardSpawnExecOptionsLocked() { return nullptr; }
	static void dtape_spawn_port_actions_destroy(int*) {}
	uint64_t _lastExecAttempt=3, _activeExecAttempt=3, _execImageSequence=3;
	std::shared_ptr<Memory> _imageMemory = std::make_shared<Memory>();
	std::shared_ptr<const Filesystem::ReadableObject> _activeExecImage;
	std::shared_ptr<const ExecPublication> _execPublication;
	bool _publicationAcceptedLocked() const { return !_execPublication; }
	std::shared_ptr<PreparedExec> _pendingSelectedExec, _activeSelectedExec, _publishedExec;
	std::unordered_map<uint64_t,std::shared_ptr<const Filesystem::ReadableObject>> _pendingExecAttempts;
	int error=0, retired=0, notifications=0;
	uint64_t eternalID() const { return 7; }
	bool _hasSelectedStartupFilesystemLocked() { return selected; }
	int _execPreparationStatusLocked(uint64_t id) {
		REQUIRE(id == 3 && _rwlock.held && !task.locked);
		return 0;
	}
	int _execCompletionStatusLocked(uint64_t id) {
		REQUIRE(id == 3 && _rwlock.held && task.locked);
		return error;
	}
	void _completeDevelopmentFilesystemExecLocked(Filesystem::ProcessState::RetiredEntries&) {
		REQUIRE(task.locked && _rwlock.held); ++retired;
	}
	void _notifyListeningKqchannels(int event,int,uint64_t id) {
		REQUIRE(event==NOTE_EXEC && id==3 && !_rwlock.held && !task.locked); ++notifications;
	}
	int _nativeWorkStatus(const NativeWorkOutcome&,int) noexcept;
	struct ExecRepairWork {
		Process& process;
		int acknowledgment = 0;
		int confirmation = 0;
		template<class T, class A, class P, class F> int run(T&, Task*, A apply, P publish, F finish) {
			REQUIRE(!process._rwlock.held);
			{
				std::lock_guard guard(process._rwlock);
				if (int error = apply()) return error;
			}
			if (int error = publish()) return error;
			if (acknowledgment) return acknowledgment;
			std::lock_guard guard(process._rwlock);
			return finish([&] {
				REQUIRE(!process._activeExecAttempt && !process._activeSelectedExec);
				REQUIRE(process._blockingImageLifetime->tryEnroll() == BlockingWorkAdmission::Busy);
				return confirmation;
			});
		}
	};
	int completeExecReplacement(uint64_t,ExecAttemptID, ExecRepairWork* = nullptr);
	int cancelExecCheckout(uint64_t,ExecAttemptID);
	void noteExecFailed(ExecAttemptID);
};
}
using namespace DarlingServer;
#include PROCESS_FILESYSTEM_LIFECYCLE
static void transactionControls() {
	Lock lock;
	Task task{&lock};
	auto session = std::make_shared<Filesystem::ProcessState>();
	auto selected = std::make_shared<PreparedExec>(PreparedExec{3, std::make_shared<Domain>()});
	auto plan = std::make_shared<ExecStandardPlan>(ExecStandardPlan{&lock, -ESTALE});
	selected->standardPlan = plan;
	ExecTransaction<Filesystem::ProcessState, PreparedExec, ExecStandardPlan> tx;
	int retired = 0;
	auto commit = [&] {
		std::lock_guard guard(lock);
		return tx.commit(&task, [&] { REQUIRE(task.locked); return 0; },
			[&] { REQUIRE(task.locked); ++retired; });
	};
	REQUIRE(commit() == -ESTALE && !tx.needsPublication() && !task.ordinary);
	REQUIRE(tx.admit(true, {}, selected, {}) == -ESTALE);
	REQUIRE(tx.admit(true, session, selected, std::make_shared<ExecPublication>()) == -ESTALE);
	REQUIRE(tx.admit(true, session, selected, {}) == 0 && !tx.canWait());
	REQUIRE(tx.verifySources() == -ESTALE && commit() == -ESTALE);
	plan->error = 0;
	REQUIRE(tx.verifySources() == 0);
	REQUIRE(tx.admit(true, std::make_shared<Filesystem::ProcessState>(), selected, {}) == -ESTALE);
	REQUIRE(tx.admit(true, session, std::make_shared<PreparedExec>(*selected), {}) == -ESTALE);
	REQUIRE(tx.admit(true, session, std::shared_ptr<PreparedExec>(session, selected.get()), {}) == -ESTALE);
	selected->standardPlan = std::shared_ptr<const ExecStandardPlan>(session, plan.get());
	REQUIRE(tx.admit(true, session, selected, {}) == -ESTALE);
	selected->standardPlan.reset();
	REQUIRE(tx.admit(true, session, selected, {}) == -ESTALE);
	selected->standardPlan = plan;
	REQUIRE(tx.admit(true, session, selected, {}) == 0);
	selected->credentialPlan.reset();
	REQUIRE(commit() == -ESTALE && !task.locked && !task.ordinary && !retired);
	selected->credentialPlan = ordinaryPlan;
	REQUIRE(commit() == 0 && tx.needsPublication() && retired == 1 && !task.locked);
	REQUIRE(commit() == -ESTALE && tx.needsPublication() && retired == 1 && task.applied == 1);
	Task other{&lock};
	REQUIRE(tx.publishCredentials(&other) == -ESTALE && tx.needsPublication());
	REQUIRE(tx.publishCredentials(&task) == 0 && !tx.needsPublication());
	REQUIRE(tx.publishCredentials(&task) == -ESTALE && task.publications == 1 && !other.publications);
}

static void publicationControls() {
	ExecTransaction<Filesystem::ProcessState, PreparedExec, ExecStandardPlan> tx;
	auto publication = std::make_shared<const ExecPublication>();
	auto session = std::make_shared<Filesystem::ProcessState>();
	auto native = std::make_shared<PreparedExec>(PreparedExec{3, std::make_shared<Domain>()});
	REQUIRE(tx.admit(false, session, {}, publication) == -ESTALE);
	REQUIRE(tx.admit(false, session, native, publication) == 0 && !tx.canWait());
	REQUIRE(tx.verifySources() == 0);
	REQUIRE(tx.admit(false, session, {}, {}) == -ESTALE);
	std::shared_ptr<const ExecPublication> alias(session, publication.get());
	REQUIRE(tx.admit(false, session, native, alias) == -ESTALE);
	REQUIRE(tx.admit(false, session, native, publication) == 0);
	Lock lock;
	Task task{&lock};
	std::lock_guard guard(lock);
	REQUIRE(tx.commit(&task, [&] { REQUIRE(task.locked); return -EPERM; },
		[] { std::abort(); }) == -EPERM);
	REQUIRE(!tx.needsPublication() && !task.locked && !task.ordinary && !task.applied);
	REQUIRE(tx.commit(&task, [] { return 0; }, [] { std::abort(); }) == -EOPNOTSUPP);
	REQUIRE(!tx.needsPublication() && !task.locked && !task.ordinary && !task.applied);
}

static void sessionlessSources() {
	Lock lock;
	auto image = std::make_shared<BlockingCancellationDomain>();
	auto child = std::make_shared<BlockingCancellationDomain>(image);
	Task task{&lock};
	auto publication = std::make_shared<const ExecPublication>();
	auto native = std::make_shared<PreparedExec>(PreparedExec{3, std::make_shared<Domain>()});
	auto plan = std::make_shared<ExecStandardPlan>(ExecStandardPlan{&lock, -ESTALE});
	native->standardPlan = plan;
	auto supervisor = std::make_shared<Supervisor>();
	native->supervisor = supervisor;
	native->standardConfirmation = std::make_shared<ExecStandardConfirmation>();
	std::weak_ptr<const ExecStandardConfirmation> confirmed = native->standardConfirmation;
	ExecTransaction<Filesystem::ProcessState, PreparedExec, ExecStandardPlan> tx;
	REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Accepted);
	REQUIRE(tx.admit(false, {}, native, publication, image) == -EBUSY);
	child->finishEnrolled();
	REQUIRE(native->blockingDomain->tryEnroll() == BlockingWorkAdmission::Accepted);
	REQUIRE(tx.admit(false, {}, native, publication, image) == -EBUSY);
	REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Accepted);
	child->finishEnrolled();
	native->blockingDomain->finishEnrolled();
	REQUIRE(tx.admit(false, {}, native, publication, image) == 0 && tx.needsVerification());
	REQUIRE(tx.admit(false, {}, native, publication, std::make_shared<Domain>()) == -ESTALE);
	ExecActivation rival;
	auto otherImage = std::make_shared<Domain>(), otherAttempt = std::make_shared<Domain>();
	REQUIRE(rival.begin(supervisor, otherImage, otherAttempt) == -EBUSY);
	REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Busy && !image->trySealIdle());
	REQUIRE(native->blockingDomain->tryEnroll() == BlockingWorkAdmission::Busy);
	REQUIRE(tx.verifySources() == -ESTALE && tx.needsVerification());
	plan->error = 0;
	// The transaction alone retains the exact receipt during unlocked verification.
	native->standardConfirmation.reset();
	REQUIRE(tx.verifySources() == 0 && !tx.needsVerification());
	REQUIRE(!confirmed.expired() && tx.admit(false, {}, native, publication, image) == -ESTALE);
	native->standardConfirmation = confirmed.lock();
	native->supervisor = std::make_shared<Supervisor>();
	REQUIRE(tx.admit(false, {}, native, publication, image) == -ESTALE);
	native->supervisor = supervisor;
	REQUIRE(tx.admit(false, {}, native, publication, image) == 0);
	std::unique_lock guard(lock);
	int retired = 0;
	REQUIRE(tx.commit(&task, [] { return -EPERM; }, [] { std::abort(); }) == -EPERM);
	REQUIRE(!tx.needsPublication() && !task.applied && !task.ordinary);
	REQUIRE(tx.commit(&task, [&] {
		REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Busy);
		return 0;
	}, [&] {
		REQUIRE(native->blockingDomain->tryEnroll() == BlockingWorkAdmission::Busy);
		++retired;
	}) == 0);
	REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Busy);
	tx.finishPublication();
	REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Busy);
	guard.unlock();
	duringPublication = [&] {
		REQUIRE(tx.publishCredentials(&task) == -ESTALE);
		tx.finishPublication();
		REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Busy);
	};
	REQUIRE(tx.publishCredentials(&task) == 0);
	duringPublication = {};
	guard.lock();
	tx.finishPublication();
	REQUIRE(rival.begin(supervisor, otherImage, otherAttempt) == -ESTALE);
	REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Accepted);
	child->finishEnrolled();
	REQUIRE(image->trySealIdle());
	tx.finishPublication();
	REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Sealed);
	REQUIRE(task.publications == 1 && task.applied == 1 && !task.ordinary && retired == 1);
}

static void concurrentEnrollment() {
	auto image = std::make_shared<BlockingCancellationDomain>();
	auto branch = std::make_shared<BlockingCancellationDomain>(image);
	auto child = std::make_shared<BlockingCancellationDomain>(branch);
	std::atomic<bool> stop{false}, active{false}, exclusive{false};
	std::atomic<unsigned> accepted{0}, busy{0};
	std::thread observer([&] {
		while (!stop.load()) {
			auto result = child->tryEnroll();
			if (result == BlockingWorkAdmission::Busy) {
				++busy;
				continue;
			}
			REQUIRE(result == BlockingWorkAdmission::Accepted);
			active = true;
			REQUIRE(!exclusive.load());
			++accepted;
			active = false;
			child->finishEnrolled();
		}
	});
	while (!accepted.load()) std::this_thread::yield();
	for (unsigned i = 0; i < 500; ++i) {
		BlockingCancellationDomain::Pause pause;
		while (!pause.acquire(image)) std::this_thread::yield();
		exclusive = true;
		REQUIRE(!active.load() && !image->trySealIdle());
		if (!i) while (!busy.load()) std::this_thread::yield();
		exclusive = false;
	}
	stop = true;
	observer.join();
	REQUIRE(image->trySealIdle() && !branch->activity().outstanding && !child->activity().outstanding);
	BlockingCancellationDomain::Pause late;
	REQUIRE(!late.acquire(image) && child->tryEnroll() == BlockingWorkAdmission::Sealed);
}

static void publicationExclusion() {
	Process p;
	p.selected = true;
	auto domain = std::make_shared<Domain>();
	auto prepared = std::make_shared<PreparedExec>(PreparedExec{3, domain});
	prepared->supervisor = std::make_shared<Supervisor>();
	prepared->standardPlan = std::make_shared<ExecStandardPlan>(ExecStandardPlan{&p._rwlock});
	p._activeSelectedExec = prepared;
	Process::ExecRepairWork worker{p};
	// Even an accepting Process callback cannot authorize a supervised task
	// mutation without a Confirm receipt. The attempt must remain retryable.
	REQUIRE(p.completeExecReplacement(7, 3, &worker) == -EOPNOTSUPP);
	REQUIRE(!p.task.applied && !p.task.publications && !p.retired && !p.notifications);
	REQUIRE(p._execReplacementReady && p._activeSelectedExec == prepared && !domain->cancellations);
	prepared->standardConfirmation = std::make_shared<ExecStandardConfirmation>();
	// A selected supervised attempt cannot use the ordinary completion route.
	REQUIRE(p.completeExecReplacement(7, 3) == -EOPNOTSUPP);
	REQUIRE(!p.task.applied && !p.task.publications && !p.retired && !p.notifications);
	// A replacement task can have identical credentials. The verification
	// belongs to the original task even across an unlocked source check.
	Task replacement{&p._rwlock};
	duringVerification = [&] { p._dtapeTask = &replacement; };
	REQUIRE(p.completeExecReplacement(7, 3, &worker) == -ESTALE);
	duringVerification = {};
	REQUIRE(!replacement.applied && !replacement.publications && !replacement.refs);
	REQUIRE(!p.task.refs && !p.task.applied && !p.notifications && !p.retired);
	p._dtapeTask = &p.task;
	p.task.busy = true;
	REQUIRE(p.completeExecReplacement(7, 3, &worker) == -EAGAIN);
	REQUIRE(domain->tryEnroll() == BlockingWorkAdmission::Accepted);
	domain->finishEnrolled();
	p.task.busy = false;
	unsigned calls = 0;
	duringPublication = [&] {
		++calls;
		REQUIRE(p._activeExecAttempt == 3 && !p._execReplacementReady && p._activeSelectedExec == prepared);
		REQUIRE(p.completeExecReplacement(7, 3, &worker) == -EBUSY && p.cancelExecCheckout(7, 3) == -EBUSY);
		REQUIRE(p._blockingImageLifetime->tryEnroll() == BlockingWorkAdmission::Busy);
		REQUIRE(domain->tryEnroll() == BlockingWorkAdmission::Busy);
		REQUIRE(!domain->cancellations && !p.notifications);
	};
	REQUIRE(p.completeExecReplacement(7, 3, &worker) == 0);
	duringPublication = {};
	REQUIRE(calls == 1 && p.notifications == 1 && domain->cancellations == 1);
	REQUIRE(domain->tryEnroll() == BlockingWorkAdmission::Sealed);
	REQUIRE(p._blockingImageLifetime->tryEnroll() == BlockingWorkAdmission::Accepted);
	p._blockingImageLifetime->finishEnrolled();
}
static void lostPublicationReply(bool finalSend) {
	Process p;
	p.selected = true;
	auto domain = std::make_shared<Domain>();
	auto prepared = std::make_shared<PreparedExec>(PreparedExec{3, domain});
	prepared->supervisor = std::make_shared<Supervisor>();
	prepared->standardPlan = std::make_shared<ExecStandardPlan>(ExecStandardPlan{&p._rwlock});
	prepared->standardConfirmation = std::make_shared<ExecStandardConfirmation>();
	p._activeSelectedExec = prepared;
	auto child = std::make_shared<BlockingCancellationDomain>(p._blockingImageLifetime);
	Process::ExecRepairWork worker{p, finalSend ? 0 : -EPIPE, finalSend ? -EPIPE : 0};
	REQUIRE(p.completeExecReplacement(7, 3, &worker) == -EPIPE);
	REQUIRE(p.task.applied == 1 && p.task.publications == 1 && !p.notifications);
	REQUIRE(!p._execReplacementReady && p._activeExecAttempt == (finalSend ? 0 : 3));
	REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Sealed);
	REQUIRE(domain->tryEnroll() == BlockingWorkAdmission::Sealed);
	REQUIRE(p.completeExecReplacement(7, 3, &worker) == (finalSend ? -ESTALE : -EBUSY));
	REQUIRE(p.task.applied == 1 && p.task.publications == 1);
}

static void changedPublicationOwner() {
	Process p;
	p.selected = true;
	auto domain = std::make_shared<Domain>();
	auto prepared = std::make_shared<PreparedExec>(PreparedExec{3, domain});
	prepared->supervisor = std::make_shared<Supervisor>();
	prepared->standardPlan = std::make_shared<ExecStandardPlan>(ExecStandardPlan{&p._rwlock});
	prepared->standardConfirmation = std::make_shared<ExecStandardConfirmation>();
	p._activeSelectedExec = prepared;
	Process::ExecRepairWork worker{p};
	duringPublication = [&] {
		prepared->standardConfirmation = std::make_shared<ExecStandardConfirmation>();
	};
	REQUIRE(p.completeExecReplacement(7, 3, &worker) == -ESTALE);
	duringPublication = {};
	REQUIRE(p.task.applied == 1 && p.task.publications == 1 && !p.notifications);
	REQUIRE(!p._execReplacementReady && p._activeExecAttempt == 3);
	REQUIRE(domain->tryEnroll() == BlockingWorkAdmission::Sealed);
	REQUIRE(p._blockingImageLifetime->tryEnroll() == BlockingWorkAdmission::Sealed);
}

static void terminalRetirement() {
	struct Owner { ExecActivation::Gate gate{true}; };
	auto owner = std::make_shared<Owner>();
	auto image = std::make_shared<BlockingCancellationDomain>();
	auto attempt = std::make_shared<BlockingCancellationDomain>();
	auto child = std::make_shared<BlockingCancellationDomain>(image);
	{
		ExecActivation activation;
		REQUIRE(activation.begin(owner, image, attempt) == 0);
		REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Busy);
		activation.committedTerminal();
		REQUIRE(child->tryEnroll() == BlockingWorkAdmission::Sealed);
		REQUIRE(attempt->tryEnroll() == BlockingWorkAdmission::Sealed);
	}
	REQUIRE(image->tryEnroll() == BlockingWorkAdmission::Sealed);
	REQUIRE(attempt->tryEnroll() == BlockingWorkAdmission::Sealed);
	ExecActivation retry;
	REQUIRE(retry.begin(owner, image, attempt) == -ESTALE);
}

int main() {
	lostPublicationReply(false);
	lostPublicationReply(true);
	changedPublicationOwner();
	terminalRetirement();
	concurrentEnrollment();
	publicationExclusion();
	sessionlessSources();
	publicationControls();
	transactionControls();
	for (bool selected : {false,true}) {
		Process p;
		p.selected=selected;
		p.task.busy=true;
		p._activeExecImage.reset(new Filesystem::ReadableObject{&p._rwlock});
		auto domain=std::make_shared<Domain>();
		if (selected) p._activeSelectedExec.reset(new PreparedExec{3,domain});
		REQUIRE(p.completeExecReplacement(8,3)==-ESRCH);
		REQUIRE(p.completeExecReplacement(7,2)==-ESTALE);
		p._execPublication = std::make_shared<const ExecPublication>();
		REQUIRE(p.completeExecReplacement(7,3)==-EPERM && !p.task.waits && !p.retired && !p.notifications);
		p._execPublication.reset();
		if (selected) {
			auto plan = std::make_shared<ExecStandardPlan>(ExecStandardPlan{&p._rwlock, -ESTALE});
			p._activeSelectedExec->standardPlan = plan;
			REQUIRE(p.completeExecReplacement(7,3)==-ESTALE && !p.task.refs && !p.task.applied);
			REQUIRE(p._execReplacementReady && !p.retired && !p.notifications && !domain->cancellations);
			plan->error = 0;
			REQUIRE(p.completeExecReplacement(7,3)==-EAGAIN && !p.task.waits);
			p.task.busy=false; p.error=-ESTALE;
			REQUIRE(p.completeExecReplacement(7,3)==-ESTALE && !p.task.locked);
			REQUIRE(p._activeExecImage && p._activeSelectedExec && p._execReplacementReady);
			REQUIRE(!p.task.publications && !p.retired && !p.notifications && !domain->cancellations);
			REQUIRE(!p.task.applied);
			p.error=0;
			p.task.error=-ESTALE;
			REQUIRE(p.completeExecReplacement(7,3)==-ESTALE && !p.task.locked && p.task.applied==1);
			REQUIRE(!p.task.publications && !p.retired && !p.notifications && !domain->cancellations);
			p.task.error=0;
		}
		REQUIRE(p.completeExecReplacement(7,3)==0 && p.retired==1 && p.notifications==1);
		REQUIRE(!p._execReplacementReady && !p._activeExecImage && !p._activeSelectedExec);
		REQUIRE(p.task.ordinary==!selected && p.task.waits==!selected && p.task.publications==selected);
		REQUIRE(domain->cancellations==selected && p.task.refs==0);
		REQUIRE(p.completeExecReplacement(7,3)==-ESTALE && p.notifications==1);
	}
	for (bool cancel : {false,true}) {
		Process p;
		auto domain=std::make_shared<Domain>();
		p._pendingSelectedExec.reset(new PreparedExec{2,domain});
		p._pendingExecAttempts[2].reset(new Filesystem::ReadableObject{&p._rwlock});
		REQUIRE(p.cancelExecCheckout(7,3)==-EBUSY);
		p.noteExecFailed(1);
		REQUIRE(p._pendingSelectedExec && !domain->cancellations);
		if (cancel) REQUIRE(p.cancelExecCheckout(7,2)==0);
		else p.noteExecFailed(2);
		REQUIRE(!p._pendingSelectedExec && p._pendingExecAttempts.empty() && domain->cancellations==1);
		REQUIRE(p.cancelExecCheckout(7,2)==0 && domain->cancellations==1);
	}
}
