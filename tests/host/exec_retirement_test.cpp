// Compile the same completion and cancellation bodies as the filesystem suite.
// Synthetic owners exercise ordering only. No native or guest ID changes.
#include "../../internal-include/darlingserver/exec-publication.hpp"
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <cstdlib>
#define REQUIRE(expr) do { if (!(expr)) std::abort(); } while (0)
namespace DarlingServer {
enum class NativeWorkStop { None, TimedOut };
struct NativeWorkOutcome { int error; NativeWorkStop stop; };
enum class BlockingCancellationReason { AttemptRetired };
struct Lock {
	bool held = false;
	void lock() { REQUIRE(!held); held = true; }
	void unlock() { REQUIRE(held); held = false; }
};
struct Task {
	Lock* owner;
	bool busy = false, locked = false;
	int refs = 0, waits = 0, ordinary = 0, publications = 0;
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
void dtape_task_publish_credentials(Task* t) { REQUIRE(!t->locked && !t->owner->held); ++t->publications; }
namespace Filesystem {
struct ProcessState { struct RetiredEntries {}; };
struct ReadableObject { Lock* owner; ~ReadableObject() { REQUIRE(!owner->held); } };
}
struct Memory { bool matches(uint64_t id, uint64_t seq) { return id==7 && seq==3; } };
struct Domain {
	int cancellations = 0;
	void requestCancellation(BlockingCancellationReason) { ++cancellations; }
};
struct ExecStandardPlan {
	Lock* owner;
	int error = 0;
	int verifySourceFlags() const {
		REQUIRE(!owner->held);
		return error;
	}
};
struct PreparedExec {
	uint64_t attempt;
	std::shared_ptr<Domain> blockingDomain;
	std::shared_ptr<const ExecStandardPlan> standardPlan{};
};
constexpr int NOTE_EXEC = 1;
struct Process {
	using ExecAttemptID = uint64_t;
	Lock _rwlock;
	Task task{&_rwlock};
	Task* _dtapeTask = &task;
	bool _dead=false, _execReplacementReady=true, selected=false;
	std::shared_ptr<Filesystem::ProcessState> _developmentFilesystem = std::make_shared<Filesystem::ProcessState>();
	uint64_t _lastExecAttempt=3, _activeExecAttempt=3, _execImageSequence=3;
	std::shared_ptr<Memory> _imageMemory = std::make_shared<Memory>();
	std::shared_ptr<const Filesystem::ReadableObject> _activeExecImage;
	std::shared_ptr<const ExecPublication> _execPublication;
	bool _publicationAcceptedLocked() const { return !_execPublication; }
	std::shared_ptr<PreparedExec> _activeSelectedExec, _pendingSelectedExec;
	std::unordered_map<uint64_t,std::shared_ptr<const Filesystem::ReadableObject>> _pendingExecAttempts;
	int error=0, applied=0, retired=0, notifications=0;
	uint64_t eternalID() const { return 7; }
	bool _hasSelectedStartupFilesystemLocked() { return selected; }
	int _selectedExecCompletionStatusLocked(uint64_t) { return 0; }
	int _applySelectedExecCredentialsLocked(uint64_t id, bool& publish) {
		REQUIRE(id==3 && task.locked && _rwlock.held);
		++applied; publish=true; return error;
	}
	void _completeDevelopmentFilesystemExecLocked(Filesystem::ProcessState::RetiredEntries&) {
		REQUIRE(task.locked && _rwlock.held); ++retired;
	}
	void _notifyListeningKqchannels(int event,int,uint64_t id) {
		REQUIRE(event==NOTE_EXEC && id==3 && !_rwlock.held && !task.locked); ++notifications;
	}
	int _nativeWorkStatus(const NativeWorkOutcome&,int) noexcept;
	int completeExecReplacement(uint64_t,ExecAttemptID);
	int cancelExecCheckout(uint64_t,ExecAttemptID);
	void noteExecFailed(ExecAttemptID);
};
}
using namespace DarlingServer;
#include PROCESS_FILESYSTEM_LIFECYCLE
int main() {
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
			REQUIRE(p.completeExecReplacement(7,3)==-ESTALE && !p.task.refs && !p.applied);
			REQUIRE(p._execReplacementReady && !p.retired && !p.notifications && !domain->cancellations);
			plan->error = 0;
			REQUIRE(p.completeExecReplacement(7,3)==-EAGAIN && !p.task.waits);
			p.task.busy=false; p.error=-ESTALE;
			REQUIRE(p.completeExecReplacement(7,3)==-ESTALE && !p.task.locked);
			REQUIRE(p._activeExecImage && p._activeSelectedExec && p._execReplacementReady);
			REQUIRE(!p.task.publications && !p.retired && !p.notifications && !domain->cancellations);
			p.error=0;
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
