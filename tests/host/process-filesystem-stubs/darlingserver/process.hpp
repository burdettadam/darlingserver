#pragma once
// The actual new translation unit uses this bounded Process/Thread container.
// It retains production method declarations, state, resolver, authority and
// credential implementation. Registry/native task lifetime are explicit seams.
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/filesystem-process-state.hpp>
#include <darlingserver/recorded-regular-stat.h>
#include <darlingserver/fork-reservation.hpp>
#include <darlingserver/ordinary-fork.hpp>
#include <darlingserver/readable-object.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/exec-admission.hpp>
#include <darlingserver/exec-publication.hpp>
#include <darlingserver/exec-supervisor.hpp>
#include <darlingserver/exec-transaction.hpp>
#include <darlingserver/exec-routing.hpp>
#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/utility.hpp>
#include <atomic>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <unistd.h>

extern thread_local unsigned processLockDepth;
extern thread_local unsigned credentialLockDepth;
extern std::atomic<unsigned> lockedAllocations, lockedNativeCalls, lockedReleases, lockedWaits;
inline bool dtape_task_allows_external_observers(const dtape_task_t* task) {
    return task && !task->restricted_observers;
}
void dtape_task_retain(dtape_task_t*);
void dtape_task_release(dtape_task_t*);

namespace DarlingServer {
class StartupFilesystem;
class SupervisorStandardObservation;
class ExecStandardPlan;
namespace CodeSigning { struct Image; }
using EternalID = uint64_t;
constexpr EternalID EternalIDInvalid = std::numeric_limits<EternalID>::max();
class Process: public std::enable_shared_from_this<Process> {
public:
	using ExecAttemptID = uint64_t;
	mutable ObservedMutex _rwlock;
	dtape_task_t* _dtapeTask = nullptr;
	std::shared_ptr<FD> _pidfd, lifetimeWriter;
	std::shared_ptr<OrdinaryForks> _ordinaryForks;
	uint64_t _ordinaryForkOperation = 0;
	bool _dead = false;
	std::shared_ptr<BlockingCancellationDomain> _blockingImageLifetime = std::make_shared<BlockingCancellationDomain>();
	std::shared_ptr<BlockingCancellationDomain> _blockingImageDomain = std::make_shared<BlockingCancellationDomain>(_blockingImageLifetime);
	static int _nativeWorkStatus(const NativeWorkOutcome& outcome, int publicationStatus) noexcept;
	using dtape_spawn_port_actions_t = int;
	uint64_t _execSpawnAttempt = 0;
	int* _discardSpawnExecOptionsLocked() { return nullptr; }
	static void dtape_spawn_port_actions_destroy(int*) {}
	uint64_t identity = 7, _lastExecAttempt = 0, _execImageSequence = 0, _activeExecAttempt = 0;
	pid_t nativeID = 1901;
	uint64_t namespaceID = 1;
	enum class Architecture { i386 = dserver_rpc_architecture_i386, x86_64 = dserver_rpc_architecture_x86_64 };
	Architecture _architecture = Architecture::x86_64;
	enum class ForkCheckinState { NotForkChild, Pending, Complete };
	ForkCheckinState _forkCheckinState = ForkCheckinState::NotForkChild;
	bool _execReplacementReady = false;
	dserver_cs_state_t _csState{};
	std::shared_ptr<const CodeSigning::Image> _csImage;
	bool _csMayRegister = false;
	unsigned execNotifications = 0;
	std::shared_ptr<Filesystem::ReadableObject> _activeExecImage;
	std::shared_ptr<const ExecPublication> _execPublication;
	// This fixture has no signing provider. Refuse all protected images.
	bool _publicationAcceptedLocked() const { return !_execPublication; }
	std::unordered_map<ExecAttemptID, std::shared_ptr<const Filesystem::ReadableObject>> _pendingExecAttempts;
	std::unordered_map<uint64_t, std::weak_ptr<Thread>> _threads;
	std::vector<uint32_t> _groups;

	// Unpublished owner only. No Process registry or Thread is created.
	struct PendingRegistration {
		std::shared_ptr<Process> _process;
		bool _forkChild;
		uint64_t _forkParentNSID;
		bool _initializationAttempted = false;
		bool _committed = false;
	};
    // This fixture has no process registry or parent check-in waiter.
    int notifyCheckin(Architecture, bool, bool) { return -EOPNOTSUPP; }
    bool _blockingImageWorkCurrentLocked(const BlockingWorkProvenance&) const noexcept;
    std::shared_ptr<FD> _execPidfd;
    std::weak_ptr<Process> _parentProcess;
    ExecAttemptID _forkWaitGeneration = 0, _forkParentWaitGeneration = 0;
    static std::shared_ptr<const StartupFilesystemIdentity> captureMarker();
#include PROCESS_FILESYSTEM_DECLARATIONS

	explicit Process(dtape_task_t* task = nullptr): _dtapeTask(task) {
		int descriptors[2]; if (pipe(descriptors)) std::abort();
		_pidfd = std::make_shared<FD>(descriptors[0]); lifetimeWriter = std::make_shared<FD>(descriptors[1]);
	}
	uint64_t eternalID() const { return identity; }
	pid_t id() const { return nativeID; }
	uint64_t nsid() const { return namespaceID; }
	static uint64_t operationImageSequence(const Filesystem::ProcessOperation& operation) { return operation.imageSequence; }
	static uint64_t operationAdmissionSequence(const Filesystem::ProcessOperation& operation) { return operation.execSequence; }
	void _notifyListeningKqchannels(uint32_t, int64_t, ExecAttemptID) { ++execNotifications; }
	struct ExecRepairWork;
	int dispatchExecCompletion(std::shared_ptr<Thread>, uint64_t, ExecAttemptID);
	int completeExecReplacement(uint64_t processIdentity, ExecAttemptID attempt, ExecRepairWork* = nullptr);
	int cancelExecCheckout(uint64_t processIdentity, ExecAttemptID attempt);
	void noteExecFailed(ExecAttemptID attempt);
	int tryCaptureForkCredentials(std::shared_ptr<const ForkCredentials>& output,
			const std::shared_ptr<Thread>& caller = {});
	std::shared_ptr<Thread> addThread(uint64_t nsid = 1, uint64_t eid = 11) {
		auto thread = std::make_shared<Thread>(); thread->nativeNamespaceID = nsid; thread->identity = eid;
		thread->nativeID = nativeID;
		thread->_process = weak_from_this();
		thread->_registeredWithProcess = !thread->_process.expired();
		std::unique_lock lock(_rwlock); _threads[nsid] = thread; return thread;
	}
	bool closeOnExec(const Filesystem::DevelopmentHandle& handle) {
		std::shared_lock lock(_rwlock);
		for (const auto& entry : _developmentFilesystem->handles)
			if (entry.serial == handle.serial) return entry.closeOnExec;
		return false;
	}
	// Retirement-only seam: attach an inert pipe to an already admitted
	// ordinary development entry. This supplies no startup identity or Server
	// monitor, and readonly transport must still reject the entire fixture.
	FD retirementOnlyLease(const Filesystem::DevelopmentHandle& handle) {
		FD writer;
		auto pipe = InertPipe::create(writer);
		auto lease = std::shared_ptr<Filesystem::ReadonlyDescriptorLease>(
			new Filesystem::ReadonlyDescriptorLease(std::move(pipe)));
		std::unique_lock lock(_rwlock);
		for (auto& entry : _developmentFilesystem->handles) {
			if (entry.serial == handle.serial && !entry.reserved && entry.description && !entry.lease) {
				entry.lease = std::move(lease);
				return writer;
			}
		}
		std::abort();
	}
	// A directory retirement control uses the same real object/table/lease
	// owners, but still supplies no selected startup identity or image owner.
	FD retirementOnlyDirectoryLease(const Filesystem::DevelopmentHandle& handle,
		std::weak_ptr<Filesystem::DirectoryOpenDescription>& observed) {
		FD writer;
		auto pipe = InertPipe::create(writer);
		auto lease = std::shared_ptr<Filesystem::ReadonlyDescriptorLease>(
			new Filesystem::ReadonlyDescriptorLease(std::move(pipe)));
		auto directory = std::shared_ptr<Filesystem::DirectoryOpenDescription>(new Filesystem::DirectoryOpenDescription);
		std::unique_lock lock(_rwlock);
		for (auto& entry : _developmentFilesystem->handles) {
			if (entry.serial == handle.serial && !entry.reserved && entry.object && !entry.description && !entry.lease) {
				entry.lease = std::move(lease);
				entry.directoryDescription = directory;
				observed = directory;
				return writer;
			}
		}
		std::abort();
	}
	void dispatchRetirementOnlyHangup() {
		std::shared_ptr<Filesystem::ReadonlyDescriptorLease> lease;
		{
			std::shared_lock lock(_rwlock);
			for (const auto& entry : _developmentFilesystem->handles)
				if (entry.lease) { lease = entry.lease; break; }
		}
		if (lease) _retireReadonlyFilesystemLease(lease);
	}
	// Component-only directory descriptions and prepared-state access. These
	// do not populate a selected lease or synthesize startup admission.
	static std::shared_ptr<Filesystem::DirectoryOpenDescription> directoryDescriptionControl() {
		return std::shared_ptr<Filesystem::DirectoryOpenDescription>(new Filesystem::DirectoryOpenDescription);
	}
	static void directoryOperationControl(Filesystem::ProcessOperation& operation,
		std::shared_ptr<Filesystem::DirectoryOpenDescription> description) {
		operation.directoryDescription = std::move(description);
	}
	static int directoryEntriesControl(Filesystem::ProcessOperation& operation, size_t limit,
		std::vector<Filesystem::ReadonlyDirectoryEntry>& output, uint64_t& total) {
		return operation.session->authority.directoryEntries(operation.object, 0, limit, output, total);
	}
	static bool tryDirectoryDescriptionLock(Filesystem::DirectoryOpenDescription& description) {
		std::unique_lock lock(description._mutex, std::try_to_lock);
		return lock.owns_lock();
	}
	class PreparedDirectoryControl {
		Filesystem::DirectoryOpenDescription::PreparedOperation _prepared;
	public:
		explicit PreparedDirectoryControl(Filesystem::DirectoryOpenDescription& description): _prepared(description) {}
		int prepare(Filesystem::FilesystemAuthority& authority, const Filesystem::RecordedReference& object,
			uint32_t layout, uint64_t requested, std::vector<uint8_t>& output) {
			return _prepared.prepare(authority, object, layout, requested, output);
		}
		int seek(Filesystem::FilesystemAuthority& authority, const Filesystem::RecordedReference& object,
			int64_t offset, Filesystem::SeekOrigin origin, uint64_t& output) {
			return _prepared.seek(authority, object, offset, origin, output);
		}
		int records(size_t count, int error = 0) noexcept { return _prepared.acceptRecords(count, error); }
		int base(size_t count, int error = 0) noexcept { return _prepared.acceptBase(count, error); }
		int commit() noexcept { return _prepared.commit(); }
	};
	// Retirement-only seam, parallel to the lease seam above. The real native
	// component is created by the Server-side owner; no startup identity is
	// supplied and successful selected-session routing is not modeled here.
	std::weak_ptr<NativePipe> retirementOnlyNativePipe(const Filesystem::DevelopmentHandle& handle,
		FD& reader, FD& writer) {
		auto pipe = NativePipe::create(reader, writer);
		std::weak_ptr<NativePipe> weak = pipe;
		Filesystem::RecordedReference retiredObject;
		std::shared_ptr<Filesystem::RegularOpenDescription> retiredDescription;
		{
			std::unique_lock lock(_rwlock);
			for (auto& entry : _developmentFilesystem->handles) {
				if (entry.serial != handle.serial || entry.reserved || entry.lease || entry.nativePipe) continue;
				std::swap(retiredObject, entry.object); retiredDescription.swap(entry.description);
				entry.nativePipe = std::move(pipe);
				return weak;
			}
		}
		std::abort();
	}
	// Retained-resource seam only: this supplies no startup identity, native
	// slot installation, selected route or credential-transition authority.
	void retirementOnlyNativeNull(std::shared_ptr<const NativeNull> resource) {
		std::unique_lock lock(_rwlock);
		if (!_developmentFilesystem || _developmentFilesystem->startupNull || !resource) std::abort();
		_developmentFilesystem->startupNull = std::move(resource);
	}
	// Host-only observation. The marker never enters a production startup
	// constructor or supplies an installation grant.
	void captureOnlyOrigin(const std::shared_ptr<const StartupFilesystemIdentity>& marker) {
		std::unique_lock lock(_rwlock);
		_developmentFilesystem->startupIdentity = marker;
	}
	bool matchesCapturedContext(const std::shared_ptr<const Filesystem::ProcessState>& saved,
		const std::shared_ptr<Thread>& caller) {
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(caller->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (!saved || saved == _developmentFilesystem ||
			saved->startupIdentity != _developmentFilesystem->startupIdentity ||
			saved->startupNull != _developmentFilesystem->startupNull) return false;
		for (const auto& slot : saved->threadDirectories)
			if (slot.identity || !slot.thread.expired()) return false;
		Filesystem::RecordedStatus before{}, after{}, base{};
		auto authority = _developmentFilesystem->authority;
		auto selected = _filesystemContextLocked(caller).currentDirectory();
		auto original = _developmentFilesystem->context.currentDirectory();
		threadLock.unlock(); lock.unlock();
		return !authority.status(selected, before) &&
			!authority.status(saved->context.currentDirectory(), after) &&
			!authority.status(original, base) &&
			before.key == after.key && !(before.key == base.key);
	}
	int stagedNativePipeRefusal(const std::shared_ptr<Thread>& thread, const std::function<void()>& between,
		FD& reader, FD& writer) {
		Filesystem::ProcessOperation operation;
		if (int error = _selectDevelopmentFilesystem(thread, nullptr, operation); error) return error;
		size_t slot; uint64_t serial;
		if (int error = _reserveDevelopmentHandle(operation, slot, serial); error) return error;
		FD preparedReader, preparedWriter;
		auto pipe = NativePipe::create(preparedReader, preparedWriter);
		between();
		Filesystem::DevelopmentHandle internal;
		int status = _completeDevelopmentHandle(operation, slot, serial, {}, {}, true, 0, internal, {}, std::move(pipe));
		if (status) return status;
		reader = std::move(preparedReader); writer = std::move(preparedWriter);
		return 0;
	}
	// Stage a real shared-description operation, then exercise the production
	// publication refusal. This deliberately does not supply a startup identity
	// or test successful transport admission; the actual Server fixture does.
	int stagedReadonlyRefusal(const std::shared_ptr<Thread>& thread,
		const Filesystem::DevelopmentHandle& handle, int action,
		const std::function<void()>& between, std::vector<uint8_t>& output, uint64_t& offset) {
		Filesystem::ProcessOperation operation;
		if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
		Filesystem::RegularOpenDescription::PreparedOperation prepared(*operation.description);
		std::vector<uint8_t> bytes;
		uint64_t next = 0;
		int error = action == 0 ? prepared.prepareRead(2, bytes) : action == 1 ?
			prepared.seek(7, Filesystem::SeekOrigin::Begin, next) :
			prepared.setFlags(Filesystem::DescriptionFlags::Append);
		if (error) return error;
		if (action == 0 && (error = prepared.acceptRead(bytes.size()))) return error;
		between();
		if (int error = _commitReadonlyFilesystemDescription(operation, prepared); error) return error;
		if (action == 0) output.swap(bytes);
		if (action == 1) offset = next;
		return 0;
	}
	// Test-only access to the private production operation on an actually
	// admitted description. Source reads are native; accepted counts are
	// injected by controls and supply no guest-memory or transport evidence.
	class PreparedDescriptionControl {
		Filesystem::RegularOpenDescription::PreparedOperation _prepared;
	public:
		explicit PreparedDescriptionControl(Filesystem::RegularOpenDescription& description): _prepared(description) {}
		int prepareRead(size_t size, std::vector<uint8_t>& output) { return _prepared.prepareRead(size, output); }
		int acceptRead(size_t size) noexcept { return _prepared.acceptRead(size); }
		int seek(int64_t offset, Filesystem::SeekOrigin origin, uint64_t& output) { return _prepared.seek(offset, origin, output); }
		int status(Filesystem::OpenDescriptionStatus& output) const { return _prepared.status(output); }
		int setFlags(Filesystem::DescriptionFlags flags) { return _prepared.setFlags(flags); }
		// Seed only the new initial open status. Subsequent old status, read
		// and mutation calls remain the actual production methods.
		void initialNonblocking(bool value) { _prepared._description._nonblocking = value; }
		bool nonblocking() const { return _prepared._description._nonblocking; }
		void commit() noexcept { _prepared.commit(); }
	};
	int withPreparedDescription(const std::shared_ptr<Thread>& thread,
		const Filesystem::DevelopmentHandle& handle, const std::function<void(PreparedDescriptionControl&)>& control) {
		Filesystem::ProcessOperation operation;
		if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
		if (!operation.description) return -EBADF;
		PreparedDescriptionControl prepared(*operation.description);
		control(prepared);
		return 0;
	}
	int tryDescriptionLock(const std::shared_ptr<Thread>& thread,
		const Filesystem::DevelopmentHandle& handle, bool& acquired) {
		Filesystem::ProcessOperation operation;
		if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
		if (!operation.description) return -EBADF;
		std::unique_lock lock(operation.description->_mutex, std::try_to_lock);
		acquired = lock.owns_lock();
		return 0;
	}
	void exhaustHandleIDs() {
		std::unique_lock lock(_rwlock); _developmentFilesystem->lastHandle = std::numeric_limits<uint64_t>::max();
	}
	Filesystem::OperationCredentials sampled(const Filesystem::ProcessOperation& operation) { return operation.credentials; }
	int capturedRead(Filesystem::ProcessOperation& operation, std::vector<uint8_t>& output) {
		return operation.session->authority.read(operation.object, 0, 100, output);
	}
	int capturedStatus(Filesystem::ProcessOperation& operation, Filesystem::RecordedStatus& output) {
		return operation.session->authority.status(operation.object, output);
	}
	int capturedDirectoryRead(Filesystem::ProcessOperation& operation, Filesystem::RecordedReference& output) {
		return operation.session->authority.openDirectoryRetained(operation.object, operation.credentials, output);
	}
	int capturedPathRead(Filesystem::ProcessOperation& operation, const std::string& path, std::vector<uint8_t>& output) {
		Filesystem::RecordedReference object;
		int error = Filesystem::PathResolver(operation.context).open(path, operation.credentials,
			Filesystem::DataAccess::Read, Filesystem::PathFinalSymlink::Follow, object);
		return error ? error : operation.session->authority.read(object, 0, 100, output);
	}
};

// The ordinary component adapter has no selected image/signing admission.
inline int Process::_execPreparationStatusLocked(ExecAttemptID id) const { return _execCompletionStatusLocked(id); }
inline int Process::_execCompletionStatusLocked(ExecAttemptID) const { return -EOPNOTSUPP; }
}
