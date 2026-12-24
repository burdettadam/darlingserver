#include <darlingserver/process.hpp>
#include <darlingserver/recorded-stat-projection.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/ordinary-fork.hpp>
#ifdef DARLING_TEST_FORK_BIRTH
#include <darlingserver/native-fork-birth.hpp>
#endif
#include <darlingserver/exec-standard-descriptors.hpp>
#include <darlingserver/exec-startup.h>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <limits>
#include <new>
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/credential-projection.hpp>
#include <sys/stat.h>

using namespace DarlingServer::Filesystem;

int DarlingServer::Process::_prepareSelectedForkChannels(uint64_t issuer, int initial, int replacement,
	std::shared_ptr<ForkReservation> reservation, uint64_t& operation) {
	// Called under the parent's Process lock by its exact registered Thread.
	if (!issuer || !reservation || initial < 0 || replacement < 0 || initial == replacement ||
		!_developmentFilesystem || !_developmentFilesystem->startupIdentity ||
		!_replacementImageMemoryCapture || !_pidfd || _dead) {
#ifdef DARLING_TEST_FORK_BIRTH
		std::fprintf(stderr, "Selected fork Server prepare guard: issuer=%d reservation=%d channels=%d filesystem=%d startup=%d replacement=%d lifetime=%d alive=%d\n",
			issuer != 0, static_cast<bool>(reservation), initial >= 0 && replacement >= 0 && initial != replacement,
			static_cast<bool>(_developmentFilesystem), _developmentFilesystem && static_cast<bool>(_developmentFilesystem->startupIdentity),
			static_cast<bool>(_replacementImageMemoryCapture), static_cast<bool>(_pidfd), !_dead);
		if (!issuer || !reservation || initial < 0 || replacement < 0 || initial == replacement) return -EINVAL;
		if (!_developmentFilesystem) return -ENXIO;
		if (!_developmentFilesystem->startupIdentity) return -ENODATA;
		if (!_replacementImageMemoryCapture) return -ENOMSG;
		if (!_pidfd || _dead) return -ESRCH;
#endif
		return -EOPNOTSUPP;
	}
	if (_selectedForkChannels.size() >= 1024) return -EAGAIN;
	auto supervisor = _replacementImageMemoryCapture;
	const auto& identity = supervisor->_supervisor;
	if (int error = InitialImageMemoryCapture::prepareChannel(initial, identity)) return error;
	if (int error = InitialImageMemoryCapture::prepareChannel(replacement, identity)) return error;
	struct stat first{}, second{}, original{};
	if (fstat(initial, &first) || fstat(replacement, &second)) return -errno;
	if (first.st_dev == second.st_dev && first.st_ino == second.st_ino) return -EINVAL;
	{
		std::unique_lock lock(supervisor->_mutex, std::try_to_lock);
		if (!lock) return -EAGAIN;
		if (supervisor->_channel.fd() < 0 || supervisor->_channelError ||
			supervisor->_nativeProcess != id() || supervisor->_processIdentity != eternalID()) return -ESTALE;
		if (fstat(supervisor->_channel.fd(), &original)) return -errno;
		if ((first.st_dev == original.st_dev && first.st_ino == original.st_ino) ||
			(second.st_dev == original.st_dev && second.st_ino == original.st_ino)) return -EINVAL;
	}
	FD firstCopy(fcntl(initial, F_DUPFD_CLOEXEC, 0));
	if (firstCopy.fd() < 0) return -errno;
	FD secondCopy(fcntl(replacement, F_DUPFD_CLOEXEC, 0));
	if (secondCopy.fd() < 0) return -errno;
	// Keep this opt-in operation space disjoint from ordinary fork IDs.
	static std::atomic<uint64_t> next{uint64_t{1} << 63};
	const uint64_t id = next.fetch_add(1);
	if (!id) return -EOVERFLOW;
	try {
		_selectedForkChannels.emplace(id, SelectedForkChannels{issuer,
			std::make_shared<FD>(std::move(firstCopy)),
			std::make_shared<FD>(std::move(secondCopy)), _pidfd, std::move(reservation)});
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	operation = id;
	return 0;
}

int DarlingServer::Process::_cancelSelectedForkChannels(uint64_t issuer, uint64_t operation) {
	auto it = _selectedForkChannels.find(operation);
	if (it == _selectedForkChannels.end() || it->second.issuer != issuer) return -ESRCH;
#ifdef DARLING_TEST_FORK_BIRTH
	if (it->second.birth) it->second.birth->cancel();
	if (_ordinaryForks) _ordinaryForks->cancel(issuer, operation);
#endif
	_selectedForkChannels.erase(it);
	return 0;
}

void DarlingServer::Process::_retireSelectedForkChannels(uint64_t issuer) noexcept {
	for (auto it = _selectedForkChannels.begin(); it != _selectedForkChannels.end();) {
		if (it->second.issuer == issuer) {
#ifdef DARLING_TEST_FORK_BIRTH
			if (it->second.birth) it->second.birth->cancel();
			if (_ordinaryForks) _ordinaryForks->cancel(issuer, it->first);
#endif
			it = _selectedForkChannels.erase(it);
		}
		else ++it;
	}
}
#ifdef DARLING_TEST_FORK_BIRTH
int DarlingServer::Process::_armSelectedForkBirth(uint64_t issuer, uint64_t operation,
	std::shared_ptr<NativeForkBirth> birth) {
	auto it = _selectedForkChannels.find(operation);
	if (it == _selectedForkChannels.end() || it->second.issuer != issuer || !birth || it->second.birth)
		return -ESRCH;
	if (!_ordinaryForks) _ordinaryForks = std::make_shared<OrdinaryForks>();
	if (int error = _ordinaryForks->adoptSelected(issuer, operation, birth)) return error;
	it->second.birth = std::move(birth);
	return 0;
}

std::shared_ptr<DarlingServer::NativeForkBirth> DarlingServer::Process::_selectedForkObserver(
	uint64_t issuer, uint64_t operation) const {
	auto it = _selectedForkChannels.find(operation);
	return it == _selectedForkChannels.end() || it->second.issuer != issuer ? nullptr : it->second.birth;
}
#endif

namespace {
bool sameThreadOwner(const std::weak_ptr<DarlingServer::Thread>& recorded,
	const std::shared_ptr<DarlingServer::Thread>& selected) {
	// Comparing ownership never creates the last strong reference to an
	// unrelated Thread while the Process lock is held.
	return !recorded.owner_before(selected) && !selected.owner_before(recorded);
}

const DevelopmentHandle* relativeAnchor(const std::string& path, const DevelopmentHandle* directory) {
	return !path.empty() && path.front() == '/' ? nullptr : directory;
}
}

int DarlingServer::Process::_filesystemAdmissionStatusLocked() const {
	if (_dead || !_dtapeTask || !_pidfd || eternalID() == EternalIDInvalid) return -ESRCH;
	if (int error = processLifetimeStatus(_pidfd->fd()); error) return error;
	// A checkout may not have registered its replacement yet. Refuse both
	// stages until the exact successful completion publishes descriptor state.
	if (!_pendingExecAttempts.empty() || _activeExecAttempt != 0) return -EBUSY;
	return 0;
}

bool DarlingServer::Process::_hasSelectedStartupFilesystemLocked() const noexcept {
	return _developmentFilesystem && static_cast<bool>(_developmentFilesystem->startupIdentity);
}

int ExecStandardDescriptors::observe(const std::array<DarlingServer::FD, count>& descriptors,
	const std::array<uint32_t, count>& flags, Observation& output) noexcept {
	Observation candidate;
	for (size_t index = 0; index < count; ++index) {
		const int descriptor = descriptors[index].fd();
		if (!dserver_exec_standard_descriptor_valid(descriptor, flags[index])) return -EINVAL;
		auto& slot = candidate.slots[index];
		slot.descriptorFlags = flags[index];
		if (descriptor == -1) continue;
		struct stat metadata{};
		int result;
		do { result = fstat(descriptor, &metadata); } while (result < 0 && errno == EINTR);
		if (result < 0) return -errno;
		do { result = fcntl(descriptor, F_GETFL); } while (result < 0 && errno == EINTR);
		if (result < 0) return -errno;
		slot.open = true;
		slot.statusFlags = result;
		slot.device = metadata.st_dev;
		slot.inode = metadata.st_ino;
		slot.mode = metadata.st_mode;
		slot.specialDevice = metadata.st_rdev;
	}
	output = candidate;
	return 0;
}

bool ExecStandardDescriptors::sameObservation(const ExecStandardDescriptors& other) const noexcept {
	if (!matches(other._session, other._process, other._attachment, other._image, other._attempt)) return false;
	for (size_t index = 0; index < count; ++index) {
		const auto& left = _slots[index];
		const auto& right = other._slots[index];
		if (left.native.open != right.native.open || left.native.descriptorFlags != right.native.descriptorFlags ||
			left.native.statusFlags != right.native.statusFlags || left.native.device != right.native.device ||
			left.native.inode != right.native.inode || left.native.mode != right.native.mode ||
			left.native.specialDevice != right.native.specialDevice ||
			left.kind != right.kind || left.access != right.access || left.serial != right.serial ||
			bool(left.object) != bool(right.object) || left.description != right.description ||
			left.directoryDescription != right.directoryDescription || left.lease != right.lease ||
			left.nativePipe != right.nativePipe || left.nativeNull != right.nativeNull) return false;
	}
	return true;
}

int DarlingServer::Process::_captureExecStandardDescriptorsLocked(
	const ExecStandardDescriptors::Observation& observed, ExecAttemptID attempt,
	ExecStandardDescriptors& output) const noexcept {
	// The caller already holds the exact startup phase's Process/Thread locks
	// and has revalidated source, session, image, attempt and credentials. This
	// helper classifies that table without waiting, syscalls or new allocations.
	if (_dead || !_dtapeTask || eternalID() == EternalIDInvalid) return -ESRCH;
	if (!_developmentFilesystem || !attempt) return -EINVAL;
	if (output.captured()) return -EALREADY;
	for (const auto& slot : observed.slots) {
		if (!dserver_exec_standard_descriptor_valid(slot.open ? 0 : -1, slot.descriptorFlags)) return -EINVAL;
		if (!slot.open && (slot.statusFlags || slot.device || slot.inode || slot.mode || slot.specialDevice)) return -EINVAL;
	}
	output._session = _developmentFilesystem;
	output._process = eternalID();
	output._attachment = _developmentFilesystem->attachment;
	output._image = _execImageSequence;
	output._attempt = attempt;
	for (size_t index = 0; index < ExecStandardDescriptors::count; ++index) {
		auto& target = output._slots[index];
		target.native = observed.slots[index];
		if (!target.native.open) continue;
		target.kind = ExecStandardDescriptors::Kind::UnsupportedNative;
		if (_developmentFilesystem->startupNull && _developmentFilesystem->startupNull->matches(
			target.native.device, target.native.inode, target.native.mode, target.native.specialDevice,
			target.native.statusFlags)) {
			target.kind = ExecStandardDescriptors::Kind::NativeNull;
			target.nativeNull = _developmentFilesystem->startupNull;
			target.access = DarlingServer::NativePipe::readAccess | DarlingServer::NativePipe::writeAccess;
			continue;
		}
		// Native files and foreign pipes remain ordinary inherited descriptors;
		// no fallback source or authority is invented from their native metadata.
		if (!S_ISFIFO(target.native.mode) || (target.native.statusFlags & O_PATH)) continue;
		const int direction = target.native.statusFlags & O_ACCMODE;
		const uint32_t access = direction == O_RDONLY ? DarlingServer::NativePipe::readAccess :
			direction == O_WRONLY ? DarlingServer::NativePipe::writeAccess : 0;
		for (const auto& entry : _developmentFilesystem->handles) {
			if (entry.reserved) continue;
			if (entry.nativePipe && entry.nativePipe->matches(target.native.device, target.native.inode)) {
				if (access && (entry.nativePipeAccess & access)) {
					target.kind = ExecStandardDescriptors::Kind::NativePipe;
					target.nativePipe = entry.nativePipe;
					target.access = access;
					target.serial = entry.serial;
				}
				break;
			}
			if (entry.lease && entry.lease->_pipe->matches({target.native.device, target.native.inode})) {
				if (direction == O_WRONLY && entry.object &&
					(bool(entry.description) != bool(entry.directoryDescription))) {
					target.kind = ExecStandardDescriptors::Kind::ReadonlyLease;
					target.object = entry.object;
					target.description = entry.description;
					target.directoryDescription = entry.directoryDescription;
					target.lease = entry.lease;
					target.access = entry.description ? DarlingServer::NativePipe::readAccess : 0;
					target.serial = entry.serial;
				}
				break;
			}
		}
	}
	return 0;
}

// Both locks are held and the caller has passed _filesystemThreadMatchesLocked.
const PathContext& DarlingServer::Process::_filesystemContextLocked(const std::shared_ptr<Thread>& caller) const {
	for (const auto& directory : _developmentFilesystem->threadDirectories) {
		if (directory.identity == caller->eternalID() && sameThreadOwner(directory.thread, caller))
			return directory.context;
	}
	return _developmentFilesystem->context;
}

int DarlingServer::Process::_captureDevelopmentFilesystemForForkLocked(std::shared_ptr<const ProcessState>& output,
	const std::shared_ptr<Thread>& caller) {
	// A credential-only fork must observe the same exit and exec barriers
	// before reading the task, even when no directory table is attached.
	if (int error = _filesystemAdmissionStatusLocked(); error) return error;
	if (!_developmentFilesystem) return caller ? -ENXIO : 0;
	if (caller && !_filesystemThreadMatchesLocked(caller, caller->eternalID())) return -ESRCH;
	// Only the registered caller may retain a selected origin or its resources.
	// This snapshot alone never authorizes installation in another Process.
	if (!caller && (_developmentFilesystem->startupIdentity || _developmentFilesystem->startupNull))
		return -EOPNOTSUPP;
	for (const auto& entry : _developmentFilesystem->handles)
		if (entry.reserved) return -EAGAIN;
	// Without a forking Thread, a live override makes the cwd ambiguous.
	// An expired owner leaves a reusable slot, just as in directory publication.
	if (!caller) {
		for (const auto& directory : _developmentFilesystem->threadDirectories)
			if (directory.identity != 0 && !directory.thread.expired()) return -EOPNOTSUPP;
	}
	try {
		// No credential lock is held. The Process lock freezes context, table,
		// mask and groups until the following task credential snapshot is made.
		auto snapshot = std::make_shared<ProcessState>(*_developmentFilesystem);
		// The caller's effective directory becomes the child's process cwd.
		// No parent thread registration belongs to the new process.
		if (caller) snapshot->context = _filesystemContextLocked(caller);
		snapshot->threadDirectories = {};
		output = std::move(snapshot);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

// Private, pre-initialization preparation. The supervisor must provide fresh
// endpoints outside the registry lock. No guest message can supply channels.
// This never captures memory, spends the completion or publishes a child.
int DarlingServer::Process::_prepareForkChannels(const PendingRegistration& pending,
	ForkReservation::Completion& completion, FD initial, FD replacement,
	std::unique_ptr<const PreparedForkChannels>& output, std::shared_ptr<FD> observedLifetime) {
	if (output) return -EBUSY;
	if (pending._process.get() != this || !pending._forkChild || pending._initializationAttempted ||
		pending._committed || _forkCheckinState != ForkCheckinState::Pending) return -EINVAL;
	std::shared_ptr<const ForkCredentials> snapshot;
	if (int error = completion.stateForInstallation(id(), pending._process, snapshot)) return error;
	auto parent = snapshot->parentProcess;
	if (!parent || parent.get() == this || parent->id() == id() || pending._forkParentNSID <= 0 ||
		parent->nsid() != pending._forkParentNSID || !snapshot->parentTask) return -ESRCH;
	if (!snapshot->filesystem || !snapshot->filesystem->startupIdentity) return -EOPNOTSUPP;
	if (!_pidfd || _dtapeTask || _developmentFilesystem || _imageMemory || _replacementImageMemoryCapture ||
		!_threads.empty() || _dead) return -EBUSY;
	auto lifetime = observedLifetime ? observedLifetime : _pidfd;
	if (!lifetime || lifetime->fd() < 0) return -ESRCH;
	if (int error = processLifetimeStatus(lifetime->fd())) return error;

	std::shared_ptr<ReplacementImageMemoryCapture> supervisor;
	auto current = [&]() -> int {
		std::shared_lock lock(parent->_rwlock);
		if (int error = parent->_filesystemAdmissionStatusLocked()) return error;
		const auto& active = parent->_developmentFilesystem;
		if (!active || active->startupIdentity != snapshot->filesystem->startupIdentity ||
			active->attachment != snapshot->filesystem->attachment ||
			parent->_dtapeTask != snapshot->parentTask.get()) return -ESTALE;
		if (!parent->_replacementImageMemoryCapture) return -EOPNOTSUPP;
		if (supervisor && supervisor != parent->_replacementImageMemoryCapture) return -ESTALE;
		supervisor = parent->_replacementImageMemoryCapture;
		return 0;
	};
	if (int error = current()) return error;
	struct stat a{}, b{}, original{};
	if (fstat(initial.fd(), &a) || fstat(replacement.fd(), &b)) return -errno;
	auto same = [](const struct stat& left, const struct stat& right) {
		return left.st_dev == right.st_dev && left.st_ino == right.st_ino;
	};
	if (same(a, b)) return -EINVAL;
	{
		std::unique_lock lock(supervisor->_mutex, std::try_to_lock);
		if (!lock) return -EAGAIN;
		if (supervisor->_nativeProcess != parent->id() || supervisor->_processIdentity != parent->eternalID() ||
			supervisor->_channelError ||
			supervisor->_channel.fd() < 0) return -ESTALE;
		if (fstat(supervisor->_channel.fd(), &original)) return -errno;
		if (same(a, original) || same(b, original)) return -EINVAL;
	}
	try {
		auto candidate = std::make_unique<PreparedForkChannels>();
		candidate->snapshot = snapshot;
		candidate->child = pending._process;
		candidate->lifetime = lifetime;
		if (int error = InitialImageMemoryCapture::prepare(id(), std::move(initial),
			supervisor->_supervisor, candidate->initial)) return error;
		// The fresh child channel uses the retained supervisor's immutable
		// descriptor protocol, never the parent's capture state or samples.
		if (int error = ReplacementImageMemoryCapture::prepare(id(), std::move(replacement),
			supervisor->_supervisor, candidate->replacement, supervisor->standardObservationEnabled(),
			supervisor->standardDispositionEnabled())) return error;
		if (int error = current()) return error;
		if (int error = processLifetimeStatus(lifetime->fd())) return error;
		std::shared_ptr<const ForkCredentials> rechecked;
		if (int error = completion.stateForInstallation(id(), pending._process, rechecked)) return error;
		if (rechecked != snapshot) return -ESTALE;
		output = std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

void DarlingServer::Process::_cancelSelectedPendingFork() noexcept {
	if (auto parent = _selectedForkParent.lock()) {
		std::unique_lock lock(parent->_rwlock);
		if (parent->_ordinaryForks && _ordinaryForkOperation)
			parent->_ordinaryForks->cancel(_selectedForkIssuer, _ordinaryForkOperation);
	}
	if (_selectedForkCompletion) _selectedForkCompletion->fail(ECANCELED);
	_selectedForkCompletion.reset();
	_selectedPreparedChannels.reset();
	_selectedForkParent.reset();
	_selectedForkIssuer = 0;
}

int DarlingServer::Process::installDevelopmentForkFilesystem(ForkReservation::Completion& completion,
	std::vector<DevelopmentHandle>& inherited) {
	std::shared_ptr<const ForkCredentials> captured;
	auto child = weak_from_this().lock();
	if (int error = completion.stateForInstallation(id(), child, captured); error) return error;
	struct CancelOnFailure {
		ForkReservation::Completion* completion;
		int error = ECANCELED;
		~CancelOnFailure() { if (completion) completion->fail(error); }
	} cancel{&completion};
	if (!captured->parentTask || !captured->parentProcess || !captured->tainted.has_value() ||
		captured->groups.size() > DSERVER_GROUPS_MAX) {
		cancel.error = EINVAL;
		return -EINVAL;
	}
	std::shared_ptr<ProcessState> candidate;
	std::shared_ptr<const RetainedImageMemory> selectedImage;
	std::shared_ptr<ReplacementImageMemoryCapture> selectedReplacement;
	const PreparedForkChannels* selectedChannels = nullptr;
	std::vector<DevelopmentHandle> handles;
	std::vector<uint32_t> groups;
	try {
		groups = captured->groups;
		if (captured->filesystem) {
			if (captured->filesystem->startupIdentity || captured->filesystem->startupNull) {
				selectedChannels = _selectedPreparedChannels.get();
				if (!selectedChannels || selectedChannels->snapshot != captured ||
					selectedChannels->child.lock() != child || !selectedChannels->lifetime ||
					!selectedChannels->initial || !selectedChannels->replacement) {
					cancel.error = EOPNOTSUPP; return -EOPNOTSUPP;
				}
			}
			candidate = std::make_shared<ProcessState>(*captured->filesystem);
			handles.reserve(candidate->handleLimit);
			for (auto& entry : candidate->handles) {
				if (entry.reserved) { cancel.error = EINVAL; return -EINVAL; }
				if (entry.lease) {
					std::shared_ptr<ReadonlyDescriptorLease> lease;
					if (int error = _inheritReadonlyFilesystemLease(entry.lease, lease); error) {
						cancel.error = -error;
						return error;
					}
					entry.lease = std::move(lease);
				}
				// Kernel aliases, including CLOEXEC aliases and native pipes,
				// inherit as kernel objects. They are never development handles.
				if (entry.serial && !entry.lease && !entry.nativePipe)
					handles.push_back({eternalID(), 0, entry.serial});
			}
			// Capture currently refuses thread overrides without an authenticated
			// forking Thread. No parent Thread identity may reach the child table.
			candidate->threadDirectories = {};
		}
	} catch (const std::bad_alloc&) { cancel.error = ENOMEM; return -ENOMEM; }
	if (selectedChannels) {
		const RetainedImageMemory::CaptureBinding binding{1, id(), eternalID(), 0};
		if (int error = selectedChannels->initial->capture(binding,
			selectedChannels->lifetime->fd(), selectedImage); error) {
			cancel.error = -error; return error;
		}
		if (!selectedImage) { cancel.error = EIO; return -EIO; }
		selectedReplacement = selectedChannels->replacement;
		if (int error = selectedReplacement->bindInitial(selectedImage); error) {
			cancel.error = -error; return error;
		}
	}
	{
		std::unique_lock lock(_rwlock);
		int error = _filesystemAdmissionStatusLocked();
		if (!error && (_developmentFilesystem || !_threads.empty() || _lastExecAttempt != 0 ||
			_execImageSequence != 0 || _dtapeTask == captured->parentTask.get())) error = -EBUSY;
		if (!error && candidate && _lastFilesystemAttachment == std::numeric_limits<uint64_t>::max()) error = -EOVERFLOW;
		if (!error && selectedChannels && (_selectedPreparedChannels.get() != selectedChannels ||
			_imageMemory || _replacementImageMemoryCapture)) error = -ESTALE;
		if (error) { cancel.error = -error; return error; }
		if (!dtape_task_try_lock_credentials(_dtapeTask)) {
			// Preparation is disposable; the exact snapshot/installation right
			// remains available to retry once no native lock is held.
			cancel.completion = nullptr;
			return -EAGAIN;
		}
		struct UnlockCredentials {
			dtape_task_t* task;
			~UnlockCredentials() { dtape_task_unlock_credentials(task); }
		} unlock{_dtapeTask};
		if (int status = completion.consumeState(id(), child, captured); status) { cancel.error = -status; return status; }
		// All allocation and monitor registration is complete. These writes do
		// not throw or suspend, and the child has no published Thread. Install
		// the captured IDs/tokens/taint and groups with its table in one commit;
		// no later parent lookup or credential-change notification supplies them.
		dtape_task_install_fork_credentials_locked(_dtapeTask, &captured->values, *captured->tainted);
		_groups.swap(groups);
		if (candidate) {
			candidate->attachment = ++_lastFilesystemAttachment;
			for (auto& handle : handles) handle.attachment = candidate->attachment;
			_developmentFilesystem = std::move(candidate);
		}
		if (selectedChannels) {
			_imageMemory = std::move(selectedImage);
			_replacementImageMemoryCapture = std::move(selectedReplacement);
		}
		inherited.swap(handles);
	}
	cancel.completion = nullptr;
	return 0;
}

void DarlingServer::Process::_completeDevelopmentFilesystemExecLocked(ProcessState::RetiredEntries& retired) noexcept {
	if (!_developmentFilesystem) return;
	const bool selected = _hasSelectedStartupFilesystemLocked();
	for (size_t index = 0; index < _developmentFilesystem->handles.size(); ++index) {
		auto& entry = _developmentFilesystem->handles[index];
		const bool transport = entry.lease || entry.nativePipe;
		// Transport entries name shared kernel objects, not descriptor numbers.
		// Native exec has already applied CLOEXEC to each client alias. Keep
		// the selected entry, description and cursor for surviving aliases;
		// the existing last-writer monitor reaps managed leases independently.
		// Native pipe identity pins contain no endpoint and live with Process.
		// Internal development handles retain their separate entry flag, and
		// a development-only transport fixture gains no selected inheritance.
		if (entry.reserved || (transport ? !selected : entry.closeOnExec)) {
			std::swap(retired.handles[index], entry);
		}
	}
	// An exec replaces the thread set. Do not keep cwd overrides bound to
	// predecessor Thread identities, including entries whose owner has died.
	retired.threadDirectories.swap(_developmentFilesystem->threadDirectories);
}

bool DarlingServer::Process::_filesystemThreadMatchesLocked(const std::shared_ptr<Thread>& thread,
	uint64_t identity) const {
	if (!thread || identity == EternalIDInvalid || thread->eternalID() != identity) return false;
	// Both the Process lock and this Thread's shared lock are held. Process
	// map membership can outlive notifyDead(), release submission and disposal.
	if (thread->_dead || thread->_releaseScheduled || !thread->_dtapeThread) return false;
	auto found = _threads.find(thread->nsid());
	return found != _threads.end() && sameThreadOwner(found->second, thread);
}

int DarlingServer::Process::attachDevelopmentFilesystem(PathContext context, uint16_t mask,
	size_t handleLimit, size_t threadDirectoryLimit) {
	std::shared_ptr<ProcessState> candidate;
	int error = ProcessState::prepare(std::move(context), mask, handleLimit, threadDirectoryLimit, candidate);
	if (error) return error;
	std::unique_lock lock(_rwlock);
	if (int status = _filesystemAdmissionStatusLocked(); status) return status;
	if (_developmentFilesystem) return -EBUSY;
	if (_lastFilesystemAttachment == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
	candidate->attachment = ++_lastFilesystemAttachment;
	_developmentFilesystem = std::move(candidate);
	return 0;
}

int DarlingServer::Process::detachDevelopmentFilesystem() {
	std::shared_ptr<ProcessState> retired;
	std::unique_lock lock(_rwlock);
	return _detachDevelopmentFilesystemLocked(retired);
}

int DarlingServer::Process::_detachDevelopmentFilesystemLocked(std::shared_ptr<ProcessState>& retired) {
	if (!_developmentFilesystem) return -ENXIO;
	// Startup owns this binding for the Process lifetime. Development
	// detach/rebind must not discard or replace the selected origin.
	if (_developmentFilesystem->startupIdentity) return -EOPNOTSUPP;
	// A selected operation may still use this exact session. Never replace
	// its table/context while it is outside the Process lock.
	if (_developmentFilesystem.use_count() != 1) return -EBUSY;
	for (const auto& entry : _developmentFilesystem->handles)
		if (entry.serial != 0) return -EBUSY;
	retired.swap(_developmentFilesystem);
	return 0;
}

int DarlingServer::Process::_selectDevelopmentFilesystem(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle* handle, ProcessOperation& output, bool waitForCredentials) {
	return _selectDevelopmentFilesystemAnchors(thread, {handle, nullptr}, output, waitForCredentials);
}

int DarlingServer::Process::_selectDevelopmentFilesystemAnchors(const std::shared_ptr<Thread>& thread,
	const std::array<const DevelopmentHandle*, 2>& handles, ProcessOperation& output, bool waitForCredentials) {
	if (!thread) return -ESRCH;
	for (;;) {
		std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)> task(nullptr, dtape_task_release);
		ProcessOperation selected;
		std::array<uint32_t, DSERVER_GROUPS_MAX> groups{};
		size_t groupCount = 0;
		bool complete = false;
		{
			// Reuse the existing paired Process/Thread acquisition pattern.
			// std::lock backs off rather than blocking on a second native lock
			// while keeping the first. No task wait happens with either held.
			std::shared_lock lock(_rwlock, std::defer_lock);
			std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
			std::lock(lock, threadLock);
			if (int status = _filesystemAdmissionStatusLocked(); status) return status;
			if (!thread || !_filesystemThreadMatchesLocked(thread, thread->eternalID())) return -ESRCH;
			if (!_developmentFilesystem) return -ENXIO;
			if (_groups.size() > groups.size()) return -EOVERFLOW;
			dtape_task_retain(_dtapeTask);
			task.reset(_dtapeTask);
			if (dtape_task_try_lock_credentials(task.get())) {
				dtape_credentials_t ids{};
				if (copyCredentialProjectionLocked(task.get(), _groups, ids, groups.data(),
					groups.size(), groupCount)) {
					selected.session = _developmentFilesystem;
					selected.thread = thread;
					selected.threadIdentity = thread->eternalID();
					selected.execSequence = _lastExecAttempt;
					selected.imageSequence = _execImageSequence;
					selected.blockingDomain = _blockingImageDomain;
					selected.context = _filesystemContextLocked(thread);
					selected.credentials = {ids.real_uid, ids.effective_uid, ids.real_gid, ids.effective_gid, {}, selected.session->mask};
					complete = true;
				}
				dtape_task_unlock_credentials(task.get());
				if (!complete) return -EINVAL;
				if (int status = _filesystemAdmissionStatusLocked(); status) return status;
				for (size_t index = 0; index < handles.size(); ++index) {
					const auto* handle = handles[index];
					if (!handle) continue;
					if (handle->process != eternalID() || handle->attachment != selected.session->attachment || handle->serial == 0)
						return -EBADF;
					auto& object = index == 0 ? selected.object : selected.secondObject;
					for (const auto& entry : selected.session->handles) {
						if (entry.serial == handle->serial && !entry.reserved) {
							// Transport-owned entries require their captured
							// kernel identity, never a guessed internal serial.
							if (entry.lease || entry.nativePipe) return -EBADF;
							object = entry.object;
							if (index == 0) selected.description = entry.description;
							break;
						}
					}
					if (!object) return -EBADF;
				}
			}
		}
		if (!complete) {
			// Callers that will transfer their owners to blocking-work state
			// cannot suspend during selection with those owners still local.
			if (!waitForCredentials) return -EAGAIN;
			// An old retained task is only a readiness hint. Reselect task,
			// groups, cwd, mask and table entry together after the wait.
			dtape_task_wait_for_credentials(task.get());
			continue;
		}
		try {
			selected.credentials.supplementaryGroups.assign(groups.begin(), groups.begin() + groupCount);
		} catch (const std::bad_alloc&) { return -ENOMEM; }
		output = std::move(selected);
		return 0;
	}
}

int DarlingServer::Process::_filesystemPublicationStatusLocked(const ProcessOperation& operation) const {
	if (int error = _filesystemAdmissionStatusLocked(); error) return error;
	if (_developmentFilesystem != operation.session || _lastExecAttempt != operation.execSequence ||
		_execImageSequence != operation.imageSequence) return -ESTALE;
	if (!_filesystemThreadMatchesLocked(operation.thread, operation.threadIdentity)) return -ESRCH;
	return 0;
}

int DarlingServer::Process::_readonlyFilesystemPublicationStatusLocked(const ProcessOperation& operation) const {
	if (int error = _filesystemPublicationStatusLocked(operation); error) return error;
	if (!operation.session->startupIdentity) return -EOPNOTSUPP;
	// A completed exec retains this Process's selected namespace and transport
	// entries. The checks above require the operation's exact admission epoch
	// and current image, including after a canceled checkout; an earlier
	// admitted operation cannot become valid again. A fork child uses only the
	// installed selected image and supervisor channels after check-in completes.
	if (_forkCheckinState == ForkCheckinState::Pending ||
		(_forkCheckinState == ForkCheckinState::Complete &&
		(!_imageMemory || !_imageMemory->matches(eternalID(), _execImageSequence) ||
			!_replacementImageMemoryCapture))) return -EOPNOTSUPP;
	if (operation.lease) {
		for (const auto& entry : operation.session->handles)
			if (!entry.reserved && entry.lease == operation.lease && entry.object &&
				(bool(entry.description) != bool(entry.directoryDescription))) return 0;
		return -EBADF;
	}
	if (operation.nativePipe) {
		for (const auto& entry : operation.session->handles)
			if (!entry.reserved && entry.nativePipe == operation.nativePipe) return 0;
		return -EBADF;
	}
	return 0;
}

int DarlingServer::Process::_reserveDevelopmentHandle(const ProcessOperation& operation, size_t& slot, uint64_t& serial) {
	std::unique_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(operation.thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _filesystemPublicationStatusLocked(operation); error) return error;
	auto& session = *operation.session;
	if (session.lastHandle == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
	for (size_t index = 0; index < session.handleLimit; ++index) {
		auto& entry = session.handles[index];
		if (entry.serial != 0) continue;
		entry.serial = ++session.lastHandle;
		entry.reserved = true;
		slot = index; serial = entry.serial;
		return 0;
	}
	return -EMFILE;
}

int DarlingServer::Process::_completeDevelopmentHandle(const ProcessOperation& operation, size_t slot, uint64_t serial,
	RecordedReference object, std::shared_ptr<RegularOpenDescription> description, bool closeOnExec, int status,
	DevelopmentHandle& output, std::shared_ptr<ReadonlyDescriptorLease> lease,
	std::shared_ptr<DarlingServer::NativePipe> nativePipe,
	std::shared_ptr<DirectoryOpenDescription> directoryDescription) {
	std::unique_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(operation.thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	auto& entry = operation.session->handles[slot];
	if (entry.serial != serial || !entry.reserved) return -ESTALE;
	if (!status) status = (lease || nativePipe) ? _readonlyFilesystemPublicationStatusLocked(operation) :
		_filesystemPublicationStatusLocked(operation);
	if (!status && ((!object && !nativePipe) ||
		(nativePipe && (object || description || directoryDescription || lease)) ||
		(description && directoryDescription) || (directoryDescription && !lease))) status = -EBADF;
	if (status) {
		entry.serial = 0; entry.reserved = false;
		return status;
	}
	entry.object = std::move(object); // Reserved entries own no prior reference.
	entry.description = std::move(description);
	entry.directoryDescription = std::move(directoryDescription);
	entry.lease = std::move(lease);
	entry.nativePipe = std::move(nativePipe);
	// Native descriptor aliases own transport CLOEXEC bits. This flag only
	// describes an internal DevelopmentHandle, never its shared pipe identity.
	entry.closeOnExec = !entry.lease && !entry.nativePipe && closeOnExec;
	entry.reserved = false;
	output = {eternalID(), operation.session->attachment, serial};
	return 0;
}

int DarlingServer::Process::developmentFilesystemUmask(const std::shared_ptr<Thread>& thread, uint16_t mask, uint16_t& previous) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, nullptr, operation); error) return error;
	std::unique_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _filesystemPublicationStatusLocked(operation); error) return error;
	// Guest umask is still a native syscall. The readonly startup context has
	// no imported guest creation mask and must not report its neutral field as
	// the caller's umask. Output and retained state remain unchanged.
	if (operation.session->startupIdentity) return -EOPNOTSUPP;
	previous = operation.session->mask;
	operation.session->mask = mask & 0777;
	return 0;
}

int DarlingServer::Process::developmentFilesystemChdir(const std::shared_ptr<Thread>& thread, const std::string& path,
	bool threadOnly, const DevelopmentHandle* directory) {
	ProcessOperation operation;
	const bool relativeDirectory = directory && (path.empty() || path.front() != '/');
	if (int error = _selectDevelopmentFilesystem(thread, relativeDirectory ? directory : nullptr, operation); error) return error;
	return _changeFilesystemDirectory(operation, path, threadOnly, relativeDirectory ? &operation.object : nullptr, false);
}

// Shared retained-directory implementation for development and selected callers.
// chdir(2): resolve with search permission and preserve cwd on failure.
// https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/chdir.2.html
// Concurrent changes may resolve from their entry snapshots; publication only
// rejects a changed attachment/image or revoked caller, not another chdir.
int DarlingServer::Process::_changeFilesystemDirectory(const ProcessOperation& operation,
	const std::string& path, bool threadOnly, const RecordedReference* directory, bool readonly) {
	PathContext candidate;
	try {
		PathSelection selected;
		PathResolver resolver(operation.context);
		int error = resolver.resolve(path, operation.credentials, {}, selected, directory);
		if (error) return error;
		error = operation.context.withCurrentDirectory(selected.object, operation.credentials, candidate);
		if (error) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	return _publishFilesystemDirectory(operation, std::move(candidate), threadOnly, readonly);
}

int DarlingServer::Process::_changeFilesystemDirectoryReference(const ProcessOperation& operation,
	bool threadOnly, bool readonly) {
	PathContext candidate;
	try {
		if (int error = operation.context.withCurrentDirectory(operation.object, operation.credentials, candidate)) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	return _publishFilesystemDirectory(operation, std::move(candidate), threadOnly, readonly);
}

int DarlingServer::Process::_publishFilesystemDirectory(const ProcessOperation& operation,
	PathContext candidate, bool threadOnly, bool readonly) {
	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(operation.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = readonly ? _readonlyFilesystemPublicationStatusLocked(operation) :
			_filesystemPublicationStatusLocked(operation); error) return error;
		if (!threadOnly) {
			std::swap(operation.session->context, candidate);
		} else {
			auto& session = *operation.session;
			size_t slot = session.threadDirectoryLimit;
			for (size_t index = 0; index < session.threadDirectoryLimit; ++index) {
				auto& entry = session.threadDirectories[index];
				if (entry.identity == operation.threadIdentity && sameThreadOwner(entry.thread, operation.thread)) { slot = index; break; }
				if (slot == session.threadDirectoryLimit && entry.thread.expired()) slot = index;
			}
			if (slot == session.threadDirectoryLimit) return -ENOSPC;
			auto& entry = session.threadDirectories[slot];
			std::swap(entry.context, candidate);
			entry.identity = operation.threadIdentity;
			entry.thread = operation.thread;
		}
	}
	return 0;
}

int DarlingServer::Process::developmentFilesystemClearThreadDirectory(const std::shared_ptr<Thread>& thread) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, nullptr, operation); error) return error;
	return _clearFilesystemThreadDirectory(operation, false);
}

int DarlingServer::Process::_clearFilesystemThreadDirectory(const ProcessOperation& operation, bool readonly) {
	PathContext retired;
	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(operation.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = readonly ? _readonlyFilesystemPublicationStatusLocked(operation) :
			_filesystemPublicationStatusLocked(operation); error) return error;
		for (auto& entry : operation.session->threadDirectories) {
			if (entry.identity != operation.threadIdentity || !sameThreadOwner(entry.thread, operation.thread)) continue;
			std::swap(entry.context, retired);
			entry.identity = 0; entry.thread.reset();
			return 0;
		}
	}
	return -EBADF;
}

int DarlingServer::Process::_prepareFilesystemOpen(const ProcessOperation& operation, const std::string& path,
	DataAccess access, const RecordedReference* directory, RecordedReference& opened,
	std::shared_ptr<RegularOpenDescription>& description, PathFinalSymlink finalSymlink) {
	int status = RegularOpenDescription::prepare(access, description);
	try {
		if (!status) status = PathResolver(operation.context).open(path, operation.credentials, access, finalSymlink,
			opened, directory);
	} catch (const std::bad_alloc&) { status = -ENOMEM; }
	if (!status) description->bind(operation.context.authorityFor(opened), opened);
	return status;
}

int DarlingServer::Process::developmentFilesystemOpen(const std::shared_ptr<Thread>& thread, const std::string& path,
	DataAccess access, bool closeOnExec, DevelopmentHandle& output, const DevelopmentHandle* directory) {
	ProcessOperation operation;
	const bool relativeDirectory = directory && (path.empty() || path.front() != '/');
	if (int error = _selectDevelopmentFilesystem(thread, relativeDirectory ? directory : nullptr, operation); error) return error;
	size_t slot; uint64_t serial;
	if (int error = _reserveDevelopmentHandle(operation, slot, serial); error) return error;
	RecordedReference opened;
	std::shared_ptr<RegularOpenDescription> description;
	int status = _prepareFilesystemOpen(operation, path, access, relativeDirectory ? &operation.object : nullptr,
		opened, description);
	return _completeDevelopmentHandle(operation, slot, serial, std::move(opened), std::move(description), closeOnExec, status, output);
}

int DarlingServer::Process::developmentFilesystemOpenDirectory(const std::shared_ptr<Thread>& thread, const std::string& path,
	bool closeOnExec, DevelopmentHandle& output, const DevelopmentHandle* directory) {
	ProcessOperation operation;
	const bool relativeDirectory = directory && (path.empty() || path.front() != '/');
	if (int error = _selectDevelopmentFilesystem(thread, relativeDirectory ? directory : nullptr, operation); error) return error;
	size_t slot; uint64_t serial;
	if (int error = _reserveDevelopmentHandle(operation, slot, serial); error) return error;
	PathSelection selected;
	int status;
	try {
		status = PathResolver(operation.context).resolve(path, operation.credentials, {}, selected,
			relativeDirectory ? &operation.object : nullptr);
		if (!status) status = operation.context.authorityFor(selected.object).searchRetainedDirectory(
			selected.object, operation.credentials, CredentialBasis::Effective);
	} catch (const std::bad_alloc&) { status = -ENOMEM; }
	return _completeDevelopmentHandle(operation, slot, serial, std::move(selected.object), {}, closeOnExec, status, output);
}

int DarlingServer::Process::developmentFilesystemCreate(const std::shared_ptr<Thread>& thread, const std::string& path,
	uint16_t mode, DataAccess access, bool closeOnExec, DevelopmentHandle& output, const DevelopmentHandle* directory) {
	ProcessOperation operation;
	const bool relativeDirectory = directory && (path.empty() || path.front() != '/');
	if (int error = _selectDevelopmentFilesystem(thread, relativeDirectory ? directory : nullptr, operation); error) return error;
	if (operation.session->startupIdentity) return -EROFS;
	size_t slot; uint64_t serial;
	if (int error = _reserveDevelopmentHandle(operation, slot, serial); error) return error;
	RecordedReference opened;
	std::shared_ptr<RegularOpenDescription> description;
	int status = RegularOpenDescription::prepare(access, description);
	try {
		if (!status) status = PathResolver(operation.context).create(path, operation.credentials, Records::Kind::Regular, mode, "",
			access, opened, relativeDirectory ? &operation.object : nullptr);
	} catch (const std::bad_alloc&) { status = -ENOMEM; }
	if (!status) description->bind(operation.context.authorityFor(opened), opened);
	return _completeDevelopmentHandle(operation, slot, serial, std::move(opened), std::move(description), closeOnExec, status, output);
}

int DarlingServer::Process::developmentFilesystemRead(const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle,
	uint64_t offset, size_t size, std::vector<uint8_t>& output) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	try { return operation.context.authorityFor(operation.object).read(operation.object, offset, size, output); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemWrite(const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle,
	uint64_t offset, const std::vector<uint8_t>& bytes) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	try { return operation.context.authorityFor(operation.object).write(operation.object, operation.credentials, offset, bytes); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemSyncFile(const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	return operation.context.authorityFor(operation.object).syncFile(operation.object);
}

int DarlingServer::Process::_developmentStatus(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle* handle, const std::string* path, PathFinalSymlink finalSymlink,
	ProcessOperation& operation, RecordedStatus& output) {
	if (path) handle = relativeAnchor(*path, handle);
	if (int error = _selectDevelopmentFilesystem(thread, handle, operation); error) return error;
	try {
		if (!path) return operation.context.authorityFor(operation.object).status(operation.object, output);
		return PathResolver(operation.context).status(*path, operation.credentials, finalSymlink,
			output, handle ? &operation.object : nullptr);
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemStatus(const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle,
	RecordedStatus& output) {
	ProcessOperation operation;
	return _developmentStatus(thread, &handle, nullptr, PathFinalSymlink::Reject, operation, output);
}

int DarlingServer::Process::developmentFilesystemPathStatus(const std::shared_ptr<Thread>& thread, const std::string& path,
	PathFinalSymlink finalSymlink, RecordedStatus& output, const DevelopmentHandle* directory) {
	ProcessOperation operation;
	return _developmentStatus(thread, directory, &path, finalSymlink, operation, output);
}

int DarlingServer::Process::_projectDevelopmentStatus(const ProcessOperation& operation,
	const RecordedStatus& record, darling_recorded_path_stat& output) {
	darling_recorded_path_stat candidate{};
	if (int error = developmentWritablePathStat(record, candidate)) return error;
	if (!darling_recorded_path_stat_valid_transport(&candidate)) return -EIO;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(operation.thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _filesystemPublicationStatusLocked(operation)) return error;
	if (operation.session->startupIdentity) return -EOPNOTSUPP;
	output = candidate;
	return 0;
}

int DarlingServer::Process::developmentFilesystemStat(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, darling_recorded_path_stat& output) {
	ProcessOperation operation;
	RecordedStatus record{};
	if (int error = _developmentStatus(thread, &handle, nullptr, PathFinalSymlink::Reject, operation, record)) return error;
	return _projectDevelopmentStatus(operation, record, output);
}

int DarlingServer::Process::developmentFilesystemPathStat(const std::shared_ptr<Thread>& thread,
	const std::string& path, PathFinalSymlink finalSymlink, darling_recorded_path_stat& output,
	const DevelopmentHandle* directory) {
	ProcessOperation operation;
	RecordedStatus record{};
	if (int error = _developmentStatus(thread, directory, &path, finalSymlink, operation, record)) return error;
	return _projectDevelopmentStatus(operation, record, output);
}

int DarlingServer::Process::developmentFilesystemReadlink(const std::shared_ptr<Thread>& thread, const std::string& path,
	std::string& output, const DevelopmentHandle* directory) {
	directory = relativeAnchor(path, directory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, directory, operation); error) return error;
	try { return PathResolver(operation.context).readlink(path, operation.credentials, output,
		directory ? &operation.object : nullptr); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemAccess(const std::shared_ptr<Thread>& thread, const std::string& path,
	int mask, const DevelopmentHandle* directory) {
	directory = relativeAnchor(path, directory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, directory, operation); error) return error;
	try { return PathResolver(operation.context).access(path, operation.credentials, mask,
		directory ? &operation.object : nullptr); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemPathChmod(const std::shared_ptr<Thread>& thread, const std::string& path,
	uint16_t mode, PathFinalSymlink finalSymlink, const DevelopmentHandle* directory) {
	directory = relativeAnchor(path, directory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, directory, operation); error) return error;
	try { return PathResolver(operation.context).chmod(path, operation.credentials, mode, finalSymlink,
		directory ? &operation.object : nullptr); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemPathChown(const std::shared_ptr<Thread>& thread, const std::string& path,
	std::optional<uint32_t> uid, std::optional<uint32_t> gid, PathFinalSymlink finalSymlink,
	const DevelopmentHandle* directory) {
	directory = relativeAnchor(path, directory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, directory, operation); error) return error;
	try { return PathResolver(operation.context).chown(path, operation.credentials, uid, gid, finalSymlink,
		directory ? &operation.object : nullptr); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemPathTruncate(const std::shared_ptr<Thread>& thread, const std::string& path,
	uint64_t size, PathFinalSymlink finalSymlink, const DevelopmentHandle* directory) {
	directory = relativeAnchor(path, directory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, directory, operation); error) return error;
	try { return PathResolver(operation.context).truncate(path, operation.credentials, size, finalSymlink,
		directory ? &operation.object : nullptr); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemChmod(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, uint16_t mode) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	try { return operation.context.authorityFor(operation.object).chmod(operation.object, operation.credentials, mode); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemChown(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, std::optional<uint32_t> uid, std::optional<uint32_t> gid) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	try { return operation.context.authorityFor(operation.object).chown(operation.object, operation.credentials, uid, gid); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemTruncate(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, uint64_t size) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	// The authority validates the retained writable grant. Truncate changes
	// the file size, never this or a sibling description's cursor or flags.
	try { return operation.context.authorityFor(operation.object).truncate(operation.object, operation.credentials, size); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemMkdir(const std::shared_ptr<Thread>& thread, const std::string& path,
	uint16_t mode, const DevelopmentHandle* directory) {
	directory = relativeAnchor(path, directory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, directory, operation); error) return error;
	if (operation.session->startupIdentity) return -EROFS;
	RecordedReference created;
	try { return PathResolver(operation.context).create(path, operation.credentials, Records::Kind::Directory, mode, "",
		DataAccess::Read, created, directory ? &operation.object : nullptr); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemSymlink(const std::shared_ptr<Thread>& thread, const std::string& target,
	const std::string& path, const DevelopmentHandle* directory) {
	directory = relativeAnchor(path, directory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, directory, operation); error) return error;
	if (operation.session->startupIdentity) return -EROFS;
	RecordedReference created;
	// Keep the authority's documented literal-link mode and target policy.
	try { return PathResolver(operation.context).create(path, operation.credentials, Records::Kind::Symlink, 0777, target,
		DataAccess::Read, created, directory ? &operation.object : nullptr); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemLink(const std::shared_ptr<Thread>& thread,
	const std::string& source, const DevelopmentHandle* sourceDirectory,
	const std::string& target, const DevelopmentHandle* targetDirectory, PathFinalSymlink sourceSymlink) {
	sourceDirectory = relativeAnchor(source, sourceDirectory);
	targetDirectory = relativeAnchor(target, targetDirectory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystemAnchors(thread, {sourceDirectory, targetDirectory}, operation); error) return error;
	try { return PathResolver(operation.context).link(source, sourceDirectory ? &operation.object : nullptr,
		target, targetDirectory ? &operation.secondObject : nullptr, operation.credentials, sourceSymlink); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemRename(const std::shared_ptr<Thread>& thread,
	const std::string& source, const DevelopmentHandle* sourceDirectory,
	const std::string& target, const DevelopmentHandle* targetDirectory) {
	sourceDirectory = relativeAnchor(source, sourceDirectory);
	targetDirectory = relativeAnchor(target, targetDirectory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystemAnchors(thread, {sourceDirectory, targetDirectory}, operation); error) return error;
	try { return PathResolver(operation.context).rename(source, sourceDirectory ? &operation.object : nullptr,
		target, targetDirectory ? &operation.secondObject : nullptr, operation.credentials); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemRemove(const std::shared_ptr<Thread>& thread, const std::string& path,
	bool removeDirectory, const DevelopmentHandle* directory) {
	directory = relativeAnchor(path, directory);
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, directory, operation); error) return error;
	try { return PathResolver(operation.context).remove(path, operation.credentials, removeDirectory,
		directory ? &operation.object : nullptr); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemReadSequential(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, size_t size, std::vector<uint8_t>& output) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	if (!operation.description) return -EBADF;
	return operation.description->read(size, output);
}

CountedWriteOutcome DarlingServer::Process::developmentFilesystemWriteSequential(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, const std::vector<uint8_t>& bytes) {
	ProcessOperation operation;
	CountedWriteOutcome refused;
	refused.requested = bytes.size();
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) { refused.error = error; return refused; }
	if (!operation.description) { refused.error = -EBADF; return refused; }
	return operation.description->write(operation.credentials, bytes);
}

CountedWriteOutcome DarlingServer::Process::developmentFilesystemWriteCounted(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, uint64_t offset, const std::vector<uint8_t>& bytes) {
	ProcessOperation operation;
	CountedWriteOutcome refused;
	refused.requested = bytes.size();
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) { refused.error = error; return refused; }
	if (!operation.description) { refused.error = -EBADF; return refused; }
	return operation.description->writeAt(operation.credentials, offset, bytes);
}

int DarlingServer::Process::developmentFilesystemSeek(const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle,
	int64_t offset, SeekOrigin origin, uint64_t& output) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	if (!operation.description) return -EBADF;
	return operation.description->seek(offset, origin, output);
}

int DarlingServer::Process::developmentFilesystemDescriptionStatus(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, OpenDescriptionStatus& output) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	if (!operation.description) return -EBADF;
	return operation.description->status(output);
}

int DarlingServer::Process::developmentFilesystemSetStatusFlags(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, DescriptionFlags flags) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	if (!operation.description) return -EBADF;
	return operation.description->setFlags(flags);
}

int DarlingServer::Process::developmentFilesystemGetCloseOnExec(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, bool& output) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _filesystemPublicationStatusLocked(operation); error) return error;
	for (const auto& entry : operation.session->handles) {
		if (entry.serial != handle.serial || entry.reserved) continue;
		output = entry.closeOnExec;
		return 0;
	}
	return -EBADF;
}

int DarlingServer::Process::developmentFilesystemSetCloseOnExec(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, bool closeOnExec) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	std::unique_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _filesystemPublicationStatusLocked(operation); error) return error;
	for (auto& entry : operation.session->handles) {
		if (entry.serial != handle.serial || entry.reserved) continue;
		entry.closeOnExec = closeOnExec;
		return 0;
	}
	return -EBADF;
}

int DarlingServer::Process::developmentFilesystemDuplicate(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle& handle, DevelopmentHandle& output) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	size_t slot; uint64_t serial;
	if (int error = _reserveDevelopmentHandle(operation, slot, serial); error) return error;
	return _completeDevelopmentHandle(operation, slot, serial, operation.object, operation.description, false, 0, output);
}

int DarlingServer::Process::developmentFilesystemClose(const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	RecordedReference retired;
	std::shared_ptr<RegularOpenDescription> retiredDescription;
	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _filesystemPublicationStatusLocked(operation); error) return error;
		for (auto& entry : operation.session->handles) {
			if (entry.serial != handle.serial || entry.reserved) continue;
			std::swap(retired, entry.object);
			retiredDescription.swap(entry.description);
			entry.serial = 0; entry.closeOnExec = false;
			return 0;
		}
	}
	return -EBADF;
}
