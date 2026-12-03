#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <algorithm>
#include <cerrno>
#include <limits>
#include <new>
#include <poll.h>

using namespace DarlingServer::Filesystem;

namespace {
bool sameThreadOwner(const std::weak_ptr<DarlingServer::Thread>& recorded,
	const std::shared_ptr<DarlingServer::Thread>& selected) {
	// Comparing ownership never creates the last strong reference to an
	// unrelated Thread while the Process lock is held.
	return !recorded.owner_before(selected) && !selected.owner_before(recorded);
}
}

int DarlingServer::Process::_filesystemAdmissionStatusLocked() const {
	if (_dead || !_dtapeTask || !_pidfd || eternalID() == EternalIDInvalid) return -ESRCH;
	struct pollfd descriptor = { _pidfd->fd(), POLLIN | POLLHUP, 0 };
	int ready;
	do { ready = poll(&descriptor, 1, 0); } while (ready < 0 && errno == EINTR);
	if (ready < 0) return -errno;
	if (descriptor.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) return -ESRCH;
	// A checkout may not have registered its replacement yet. Refuse both
	// stages; this unit does not implement filesystem state across exec.
	if (!_pendingExecAttempts.empty() || _activeExecAttempt != 0) return -EBUSY;
	return 0;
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
	{
		std::unique_lock lock(_rwlock);
		if (!_developmentFilesystem) return -ENXIO;
		// A selected operation may still use this exact session. Never replace
		// its table/context while it is outside the Process lock.
		if (_developmentFilesystem.use_count() != 1) return -EBUSY;
		for (const auto& entry : _developmentFilesystem->handles)
			if (entry.serial != 0) return -EBUSY;
		retired.swap(_developmentFilesystem);
	}
	return 0;
}

int DarlingServer::Process::_selectDevelopmentFilesystem(const std::shared_ptr<Thread>& thread,
	const DevelopmentHandle* handle, ProcessOperation& output) {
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
				bool publish = false;
				auto status = dtape_task_credentials_locked(task.get(), dserver_credential_get, 0, 0, &ids, &publish);
				if (status == dtape_credential_success) {
					selected.session = _developmentFilesystem;
					selected.thread = thread;
					selected.threadIdentity = thread->eternalID();
					selected.execSequence = _lastExecAttempt;
					selected.context = selected.session->context;
					for (const auto& directory : selected.session->threadDirectories) {
						if (directory.identity == selected.threadIdentity && sameThreadOwner(directory.thread, thread)) {
							selected.context = directory.context;
							break;
						}
					}
					selected.credentials = {ids.real_uid, ids.effective_uid, ids.real_gid, ids.effective_gid, {}, selected.session->mask};
					groupCount = _groups.size();
					std::copy(_groups.begin(), _groups.end(), groups.begin());
					complete = true;
				}
				dtape_task_unlock_credentials(task.get());
				if (!complete) return -EINVAL;
				if (int status = _filesystemAdmissionStatusLocked(); status) return status;
				if (handle) {
					if (handle->process != eternalID() || handle->attachment != selected.session->attachment || handle->serial == 0)
						return -EBADF;
					for (const auto& entry : selected.session->handles) {
						if (entry.serial == handle->serial && !entry.reserved) {
							selected.object = entry.object;
							selected.description = entry.description;
							break;
						}
					}
					if (!selected.object) return -EBADF;
				}
			}
		}
		if (!complete) {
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
	if (_developmentFilesystem != operation.session || _lastExecAttempt != operation.execSequence) return -ESTALE;
	if (!_filesystemThreadMatchesLocked(operation.thread, operation.threadIdentity)) return -ESRCH;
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
	DevelopmentHandle& output) {
	std::unique_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(operation.thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	auto& entry = operation.session->handles[slot];
	if (entry.serial != serial || !entry.reserved) return -ESTALE;
	if (!status) status = _filesystemPublicationStatusLocked(operation);
	if (!status && !object) status = -EBADF;
	if (status) {
		entry.serial = 0; entry.reserved = false;
		return status;
	}
	entry.object = std::move(object); // Reserved entries own no prior reference.
	entry.description = std::move(description);
	entry.closeOnExec = closeOnExec;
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
	previous = operation.session->mask;
	operation.session->mask = mask & 0777;
	return 0;
}

int DarlingServer::Process::developmentFilesystemChdir(const std::shared_ptr<Thread>& thread, const std::string& path,
	bool threadOnly, const DevelopmentHandle* directory) {
	ProcessOperation operation;
	const bool relativeDirectory = directory && (path.empty() || path.front() != '/');
	if (int error = _selectDevelopmentFilesystem(thread, relativeDirectory ? directory : nullptr, operation); error) return error;
	PathContext candidate;
	try {
		PathSelection selected;
		PathResolver resolver(operation.context);
		int error = resolver.resolve(path, operation.credentials, {}, selected, relativeDirectory ? &operation.object : nullptr);
		if (error) return error;
		error = operation.context.withCurrentDirectory(selected.object, operation.credentials, candidate);
		if (error) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _filesystemPublicationStatusLocked(operation); error) return error;
		if (!threadOnly) {
			std::swap(operation.session->context, candidate);
		} else {
			auto& session = *operation.session;
			size_t slot = session.threadDirectoryLimit;
			for (size_t index = 0; index < session.threadDirectoryLimit; ++index) {
				auto& entry = session.threadDirectories[index];
				if (entry.identity == operation.threadIdentity && sameThreadOwner(entry.thread, thread)) { slot = index; break; }
				if (slot == session.threadDirectoryLimit && entry.thread.expired()) slot = index;
			}
			if (slot == session.threadDirectoryLimit) return -ENOSPC;
			auto& entry = session.threadDirectories[slot];
			std::swap(entry.context, candidate);
			entry.identity = operation.threadIdentity;
			entry.thread = thread;
		}
	}
	return 0;
}

int DarlingServer::Process::developmentFilesystemClearThreadDirectory(const std::shared_ptr<Thread>& thread) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, nullptr, operation); error) return error;
	PathContext retired;
	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _filesystemPublicationStatusLocked(operation); error) return error;
		for (auto& entry : operation.session->threadDirectories) {
			if (entry.identity != operation.threadIdentity || !sameThreadOwner(entry.thread, thread)) continue;
			std::swap(entry.context, retired);
			entry.identity = 0; entry.thread.reset();
			break;
		}
	}
	return 0;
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
	int status = RegularOpenDescription::prepare(operation.session->authority, access, description);
	try {
		if (!status) status = PathResolver(operation.context).open(path, operation.credentials, access, PathFinalSymlink::Follow,
			opened, relativeDirectory ? &operation.object : nullptr);
	} catch (const std::bad_alloc&) { status = -ENOMEM; }
	if (!status) description->bind(opened);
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
		if (!status) status = operation.session->authority.searchRetainedDirectory(selected.object, operation.credentials, CredentialBasis::Effective);
	} catch (const std::bad_alloc&) { status = -ENOMEM; }
	return _completeDevelopmentHandle(operation, slot, serial, std::move(selected.object), {}, closeOnExec, status, output);
}

int DarlingServer::Process::developmentFilesystemCreate(const std::shared_ptr<Thread>& thread, const std::string& path,
	uint16_t mode, DataAccess access, bool closeOnExec, DevelopmentHandle& output, const DevelopmentHandle* directory) {
	ProcessOperation operation;
	const bool relativeDirectory = directory && (path.empty() || path.front() != '/');
	if (int error = _selectDevelopmentFilesystem(thread, relativeDirectory ? directory : nullptr, operation); error) return error;
	size_t slot; uint64_t serial;
	if (int error = _reserveDevelopmentHandle(operation, slot, serial); error) return error;
	RecordedReference opened;
	std::shared_ptr<RegularOpenDescription> description;
	int status = RegularOpenDescription::prepare(operation.session->authority, access, description);
	try {
		if (!status) status = PathResolver(operation.context).create(path, operation.credentials, Records::Kind::Regular, mode, "",
			access, opened, relativeDirectory ? &operation.object : nullptr);
	} catch (const std::bad_alloc&) { status = -ENOMEM; }
	if (!status) description->bind(opened);
	return _completeDevelopmentHandle(operation, slot, serial, std::move(opened), std::move(description), closeOnExec, status, output);
}

int DarlingServer::Process::developmentFilesystemRead(const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle,
	uint64_t offset, size_t size, std::vector<uint8_t>& output) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	try { return operation.session->authority.read(operation.object, offset, size, output); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemWrite(const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle,
	uint64_t offset, const std::vector<uint8_t>& bytes) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	try { return operation.session->authority.write(operation.object, operation.credentials, offset, bytes); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int DarlingServer::Process::developmentFilesystemStatus(const std::shared_ptr<Thread>& thread, const DevelopmentHandle& handle,
	RecordedStatus& output) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, &handle, operation); error) return error;
	try { return operation.session->authority.status(operation.object, output); }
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
