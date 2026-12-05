#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <cerrno>
#include <limits>
#include <new>

using namespace DarlingServer::Filesystem;

int DarlingServer::Process::_attachStartupFilesystem(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup) {
	if (!thread) return -ESRCH;
	if (startup._source != StartupFilesystem::Source::Composefs || !startup._identity) return -ENOENT;

	std::shared_ptr<ProcessState> selected;
	uint64_t threadIdentity = EternalIDInvalid, execSequence = 0, attachmentSequence = 0;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _filesystemAdmissionStatusLocked(); error) return error;
		threadIdentity = thread->eternalID();
		if (!_filesystemThreadMatchesLocked(thread, threadIdentity)) return -ESRCH;
		selected = _developmentFilesystem;
		if (selected) {
			if (selected->startupIdentity != startup._identity) return -EBUSY;
		} else {
			// The current native fork protocol does not carry the captured
			// filesystem table. A child or already-replaced image cannot gain
			// a fresh root, cwd, mask and descriptor table by checking in.
			if (_forkCheckinState != ForkCheckinState::NotForkChild ||
				_lastExecAttempt != 0 || _lastFilesystemAttachment != 0) return -EOPNOTSUPP;
			// Namespace IDs come from the existing request envelope. Requiring
			// the discovered native main-thread ID as well prevents treating a
			// supplied namespace TID alone as initial-thread provenance.
			if (thread->id() != id() || thread->nsid() != nsid()) return -EPERM;
		}
		execSequence = _lastExecAttempt;
		attachmentSequence = _lastFilesystemAttachment;
	}

	// The exact native child was retained from the parent's real startup
	// clone before its ready byte was sent. No request PID, guessed parent,
	// borrowed native root or caller-authored PathContext enters this seam.
	if (int error = startup.initialProcessStatus(id()); error) return error;
	PathContext context;
	if (int error = startup.selectForProcess(context); error) return error;
	std::shared_ptr<ProcessState> candidate;
	if (!selected) {
		// A selected immutable context has no guest creation-mask import.
		// Zero is an unused internal field: startup umask/create entry points
		// refuse, and the shared readonly authority denies all mutations.
		if (int error = ProcessState::prepare(std::move(context), 0,
			ProcessState::maximumHandles, ProcessState::maximumThreadDirectories, candidate); error) return error;
		candidate->startupIdentity = startup._identity;
	}

	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _filesystemAdmissionStatusLocked(); error) return error;
		if (!_filesystemThreadMatchesLocked(thread, threadIdentity)) return -ESRCH;
		if (_lastExecAttempt != execSequence) return -ESTALE;
		if (_developmentFilesystem != selected || _lastFilesystemAttachment != attachmentSequence) {
			// Concurrent initial check-ins may have published the same owned
			// origin. Preserve its current cwd and every existing table entry.
			if (!selected && _developmentFilesystem &&
				_developmentFilesystem->startupIdentity == startup._identity) return 0;
			return -ESTALE;
		}
		if (selected) return 0;
		if (_forkCheckinState != ForkCheckinState::NotForkChild) return -EOPNOTSUPP;
		if (_lastFilesystemAttachment == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
		candidate->attachment = ++_lastFilesystemAttachment;
		_developmentFilesystem = std::move(candidate);
	}
	return 0;
}
