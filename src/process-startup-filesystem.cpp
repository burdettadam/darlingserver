#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <cerrno>
#include <limits>
#include <new>

using namespace DarlingServer::Filesystem;

int DarlingServer::Process::_attachStartupFilesystem(std::shared_ptr<Thread> thread,
	const StartupFilesystem& startup) {
	if (!thread) return -ESRCH;
	if (startup._source != StartupFilesystem::Source::Composefs || !startup._identity) return -ENOENT;

	std::shared_ptr<ProcessState> selected;
	std::shared_ptr<FD> lifetime;
	uint64_t threadIdentity = EternalIDInvalid, execSequence = 0, imageSequence = 0, attachmentSequence = 0;
	BlockingWorkOptions captureOptions;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _filesystemAdmissionStatusLocked(); error) return error;
		threadIdentity = thread->eternalID();
		if (!_filesystemThreadMatchesLocked(thread, threadIdentity)) return -ESRCH;
		selected = _developmentFilesystem;
		if (selected) {
			if (!ExecRouting::sameIdentity(selected->startupIdentity, startup._identity)) return -EBUSY;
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
		imageSequence = _execImageSequence;
		attachmentSequence = _lastFilesystemAttachment;
		lifetime = _pidfd;
		captureOptions.cancellationDomain = _blockingImageDomain;
		captureOptions.provenance.processIdentity = eternalID();
		captureOptions.provenance.threadIdentity = threadIdentity;
		captureOptions.provenance.imageSequence = imageSequence;
		captureOptions.provenance.execSequence = execSequence;
		captureOptions.provenance.phase = BlockingWorkPhase::InitialCapture;
		captureOptions.provenance.kind = BlockingWorkKind::CaptureMemory;
	}

	// The exact native child was retained from the parent's real startup
	// clone before its ready byte was sent. No request PID, guessed parent,
	// borrowed native root or caller-authored PathContext enters this seam.
	if (int error = startup.initialProcessStatus(id()); error) return error;
	PathContext context;
	if (int error = startup.selectForProcess(context); error) return error;
	std::shared_ptr<ProcessState> candidate;
	std::shared_ptr<const RetainedImageMemory> imageMemory;
	std::shared_ptr<ReplacementImageMemoryCapture> replacementCapture;
	if (!selected) {
		// A selected immutable context has no guest creation-mask import.
		// Zero is an unused internal field: startup umask/create entry points
		// refuse, and the shared readonly authority denies all mutations.
		if (int error = ProcessState::prepare(std::move(context), 0,
			ProcessState::maximumHandles, ProcessState::maximumThreadDirectories, candidate); error) return error;
		candidate->startupIdentity = startup._identity;
		// Publish the authored channels with this first attachment, not in a
		// later observer insertion. Standard slots are installation destinations;
		// provenance and direction remain properties of retained channel objects.
		auto pipes = std::atomic_load(&startup._initialPipes);
		if (pipes) for (size_t index = 0; index < pipes->size(); ++index) {
			if (!(*pipes)[index]) return -EINVAL;
			auto& entry = candidate->handles[index];
			entry.serial = ++candidate->lastHandle;
			// The native aliases carry FD_CLOEXEC independently. The retained
			// identity pin survives replacement without keeping an endpoint open.
			entry.closeOnExec = false;
			entry.nativePipe = (*pipes)[index];
			entry.nativePipeAccess = index == 0 ? NativePipe::readAccess : NativePipe::writeAccess;
		}
		if (auto capture = std::atomic_load(&startup._initialImageMemory)) {
			if (!lifetime || lifetime->fd() < 0) return -ESRCH;
			struct CaptureWork {
				std::shared_ptr<Process> process;
				std::shared_ptr<Thread> thread;
				std::shared_ptr<ProcessState> filesystem;
				std::shared_ptr<InitialImageMemoryCapture> capture;
				std::shared_ptr<FD> lifetime;
				RetainedImageMemory::CaptureBinding binding;
				uint64_t threadIdentity = EternalIDInvalid, execSequence = 0;
				std::shared_ptr<const RetainedImageMemory> image;
				int error = 0;
			};
			auto publicationStatus = [](const CaptureWork& work, const BlockingCancellation* cancellation) {
				const auto reasons = cancellation ? cancellation->cancellationReasons() : 0;
				std::shared_lock lock(work.process->_rwlock, std::defer_lock);
				std::shared_lock threadLock(work.thread->_rwlock, std::defer_lock);
				std::lock(lock, threadLock);
				if (int error = work.process->_filesystemAdmissionStatusLocked()) return error;
				if (!work.process->_filesystemThreadMatchesLocked(work.thread, work.threadIdentity))
					return -ESRCH;
				if (work.process->_lastExecAttempt != work.execSequence ||
					work.process->_execImageSequence != work.binding.imageSequence ||
					work.process->_pidfd != work.lifetime) return -ESTALE;
				// A retired stack has no recipient even if its containing
				// Thread still describes this image. Other cancellation
				// reasons rely on the existing lifecycle checks above.
				constexpr auto unavailable = static_cast<uint32_t>(BlockingCancellationReason::StackRetired) |
					static_cast<uint32_t>(BlockingCancellationReason::OriginUnavailable);
				return (reasons & unavailable) ? -ESRCH : 0;
			};
			try {
				auto work = std::make_shared<CaptureWork>();
				work->process = shared_from_this();
				work->thread = std::move(thread);
				work->filesystem = std::move(candidate);
				work->capture = std::move(capture);
				work->lifetime = std::move(lifetime);
				work->binding = {1, id(), eternalID(), imageSequence};
				work->threadIdentity = threadIdentity;
				work->execSequence = execSequence;
				// The candidate already owns each pipe identity. Leave no extra
				// candidate/channel owners on a stack that suspension may discard.
				pipes.reset();
				auto* result = work.get();
				auto submission = Thread::submitBlocking(std::move(captureOptions),
					[work = std::move(work), publicationStatus](const BlockingCancellation& cancellation) {
					auto status = [&] { return publicationStatus(*work, &cancellation); };
					if ((work->error = status())) return;
					NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
					const auto outcome = work->capture->capture(context, work->binding,
						work->lifetime->fd(), work->image);
					work->error = Process::_nativeWorkStatus(outcome, status());
				});
				if (!submission.completed()) {
					if (int error = publicationStatus(*result, nullptr)) return error;
				}
				// Refusal keeps inputs alive until the status recheck has unlocked.
				// A current selection preserves its exception before any result is read.
				auto completed = std::move(submission).completion();
				if (result->error) return result->error;
				thread = std::move(result->thread);
				candidate = std::move(result->filesystem);
				imageMemory = std::move(result->image);
			} catch (const std::bad_alloc&) { return -ENOMEM; }
			catch (const std::system_error& error) { return error.code().value() > 0 ? -error.code().value() : -EIO; }
			if (!imageMemory) return -EIO;
			if (int error = startup.initialProcessStatus(id())) return error;
		}
		replacementCapture = std::atomic_load(&startup._replacementImageMemory);
		if (replacementCapture) {
			if (int error = replacementCapture->bindInitial(imageMemory)) return error;
		}
		// Take the private resource only after the potentially suspending
		// memory capture. It never occupies a pipe slot or authorizes a guest
		// pathname. The exact first-attachment check below publishes it with
		// this Process's existing filesystem owner, including across exec.
		candidate->startupNull = std::atomic_load(&startup._initialNullDevice);
	}

	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _filesystemAdmissionStatusLocked(); error) return error;
		if (!_filesystemThreadMatchesLocked(thread, threadIdentity)) return -ESRCH;
		if (_lastExecAttempt != execSequence || _execImageSequence != imageSequence) return -ESTALE;
		if (_developmentFilesystem != selected || _lastFilesystemAttachment != attachmentSequence) {
			// Concurrent initial check-ins may have published the same owned
			// origin. Preserve its current cwd and every existing table entry.
			if (!selected && _developmentFilesystem &&
				ExecRouting::sameIdentity(_developmentFilesystem->startupIdentity, startup._identity)) return 0;
			return -ESTALE;
		}
		if (selected) return 0;
		if (_forkCheckinState != ForkCheckinState::NotForkChild) return -EOPNOTSUPP;
		if (_lastFilesystemAttachment == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
		candidate->attachment = ++_lastFilesystemAttachment;
		_developmentFilesystem = std::move(candidate);
		_imageMemory = std::move(imageMemory);
		_replacementImageMemoryCapture = std::move(replacementCapture);
	}
	// After publication, the Process filesystem owns the startup resources.
	// The atomic snapshot above allows concurrent first check-ins to prepare
	// safely; their attachment recheck preserves the already-published table.
	std::atomic_store(&startup._initialPipes, decltype(startup._initialPipes){});
	std::atomic_store(&startup._initialNullDevice, decltype(startup._initialNullDevice){});
	std::atomic_store(&startup._initialImageMemory, decltype(startup._initialImageMemory){});
	std::atomic_store(&startup._replacementImageMemory, decltype(startup._replacementImageMemory){});
	return 0;
}
