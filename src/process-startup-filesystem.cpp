#include <darlingserver/process.hpp>
#ifdef DSERVER_OBSERVED_USER_COMMAND
#include <darlingserver/server.hpp>
#endif
#include <darlingserver/thread.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/native-pidfd.hpp>
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
#include <darlingserver/exec-native-observers.hpp>
#endif
#include <cerrno>
#include <limits>
#include <new>
#include <fcntl.h>
#include <system_error>

using namespace DarlingServer::Filesystem;

bool DarlingServer::Process::_usesStartupFilesystemLocked(const StartupFilesystem& startup) const noexcept {
	return _developmentFilesystem && ExecRouting::sameIdentity(_developmentFilesystem->startupIdentity, startup._identity);
}

int DarlingServer::Process::_attachStartupFilesystem(std::shared_ptr<Thread> thread,
	const StartupFilesystem& startup) {
	if (!thread) return -ESRCH;
	if (startup._source != StartupFilesystem::Source::Composefs || !startup._identity) return -ENOENT;

	std::shared_ptr<ProcessState> selected;
	std::shared_ptr<Process> creator;
	std::shared_ptr<FD> childPin;
	std::shared_ptr<const SupervisedForkOrigin> origin;
	std::shared_ptr<const StartupFilesystem::InitialResources> resources;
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
			if (!_usesStartupFilesystemLocked(startup)) return -EBUSY;
			// A helper joins the existing inherited session. It cannot claim
			// the launcher's initial resources or perform a leader check-in.
			if (_supervisedForkOrigin) {
				origin = _supervisedForkOrigin;
				creator = _parentProcess.lock();
				childPin = _execPidfd;
				if (!creator || !childPin || thread->id() == id() || thread->nsid() == nsid() ||
					!_execForkCheckinCompleteLocked() || !origin->finalization ||
					!origin->finalization->committed() || origin->childIdentity != eternalID() ||
					!_imageMemory || !_imageMemory->matches(eternalID(), _execImageSequence)) return -ESTALE;
			}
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
			resources = std::atomic_load(&startup._initialResources);
			if (!resources) return -ESTALE;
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
    auto enrolled = creator;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    // Only an already attached helper can have a supervised monitor between
    // its process and the enrolled launcher. Never import startup resources.
    std::shared_ptr<const SupervisedForkOrigin> monitor;
    if (creator && creator->id() != startup._initialProcess) {
        if (!selected || !origin || creator.get() == this || !imageSequence) return -ESTALE;
        std::shared_lock parentLock(creator->_rwlock);
        monitor = creator->_supervisedForkOrigin;
        if (!monitor) return -EPERM;
        enrolled = monitor->parent.lock();
        if (!enrolled || enrolled == creator || enrolled.get() == this) return -ESTALE;
    }
#endif
    if (int error = startup.initialProcessStatus(enrolled ? enrolled->id() : id())) return error;
	if (creator) {
		int actual = -1;
		if (int error = NativePidfd::query(childPin->fd(), actual, creator->id())) return error;
		if (actual != id()) return -ESTALE;
	}
	PathContext context;
	if (int error = startup.selectForProcess(context); error) return error;
	std::shared_ptr<ProcessState> candidate;
	std::shared_ptr<const RetainedImageMemory> imageMemory;
	std::shared_ptr<ReplacementImageMemoryCapture> replacementCapture;
#ifdef DSERVER_OBSERVED_USER_COMMAND
	// Keep the assembled native prefix separate from the managed PathContext.
	// The guest cannot nominate the directory or replace it after attachment.
	std::shared_ptr<FD> nativeRoot;
	std::string nativePath;
	if (!selected) {
		const auto* prefix = startup.directories().assembledPrefix();
		if (!prefix) return -ENXIO;
		FD copy(fcntl(prefix->descriptor(), F_DUPFD_CLOEXEC, 3));
		if (copy.fd() < 0) return -errno;
		try {
			nativePath = _nativeRootPath(copy);
			if (nativePath != Server::sharedInstance().prefix()) return -ESTALE;
			nativeRoot = std::make_shared<FD>(std::move(copy));
		} catch (const std::system_error& error) {
			return -error.code().value();
		} catch (const std::bad_alloc&) {
			return -ENOMEM;
		}
	}
#endif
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
		const auto& pipes = resources->pipes;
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
		if (resources->initial) {
			if (!lifetime || lifetime->fd() < 0) return -ESRCH;
			struct CaptureWork {
				std::shared_ptr<Process> process;
				std::shared_ptr<Thread> thread;
				std::shared_ptr<ProcessState> filesystem;
				decltype(resources) inventory;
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
				work->inventory = std::move(resources);
				work->lifetime = std::move(lifetime);
				work->binding = {1, id(), eternalID(), imageSequence};
				work->threadIdentity = threadIdentity;
				work->execSequence = execSequence;
				auto* result = work.get();
				auto submission = Thread::submitBlocking(std::move(captureOptions),
					[work = std::move(work), publicationStatus](const BlockingCancellation& cancellation) {
					auto status = [&] { return publicationStatus(*work, &cancellation); };
					if ((work->error = status())) return;
					NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
					const auto outcome = work->inventory->initial->capture(context, work->binding,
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
				resources = std::move(result->inventory);
				thread = std::move(result->thread);
				candidate = std::move(result->filesystem);
				imageMemory = std::move(result->image);
			} catch (const std::bad_alloc&) { return -ENOMEM; }
			catch (const std::system_error& error) { return error.code().value() > 0 ? -error.code().value() : -EIO; }
			if (!imageMemory) return -EIO;
			if (int error = startup.initialProcessStatus(id())) return error;
		}
		replacementCapture = resources->replacement;
		if (replacementCapture) {
			if (int error = replacementCapture->bindInitial(imageMemory)) return error;
		}
		// Take the private resource only after the potentially suspending
		// memory capture. It never occupies a pipe slot or authorizes a guest
		// pathname. The exact first-attachment check below publishes it with
		// this Process's existing filesystem owner, including across exec.
		candidate->startupNull = resources->nullDevice;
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
		if (origin && (_supervisedForkOrigin != origin || _parentProcess.lock() != creator ||
			_execPidfd != childPin || !_execForkCheckinCompleteLocked() || !origin->finalization->committed() ||
			!_usesStartupFilesystemLocked(startup))) return -ESTALE;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        if (monitor) {
            // Avoid waiting for ancestor locks while holding the helper locks.
            std::shared_lock parentLock(creator->_rwlock, std::defer_lock);
            std::shared_lock rootLock(enrolled->_rwlock, std::defer_lock);
            if (std::try_lock(parentLock, rootLock) != -1) return -EAGAIN;
            // Replacement publishes a fresh fork wait generation and resets
            // the command's check-in state. Only the unexeced monitor retains
            // Complete. Both links still require the original finalized receipt.
            auto linked = [&](const Process& child, const std::shared_ptr<Process>& parent,
                    const std::shared_ptr<const SupervisedForkOrigin>& receipt) -> int {
                if (child._supervisedForkOrigin != receipt || child._parentProcess.lock() != parent ||
                        child._forkWaitGeneration != child._execImageSequence ||
                        child._forkCheckinState != (child._execImageSequence ?
                            ForkCheckinState::NotForkChild : ForkCheckinState::Complete) ||
                        !receipt->finalization || !receipt->finalization->completedBy(receipt->issuer, receipt->operation) ||
                        receipt->childIdentity != child.eternalID() || receipt->operation != child._ordinaryForkOperation ||
                        receipt->parent.lock() != parent || !child._execPidfd || !parent->_execPidfd ||
                        receipt->childLifetime.lock() != child._execPidfd || receipt->parentLifetime.lock() != parent->_execPidfd ||
                        !parent->_imageMemory || receipt->parentImage.lock() != parent->_imageMemory ||
                        !parent->_replacementImageMemoryCapture || receipt->parentCapture.lock() != parent->_replacementImageMemoryCapture ||
                        !parent->_usesStartupFilesystemLocked(startup) || parent->_dead) return -ESTALE;
                return NativePidfd::checkDirectIdentity(child._execPidfd->fd(), parent->id(), child.id(),
                    getuid(), getgid());
            };
            if (creator->_execImageSequence || creator->_lastExecAttempt || monitor->commandFollowerSlot < 3 ||
                    origin->operation <= monitor->operation || !creator->_replacementImageMemoryCapture ||
                    creator->_replacementImageMemoryCapture->_confirmedTerminalBirth.load(std::memory_order_acquire)
                        != monitor->operation) return -ESTALE;
            if (int error = linked(*this, creator, origin)) return error;
            if (int error = linked(*creator, enrolled, monitor)) return error;
            if (int error = startup.initialProcessStatus(enrolled->id())) return error;
            if (int error = ExecNativeObservers::matchProcessPins(startup._initialProcessFD.fd(),
                    enrolled->_execPidfd->fd(), enrolled->id())) return error;
        }
#endif
		if (selected) return 0;
		if (_forkCheckinState != ForkCheckinState::NotForkChild) return -EOPNOTSUPP;
		if (_lastFilesystemAttachment == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
		// Claim the handoff only once publication can no longer fail. Our
		// snapshot keeps the inventory alive until both locks are released.
		if (int error = startup.initialProcessStatus(id())) return error;
#ifdef DSERVER_OBSERVED_USER_COMMAND
		if (_vchrootDescriptor || !_cachedVchrootPath.empty() || !nativeRoot) return -ESTALE;
#endif
		if (startup.takeInitialResources() != resources) return -ESTALE;
        if (resources && resources->terminalPin) {
            _terminalPin=resources->terminalPin;
            _terminalOwner=eternalID();
        }
#ifdef DSERVER_OBSERVED_USER_COMMAND
		_vchrootDescriptor = std::move(nativeRoot);
		_cachedVchrootPath.swap(nativePath);
#endif
		candidate->attachment = ++_lastFilesystemAttachment;
		_developmentFilesystem = std::move(candidate);
		_memoryMode = imageMemory ? imageMemory->_mode : SupervisorMemoryMode::WriteOnly;
		_imageMemory = std::move(imageMemory);
		_replacementImageMemoryCapture = std::move(replacementCapture);
	}
	return 0;
}
