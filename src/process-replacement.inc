/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

// Private Process implementation, included by process.cpp.
int DarlingServer::Process::beginExecReplacement(Architecture architecture, bool fromMainThread,
	uint64_t processIdentity, ExecAttemptID attempt, int imageFD) {
	using TaskOwner = std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)>;
	using ThreadOwner = std::unique_ptr<dtape_thread_t, decltype(&dtape_thread_release)>;
	using SemaphoreOwner = std::unique_ptr<dtape_semaphore_t, decltype(&dtape_semaphore_destroy)>;
	using TaskContext = NativeContextOwners<dtape_task_t, Process>::Entry;
	using ThreadContext = NativeContextOwners<dtape_thread_t, Thread>::Entry;

	// These owners outlive both native locks. Construction and final release
	// may wait in duct-tape, so neither runs while a Process/Thread lock is held.
	std::shared_ptr<Thread> mainThread;
	std::shared_ptr<const Filesystem::ReadableObject> sourceImage;
	std::shared_ptr<const RetainedImageMemory> retiredMemory;
	std::shared_ptr<const RetainedImageMemory> replacementMemory;
	std::shared_ptr<ReplacementImageMemoryCapture> memoryCapture;
	std::shared_ptr<Filesystem::ProcessState> memoryFilesystem;
	std::shared_ptr<FD> memoryLifetime;
	std::shared_ptr<BlockingCancellationDomain> replacementImageLifetime, replacementDomain;
	std::shared_ptr<BlockingCancellationDomain> retiredImageLifetime, retiredDomain;
	std::unique_ptr<TaskContext> predecessorTaskContext, candidateTaskContext;
	std::unique_ptr<ThreadContext> predecessorThreadContext, candidateThreadContext;
	BlockingWorkOptions captureOptions;
	std::shared_ptr<PreparedExec> selection;
	bool restrictedReplacement = false;
	Filesystem::ReadableObject presentedImage;
	std::shared_ptr<const ExecPublication> publication;
	std::shared_ptr<PreparedExec> published;
	std::shared_ptr<const ExecSupervisor> observation;
	decltype(_pendingExecAttempts) retiredAttempts;
	TaskOwner retainedTask(nullptr, dtape_task_release);
	TaskOwner replacementTask(nullptr, dtape_task_release);
	ThreadOwner replacementThread(nullptr, dtape_thread_release);
	SemaphoreOwner forkWait(nullptr, dtape_semaphore_destroy);
	SemaphoreOwner perform(nullptr, dtape_semaphore_destroy);
	SemaphoreOwner reply(nullptr, dtape_semaphore_destroy);
	SemaphoreOwner interruptEnter(nullptr, dtape_semaphore_destroy);
	SemaphoreOwner interruptExit(nullptr, dtape_semaphore_destroy);
	std::unique_lock lock(_rwlock);
	if (_dead || !_dtapeTask) return -ESRCH;
	if (!processIdentity || !attempt || imageFD < -1) return -EINVAL;
	switch (architecture) {
		case Architecture::i386:
		case Architecture::x86_64:
		case Architecture::ARM32:
		case Architecture::ARM64: break;
		default: return -EINVAL;
	}
	if (processIdentity != eternalID()) return -ESRCH;
	if (!fromMainThread) return -EPERM;
	if (_activeExecAttempt != 0) return -EBUSY;
	if (_activeSelectedExec) return -ESTALE;
	const bool selectedStartup = _hasSelectedStartupFilesystemLocked();
	selection = _pendingSelectedExec;
	if (selectedStartup) {
		memoryCapture = _replacementImageMemoryCapture;
		memoryFilesystem = _developmentFilesystem;
		memoryLifetime = _pidfd;
	}
	auto pending = _pendingExecAttempts.find(attempt);
	if (pending == _pendingExecAttempts.end()) return -ESTALE;
	sourceImage = pending->second;
	// Pin the same pending selection and capture owners across unlocked
	// allocation and image matching. Never switch to legacy on detachment.
	auto checkPendingLocked = [&]() -> int {
		const auto current = _pendingExecAttempts.find(attempt);
		if (current == _pendingExecAttempts.end() || current->second != sourceImage ||
			_hasSelectedStartupFilesystemLocked() != selectedStartup ||
			_pendingSelectedExec != selection) return -ESTALE;
		if (!selectedStartup) return selection ? -ESTALE : 0;
		if (!memoryFilesystem || !selection || selection->attempt != attempt ||
			selection->image != sourceImage || !selection->credentialPlan ||
			selection->session != memoryFilesystem || _developmentFilesystem != memoryFilesystem)
			return -ESTALE;
		if (int error = _selectedExecStartupStatusLocked(*selection)) return error;
		if (int error = replacementCaptureAdmission(true,
				architecture == Architecture::x86_64, bool(_replacementImageMemoryCapture),
				_pidfd && _pidfd->fd() >= 0)) return error;
		if (_replacementImageMemoryCapture != memoryCapture || _pidfd != memoryLifetime) return -ESTALE;
		if (memoryCapture->_mode != _memoryMode) return -ESTALE;
		return 0;
	};
	if (int error = checkPendingLocked()) return error;
	auto mainEntry = _threads.find(_nspid);
	if (mainEntry == _threads.end() || !(mainThread = mainEntry->second.lock())) return -ESRCH;
	lock.unlock();
	try {
		replacementImageLifetime = std::make_shared<BlockingCancellationDomain>();
		replacementDomain = std::make_shared<BlockingCancellationDomain>(replacementImageLifetime);
		predecessorTaskContext = std::make_unique<TaskContext>(shared_from_this());
		candidateTaskContext = std::make_unique<TaskContext>(shared_from_this());
		predecessorThreadContext = std::make_unique<ThreadContext>(mainThread);
		candidateThreadContext = std::make_unique<ThreadContext>(mainThread);
	}
	catch (const std::bad_alloc&) { return -ENOMEM; }
	if (sourceImage) {
		if (imageFD < 0) return -EINVAL;
		int code = Filesystem::ReadableObject::pin(imageFD, presentedImage);
		if (code < 0) return code;
		if ((code = sourceImage->verifyPinned(presentedImage))) return code;
		// Query the generation using the matching open descriptor, outside
		// both locks. The pending attempt is revalidated before publication.
		if (!selectedStartup && (code = Server::sharedInstance().startupFilesystem().execPublication(
				presentedImage.descriptor(), publication))) return code;
		if (publication) {
			try { published = std::make_shared<PreparedExec>(); }
			catch (const std::bad_alloc&) { return -ENOMEM; }
			published->image = sourceImage;
			published->attempt = published->imageSequence = attempt;
		}
	} else if (imageFD >= 0) {
		return -EINVAL;
	}

	// The legacy launcher owns launchd, not necessarily this descendant.
	// Inspect only the kernel handle pinned by this Process at registration.
	const bool holdCompletion = selection && memoryCapture && memoryCapture->holdsCompletion();
	if (publication || holdCompletion || (selection && selection->credentialPlan &&
		selection->credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id)) {
		if (selection && memoryCapture && memoryCapture->standardPlanEscrowEnabled()) {
			if (int error = ExecSupervisor::bindEscrow(_execPidfd, id(), processIdentity, attempt,
				memoryCapture, memoryLifetime, observation)) return error;
		} else if (int error = ExecSupervisor::capture(_execPidfd, id(), processIdentity, attempt, observation)) return error;
	}

	// Acquire the two locks together; other thread operations can consult
	// Process state while holding their Thread lock.
	std::unique_lock threadLock(mainThread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (_dead || !_dtapeTask || mainThread->_dead || !mainThread->_dtapeThread) return -ESRCH;
	if (_activeExecAttempt != 0) return -EBUSY;
	if (_activeSelectedExec) return -ESTALE;
	if (int error = checkPendingLocked()) return error;
	mainEntry = _threads.find(_nspid);
	if (mainEntry == _threads.end() || mainEntry->second.lock() != mainThread) return -ESRCH;

	// A tracer could have attached while the projection was being looked up.
	// The same lock excludes attachment from publication through completion.
	if (_publishedExec) return -ESTALE;
	restrictedReplacement = published || (selection && selection->credentialPlan &&
		selection->credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id);
	if ((restrictedReplacement || holdCompletion) != bool(observation) ||
		(observation && !observation->matches(_execPidfd, processIdentity, attempt))) return -ESTALE;
	if (restrictedReplacement && !_tracerProcess.expired()) return -EPERM;
	if (published) {
		try { published->credentials.supplementaryGroups = _groups; }
		catch (const std::bad_alloc&) { return -ENOMEM; }
		ExecCredentialBackend backend(_dtapeTask);
		if (int error = backend.prepare(*publication, dtape_exec_credential_policy_trusted_set_id,
				published->credentialPlan.emplace())) return error;
		published->publishedAdmission = ExecAdmission::prepare(processIdentity, attempt, *published->credentialPlan);
		if (!published->publishedAdmission) return -EINVAL;
	}
	// Make the final fallible check an atomic seal. No descendant callback
	// can enroll after this point, even through a retained old domain.
	if (restrictedReplacement && (!_blockingImageLifetime || !_blockingImageLifetime->trySealIdle()))
		return -EBUSY;

	// The first replacement also registers the original contexts. Later
	// replacements find their predecessors already registered as candidates.
	// These pins survive disposal of a newer current native context.
	_nativeTaskContexts.bind(predecessorTaskContext, _dtapeTask);
	mainThread->_nativeThreadContexts.bind(predecessorThreadContext, mainThread->_dtapeThread);

	// Every pending checkout belongs to the replaced image. Select exactly
	// this attempt before any suspending work, retiring the entire old cohort.
	_activeExecAttempt = attempt;
	_execImageSequence = attempt;
	retiredImageLifetime = std::move(_blockingImageLifetime);
	_blockingImageLifetime = std::move(replacementImageLifetime);
	retiredDomain = std::move(_blockingImageDomain);
	_blockingImageDomain = std::move(replacementDomain);
	_activeExecImage = sourceImage;
	_execPublication = publication;
	_activeSelectedExec = std::move(_pendingSelectedExec);
	_publishedExec = published;
	if (observation) (published ? published : selection)->supervisor = std::move(observation);
	_execReplacementReady = false;
	_pendingExecAttempts.swap(retiredAttempts);
	retiredMemory = std::move(_imageMemory);
	// Publish the new identities before requesting cancellation. Retained
	// old selections, including callbacks accepted later, consult their own
	// retired domain; the replacement's transition owner remains independent.
	retiredImageLifetime->requestCancellation(BlockingCancellationReason::ImageRetired);
	if (_activeSelectedExec)
		_activeSelectedExec->bindBlockingDomain->requestCancellation(BlockingCancellationReason::PhaseRetired);
	if (selectedStartup) {
		captureOptions.provenance.processIdentity = eternalID();
		captureOptions.provenance.threadIdentity = mainThread->eternalID();
		captureOptions.provenance.imageSequence = _execImageSequence;
		captureOptions.provenance.execSequence = _lastExecAttempt;
		captureOptions.provenance.attempt = attempt;
		captureOptions.provenance.phase = BlockingWorkPhase::ReplacementCapture;
		captureOptions.provenance.kind = BlockingWorkKind::CaptureMemory;
		captureOptions.cancellationDomain = _activeSelectedExec->blockingDomain;
	}
	dtape_task_retain(_dtapeTask);
	retainedTask.reset(_dtapeTask);
	auto expectedThread = mainThread->_dtapeThread;
	threadLock.unlock();
	lock.unlock();
	predecessorTaskContext.reset();
	predecessorThreadContext.reset();
	retiredAttempts.clear();
	// Release the retired table's bucket allocation as well as its entries
	// before the following wait can discard this microthread stack.
	decltype(_pendingExecAttempts){}.swap(retiredAttempts);
	retiredMemory.reset();
	retiredDomain.reset();
	retiredImageLifetime.reset();

	// The loader is blocked in this exact replacement check-in. Capture its
	// new native address space using the independently retained supervisor
	// channel; neither a guest FD nor the retired image owner can supply it.
	if (memoryFilesystem) {
		if (architecture != Architecture::x86_64 || !memoryCapture) return -EOPNOTSUPP;
		if (!memoryLifetime || memoryLifetime->fd() < 0) return -ESRCH;
		struct CaptureOwners {
			std::shared_ptr<Process> process;
			std::shared_ptr<Thread> mainThread;
			std::shared_ptr<PreparedExec> selection;
			std::shared_ptr<ReplacementImageMemoryCapture> capture;
			std::shared_ptr<Filesystem::ProcessState> filesystem;
			std::shared_ptr<FD> lifetime;
			Filesystem::ReadableObject presentedImage;
			TaskOwner task{nullptr, dtape_task_release};
			std::unique_ptr<TaskContext> candidateTaskContext;
			std::unique_ptr<ThreadContext> candidateThreadContext;
		};
		struct CaptureWork {
			std::shared_ptr<CaptureOwners> owners;
			std::unique_ptr<PreparedKernelWork> cleanup;
			RetainedImageMemory::CaptureBinding binding;
			BlockingWorkProvenance provenance;
			dtape_thread_t* nativeThread = nullptr;
			std::shared_ptr<const RetainedImageMemory> image;
			int error = 0;
			~CaptureWork() {
				// Let the prepared job own the final references before it can
				// run concurrently with this native destructor.
				owners.reset();
				Thread::postKernelCleanup(std::move(cleanup));
			}
		};
		auto publicationStatus = [](const CaptureWork& work, const BlockingCancellation* cancellation) -> int {
			const auto& process = work.owners->process;
			const auto& thread = work.owners->mainThread;
			const auto& identity = work.provenance;
			std::shared_lock processLock(process->_rwlock, std::defer_lock);
			std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
			std::lock(processLock, threadLock);
			if (process->_dead || !process->_dtapeTask ||
				!process->_filesystemThreadMatchesLocked(thread, identity.threadIdentity)) return -ESRCH;
			if (process->eternalID() != identity.processIdentity ||
				!work.owners->selection || process->_activeSelectedExec != work.owners->selection ||
				!process->_hasSelectedStartupFilesystemLocked() ||
				process->_activeExecAttempt != identity.attempt ||
				process->_execImageSequence != identity.imageSequence ||
				process->_lastExecAttempt != identity.execSequence ||
				process->_dtapeTask != work.owners->task.get() ||
				thread->_dtapeThread != work.nativeThread ||
				process->_developmentFilesystem != work.owners->filesystem ||
				process->_replacementImageMemoryCapture != work.owners->capture ||
				process->_pidfd != work.owners->lifetime) return -ESTALE;
			const auto reasons = cancellation ? cancellation->cancellationReasons() : 0;
			if (reasons & (static_cast<uint32_t>(BlockingCancellationReason::StackRetired) |
				static_cast<uint32_t>(BlockingCancellationReason::ThreadDied) |
				static_cast<uint32_t>(BlockingCancellationReason::OriginUnavailable))) return -ESRCH;
			return 0;
		};
		try {
			auto work = std::make_shared<CaptureWork>();
			work->owners = std::make_shared<CaptureOwners>();
			work->owners->process = shared_from_this();
			work->binding = {2, id(), processIdentity, attempt};
			work->provenance = captureOptions.provenance;
			work->nativeThread = expectedThread;
			// Abandoned work can be destroyed by the native blocking worker.
			// Prepare its kernel release before transferring the task retain,
			// and keep the Process context and every owner alive on that lane.
			work->cleanup = Thread::prepareKernelCleanup([process = shared_from_this(), owners = work->owners] {
				owners->task.reset();
			});
			work->owners->selection = std::move(selection);
			work->owners->mainThread = std::move(mainThread);
			work->owners->capture = std::move(memoryCapture);
			work->owners->filesystem = std::move(memoryFilesystem);
			work->owners->lifetime = std::move(memoryLifetime);
			work->owners->presentedImage = std::move(presentedImage);
			work->owners->task = std::move(retainedTask);
			work->owners->candidateTaskContext = std::move(candidateTaskContext);
			work->owners->candidateThreadContext = std::move(candidateThreadContext);
			auto* result = work.get();
			auto submission = Thread::submitBlocking(std::move(captureOptions),
				[work = std::move(work), publicationStatus](const BlockingCancellation& cancellation) {
				auto status = [&] { return publicationStatus(*work, &cancellation); };
				if ((work->error = status())) return;
				NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
				const auto outcome = work->owners->capture->capture(context, work->binding,
					work->owners->lifetime->fd(), work->image);
				// The transport consumes or retires any attempted exchange before
				// returning. Only this current transition can publish its result.
				work->error = Process::_nativeWorkStatus(outcome, status());
			});
			if (!submission.completed()) {
				if (int error = publicationStatus(*result, nullptr)) return error;
			}
			// Retain the prepared cleanup and every input until the recheck has
			// unlocked; a current selection keeps its compatibility exception.
			auto completed = std::move(submission).completion();
			// Only this completed token permits recovering owners onto the
			// resumed stack. No ownership remains there during the actual wait.
			selection = std::move(result->owners->selection);
			mainThread = std::move(result->owners->mainThread);
			memoryCapture = std::move(result->owners->capture);
			memoryFilesystem = std::move(result->owners->filesystem);
			memoryLifetime = std::move(result->owners->lifetime);
			presentedImage = std::move(result->owners->presentedImage);
			retainedTask = std::move(result->owners->task);
			candidateTaskContext = std::move(result->owners->candidateTaskContext);
			candidateThreadContext = std::move(result->owners->candidateThreadContext);
			result->cleanup.reset();
			if (result->error) return result->error;
			replacementMemory = std::move(result->image);
		} catch (const std::bad_alloc&) { return -ENOMEM; }
		catch (const std::system_error& error) { return error.code().value() > 0 ? -error.code().value() : -EIO; }
		if (!replacementMemory || !replacementMemory->matches(processIdentity, attempt)) return -ESTALE;
	}

	// Replacement task construction and predecessor IPC retirement can
	// both wait. Recheck the same owners before each publication.
	auto checkActiveLocked = [&]() -> int {
		if (_execImageSequence != attempt || _activeExecAttempt != attempt ||
			_hasSelectedStartupFilesystemLocked() != selectedStartup || _activeSelectedExec != selection)
			return -ESTALE;
		if (!selectedStartup) {
			if (_publishedExec != published || _activeExecImage != sourceImage ||
				!ExecPublication::sameOwner(_execPublication, publication)) return -ESTALE;
			return restrictedReplacement && !_tracerProcess.expired() ? -EPERM : 0;
		}
		if (!selection || selection->attempt != attempt || !selection->credentialPlan ||
			(selection->credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id) != restrictedReplacement ||
			selection->image != _activeExecImage || selection->session != memoryFilesystem ||
			_developmentFilesystem != memoryFilesystem || _replacementImageMemoryCapture != memoryCapture ||
			_pidfd != memoryLifetime || !replacementMemory ||
			!replacementMemory->matches(processIdentity, attempt)) return -ESTALE;
		return _selectedExecStartupStatusLocked(*selection);
	};

	// The native image has already changed. On preparation failure the loader
	// must exit; the prior committed credentials remain observable, but the
	// old native image cannot be resumed. Never publish a partial replacement.
	const auto nativeArchitecture = static_cast<dserver_rpc_architecture_t>(architecture);
	replacementTask.reset(restrictedReplacement ?
		dtape_task_create_restricted_exec(retainedTask.get(), _nspid, this, nativeArchitecture) :
		dtape_task_create(retainedTask.get(), _nspid, this, nativeArchitecture));
	if (!replacementTask) return -ENOMEM;
	{
		std::unique_lock contextLock(_rwlock);
		_nativeTaskContexts.bind(candidateTaskContext, replacementTask.get());
	}
	replacementThread.reset(dtape_thread_create(replacementTask.get(), mainThread->_nstid, mainThread.get()));
	if (!replacementThread) return -ENOMEM;
	{
		std::unique_lock contextLock(mainThread->_rwlock);
		mainThread->_nativeThreadContexts.bind(candidateThreadContext, replacementThread.get());
	}
	forkWait.reset(dtape_semaphore_create(replacementTask.get(), 0));
	if (!forkWait) return -ENOMEM;
	perform.reset(dtape_semaphore_create(replacementTask.get(), 1));
	if (!perform) return -ENOMEM;
	reply.reset(dtape_semaphore_create(replacementTask.get(), 0));
	if (!reply) return -ENOMEM;
	interruptEnter.reset(dtape_semaphore_create(replacementTask.get(), 0));
	if (!interruptEnter) return -ENOMEM;
	interruptExit.reset(dtape_semaphore_create(replacementTask.get(), 0));
	if (!interruptExit) return -ENOMEM;

	lock.lock();
	for (;;) {
		if (_dead || _activeExecAttempt != attempt || _dtapeTask != retainedTask.get()) return -ESRCH;
		std::shared_ptr<Thread> worker;
		for (auto it = _threads.begin(); it != _threads.end(); ++it) {
			if (it->first == static_cast<uint64_t>(_nspid) || !(worker = it->second.lock())) continue;
			// A pinned live entry can be detached before dropping the lock.
			// Expired weak entries are left for their in-progress destructor.
			worker->_process = nullptr;
			_threads.erase(it);
			break;
		}
		if (!worker) break;
		lock.unlock();
		worker->notifyDead();
		worker.reset();
		lock.lock();
	}
	lock.unlock();
	std::lock(lock, threadLock);
	if (_dead || _activeExecAttempt != attempt || _dtapeTask != retainedTask.get() ||
		mainThread->_dead || mainThread->_dtapeThread != expectedThread) return -ESRCH;
	mainEntry = _threads.find(_nspid);
	if (mainEntry == _threads.end() || mainEntry->second.lock() != mainThread) return -ESRCH;

	processLog.info() << *this << ": replacing process with a new task (with architecture \"" << architectureToString(architecture) << "\")" << processLog.endLog;
	// A native caller may still own the old S2C semaphore generation. Keep
	// that generation intact instead of replacing resources under its pin.
	if (mainThread->_s2cPins != 0) return -EBUSY;

	if (int error = checkActiveLocked()) return error;

	// All required objects exist. Swap their owning references as one locked
	// publication; the local owners now hold only the retired objects.
	auto retiredTask = _dtapeTask;
	_dtapeTask = replacementTask.release();
	replacementTask.reset(retiredTask);
	auto retiredThread = mainThread->_dtapeThread;
	mainThread->_dtapeThread = replacementThread.release();
	replacementThread.reset(retiredThread);
	auto publishSemaphore = [](dtape_semaphore_t*& destination, SemaphoreOwner& prepared) {
		auto retired = destination;
		destination = prepared.release();
		prepared.reset(retired);
	};
	publishSemaphore(_dtapeForkWaitSemaphore, forkWait);
	_forkWaitGeneration = attempt;
	_ordinaryForks.reset();
	_selectedForkChannels.clear();
	publishSemaphore(mainThread->_s2cPerformSempahore, perform);
	publishSemaphore(mainThread->_s2cReplySempahore, reply);
	publishSemaphore(mainThread->_s2cInterruptEnterSemaphore, interruptEnter);
	publishSemaphore(mainThread->_s2cInterruptExitSemaphore, interruptExit);

	_architecture = architecture;
	_forkCheckinState = ForkCheckinState::NotForkChild;
	_closeMapsDescriptor();
	// An offloaded smaps scan may hold the cursor lock; retire it on its next lookup.
	_smapsStale = true;
	mainThread->_cancelMarkedAddress = 0;
	mainThread->clearHardwareBreakpoints();
	_executableUuid = {};

	// Calls in flight and abandoned mappings belonged to the prior image.
	mainThread->_s2cReply = std::nullopt;
	mainThread->_s2cCallInFlight = false;
	mainThread->_s2cSendFailed = false;
	mainThread->_s2cSendFailedErrno = 0;
	mainThread->_s2cStaleCalls.clear();
	mainThread->_s2cInterruptAbandoned = 0;
	mainThread->_s2cInterruptEntered = false;
	mainThread->_s2cStaleMappings.clear();
	mainThread->_s2cReusableStaleMappings.clear();

	// The loader has not verified the new image. Retain the existing policy
	// restrictions and allow its code-signing registration to run next.
	auto kept = CodeSigning::darlingFlagsKeptAcrossExec(_csState.darling_flags);
	_resetCodeSigningState();
	_csState.darling_flags |= kept;
	_csMayRegister = true;
	_completeSpawnExecCheckoutLocked(attempt);
	threadLock.unlock();
	lock.unlock();

	// Old Mach send rights can keep the predecessor alive after its owning
	// Process reference is swapped. A restricted candidate cannot wait for
	// last-reference destruction to disable the old IPC space. This is the
	// same native operation used on process death, while the exact old task
	// is still pinned and neither the Process nor Thread lock is held.
	if (restrictedReplacement) dtape_task_dying(retainedTask.get());

	interruptExit.reset();
	interruptEnter.reset();
	reply.reset();
	perform.reset();
	forkWait.reset();
	replacementThread.reset();
	replacementTask.reset();
	retainedTask.reset();

	lock.lock();
	if (_dead || _activeExecAttempt != attempt || _execImageSequence != attempt) return -ESRCH;
	if (int error = checkActiveLocked()) return error;
	if (selectedStartup) {
		if (!replacementMemory || replacementMemory->_mode != _memoryMode) return -ESTALE;
		_imageMemory = std::move(replacementMemory);
	}
	if (restrictedReplacement) (published ? published : selection)->predecessorIPCRetired = true;
	// Neither route can register or complete before predecessor IPC retirement.
	_execReplacementReady = true;
	lock.unlock();
	IOSurfaceRegistry::sharedInstance().forgetProcess(id());
	// No private descriptors have been issued yet.
	return selectedStartup && restrictedReplacement ? DSERVER_EXEC_CHECKIN_PROTECT : 0;
};
