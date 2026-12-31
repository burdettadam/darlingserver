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
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
// Validate the initial ordinary baseline afresh at checkout and Bind.
// No attempt can execute a restricted image from this predicate.
namespace DarlingServer {
static int observedPreparationStatus(const Filesystem::ExecutableImage& image,
	const dtape_exec_credential_plan_t& plan) {
	if (plan.policy != dtape_exec_credential_policy_trusted_set_id)
		return ExecAdmission::ordinaryExecutableStatus(image.policy(), image.metadata(), plan);
	const auto uid = getuid(), gid = getgid();
	const dtape_credentials_t expected{uid, uid, uid, gid, gid, gid};
	if (!StartupComposefsSelection::validInvokingIds(uid, gid) || plan.before_tainted ||
		!dtape_credentials_equal(&plan.before, &expected)) return -EPERM;
	return ExecImageAuthority::executableCandidateStatus(image.policy(), image.metadata(), plan);
}
}
#endif
int DarlingServer::Process::_noteSelectedExecCheckout(Thread* selectedThread, ExecAttemptID& attempt, int imageFD, bool* protect) {
	if (!selectedThread || imageFD < 0) return -EINVAL;
	std::shared_ptr<Thread> thread;
	std::shared_ptr<PreparedExec> prepared;
	std::shared_ptr<BlockingCancellationDomain> imageLifetime;
	Filesystem::ReadableObject presented;
	{
		std::shared_lock lock(_rwlock);
		if (int error = _selectedExecAdmissionStatusLocked()) return error;
		auto entry = _threads.find(_nspid);
		if (entry == _threads.end() || !(thread = entry->second.lock()) || thread.get() != selectedThread)
			return -EPERM;
		prepared = _preparedExec;
		imageLifetime = _blockingImageLifetime;
	}
	if (!prepared || !prepared->image || !prepared->executable ||
		prepared->image != prepared->executable->source()) return -ESTALE;
	int error = Filesystem::ReadableObject::pin(imageFD, presented);
	if (error) return error;
	if ((error = prepared->image->verifyPinned(presented))) return error;
	if (prepared->execSequence == std::numeric_limits<ExecAttemptID>::max()) return -EOVERFLOW;
	const auto next = prepared->execSequence + 1;
	// Prepare the singleton attempt outside all native and credential locks.
	// Selected admission requires an empty pending set, so publication swaps
	// this ready node without allocating while credentials are held stable.
	decltype(_pendingExecAttempts) candidate;
	std::shared_ptr<BlockingCancellationDomain> nextDomain, retiredDomain;
	try {
		nextDomain = std::make_shared<BlockingCancellationDomain>(imageLifetime);
		candidate.emplace(next, prepared->image);
	}
	catch (const std::bad_alloc&) { return -ENOMEM; }
	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if ((error = _selectedExecAdmissionStatusLocked())) return error;
		if ((error = _inheritedExecSourceStatusLocked(*prepared))) return error;
		if (!_filesystemThreadMatchesLocked(thread, prepared->threadIdentity) ||
			prepared->thread.owner_before(thread) || thread.owner_before(prepared->thread)) return -ESRCH;
		if (_preparedExec != prepared || _developmentFilesystem != prepared->session ||
			_lastExecAttempt != prepared->execSequence || _execImageSequence != prepared->imageSequence ||
			_blockingImageLifetime != imageLifetime)
			return -ESTALE;
		// This admission does not wait with resource owners on a discardable
		// stack. A busy credential snapshot leaves the preparation unconsumed.
		ExecCredentialBackend backend(_dtapeTask);
		dtape_exec_credential_plan_t plan{};
		error = ExecImageAuthority::planForImage(backend, *prepared->executable, prepared->credentials, _groups, plan);
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
		if (!error && plan.policy == dtape_exec_credential_policy_trusted_set_id) {
			const auto& capture = _replacementImageMemoryCapture;
			if (!capture || !capture->holdsCompletion() || !capture->standardPlanEscrowEnabled() ||
				!capture->standardDispositionEnabled() || !capture->standardObservationEnabled() ||
				!prepared->session->startupNull || !_tracerProcess.expired() || !_groups.empty() ||
				_threads.size() != 1 || next != 1 || _execImageSequence || !_execPidfd ||
				processLifetimeStatus(_execPidfd->fd())) return -EPERM;
		}
		if (!error) error = observedPreparationStatus(*prepared->executable, plan);
#else
		if (!error) error = ExecAdmission::ordinaryExecutableStatus(
			prepared->executable->policy(), prepared->executable->metadata(), plan);
#endif
		if (!error) {
			// Publish the disposition only from the admitted plan under the
			// same lock as the attempt. Spawn cannot carry a protected reply.
			const bool restricted = plan.policy == dtape_exec_credential_policy_trusted_set_id;
			if (restricted && !protect) return -EOPNOTSUPP;
			prepared->credentialPlan = plan;
			prepared->attempt = next;
			_pendingExecAttempts.swap(candidate);
			_lastExecAttempt = next;
			retiredDomain = std::move(_blockingImageDomain);
			_blockingImageDomain = std::move(nextDomain);
			_pendingSelectedExec = std::move(_preparedExec);
			retiredDomain->requestCancellation(BlockingCancellationReason::AdmissionRetired);
			attempt = next;
			if (protect) *protect = restricted;
		}
	}
	return error;
};

dtape_spawn_port_actions_t* DarlingServer::Process::_discardSpawnExecOptionsLocked() {
	if (!_execSpawnOptions) return nullptr;
	// A checkout carrying spawn options owns the generation exclusively.
	_execsInFlight = 0;
	++_execGeneration;
	auto* actions = _execSpawnOptions->portActions;
	_execSpawnOptions.reset();
	_execSpawnAttempt = 0;
	return actions;
};

bool DarlingServer::Process::bindSpawnExecAttempt(uint64_t generation, ExecAttemptID attempt) {
	std::unique_lock lock(_rwlock);
	if (_dead || !_execSpawnOptions || generation != _execGeneration ||
		!attempt || _execSpawnAttempt || !_pendingExecAttempts.count(attempt)) return false;
	_execSpawnAttempt = attempt;
	return true;
}

void DarlingServer::Process::_completeSpawnExecCheckoutLocked(ExecAttemptID attempt) {
	if (!_execSpawnOptions || _execSpawnAttempt != attempt) return;
	_imageLaunchRequirement = std::move(_execSpawnOptions->launchRequirement);
	if (_execSpawnOptions->datalessPolicy)
		_materializeDatalessFiles = *_execSpawnOptions->datalessPolicy;
	if (_execSpawnOptions->disclaimResponsibility)
		_responsibleProcess = weak_from_this();
	if (auto* actions = _execSpawnOptions->portActions) {
		int error = dtape_spawn_port_actions_apply(_dtapeTask, actions);
		dtape_spawn_port_actions_destroy(actions);
		if (error != 0)
			processLog.warning() << *this << ": Failed to apply spawn port actions after exec (" << error << ")" << processLog.endLog;
	}
	_execSpawnOptions.reset();
	_execSpawnAttempt = 0;
	_execsInFlight = 0;
	_nativeExecsInFlight = 0;
	++_execGeneration;
}

std::optional<uint64_t> DarlingServer::Process::noteSpawnExecCheckout(bool managed, std::optional<SpawnExecOptions> options) {
	std::unique_lock lock(_rwlock);

	// Linux closes all exec listener pipes when any competing exec succeeds.
	// Give an exec carrying process state an unambiguous checkout.
	if (_dead || _execSpawnOptions || (options && (!managed || _execsInFlight || _nativeExecsInFlight))) {
		return std::nullopt;
	}
	processLog.info() << "Process " << id() << " (" << nsid() << ") is now pending replacement" << processLog.endLog;
	if (options) {
		++_execGeneration;
		_execSpawnOptions = std::move(options);
	}

	_spawnPortsEligible = false;
	++(managed ? _execsInFlight : _nativeExecsInFlight);
	return _execGeneration;
};

void DarlingServer::Process::noteSpawnExecFailed(uint64_t generation, bool managed) {
	std::unique_lock lock(_rwlock);

	if (generation != _execGeneration) {
		return;
	}
	auto& inFlight = managed ? _execsInFlight : _nativeExecsInFlight;
	if (inFlight > 0) {
		--inFlight;
	}
	if (_execSpawnOptions) {
		const auto attempt = _execSpawnAttempt;
		auto* actions = _discardSpawnExecOptionsLocked();
		lock.unlock();
		if (attempt) noteExecFailed(attempt);
		if (actions) {
			Thread::kernelAsync([actions]() { dtape_spawn_port_actions_destroy(actions); });
		}
	}
};

void DarlingServer::Process::cancelSpawnExec(uint64_t generation) {
	std::unique_lock lock(_rwlock);
	if (generation == _execGeneration && _execSpawnOptions) {
		const auto attempt = _execSpawnAttempt;
		auto* actions = _discardSpawnExecOptionsLocked();
		lock.unlock();
		if (attempt) noteExecFailed(attempt);
		dtape_spawn_port_actions_destroy(actions);
	}
};

int DarlingServer::Process::noteSelectedExecCheckout(ExecAttemptID& attempt, int imageFD, Thread* selectedThread, bool* protect) {
	if (selectedThread) return _noteSelectedExecCheckout(selectedThread, attempt, imageFD, protect);
	if (imageFD < -1) return -EINVAL;
	{
		std::shared_lock lock(_rwlock);
		if (_dead) return -ESRCH;
		// Selected checkout must use the authenticated Thread and the source
		// issued by preparation. The legacy descriptor-only entry stays closed.
		if (_hasSelectedStartupFilesystemLocked()) return -EOPNOTSUPP;
	}
	std::shared_ptr<Filesystem::ReadableObject> image;
	if (imageFD >= 0) {
		Filesystem::ReadableObject prepared;
		int code = Filesystem::ReadableObject::pin(imageFD, prepared);
		if (code < 0) return code;
		try {
			image = std::make_shared<Filesystem::ReadableObject>(std::move(prepared));
		} catch (const std::bad_alloc&) {
			return -ENOMEM;
		}
	}
	std::shared_ptr<BlockingCancellationDomain> nextDomain, retiredDomain;
	std::unique_lock lock(_rwlock);
	// This path already allocates its pending map entry under this lock.
	// Prepare the sibling here as well so its parent cannot change before
	// publication. No credential lock or microthread suspension is involved;
	// retain allocation-before-final-validation error ordering.
	try { nextDomain = std::make_shared<BlockingCancellationDomain>(_blockingImageLifetime); }
	catch (const std::bad_alloc&) { return -ENOMEM; }

	if (_dead) return -ESRCH;
	if (_hasSelectedStartupFilesystemLocked()) return -EOPNOTSUPP;
	if (_activeExecAttempt != 0) return -EBUSY;
	// Saturate instead of wrapping and reusing a live or retired callback ID.
	if (_lastExecAttempt == std::numeric_limits<ExecAttemptID>::max()) return -EOVERFLOW;
	const auto next = _lastExecAttempt + 1;
	try {
		_pendingExecAttempts.emplace(next, image);
	} catch (const std::bad_alloc&) {
		return -ENOMEM;
	}

	_lastExecAttempt = next;
	retiredDomain = std::move(_blockingImageDomain);
	_blockingImageDomain = std::move(nextDomain);
	retiredDomain->requestCancellation(BlockingCancellationReason::AdmissionRetired);
	attempt = next;
	return 0;
};
