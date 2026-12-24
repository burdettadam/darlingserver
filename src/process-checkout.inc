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
int DarlingServer::Process::_noteSelectedExecCheckout(Thread* selectedThread, ExecAttemptID& attempt, int imageFD) {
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
	const auto& metadata = prepared->executable->metadata();
	const auto policy = ExecImageAuthority::credentialPolicy(prepared->executable->policy(), metadata);
	if (!policy) return -EOPNOTSUPP;
	int error = Filesystem::ReadableObject::pin(imageFD, presented);
	if (error) return error;
	bool matches = false;
	if ((error = prepared->image->matches(presented.descriptor(), matches))) return error;
	if (!matches) return -ESTALE;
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
		if (!_filesystemThreadMatchesLocked(thread, prepared->threadIdentity) ||
			prepared->thread.owner_before(thread) || thread.owner_before(prepared->thread)) return -ESRCH;
		if (_preparedExec != prepared || _developmentFilesystem != prepared->session ||
			_lastExecAttempt != prepared->execSequence || _execImageSequence != prepared->imageSequence ||
			_blockingImageLifetime != imageLifetime)
			return -ESTALE;
		// This admission does not wait with resource owners on a discardable
		// stack. A busy credential snapshot leaves the preparation unconsumed.
		if (!dtape_task_try_lock_credentials(_dtapeTask)) return -EAGAIN;
		dtape_credentials_t ids{};
		bool publish = false;
		const auto status = dtape_task_credentials_locked(_dtapeTask, dserver_credential_get, 0, 0, &ids, &publish);
		const auto& admitted = prepared->credentials;
		if (status != dtape_credential_success) error = -EINVAL;
		else if (ids.real_uid != admitted.realUid || ids.effective_uid != admitted.effectiveUid ||
			ids.real_gid != admitted.realGid || ids.effective_gid != admitted.effectiveGid ||
			_groups != admitted.supplementaryGroups) error = -ESTALE;
		else {
			dtape_exec_credential_plan_t plan{};
			if (!dtape_task_plan_exec_credentials_locked(_dtapeTask, metadata.uid, metadata.gid,
				metadata.mode, *policy, &plan)) error = -EINVAL;
			// Never publish a restricted attempt before native retirement and
			// standard-slot authority are available.
			else if (!(error = ExecAdmission::ordinaryExecutableStatus(
				prepared->executable->policy(), metadata, plan))) {
				prepared->credentialPlan = plan;
				prepared->attempt = next;
				_pendingExecAttempts.swap(candidate);
				_lastExecAttempt = next;
				retiredDomain = std::move(_blockingImageDomain);
				_blockingImageDomain = std::move(nextDomain);
				_pendingSelectedExec = std::move(_preparedExec);
				retiredDomain->requestCancellation(BlockingCancellationReason::AdmissionRetired);
				attempt = next;
			}
		}
		dtape_task_unlock_credentials(_dtapeTask);
	}
	return error;
};

dtape_spawn_port_actions_t* DarlingServer::Process::_discardSpawnExecOptionsLocked() {
	auto* actions = _execSpawnOptions ? _execSpawnOptions->portActions : nullptr;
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
	if (options) {
		++_execGeneration;
		_execSpawnOptions = options;
	}
	processLog.info() << "Process " << id() << " (" << nsid() << ") is now pending replacement" << processLog.endLog;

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
		++_execGeneration;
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
		_execsInFlight = 0;
		++_execGeneration;
		lock.unlock();
		if (attempt) noteExecFailed(attempt);
		dtape_spawn_port_actions_destroy(actions);
	}
};

int DarlingServer::Process::noteSelectedExecCheckout(ExecAttemptID& attempt, int imageFD, Thread* selectedThread) {
	if (selectedThread) return _noteSelectedExecCheckout(selectedThread, attempt, imageFD);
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
