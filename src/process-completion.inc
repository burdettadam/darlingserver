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

// Lifecycle completion, credential publication and cancellation under the Process lock.
int DarlingServer::Process::completeExecReplacement(uint64_t processIdentity, ExecAttemptID attempt, ExecRepairWork* repair) {
	std::unique_ptr<Filesystem::ProcessState::RetiredEntries> retiredFilesystem;
	ExecTransaction<Filesystem::ProcessState, PreparedExec, ExecStandardPlan> transaction;
	// Keep the task alive across unlocked verification and lock retries.
	// Matching credentials cannot identify the task that was admitted.
	std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)> task(nullptr, dtape_task_release);
	for (;;) {
		std::shared_ptr<const Filesystem::ReadableObject> retiredImage;
		std::shared_ptr<PreparedExec> retiredSelected;
		{
			std::unique_lock lock(_rwlock);
			if (_dead || !_dtapeTask) return -ESRCH;
			if (!processIdentity || !attempt) return -EINVAL;
			if (processIdentity != eternalID()) return -ESRCH;
			if (_activeExecAttempt != attempt) return -ESTALE;
			if (!_execReplacementReady) return -EBUSY;
			if (!_publicationAcceptedLocked()) return -EPERM;
			const bool selected = _hasSelectedStartupFilesystemLocked();
			if (selected != bool(_activeSelectedExec) || bool(_execPublication) != bool(_publishedExec)) return -ESTALE;
			if (int error = transaction.admit(selected, _developmentFilesystem,
					selected ? _activeSelectedExec : _publishedExec, _execPublication, _blockingImageLifetime))
				return error;
			if (selected &&
				(!_imageMemory || !_imageMemory->matches(processIdentity, _execImageSequence) ||
				_execImageSequence != attempt)) return -ESTALE;
			if (selected) {
				if (int error = _execPreparationStatusLocked(attempt)) return error;
			}
			if (task && task.get() != _dtapeTask) return -ESTALE;
			if (!task) {
				dtape_task_retain(_dtapeTask);
				task.reset(_dtapeTask);
			}
			if (transaction.needsVerification()) {
				const bool retireFilesystem = bool(_developmentFilesystem);
				lock.unlock();
				if (retireFilesystem && !retiredFilesystem) {
					try { retiredFilesystem = std::make_unique<Filesystem::ProcessState::RetiredEntries>(); }
					catch (const std::bad_alloc&) { return -ENOMEM; }
				}
				if (int error = transaction.verifySources()) return error;
				continue; // Revalidate the exact attempt after preparation.
			}
			if (bool(repair) != (selected && bool(_activeSelectedExec->supervisor))) return -EOPNOTSUPP;
			auto apply = [&]() -> int {
				// A supervised stop waited outside both locks. Rebind the exact
				// task and admitted owners before applying anything.
				if (_dead || _dtapeTask != task.get()) return -ESRCH;
				if (_activeExecAttempt != attempt || !_execReplacementReady) return -ESTALE;
				if (repair) {
					if (!_hasSelectedStartupFilesystemLocked() || !_publicationAcceptedLocked()) return -ESTALE;
					if (int error = transaction.admit(true, _developmentFilesystem, _activeSelectedExec,
							_execPublication, _blockingImageLifetime)) return error;
				}
				return transaction.commit(task.get(), [&] {
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
					if (selected && _activeSelectedExec->credentialPlan &&
							_activeSelectedExec->credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id) {
						const SupervisorStandardProtocol::Binding current{3, id(), eternalID(),
							_execImageSequence, attempt, dserver_exec_startup_admit, 0};
						// Recheck the exact replacement under both locks. A held
						// receipt alone cannot establish observer or slot ownership.
						if (!repair || transaction.needsVerification()) return -ESTALE;
						if (int error = _execPreparationStatusLocked(attempt)) return error;
						const auto& admitted = *_activeSelectedExec->startup->admission;
						const auto& plan = *_activeSelectedExec->credentialPlan;
						if (admitted.observers() != ExecAdmission::Observers::ResetBeforeCredentials ||
								admitted.standardDescriptors() != ExecAdmission::StandardDescriptors::AuthoritativeSlots ||
								admitted.disposition() != dserver_exec_startup_restricted || attempt != 1 ||
								plan.before_tainted || plan.executable_uid || plan.executable_gid ||
								plan.executable_mode != 04755 || !plan.before.real_uid || !plan.before.real_gid)
							return -EPERM;
						if (dtape_task_allows_external_observers(task.get())) return -EPERM;
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
#ifdef DSERVER_QUALIFY_SUPERVISED_TASK
						return transaction.heldCredentialStatus(current);
#else
						return transaction.heldCredentialStatus(current, true);
#endif
#else
						if (int error = transaction.heldCredentialStatus(current)) return error;
						// The normal activation decision is still mandatory.
						return admitted.status(eternalID(), attempt, plan, _activeSelectedExec->startup->disposition);
#endif
					}
#endif
					return _execCompletionStatusLocked(attempt);
				}, [&] {
					if (retiredFilesystem) _completeDevelopmentFilesystemExecLocked(*retiredFilesystem);
					// Spent even if publication or the final acknowledgement fails.
					_execReplacementReady = false;
				});
			};
			auto publish = [&]() -> int {
				return transaction.needsPublication() ? transaction.publishCredentials(task.get()) : 0;
			};
			auto finish = [&](auto confirm) -> int {
				if (_dead || _dtapeTask != task.get()) return -ESRCH;
				if (_activeExecAttempt != attempt || _execReplacementReady) return -ESTALE;
				if (repair) {
					if (int error = transaction.publicationStatus(_developmentFilesystem,
							_activeSelectedExec, _blockingImageLifetime)) return error;
				}
				_activeExecAttempt = 0;
				retiredImage = std::move(_activeExecImage);
				_execPublication.reset();
				retiredSelected = std::move(selected ? _activeSelectedExec : _publishedExec);
				if (retiredSelected)
					retiredSelected->blockingDomain->requestCancellation(BlockingCancellationReason::AttemptRetired);
				// The attempt is retired. A failed final send leaves both
				// callback domains sealed when the transaction unwinds.
				if (int error = confirm()) return error;
				transaction.finishPublication();
                if (selected && repair && attempt==1 && _terminalOwner==eternalID() && _terminalPin &&
                    retiredSelected && retiredSelected->credentialPlan &&
                    retiredSelected->credentialPlan->policy==dtape_exec_credential_policy_trusted_set_id)
                    _terminalImage=_imageMemory;
				return 0;
			};
			if (repair) {
				lock.unlock();
				if (int error = repair->run(transaction, task.get(), apply, publish, finish)) return error;
			} else {
				const int error = apply();
				if (error == -EAGAIN && transaction.canWait()) {
					lock.unlock();
					dtape_task_wait_for_credentials(task.get());
					continue;
				}
				if (error) return error;
				if (transaction.needsPublication()) {
					lock.unlock();
					if (int result = publish()) return result;
					lock.lock();
				}
				if (int error = finish([] { return 0; })) return error;
			}
		}
		_notifyListeningKqchannels(NOTE_EXEC, 0, attempt);
		return 0;
	}
};

// Both failure paths retire the exact pending attempt. The caller owns the
// output references until after dropping the Process lock.
template<class Attempts, class Selected, class ID, class Reason>
static void retirePendingExecLocked(Attempts& attempts, Selected& pending, ID attempt,
	typename Attempts::node_type& retired, Selected& retiredSelected, Reason reason) {
	retired = attempts.extract(attempt);
	if (pending && pending->attempt == attempt) {
		retiredSelected = std::move(pending);
		retiredSelected->blockingDomain->requestCancellation(reason);
	}
}

void DarlingServer::Process::noteExecFailed(ExecAttemptID attempt) {
	decltype(_pendingExecAttempts)::node_type retired;
	std::shared_ptr<PreparedExec> retiredSelected;
	{
		std::unique_lock lock(_rwlock);
		retirePendingExecLocked(_pendingExecAttempts, _pendingSelectedExec, attempt,
			retired, retiredSelected, BlockingCancellationReason::AttemptRetired);
	}
};

int DarlingServer::Process::cancelExecCheckout(uint64_t processIdentity, ExecAttemptID attempt) {
	dtape_spawn_port_actions_t* actions = nullptr;
	decltype(_pendingExecAttempts)::node_type retired;
	std::shared_ptr<PreparedExec> retiredSelected;
	{
		std::unique_lock lock(_rwlock);
		if (_dead || !_dtapeTask) return -ESRCH;
		if (!processIdentity || !attempt) return -EINVAL;
		if (processIdentity != eternalID()) return -ESRCH;
		if (attempt > _lastExecAttempt) return -ESTALE;
		if (_activeExecAttempt == attempt) return -EBUSY;
		// The listener may already have retired this attempt. Success means
		// only that this issued ID is absent from the pending set; it makes
		// no claim that native exec returned or that an older image can resume.
		retirePendingExecLocked(_pendingExecAttempts, _pendingSelectedExec, attempt,
			retired, retiredSelected, BlockingCancellationReason::AttemptRetired);
		// A retry can arrive before the old listener sees hangup. Invalidate
		// only the spawn generation bound to this exact attempt.
		if (_execSpawnAttempt == attempt) actions = _discardSpawnExecOptionsLocked();
	}
	if (actions) dtape_spawn_port_actions_destroy(actions);
	// Object destruction can close descriptors. Keep it outside the native
	// Process lock and finish it before the caller sends its acknowledgement.
	return 0;
};
