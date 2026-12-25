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
int DarlingServer::Process::_applySelectedExecCredentialsLocked(ExecAttemptID attempt, bool& publish) {
	if (int error = _selectedExecCompletionStatusLocked(attempt)) return error;
	return dtape_task_apply_exec_credentials_locked(_dtapeTask, &*_activeSelectedExec->credentialPlan,
		&publish) ? 0 : -ESTALE;
};

int DarlingServer::Process::completeExecReplacement(uint64_t processIdentity, ExecAttemptID attempt) {
	std::unique_ptr<Filesystem::ProcessState::RetiredEntries> retiredFilesystem;
	// Retirement allocation drops the Process lock. Retain its exact owners
	// until completion returns, including across any ordinary credential wait.
	std::shared_ptr<Filesystem::ProcessState> preparedSession;
	std::shared_ptr<PreparedExec> preparedSelection;
	std::shared_ptr<const ExecStandardPlan> preparedPlan;
	for (;;) {
		std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)> task(nullptr, dtape_task_release);
		std::shared_ptr<const Filesystem::ReadableObject> retiredImage;
		std::shared_ptr<PreparedExec> retiredSelected;
		bool publish = false;
		{
			std::unique_lock lock(_rwlock);
			if (_dead || !_dtapeTask) return -ESRCH;
			if (!processIdentity || !attempt) return -EINVAL;
			if (processIdentity != eternalID()) return -ESRCH;
			if (_activeExecAttempt != attempt) return -ESTALE;
			if (!_execReplacementReady) return -EBUSY;
			if (!_publicationAcceptedLocked()) return -EPERM;
			const bool selected = _hasSelectedStartupFilesystemLocked();
			if (selected != bool(_activeSelectedExec)) return -ESTALE;
			if (retiredFilesystem && (preparedSession != _developmentFilesystem ||
				preparedSelection != _activeSelectedExec ||
				(selected && preparedPlan != _activeSelectedExec->standardPlan))) return -ESTALE;
			if (selected &&
				(!_imageMemory || !_imageMemory->matches(processIdentity, _execImageSequence) ||
				_execImageSequence != attempt)) return -ESTALE;
			if (selected) {
				if (int error = _selectedExecCompletionStatusLocked(attempt)) return error;
			}
			if (_developmentFilesystem && !retiredFilesystem) {
				preparedSession = _developmentFilesystem;
				preparedSelection = _activeSelectedExec;
				if (selected) preparedPlan = preparedSelection->standardPlan;
				lock.unlock();
				try { retiredFilesystem = std::make_unique<Filesystem::ProcessState::RetiredEntries>(); }
				catch (const std::bad_alloc&) { return -ENOMEM; }
				if (preparedPlan) {
					if (int error = preparedPlan->verifySourceFlags()) return error;
				}
				continue; // Revalidate the exact attempt after preparation.
			}
			dtape_task_retain(_dtapeTask);
			task.reset(_dtapeTask);
			if (!dtape_task_try_lock_credentials(task.get())) {
				// Selected callers cannot suspend with retirement owners on
				// the discardable stack. Leave the exact attempt active.
				if (selected) return -EAGAIN;
				lock.unlock();
				dtape_task_wait_for_credentials(task.get());
				continue;
			}
			// Both paths hold the same task lock through retirement. Only
			// selected completion can consume the validated credential plan.
			int error = 0;
			if (selected)
				error = _applySelectedExecCredentialsLocked(attempt, publish);
			else
				dtape_task_credentials_on_exec_locked(task.get());
			if (!error) {
				if (retiredFilesystem) _completeDevelopmentFilesystemExecLocked(*retiredFilesystem);
				_activeExecAttempt = 0;
				retiredImage = std::move(_activeExecImage);
				_execPublication.reset();
				retiredSelected = std::move(_activeSelectedExec);
				_execReplacementReady = false;
				if (retiredSelected)
					retiredSelected->blockingDomain->requestCancellation(BlockingCancellationReason::AttemptRetired);
			}
			dtape_task_unlock_credentials(task.get());
			if (error) return error;
		}
		if (publish) dtape_task_publish_credentials(task.get());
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
	}
	// Object destruction can close descriptors. Keep it outside the native
	// Process lock and finish it before the caller sends its acknowledgement.
	return 0;
};
