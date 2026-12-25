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
int DarlingServer::Process::completeExecReplacement(uint64_t processIdentity, ExecAttemptID attempt) {
	std::unique_ptr<Filesystem::ProcessState::RetiredEntries> retiredFilesystem;
	ExecTransaction<Filesystem::ProcessState, PreparedExec, ExecStandardPlan> transaction;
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
			if (int error = transaction.admit(selected, _developmentFilesystem, _activeSelectedExec, _execPublication))
				return error;
			if (selected &&
				(!_imageMemory || !_imageMemory->matches(processIdentity, _execImageSequence) ||
				_execImageSequence != attempt)) return -ESTALE;
			if (selected) {
				if (int error = _selectedExecCompletionStatusLocked(attempt)) return error;
			}
			if (_developmentFilesystem && !retiredFilesystem) {
				lock.unlock();
				try { retiredFilesystem = std::make_unique<Filesystem::ProcessState::RetiredEntries>(); }
				catch (const std::bad_alloc&) { return -ENOMEM; }
				if (int error = transaction.verifySources()) return error;
				continue; // Revalidate the exact attempt after preparation.
			}
			dtape_task_retain(_dtapeTask);
			task.reset(_dtapeTask);
			const int error = transaction.commit(task.get(), publish, [&] {
				if (!selected) return _publicationAcceptedLocked() ? 0 : -EPERM;
				return _selectedExecCompletionStatusLocked(attempt);
			}, [&] {
				if (retiredFilesystem) _completeDevelopmentFilesystemExecLocked(*retiredFilesystem);
				_activeExecAttempt = 0;
				retiredImage = std::move(_activeExecImage);
				_execPublication.reset();
				retiredSelected = std::move(_activeSelectedExec);
				_execReplacementReady = false;
				if (retiredSelected)
					retiredSelected->blockingDomain->requestCancellation(BlockingCancellationReason::AttemptRetired);
			});
			// Only ordinary callers may wait with retirement owners on this stack.
			if (error == -EAGAIN && transaction.canWait()) {
				lock.unlock();
				dtape_task_wait_for_credentials(task.get());
				continue;
			}
			if (error) return error;
		}
		if (publish) dtape_task_publish_credentials(task.get());
		_notifyListeningKqchannels(NOTE_EXEC, 0, attempt);
#ifdef DSERVER_EXEC_ROUTE_DIAGNOSTICS
		// Outside both locks. Diagnostic only, never an acceptance receipt.
		if (transaction.completedPublication()) {
			static constexpr char marker[] = "exec: protected image registered, ordinary credentials retained\n";
			const auto written = write(STDERR_FILENO, marker, sizeof(marker) - 1);
			(void)written;
		}
#endif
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
