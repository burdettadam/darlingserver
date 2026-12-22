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
int DarlingServer::Process::_selectedExecStartupStatusLocked(const PreparedExec& selected) const {
	if (!selected.credentialPlan || !selected.startup || !selected.startup->admission ||
		!selected.startup->standardDescriptors ||
		selected.startup->version != DSERVER_EXEC_STARTUP_CONTRACT_VERSION) return -EPROTO;
	// A preexisting guest tracer must block a restricted handoff. Absence
	// of a guest tracer alone cannot establish native observer retirement.
	if (selected.startup->admission->observers() == ExecAdmission::Observers::ResetBeforeCredentials &&
		!_tracerProcess.expired()) return -EPERM;
	// Group membership belongs to Process, outside the task credential
	// plan. Recheck it under the Process lock through final completion.
	if (_groups != selected.credentials.supplementaryGroups) return -ESTALE;
	if (!selected.session || !selected.startup->standardDescriptors->matches(selected.session,
		eternalID(), selected.session->attachment, selected.imageSequence, selected.attempt)) return -ESTALE;
	return selected.startup->admission->status(eternalID(), selected.attempt,
		*selected.credentialPlan, selected.startup->disposition);
};

int DarlingServer::Process::_selectedExecStandardObservationStatusLocked(const PreparedExec& selected) const {
	const auto& observed = selected.admittedSupervisorStandards;
	const auto& lifetime = selected.admittedSupervisorLifetime;
	// The trusted startup option is immutable on the retained capture owner.
	// Memory-only startup keeps its existing ordinary completion behavior.
	if (!_replacementImageMemoryCapture || !_replacementImageMemoryCapture->standardObservationEnabled())
		return observed || lifetime ? -ESTALE : 0;
	if (!observed || !lifetime) return -EPROTO;
	if (_pidfd != lifetime || !observed->matches(_replacementImageMemoryCapture, _imageMemory,
		{3, id(), eternalID(), _execImageSequence, selected.attempt, dserver_exec_startup_admit, 0}))
		return -ESTALE;
	return 0;
};

int DarlingServer::Process::_selectedExecStandardPlanStatusLocked(const PreparedExec& selected,
	bool requireConfirmation) const {
	const auto& plan = selected.standardPlan;
	const auto& confirmation = selected.standardConfirmation;
	if (!_replacementImageMemoryCapture || !_replacementImageMemoryCapture->standardDispositionEnabled())
		return plan || confirmation ? -ESTALE : 0;
	if (int error = _selectedExecStandardObservationStatusLocked(selected)) return error;
	if (!selected.startupAdmitted || !selected.admittedStandardDescriptors || !plan) return -EPROTO;
	if (!selected.session || !selected.admittedStandardDescriptors->matches(selected.session,
		eternalID(), selected.session->attachment, _execImageSequence, selected.attempt) ||
		!plan->matches(selected.admittedStandardDescriptors, selected.admittedSupervisorStandards,
			selected.admittedSupervisorLifetime)) return -ESTALE;
	if (int error = plan->status()) return error;
	if (!confirmation) return requireConfirmation ? -EPROTO : 0;
	if (!confirmation->plan || !confirmation->standards || !confirmation->supervisor ||
		!confirmation->lifetime) return -EPROTO;
	if (confirmation->plan != plan || confirmation->plan.owner_before(plan) ||
		plan.owner_before(confirmation->plan) || confirmation->lifetime != _pidfd ||
		confirmation->lifetime != selected.admittedSupervisorLifetime ||
		!confirmation->standards->matches(selected.session, eternalID(), selected.session->attachment,
			_execImageSequence, selected.attempt) ||
		!plan->matchesConfirmedSlots(*confirmation->standards) ||
		!confirmation->supervisor->matches(_replacementImageMemoryCapture, _imageMemory,
			{3, id(), eternalID(), _execImageSequence, selected.attempt, dserver_exec_startup_confirm, 0}))
		return -ESTALE;
	return 0;
};

int DarlingServer::Process::_selectedExecCompletionStatusLocked(ExecAttemptID attempt) const {
	const auto& selected = _activeSelectedExec;
	if (!_hasSelectedStartupFilesystemLocked() || !selected || selected->attempt != attempt ||
		_activeExecAttempt != attempt || _execImageSequence != attempt ||
		selected->session != _developmentFilesystem || selected->image != _activeExecImage ||
		!selected->executable || selected->executable->source() != _activeExecImage ||
		!selected->credentialPlan) return -ESTALE;
	if (!selected->startupAdmitted || !selected->admittedStandardDescriptors) return -EPROTO;
	if (int error = _selectedExecStartupStatusLocked(*selected)) return error;
	if (!selected->admittedStandardDescriptors->matches(selected->session, eternalID(),
		selected->session->attachment, _execImageSequence, attempt)) return -ESTALE;
	if (int error = _selectedExecStandardObservationStatusLocked(*selected)) return error;
	if (int error = _selectedExecStandardPlanStatusLocked(*selected, true)) return error;
	if (int error = ExecAdmission::ordinaryExecutableStatus(selected->executable->policy(),
		selected->executable->metadata(), *selected->credentialPlan)) return error;
	// A valid flag from another registration is not this source's completion.
	// The exact source was matched at registration under this generation.
	if (_csState.code_signing_policy != dserver_code_signing_policy_enforce ||
		_csState.status != dserver_cs_status_valid || !(_csState.flags & CS_VALID) || !_csImage ||
		selected->signingGeneration != _csState.generation ||
		selected->registeredImage.owner_before(_csImage) || _csImage.owner_before(selected->registeredImage))
		return -EPERM;
	return 0;
};

int DarlingServer::Process::_applySelectedExecCredentialsLocked(ExecAttemptID attempt, bool& publish) {
	if (int error = _selectedExecCompletionStatusLocked(attempt)) return error;
	return dtape_task_apply_exec_credentials_locked(_dtapeTask, &*_activeSelectedExec->credentialPlan,
		&publish) ? 0 : -ESTALE;
};

int DarlingServer::Process::completeExecReplacement(uint64_t processIdentity, ExecAttemptID attempt) {
	std::unique_ptr<Filesystem::ProcessState::RetiredEntries> retiredFilesystem;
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
			const bool selected = _hasSelectedStartupFilesystemLocked();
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
