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

// Read-only admission and completion preconditions, under the Process lock.
int DarlingServer::Process::_selectedExecStartupStatusLocked(const PreparedExec& selected) const {
	if (!selected.credentialPlan || !selected.startup || !selected.startup->admission ||
		!selected.startup->standardDescriptors ||
		selected.startup->version != DSERVER_EXEC_STARTUP_CONTRACT_VERSION) return -EPROTO;
	// A preexisting guest tracer must block a restricted handoff. Absence
	// of a guest tracer alone cannot establish native observer retirement.
	if (int error = ExecObservers::tracerStatus(selected.startup->admission->observers(),
		!_tracerProcess.expired())) return error;
	// Group membership belongs to Process, outside the task credential
	// plan. Recheck it under the Process lock through final completion.
	if (_groups != selected.credentials.supplementaryGroups) return -ESTALE;
	if (!selected.session || !selected.startup->standardDescriptors->matches(selected.session,
		eternalID(), selected.session->attachment, selected.imageSequence, selected.attempt)) return -ESTALE;
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
	if (selected.credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id) {
		if (selected.attempt != 1 || selected.imageSequence || !selected.session->startupNull ||
			!_replacementImageMemoryCapture || !_replacementImageMemoryCapture->holdsCompletion() ||
			!_replacementImageMemoryCapture->standardPlanEscrowEnabled()) return -EPERM;
		return selected.startup->admission->bindingStatus(eternalID(), selected.attempt,
			*selected.credentialPlan, selected.startup->disposition);
	}
#endif
	return selected.startup->admission->status(eternalID(), selected.attempt,
		*selected.credentialPlan, selected.startup->disposition);
};

int DarlingServer::Process::_selectedExecStandardObservationStatusLocked(const PreparedExec& selected) const {
	const auto& observed = selected.admittedSupervisorStandards;
	const auto& lifetime = selected.admittedSupervisorLifetime;
	// Recheck the memory receipt under the credential lock too. A live
	// child or an inherited socket cannot stand in for its original peer.
	if (_replacementImageMemoryCapture &&
		(!_imageMemory || !_imageMemory->matches(eternalID(), _execImageSequence))) return -ESTALE;
	// Memory-only capture needs no standard descriptor receipt.
	if (!_replacementImageMemoryCapture || !_replacementImageMemoryCapture->standardObservationEnabled()) {
		if (observed || lifetime) return -ESTALE;
		if (!_replacementImageMemoryCapture) return 0;
		return _pidfd ? processLifetimeStatus(_pidfd->fd()) : -ESRCH;
	}
	if (!observed || !lifetime) return -EPROTO;
	if (!Filesystem::ExecStandardDescriptors::sameOwner(_pidfd, lifetime) ||
		!observed->matches(_replacementImageMemoryCapture, _imageMemory,
		{3, id(), eternalID(), _execImageSequence, selected.attempt, dserver_exec_startup_admit, 0}))
		return -ESTALE;
	// The monitor may still be waiting for this lock after native exit.
	// Poll the same pinned child lifetime without consuming its notification.
	return processLifetimeStatus(lifetime->fd());
};

int DarlingServer::Process::_selectedExecStandardPlanStatusLocked(const PreparedExec& selected,
	bool requireConfirmation) const {
	const bool restricted = selected.credentialPlan &&
		selected.credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id;
	if (restricted && (!_replacementImageMemoryCapture ||
		!_replacementImageMemoryCapture->standardObservationEnabled() ||
		!_replacementImageMemoryCapture->standardDispositionEnabled())) return -EOPNOTSUPP;
	if (int error = _selectedExecStandardObservationStatusLocked(selected)) return error;
	const auto& plan = selected.standardPlan;
	const auto& confirmation = selected.standardConfirmation;
	if (!_replacementImageMemoryCapture || !_replacementImageMemoryCapture->standardDispositionEnabled())
		return plan || confirmation ? -ESTALE : 0;
	if (!selected.startupAdmitted || !selected.admittedStandardDescriptors || !plan) return -EPROTO;
	if (!selected.session || !selected.admittedStandardDescriptors->matches(selected.session,
		eternalID(), selected.session->attachment, _execImageSequence, selected.attempt) ||
		!plan->matches(selected.admittedStandardDescriptors, selected.admittedSupervisorStandards,
			selected.admittedSupervisorLifetime)) return -ESTALE;
	if (int error = plan->authorityStatus(restricted, selected.session->startupNull)) return error;
	if (int error = plan->status()) return error;
	if (!confirmation) return requireConfirmation ? -EPROTO : 0;
	if (!confirmation->plan || !confirmation->standards || !confirmation->supervisor ||
		!confirmation->lifetime) return -EPROTO;
	if (!Filesystem::ExecStandardDescriptors::sameOwner(confirmation->plan, plan) ||
		!Filesystem::ExecStandardDescriptors::sameOwner(confirmation->lifetime, selected.admittedSupervisorLifetime) ||
		!confirmation->standards->matches(selected.session, eternalID(), selected.session->attachment,
			_execImageSequence, selected.attempt) ||
		!plan->matchesConfirmedSlots(*confirmation->standards) ||
		!confirmation->supervisor->matches(_replacementImageMemoryCapture, _imageMemory,
			{3, id(), eternalID(), _execImageSequence, selected.attempt, dserver_exec_startup_confirm, 0}))
		return -ESTALE;
	return 0;
};

int DarlingServer::Process::_execPreparationStatusLocked(ExecAttemptID attempt) const {
	const bool managed = _hasSelectedStartupFilesystemLocked();
	const auto& prepared = managed ? _activeSelectedExec : _publishedExec;
	if (!prepared || prepared->attempt != attempt || _activeExecAttempt != attempt ||
		_execImageSequence != attempt || !prepared->credentialPlan || !prepared->image ||
		prepared->image != _activeExecImage || prepared->image.owner_before(_activeExecImage) ||
		_activeExecImage.owner_before(prepared->image)) return -ESTALE;
	if (!_publicationAcceptedLocked()) return -EPERM;
	const auto& plan = *prepared->credentialPlan;
	if (int error = ExecObservers::retirementStatus(plan.policy, prepared->predecessorIPCRetired)) return error;
	if (_groups != prepared->credentials.supplementaryGroups) return -ESTALE;
	if (plan.policy == dtape_exec_credential_policy_trusted_set_id) {
		if (!_tracerProcess.expired()) return -EPERM;
		if (!prepared->supervisor || !prepared->supervisor->matches(_execPidfd, eternalID(), attempt))
			return -ESTALE;
	} else if (managed && _replacementImageMemoryCapture && _replacementImageMemoryCapture->holdsCompletion()) {
		if (plan.policy != dtape_exec_credential_policy_ordinary || !prepared->supervisor ||
			!prepared->supervisor->gate.requiresRepairStop ||
			!prepared->supervisor->matches(_execPidfd, eternalID(), attempt)) return -ESTALE;
	} else if (prepared->supervisor) return -ESTALE;

	if (!managed) {
		// A legacy publication has no selected filesystem session. Never
		// manufacture one or treat a kernel slot sample as native exclusion.
		if (!_execPublication || !prepared->publishedAdmission ||
			plan.executable_uid != _execPublication->uid || plan.executable_gid != _execPublication->gid ||
			plan.executable_mode != _execPublication->mode) return -ESTALE;
		return prepared->publishedAdmission->status(eternalID(), attempt, plan, dserver_exec_startup_restricted);
	}

	if (!prepared->session || prepared->session != _developmentFilesystem || !prepared->executable ||
		prepared->executable->source() != _activeExecImage || prepared->publishedAdmission) return -ESTALE;
	if (!prepared->startupAdmitted || !prepared->admittedStandardDescriptors) return -EPROTO;
	if (int error = _selectedExecStartupStatusLocked(*prepared)) return error;
	if (!prepared->admittedStandardDescriptors->matches(prepared->session, eternalID(),
		prepared->session->attachment, _execImageSequence, attempt)) return -ESTALE;
	if (int error = _selectedExecStandardPlanStatusLocked(*prepared, true)) return error;
	if (int error = ExecImageAuthority::executableCandidateStatus(prepared->executable->policy(),
		prepared->executable->metadata(), plan)) return error;
	if (_csState.code_signing_policy != dserver_code_signing_policy_enforce ||
		_csState.status != dserver_cs_status_valid || !(_csState.flags & CS_VALID) || !_csImage ||
		prepared->signingGeneration != _csState.generation ||
		prepared->registeredImage.owner_before(_csImage) || _csImage.owner_before(prepared->registeredImage))
		return -EPERM;
	return 0;
};

// Invoked under the task lock by the credential commit callback. Preparing
// a held attempt, including a confirmed descriptor plan, grants no authority.
int DarlingServer::Process::_execCompletionStatusLocked(ExecAttemptID attempt) const {
	if (int error = _execPreparationStatusLocked(attempt)) return error;
	if (!_hasSelectedStartupFilesystemLocked()) return 0; // Published admission was checked above.
	const auto& prepared = _activeSelectedExec;
	return prepared->startup->admission->status(eternalID(), attempt,
		*prepared->credentialPlan, prepared->startup->disposition);
};
