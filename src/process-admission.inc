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
	return selected.startup->admission->status(eternalID(), selected.attempt,
		*selected.credentialPlan, selected.startup->disposition);
};

int DarlingServer::Process::_selectedExecStandardObservationStatusLocked(const PreparedExec& selected) const {
	const auto& observed = selected.admittedSupervisorStandards;
	const auto& lifetime = selected.admittedSupervisorLifetime;
	// The trusted startup option is immutable on the retained capture owner.
	// A memory-only capture needs no descriptor receipt, but its child must
	// still be live at credential publication.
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

int DarlingServer::Process::_selectedExecCompletionStatusLocked(ExecAttemptID attempt) const {
	const auto& selected = _activeSelectedExec;
	if (!_hasSelectedStartupFilesystemLocked() || !selected || selected->attempt != attempt ||
		_activeExecAttempt != attempt || _execImageSequence != attempt ||
		selected->session != _developmentFilesystem || selected->image != _activeExecImage ||
		!selected->executable || selected->executable->source() != _activeExecImage ||
		!selected->credentialPlan) return -ESTALE;
	if (!selected->startupAdmitted || !selected->admittedStandardDescriptors) return -EPROTO;
	// Never claim restricted completion before the exact old task IPC
	// space is retired. This is necessary, not sufficient: the remaining
	// native observer and standard-slot admission guards are unchanged.
	if (int error = ExecObservers::retirementStatus(selected->credentialPlan->policy,
		selected->predecessorIPCRetired)) return error;
	if (int error = _selectedExecStartupStatusLocked(*selected)) return error;
	if (!selected->admittedStandardDescriptors->matches(selected->session, eternalID(),
		selected->session->attachment, _execImageSequence, attempt)) return -ESTALE;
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
