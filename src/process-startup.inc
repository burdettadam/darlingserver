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
namespace {
int execRuntimeRoot(std::string& output) {
	if (!DarlingServer::Config::hasMldrPathOverride()) return -EOPNOTSUPP;
	auto loader = DarlingServer::Config::defaultMldrPath();
	constexpr char suffix[] = "/usr/libexec/darling/mldr";
	constexpr size_t suffixLength = sizeof(suffix) - 1;
	if (loader.size() < suffixLength || loader.compare(loader.size() - suffixLength,
		suffixLength, suffix) != 0) return -EINVAL;
	loader.resize(loader.size() - suffixLength);
	if (loader.empty()) loader = "/";
	if (!dserver_exec_startup_root_valid(reinterpret_cast<const uint8_t*>(loader.data()), loader.size()))
		return -EINVAL;
	output.swap(loader);
	return 0;
}

int validateExecEnvironment(const DarlingServer::Filesystem::ReadableObject& source) {
#if defined(F_GET_SEALS) && defined(F_SEAL_WRITE) && defined(F_SEAL_GROW) && \
	defined(F_SEAL_SHRINK) && defined(F_SEAL_SEAL)
	constexpr int required = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
	int seals = fcntl(source.descriptor(), F_GET_SEALS);
	if (seals < 0) return -errno;
	if ((seals & required) != required) return -EPERM;
	DarlingServer::Filesystem::NativeMetadata metadata{};
	if (int error = source.nativeMetadata(metadata)) return error;
	if (metadata.size < DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE) return -EINVAL;
	if (metadata.size > DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT) return -E2BIG;
	std::vector<uint8_t> bytes(static_cast<size_t>(metadata.size));
	for (size_t offset = 0; offset < bytes.size();) {
		size_t count = 0;
		int error = source.readAt(bytes.data() + offset, bytes.size() - offset, offset, count);
		if (error == -EINTR) continue;
		if (error) return error;
		if (!count) return -EIO;
		offset += count;
	}
	dserver_exec_environment_layout_t layout{};
	return dserver_exec_environment_validate(bytes.data(), bytes.size(), &layout) ? 0 : -EINVAL;
#else
	(void)source;
	return -EOPNOTSUPP;
#endif
}
}

int DarlingServer::Process::_execStartupStatusLocked(const std::shared_ptr<Thread>& thread,
	uint64_t processIdentity, ExecAttemptID attempt, uint32_t phase,
	const std::shared_ptr<PreparedExec>& selected) const {
	// The normal filesystem gate checks native lifetime before refusing the
	// pending/active stages. This protocol admits only the exact stage below.
	if (int error = _filesystemAdmissionStatusLocked(); error && error != -EBUSY) return error;
	if (!processIdentity || !attempt || processIdentity != eternalID()) return -ESRCH;
	if (!thread || thread->id() != id() || thread->nsid() != nsid()) return -EPERM;
	const ExecRouting::Session session{_hasSelectedStartupFilesystemLocked(),
		_architecture == Architecture::x86_64, _execForkCheckinCompleteLocked(),
		static_cast<bool>(_replacementImageMemoryCapture),
		_csState.code_signing_policy == dserver_code_signing_policy_enforce};
	if (int error = session.status()) return error;
	if (!selected || selected->attempt != attempt || selected->session != _developmentFilesystem ||
		!selected->image || !selected->executable || selected->executable->source() != selected->image ||
		!selected->credentialPlan) return -ESTALE;
	if (int error = _inheritedExecSourceStatusLocked(*selected)) return error;
	if (!_filesystemThreadMatchesLocked(thread, selected->threadIdentity) ||
		selected->thread.owner_before(thread) || thread.owner_before(selected->thread)) return -ESRCH;
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
	if (int error = observedPreparationStatus(*selected->executable, *selected->credentialPlan)) return error;
#else
	if (int error = ExecAdmission::ordinaryExecutableStatus(selected->executable->policy(),
		selected->executable->metadata(), *selected->credentialPlan)) return error;
#endif
	if (phase == dserver_exec_startup_bind) {
		auto pending = _pendingExecAttempts.find(attempt);
		if (_activeExecAttempt || _pendingSelectedExec != selected || _lastExecAttempt != attempt ||
			_execImageSequence != selected->imageSequence || pending == _pendingExecAttempts.end() ||
			pending->second != selected->image) return -ESTALE;
	} else if (phase == dserver_exec_startup_admit || phase == dserver_exec_startup_confirm) {
		if (_activeSelectedExec != selected || _activeExecAttempt != attempt ||
			_execImageSequence != attempt || _activeExecImage != selected->image) return -ESTALE;
		if (!_execReplacementReady) return -EBUSY;
		if (!selected->startup) return -EPROTO;
		if (selected->startupAdmitted) {
			if (int error = _selectedExecStandardPlanStatusLocked(*selected, false)) return error;
		}
		if (phase == dserver_exec_startup_confirm) {
			if (!_replacementImageMemoryCapture->standardDispositionEnabled()) return -EOPNOTSUPP;
			if (!selected->startupAdmitted || !selected->standardPlan) return -EPROTO;
		}
	} else return -EINVAL;
	if (!_imageMemory || !_imageMemory->matches(processIdentity, _execImageSequence)) return -ESTALE;
	if (selected->startup) {
		if (!selected->startup->environment) return -EPROTO;
		if (int error = _selectedExecStartupStatusLocked(*selected)) return error;
	}
	return 0;
};

int DarlingServer::Process::_execStartupCredentialsLocked(const PreparedExec& selected) {
	ExecCredentialBackend backend(_dtapeTask);
	if (!backend) return -EAGAIN;
	dtape_credentials_t current{};
	bool publish = false;
	const auto status = dtape_task_credentials_locked(_dtapeTask, dserver_credential_get, 0, 0,
		&current, &publish);
	const bool matches = status == dtape_credential_success &&
		dtape_exec_baseline_matches(&*selected.credentialPlan, &current,
			dtape_task_is_tainted_locked(_dtapeTask)) &&
		_groups == selected.credentials.supplementaryGroups;
	return matches ? 0 : -ESTALE;
};

int DarlingServer::Process::execStartup(std::shared_ptr<Thread> thread, uint64_t processIdentity,
	ExecAttemptID attempt, int imageFD, int environmentFD, const std::array<int, 3>& standardDescriptors,
	const std::array<uint32_t, 3>& standardFlags, uint32_t phase, uint32_t rootCapacity,
	uint32_t& version, uint32_t& disposition, std::string& runtimeRoot,
	uint32_t& standardPlanKind, uint32_t& standardPlanMask, std::array<FD, 3>& standardPlanDescriptors) {
	if (imageFD < 0 || environmentFD < 0 || !rootCapacity || rootCapacity > DSERVER_EXEC_STARTUP_ROOT_CAPACITY ||
		(phase != dserver_exec_startup_bind && phase != dserver_exec_startup_admit &&
			phase != dserver_exec_startup_confirm)) return -EINVAL;
	for (size_t i = 0; i < standardDescriptors.size(); ++i) {
		if (!dserver_exec_standard_descriptor_valid(standardDescriptors[i], standardFlags[i])) return -EINVAL;
		if (standardPlanDescriptors[i].fd() != -1) return -EBUSY;
	}
	if (!thread) return -ESRCH;
	struct StartupWork {
		std::shared_ptr<Process> process;
		std::shared_ptr<Thread> thread;
		std::shared_ptr<PreparedExec> selected;
		std::shared_ptr<const ExecStartup> expected;
		std::shared_ptr<ExecStartup> candidate;
		std::shared_ptr<const Filesystem::ExecStandardDescriptors> expectedStandards;
		std::shared_ptr<Filesystem::ExecStandardDescriptors> standards;
		std::unique_ptr<Filesystem::ExecStandardDescriptors> recheck;
		std::shared_ptr<const ExecStandardPlan> expectedPlan, plan;
		std::shared_ptr<const ExecStandardConfirmation> expectedConfirmation;
		std::shared_ptr<ExecStandardConfirmation> confirmation;
		std::shared_ptr<ReplacementImageMemoryCapture> capture;
		std::shared_ptr<FD> lifetime, expectedSupervisorLifetime;
		std::shared_ptr<const RetainedImageMemory> imageMemory;
		std::shared_ptr<const SupervisorStandardObservation> expectedSupervisorStandards, supervisorStandards;
		SupervisorStandardObservation::Binding supervisorBinding{};
		FD imageInput, environmentInput;
		std::array<FD, 3> standardInputs;
		std::array<FD, 3> replyPlanDescriptors;
		std::array<uint32_t, 3> standardFlags{};
		Filesystem::ExecStandardDescriptors::Observation standardObservation{};
		Filesystem::ReadableObject image, environment;
		bool dispositionEnabled = false, restricted = false;
		std::shared_ptr<const NativeNull> startupNull;
		std::shared_ptr<const ExecSupervisor> inspector;
		int error = 0;

		// Recheck the same snapshot on worker resumption and publication.
		// A shared pointer with the same address can have a different owner.
		bool ownersMatchLocked(uint32_t phase) const noexcept {
			using Descriptors = Filesystem::ExecStandardDescriptors;
			const auto& current = phase == dserver_exec_startup_bind ?
				process->_pendingSelectedExec : process->_activeSelectedExec;
			if (!Descriptors::sameOwner(current, selected) ||
				!Descriptors::sameOwner(selected->startup, expected) ||
				!Descriptors::sameOwner(selected->standardPlan, expectedPlan) ||
				!Descriptors::sameOwner(selected->standardConfirmation, expectedConfirmation)) return false;
			if (restricted && (!selected->session ||
				!Descriptors::sameOwner(selected->supervisor, inspector) ||
				!Descriptors::sameOwner(selected->session->startupNull, startupNull))) return false;
			if (phase == dserver_exec_startup_admit) {
				if (!Descriptors::sameOwner(selected->admittedStandardDescriptors, expectedStandards)) return false;
				if (capture && (!Descriptors::sameOwner(selected->admittedSupervisorStandards, expectedSupervisorStandards) ||
					!Descriptors::sameOwner(selected->admittedSupervisorLifetime, expectedSupervisorLifetime))) return false;
			}
			return !capture || (Descriptors::sameOwner(process->_replacementImageMemoryCapture, capture) &&
				Descriptors::sameOwner(process->_pidfd, lifetime) &&
				Descriptors::sameOwner(process->_imageMemory, imageMemory));
		}
	};
	auto work = std::make_shared<StartupWork>();
	BlockingWorkOptions options;
	work->process = shared_from_this();
	work->thread = std::move(thread);
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(work->thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
		work->selected = phase == dserver_exec_startup_bind ? _pendingSelectedExec : _activeSelectedExec;
		if (int error = _execStartupStatusLocked(work->thread, processIdentity, attempt, phase, work->selected))
			return error;
		options.provenance.processIdentity = processIdentity;
		options.provenance.threadIdentity = work->thread->eternalID();
		options.provenance.imageSequence = _execImageSequence;
		options.provenance.execSequence = _lastExecAttempt;
		options.provenance.attempt = attempt;
		options.provenance.phase = BlockingWorkPhase::ExecStartup;
		options.provenance.kind = BlockingWorkKind::DeliverStartup;
		options.provenance.startupPhase = phase;
		options.cancellationDomain = phase == dserver_exec_startup_bind ?
			work->selected->bindBlockingDomain : work->selected->blockingDomain;
		work->expected = work->selected->startup;
		work->expectedPlan = work->selected->standardPlan;
		work->expectedConfirmation = work->selected->standardConfirmation;
		work->dispositionEnabled = _replacementImageMemoryCapture->standardDispositionEnabled();
		if (phase != dserver_exec_startup_bind) {
			if (!work->expected || !work->expected->admission) return -EPROTO;
			work->restricted = work->expected->admission->standardDescriptors() ==
				ExecAdmission::StandardDescriptors::AuthoritativeSlots;
			if (work->restricted) {
				if (!work->dispositionEnabled || !_replacementImageMemoryCapture->standardObservationEnabled())
					return -EOPNOTSUPP;
				if (!work->selected->session || !work->selected->session->startupNull) return -EPROTO;
				work->startupNull = work->selected->session->startupNull;
				work->inspector = work->selected->supervisor;
				if (!work->inspector) return -ESTALE;
			}
		}
		work->expectedStandards = phase == dserver_exec_startup_bind ?
			(work->expected ? work->expected->standardDescriptors : nullptr) :
			(phase == dserver_exec_startup_confirm ?
				(work->expectedConfirmation ? work->expectedConfirmation->standards : nullptr) :
				work->selected->admittedStandardDescriptors);
		if (phase != dserver_exec_startup_bind &&
			_replacementImageMemoryCapture->standardObservationEnabled()) {
			work->capture = _replacementImageMemoryCapture;
			work->lifetime = _pidfd;
			work->imageMemory = _imageMemory;
			work->expectedSupervisorStandards = phase == dserver_exec_startup_confirm ?
				(work->expectedConfirmation ? work->expectedConfirmation->supervisor : nullptr) :
				work->selected->admittedSupervisorStandards;
			work->expectedSupervisorLifetime = phase == dserver_exec_startup_confirm ?
				(work->expectedConfirmation ? work->expectedConfirmation->lifetime : nullptr) :
				work->selected->admittedSupervisorLifetime;
			if (bool(work->expectedSupervisorStandards) != bool(work->expectedSupervisorLifetime)) return -EPROTO;
			work->supervisorBinding = {3, id(), processIdentity, _execImageSequence, attempt, phase, 0};
		}
	}
	work->standards = std::make_shared<Filesystem::ExecStandardDescriptors>();
	if (phase == dserver_exec_startup_confirm && !work->expectedConfirmation) {
		work->confirmation = std::make_shared<ExecStandardConfirmation>();
		work->confirmation->plan = work->expectedPlan;
		work->confirmation->standards = work->standards;
		work->confirmation->lifetime = work->lifetime;
	}
	work->standardFlags = standardFlags;
	// Take only native descriptor references on this microthread. Object
	// metadata and type checks belong to the blocking worker below.
	int retained;
	do { retained = fcntl(imageFD, F_DUPFD_CLOEXEC, 0); } while (retained < 0 && errno == EINTR);
	if (retained < 0) return -errno;
	work->imageInput = FD(retained);
	do { retained = fcntl(environmentFD, F_DUPFD_CLOEXEC, 0); } while (retained < 0 && errno == EINTR);
	if (retained < 0) return -errno;
	work->environmentInput = FD(retained);
	for (size_t i = 0; i < standardDescriptors.size(); ++i) {
		if (standardDescriptors[i] == -1) continue;
		do { retained = fcntl(standardDescriptors[i], F_DUPFD_CLOEXEC, 3); } while (retained < 0 && errno == EINTR);
		if (retained < 0) return -errno;
		work->standardInputs[i] = FD(retained);
	}
	if (!work->expected) {
		work->candidate = std::make_shared<ExecStartup>();
		work->candidate->version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION;
		work->candidate->admission = ExecAdmission::prepareForImage(processIdentity, attempt,
			work->selected->executable->policy(), work->selected->executable->metadata(), *work->selected->credentialPlan);
		if (!work->candidate->admission) return -EINVAL;
		work->candidate->disposition = work->candidate->admission->disposition();
		if (int error = work->candidate->admission->bindingStatus(processIdentity, attempt,
			*work->selected->credentialPlan, work->candidate->disposition)) return error;
		if (int error = execRuntimeRoot(work->candidate->runtimeRoot)) return error;
	}
	if ((work->expected ? work->expected->runtimeRoot.size() : work->candidate->runtimeRoot.size()) > rootCapacity)
		return -ERANGE;
	auto startupStatus = [](const StartupWork& work, uint64_t processIdentity, ExecAttemptID attempt,
		uint32_t phase, const BlockingCancellation* cancellation,
		Filesystem::ExecStandardDescriptors* classify = nullptr) {
		std::shared_lock lock(work.process->_rwlock, std::defer_lock);
		std::shared_lock threadLock(work.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		int error = work.process->_execStartupStatusLocked(work.thread,
			processIdentity, attempt, phase, work.selected);
		if (error) return error;
		if (!work.ownersMatchLocked(phase)) return -ESTALE;
		constexpr auto unavailable = static_cast<uint32_t>(BlockingCancellationReason::StackRetired) |
			static_cast<uint32_t>(BlockingCancellationReason::OriginUnavailable);
		// Epoch/attempt/phase invalidation chooses the existing protocol
		// status. Only the loss of this exact recipient needs the fallback.
		if (cancellation && (cancellation->cancellationReasons() & unavailable)) return -ESRCH;
		if (!classify) return 0;
		if (int error = work.process->_execStartupCredentialsLocked(*work.selected)) return error;
		if (int error = work.process->_captureExecStandardDescriptorsLocked(
				work.standardObservation, attempt, *classify)) return error;
		return work.expectedStandards && !work.expectedStandards->sameObservation(*classify) ? -ESTALE : 0;
	};
	auto* result = work.get();
	// The worker owns every retained reference and input descriptor before
	// suspension. It never uses a descriptor owned only by an abandoned Call.
	auto submission = Thread::submitBlocking(std::move(options),
		[work = std::move(work), processIdentity, attempt, phase, startupStatus](const BlockingCancellation& cancellation) {
		try {
			auto publicationStatus = [&] {
				return startupStatus(*work, processIdentity, attempt, phase, &cancellation);
			};
			if ((work->error = publicationStatus())) return;
			if (work->restricted && phase == dserver_exec_startup_admit &&
				!work->inspector->gate.requiresRepairStop && (work->error = work->inspector->beforeIssue(work->standardInputs))) return;
			work->error = Filesystem::ExecStandardDescriptors::observe(work->standardInputs,
				work->standardFlags, work->standardObservation);
			if (work->error || (work->error = publicationStatus())) return;
#if defined(DSERVER_OBSERVED_USER_COMMAND) && !defined(DSERVER_SUDO_EXEC_TARGET)
			if (work->selected->inheritedFork && !work->restricted) {
				for (size_t i = 0; i < work->standardInputs.size(); ++i) {
					const auto& native = work->standardObservation.slots[i];
					if (native.open && S_ISCHR(native.mode) &&
							!sessionReplicaStatus(work->standardInputs[i].fd(), native.statusFlags, getuid()))
						work->standardObservation.sessionReplicas[i] = true;
				}
			}
#endif
			if (work->expectedPlan && phase != dserver_exec_startup_bind &&
				(work->error = work->expectedPlan->verifyAliases(work->standardInputs,
					phase == dserver_exec_startup_admit ? ExecStandardPlan::AliasPhase::AdmitReplay :
						ExecStandardPlan::AliasPhase::Confirm))) return;
			work->error = Filesystem::ReadableObject::pin(work->imageInput.fd(), work->image);
			if (work->error || (work->error = publicationStatus())) return;
			work->error = Filesystem::ReadableObject::pin(work->environmentInput.fd(), work->environment);
			if (work->error || (work->error = publicationStatus())) return;
			work->imageInput = FD();
			work->environmentInput = FD();
			work->error = work->selected->image->verifyPinned(work->image);
			if (work->error || (work->error = publicationStatus())) return;
			if (work->expected) {
				work->error = work->expected->environment->verifyPinned(work->environment);
			} else {
				work->error = validateExecEnvironment(work->environment);
				if (!work->error) work->candidate->environment =
					std::make_shared<const Filesystem::ReadableObject>(std::move(work->environment));
			}
			if (work->error || (work->error = publicationStatus()) || !work->capture) return;
			// Each accepted phase keeps its own immutable sample. Confirm has
			// a separate exchange after the loader applies the preservation
			// plan; no new sample replaces the accepted Admit observation.
			if (work->expectedSupervisorStandards) {
				work->supervisorStandards = work->expectedSupervisorStandards;
			} else {
				NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
				const bool startupIssue = work->restricted && phase == dserver_exec_startup_admit &&
					work->capture->standardPlanEscrowEnabled();
				std::optional<SupervisorStandardProtocol::Command> command;
				if (startupIssue && work->capture->holdsCompletion()) {
					command = SupervisorStandardProtocol::Command::fromExecutable(*work->selected->executable);
				}
				const auto outcome = work->capture->observeStandards(context, work->supervisorBinding,
					work->imageMemory, work->lifetime->fd(), work->supervisorStandards, startupIssue, command);
				work->error = Process::_nativeWorkStatus(outcome, publicationStatus());
				if (work->error) return;
			}
			if ((work->error = publicationStatus())) return;
			if (!work->supervisorStandards || !work->supervisorStandards->matches(
				work->capture, work->imageMemory, work->supervisorBinding)) {
				work->error = -ESTALE;
				return;
			}
			if (work->restricted && phase == dserver_exec_startup_admit && work->inspector->gate.requiresRepairStop &&
				(work->error = work->inspector->beforeEscrowIssue(*work->capture, work->supervisorBinding,
					work->lifetime, work->imageMemory, work->supervisorStandards, work->standardInputs,
						work->startupNull
#ifdef DSERVER_QUALIFY_HELD_STREAMS
						, work->expected->standardDescriptors.get()
#endif
						))) return;
			if (!Filesystem::ExecStandardDescriptors::matchesSupervisor(work->standardObservation,
					work->supervisorStandards->slots())) {
				work->error = -ESTALE;
				return;
			}
			if (phase == dserver_exec_startup_admit && work->dispositionEnabled) {
				if (work->restricted || work->selected->inheritedFork) {
					// Classify before any rights can leave for escrow. Keep both
					// snapshots alive outside locks through final publication.
					work->recheck = std::make_unique<Filesystem::ExecStandardDescriptors>();
					if ((work->error = startupStatus(*work, processIdentity, attempt, phase,
							&cancellation, work->standards.get()))) return;
				}
				if (work->expectedPlan) work->plan = work->expectedPlan;
				else if ((work->error = ExecStandardPlan::prepare(work->restricted ?
					ExecStandardPlan::Mode::RepairClosed : ExecStandardPlan::Mode::PreserveExisting,
					work->standards, work->supervisorStandards, work->lifetime, work->startupNull,
					std::move(work->standardInputs), work->plan, work->expected->standardDescriptors.get()))) return;
				work->error = work->restricted ?
					work->plan->issueRepair(*work->expected->standardDescriptors, work->startupNull,
						work->replyPlanDescriptors) : work->plan->duplicate(work->replyPlanDescriptors);
				if (!work->error && work->capture->standardPlanEscrowEnabled()) {
					NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
					const auto outcome = work->capture->escrowStandards(context, work->supervisorBinding,
						work->imageMemory, work->lifetime, work->plan, work->replyPlanDescriptors,
						work->restricted ? work->expected->standardDescriptors.get() : nullptr, work->startupNull);
					work->error = Process::_nativeWorkStatus(outcome, publicationStatus());
				}
			} else if (work->confirmation) {
				work->confirmation->supervisor = work->supervisorStandards;
			}
			if (!work->error) work->error = publicationStatus();
		} catch (const std::bad_alloc&) { work->error = -ENOMEM; }
		catch (const std::system_error& error) { work->error = error.code().value() > 0 ? -error.code().value() : -EIO; }
		catch (...) { work->error = -EIO; }
	});
	if (!submission.completed()) {
		// Refused work still owns the exact phase inputs during this recheck.
		if (int error = startupStatus(*result, processIdentity, attempt, phase, nullptr)) return error;
	}
	auto completed = std::move(submission).completion();
	if (result->error) return result->error;
	std::shared_ptr<const ExecStartup> accepted = result->expected ? result->expected : result->candidate;
	std::string outputRoot = accepted->runtimeRoot;
	uint32_t outputPlanKind = dserver_exec_standard_plan_none, outputPlanMask = 0;
	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(result->thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
		if (int error = _execStartupStatusLocked(result->thread, processIdentity, attempt, phase, result->selected))
			return error;
		constexpr auto unavailable = static_cast<uint32_t>(BlockingCancellationReason::StackRetired) |
			static_cast<uint32_t>(BlockingCancellationReason::OriginUnavailable);
		if (completed.cancellationReasons() & unavailable) return -ESRCH;
		if (!result->ownersMatchLocked(phase)) return -ESTALE;
		if (result->capture && (!result->supervisorStandards || !result->supervisorStandards->matches(
				result->capture, result->imageMemory, result->supervisorBinding))) return -ESTALE;
		if (int error = _execStartupCredentialsLocked(*result->selected)) return error;
		if (int error = _captureExecStandardDescriptorsLocked(result->standardObservation, attempt,
			result->recheck ? *result->recheck : *result->standards)) return error;
		if (result->recheck && !result->standards->sameObservation(*result->recheck)) return -ESTALE;
		if (result->expectedStandards && !result->expectedStandards->sameObservation(*result->standards))
			return -ESTALE;
		if (phase == dserver_exec_startup_admit && result->dispositionEnabled) {
			if (!result->plan || !result->plan->matches(result->expectedStandards ?
				result->expectedStandards : result->standards, result->supervisorStandards, result->lifetime))
				return -ESTALE;
			if (int error = result->plan->status()) return error;
			if (int error = result->plan->authorityStatus(result->restricted, result->startupNull)) return error;
			outputPlanKind = result->restricted ? dserver_exec_standard_plan_repair :
				dserver_exec_standard_plan_preserve;
			outputPlanMask = result->plan->openMask();
		} else if (phase == dserver_exec_startup_confirm) {
			if (!result->expectedPlan ||
				!result->expectedPlan->matchesConfirmedSlots(*result->standards)) return -ESTALE;
			if (!result->expectedConfirmation && (!result->confirmation ||
				!result->confirmation->supervisor)) return -EPROTO;
		}
		if (!result->expected) {
			result->candidate->standardDescriptors = result->standards;
			result->selected->startup = accepted;
		}
		if (phase == dserver_exec_startup_admit) {
			if (!result->expectedStandards) result->selected->admittedStandardDescriptors = result->standards;
			if (result->capture && !result->expectedSupervisorStandards) {
				result->selected->admittedSupervisorStandards = result->supervisorStandards;
				result->selected->admittedSupervisorLifetime = result->lifetime;
			}
			if (result->dispositionEnabled && !result->expectedPlan)
				result->selected->standardPlan = result->plan;
			result->selected->startupAdmitted = true;
		} else if (phase == dserver_exec_startup_confirm && !result->expectedConfirmation) {
			result->selected->standardConfirmation = result->confirmation;
		}
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
		if (phase == dserver_exec_startup_confirm && result->restricted) {
			// A valid receipt lets the protected loader register this image
			// and request the supervisor's second stop. ExecComplete still
			// requires separate activation authority under the task lock.
			if (int error = _selectedExecStandardPlanStatusLocked(*result->selected, true)) {
				if (!result->expectedConfirmation) result->selected->standardConfirmation.reset();
				return error;
			}
		}
#endif
		runtimeRoot.swap(outputRoot);
		version = accepted->version;
		disposition = accepted->disposition;
	}
	// All native duplication has completed. Do not move or retire endpoint
	// owners under Process/task locks; failures above preserve every output.
	standardPlanDescriptors = std::move(result->replyPlanDescriptors);
	standardPlanKind = outputPlanKind;
	standardPlanMask = outputPlanMask;
	return 0;
};
