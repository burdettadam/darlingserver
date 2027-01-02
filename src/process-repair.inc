// SPDX-License-Identifier: GPL-3.0-or-later
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
#include <darlingserver/duct-tape/fork-credentials.h>
#endif
#ifdef DSERVER_QUALIFY_ACCOUNT_ACCESS
#include <darlingserver/filesystem-path-resolver.hpp>
#include <darlingserver/filesystem-process-state.hpp>
#endif
struct DarlingServer::Process::ExecRepairWork {
	std::shared_ptr<Process> process;
	std::shared_ptr<Thread> thread;
	std::shared_ptr<PreparedExec> selected;
	std::shared_ptr<ReplacementImageMemoryCapture> capture;
	std::shared_ptr<const RetainedImageMemory> image;
	std::shared_ptr<FD> lifetime;
	SupervisorStandardObservation::Binding binding{};
	SupervisorIssuedStandards::Endpoints endpoints{};
	BlockingCancellation cancellation;
	int error = -EIO;

	// Caller holds both owner locks. Never enroll this worker in a domain
	// which its own activation must pause before touching the task.
	int statusLocked() const {
		using Slots = Filesystem::ExecStandardDescriptors;
		if (process->_dead || cancellation.retirementRequested() ||
			!process->_filesystemThreadMatchesLocked(thread, selected->threadIdentity) ||
			selected->thread.owner_before(thread) || thread.owner_before(selected->thread)) return -ESRCH;
		if (!Slots::sameOwner(process->_activeSelectedExec, selected) ||
			!selected->session || !Slots::sameOwner(selected->session, process->_developmentFilesystem) ||
			!Slots::sameOwner(process->_replacementImageMemoryCapture, capture) ||
			!Slots::sameOwner(process->_imageMemory, image) ||
			!Slots::sameOwner(process->_pidfd, lifetime) ||
			process->_activeExecAttempt != binding.attempt ||
			process->_execImageSequence != binding.imageSequence) return -ESTALE;
		return 0;
	}

#ifdef DSERVER_QUALIFY_ACCOUNT_ACCESS
	// Only in the noninstallable terminal fixture. Resolve through the guest
	// authority once. Neither open exports a descriptor or reads account data.
	int checkAccount(const NativeWorkContext& work, const Filesystem::PathContext& paths,
			const dtape_credentials_t& ids) const {
		using namespace Filesystem;
		PathResolver resolver(paths);
		PathSelection file;
		const auto& caller = selected->credentials;
		if (!caller.effectiveUid || caller.effectiveUid != ids.real_uid) return -EPERM;
		auto result = resolver.resolve(work, "/etc/master.passwd", caller, {PathFinalSymlink::Reject}, file);
		if (!result.succeeded()) return Process::_nativeWorkStatus(result, 0);
		RecordedReference opened;
		result = resolver.openSelected(work, file, caller, DataAccess::Read, opened);
		if (result.stop != NativeWorkStop::None || result.error != -EACCES || opened) return -EPERM;

		OperationCredentials current{ids.real_uid, ids.effective_uid, ids.real_gid, ids.effective_gid,
			caller.supplementaryGroups, caller.umask};
		result = resolver.openSelected(work, file, current, DataAccess::Read, opened);
		if (!result.succeeded()) return Process::_nativeWorkStatus(result, 0);
		if (!opened.sameObject(file.object)) return -ESTALE;
		RecordedStatus record{};
		result = paths.authorityFor(opened).status(work, opened, record);
		if (!result.succeeded()) return Process::_nativeWorkStatus(result, 0);
		const auto& meta = record.metadata;
		return meta.kind == Records::Kind::Regular && !meta.uid && !meta.gid && meta.mode == 0600 &&
			record.logicalLinks == 1 && record.nativeSize ? 0 : -EPERM;
	}
#endif

	template<class Transaction, class Apply, class Publish, class Finish>
	int run(Transaction& transaction, dtape_task_t* task, Apply apply, Publish publish, Finish finish) {
		// Use one budget for stop acquisition, owner lock contention and
		// acknowledgement. A late stop must never start a fresh commit.
		const auto context = NativeWorkContext([token = cancellation]() noexcept {
			return token.retirementRequested();
		}).withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
		const auto outcome = transaction.withRepairStop(context, *capture, binding, image, lifetime, endpoints, [&]() -> int {
			{
				std::unique_lock lock(process->_rwlock, std::defer_lock);
				std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
				std::lock(lock, threadLock);
				if (int code = statusLocked()) return code;
				if (int code = apply()) return code;
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
				if (selected->credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id &&
						!transaction.needsPublication()) return -EPROTO;
#endif
			}
			if (int code = publish()) return code;
			std::shared_lock lock(process->_rwlock, std::defer_lock);
			std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
			std::lock(lock, threadLock);
			if (process->_dead || process->_dtapeTask != task) return -ESRCH;
			auto publishedStatus = [&]() -> int {
				if (process->_execReplacementReady) return -ESTALE;
				if (int code = statusLocked()) return code;
				return transaction.publicationStatus(process->_developmentFilesystem,
					process->_activeSelectedExec, process->_blockingImageLifetime);
			};
			if (int code = publishedStatus()) return code;
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
			if (selected->credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id) {
				if (dtape_task_allows_external_observers(task)) return -EPERM;
				const auto& before = selected->credentialPlan->before;
				const dtape_credentials_t expected{before.real_uid, 0, 0,
					before.real_gid, before.real_gid, before.real_gid};
				if (process->_groups != selected->credentials.supplementaryGroups) return -ESTALE;
				dtape_fork_credentials_t actual{};
				bool tainted = false;
				if (!dtape_task_try_lock_credentials(task)) return -EAGAIN;
				dtape_task_copy_fork_credentials_locked(task, &actual, &tainted);
				dtape_task_unlock_credentials(task);
				if (!tainted || !dtape_credentials_equal(&actual.ids, &expected) ||
						actual.security_token[0] != expected.effective_uid || actual.security_token[1] != expected.effective_gid ||
						actual.audit_token[1] != expected.effective_uid || actual.audit_token[2] != expected.effective_gid ||
						actual.audit_token[3] != expected.real_uid || actual.audit_token[4] != expected.real_gid ||
						actual.audit_token[5] != static_cast<uint32_t>(process->nsid())) return -ESTALE;
#ifdef DSERVER_QUALIFY_ACCOUNT_ACCESS
				const auto paths = process->_filesystemContextLocked(thread);
				threadLock.unlock();
				lock.unlock();
				if (int code = checkAccount(context, paths, actual.ids)) return code;
				std::lock(lock, threadLock);
				if (process->_dead || process->_dtapeTask != task) return -ESRCH;
				if (int code = publishedStatus()) return code;
#endif
			}
#endif
			return 0;
		}, [&](auto confirm) -> int {
			std::unique_lock lock(process->_rwlock, std::defer_lock);
			std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
			std::lock(lock, threadLock);
			if (int code = statusLocked()) return code;
			return finish(confirm);
		});
		// The final locked check consumes cancellation before confirmation.
		// Once sent, a later cancellation cannot undo completion or NOTE_EXEC.
		if (outcome.succeeded()) return 0;
		return Process::_nativeWorkStatus(outcome, cancellation.retirementRequested() ? -ESRCH : 0);
	}
};

int DarlingServer::Process::dispatchExecCompletion(std::shared_ptr<Thread> thread,
	uint64_t processIdentity, ExecAttemptID attempt
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
	, const Address& sender
#endif
	) {
	if (!thread || thread->nsid() != nsid()) return -EPERM;
	{
		std::shared_lock lock(_rwlock);
		if (!_activeSelectedExec || !_activeSelectedExec->supervisor) {
			lock.unlock();
			return completeExecReplacement(processIdentity, attempt);
		}
	}
	auto work = std::make_shared<ExecRepairWork>();
	work->process = shared_from_this();
	work->thread = std::move(thread);
	BlockingWorkOptions options;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(work->thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (!processIdentity || processIdentity != eternalID() || !attempt || _activeExecAttempt != attempt ||
			!_activeSelectedExec || !_activeSelectedExec->supervisor || !_execReplacementReady) return -ESTALE;
		if (int error = _execPreparationStatusLocked(attempt)) return error;
		if (!_replacementImageMemoryCapture || !_replacementImageMemoryCapture->standardPlanEscrowEnabled() ||
			!_imageMemory || !_pidfd) return -EOPNOTSUPP;
		work->selected = _activeSelectedExec;
		work->capture = _replacementImageMemoryCapture;
		work->image = _imageMemory;
		work->lifetime = _pidfd;
		work->binding = {3, id(), processIdentity, _execImageSequence, attempt, dserver_exec_startup_admit, 0};
		if (int error = work->statusLocked()) return error;
		options.provenance.processIdentity = processIdentity;
		options.provenance.threadIdentity = work->thread->eternalID();
		options.provenance.imageSequence = _execImageSequence;
		options.provenance.execSequence = _lastExecAttempt;
		options.provenance.attempt = attempt;
		options.provenance.phase = BlockingWorkPhase::ExecCompletion;
		options.provenance.kind = BlockingWorkKind::PublishExec;
	}
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
	if (work->selected->credentialPlan && work->selected->credentialPlan->policy == dtape_exec_credential_policy_trusted_set_id) {
		auto& endpoints = work->endpoints;
		if (sender.rawSize() != offsetof(sockaddr_un, sun_path) + sizeof(endpoints.sender) ||
				sender.raw().sun_family != AF_UNIX || sender.raw().sun_path[0]) return -ESTALE;
		std::memcpy(endpoints.sender, sender.raw().sun_path, sizeof(endpoints.sender));
		if (int error = Server::sharedInstance().lifetimeIdentity(endpoints.device, endpoints.inode)) return error;
	}
#endif
	auto* result = work.get();
	auto completed = Thread::submitBlocking(std::move(options),
		[work = std::move(work)](const BlockingCancellation& cancellation) {
			work->cancellation = cancellation;
			if (cancellation.retirementRequested()) { work->error = -ESRCH; return; }
			work->error = work->process->completeExecReplacement(work->binding.processIdentity,
				work->binding.attempt, work.get());
		}).completion();
	return result->error;
};
