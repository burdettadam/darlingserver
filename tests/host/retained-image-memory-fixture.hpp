#ifndef _DARLINGSERVER_RETAINED_IMAGE_MEMORY_FIXTURE_HPP_
#define _DARLINGSERVER_RETAINED_IMAGE_MEMORY_FIXTURE_HPP_

#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/readable-object.hpp>
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/duct-tape/credentials.h>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/magic.h>
#include <new>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace DarlingServer {

// This definition is linked only into owned-memory fixtures. The caller holds
// its own native child (or its own process) at a known image with controlled
// anonymous destinations. It retains the matching proc directory and native
// lifetime through local capture. The selected Server fixture may instead use
// its exact supervisor's one-shot capture for that same held initial child.
// Neither path is a production descriptor import or guest-facing provider.
class RetainedImageMemoryFixture {
public:
	// Fixed native-fixture wire shape, echoed by the one-shot supervisor. The
	// process/image fields are selected before IPC and rechecked at publication;
	// a reply cannot choose a different Process or relabel a replaced image.
	using CaptureBinding = RetainedImageMemory::CaptureBinding;

	static int descriptor(const std::shared_ptr<const RetainedImageMemory>& image) {
		return image ? image->_memory.fd() : -1;
	}

	static int select(Process& process, CaptureBinding& output, uint64_t* admission = nullptr) {
		std::shared_lock lock(process._rwlock);
		if (process._dead || !process._dtapeTask || process.id() <= 0) return -ESRCH;
		if (!process._pendingExecAttempts.empty() || process._activeExecAttempt) return -EBUSY;
		output = {1, process.id(), process.eternalID(), process._execImageSequence};
		if (admission) *admission = process._lastExecAttempt;
		return 0;
	}

	// Only the source-bound fixture's validated supervisor exchange may call
	// this with an externally captured owner. A proc-looking FD alone supplies
	// no target provenance; the held-child/channel checks belong to that caller.
	// Consume the candidate on every path and preserve output on refusal.
	static int adoptSupervisorCapture(Process& process, const CaptureBinding& selected, uint64_t admission,
		FD memory, std::shared_ptr<const RetainedImageMemory>& output) {
		if (selected.format != 1 || selected.nativeProcess <= 0) return -EINVAL;
		if (selected.imageSequence) return -ESTALE;
		CaptureBinding current;
		if (int error = select(process, current)) return error;
		if (current.nativeProcess != selected.nativeProcess ||
			current.processIdentity != selected.processIdentity || current.imageSequence != selected.imageSequence)
			return -ESTALE;
		if (int error = RetainedImageMemory::validateMemory(memory.fd())) return error;
		std::shared_ptr<const RetainedImageMemory> candidate;
		try { candidate.reset(new RetainedImageMemory(std::move(memory), selected.processIdentity, selected.imageSequence)); }
		catch (const std::bad_alloc&) { return -ENOMEM; }
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			if (process.id() != selected.nativeProcess || process.eternalID() != selected.processIdentity ||
				process._execImageSequence != selected.imageSequence || process._lastExecAttempt != admission) return -ESTALE;
			if (!process._pendingExecAttempts.empty() || process._activeExecAttempt) return -EBUSY;
		}
		output = std::move(candidate);
		return 0;
	}

	static int capture(Process& process, int borrowedProcessDirectory,
		std::shared_ptr<const RetainedImageMemory>& output) {
		uint64_t identity, sequence, admission;
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			identity = process.eternalID();
			sequence = process._execImageSequence;
			admission = process._lastExecAttempt;
		}
		FD directory(fcntl(borrowedProcessDirectory, F_DUPFD_CLOEXEC, 0));
		if (directory.fd() < 0) return -errno;
		struct stat metadata{};
		struct statfs filesystem{};
		if (fstat(directory.fd(), &metadata) || fstatfs(directory.fd(), &filesystem)) return -errno;
		if (!S_ISDIR(metadata.st_mode) || filesystem.f_type != PROC_SUPER_MAGIC) return -EINVAL;
		FD memory(openat(directory.fd(), "mem", O_WRONLY | O_CLOEXEC | O_NOFOLLOW));
		if (memory.fd() < 0) return -errno;
		std::shared_ptr<const RetainedImageMemory> candidate;
		try { candidate.reset(new RetainedImageMemory(std::move(memory), identity, sequence)); }
		catch (const std::bad_alloc&) { return -ENOMEM; }
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			if (process.eternalID() != identity || process._execImageSequence != sequence ||
				process._lastExecAttempt != admission) return -ESTALE;
		}
		output = std::move(candidate);
		return 0;
	}

	// Host-only parent transport for resource preparation. This never
	// configures production startup, sends a request or accepts memory.
	static std::shared_ptr<ReplacementImageMemoryCapture> forkParentChannel(
		const Process& parent, FD channel, const struct ucred& supervisor,
		bool observe = false, bool dispose = false) {
		auto fixture = std::shared_ptr<ReplacementImageMemoryCapture>(
			new ReplacementImageMemoryCapture(parent.id(), std::move(channel), supervisor, observe, dispose));
		fixture->_processIdentity = parent.eternalID();
		return fixture;
	}

	static int prepareSupervisorChannel(int channel, const struct ucred& supervisor) {
		return SupervisorTransport::prepareChannel(channel, supervisor);
	}

	// One source-bound supervisor, one initial-image request and one response.
	// The caller separately owns the still-held original native child and its
	// registered Thread. The supervisor independently binds that child before
	// opening its memory; ordinary-caller permission qualification is not implied.
	// This consumes the channel, including on refusal, and retires it before
	// publishing the retained image or performing any data delivery.
	static int captureFromSupervisor(Process& process, FD channel, const struct ucred& supervisor,
		std::shared_ptr<const RetainedImageMemory>& output) {
		CaptureBinding selected;
		uint64_t admission = 0;
		if (int error = select(process, selected, &admission)) return error;
		if (selected.imageSequence) return -ESTALE;
		FD memory;
		if (int error = RetainedImageMemory::exchangeCapture(std::move(channel), supervisor, selected, -1, memory))
			return error;
		return adoptSupervisorCapture(process, selected, admission, std::move(memory), output);
	}

	struct InitialOwnerObservation {
		CaptureBinding binding;
		int memoryDescriptor = -1;
		uint64_t memoryDevice = 0, memoryInode = 0;
	};

	// Observe the real published native owner without supplying or retaining a
	// replacement. The weak reference can prove its eventual retirement after
	// Process/Thread registry disposal and accepted work have completed.
	static int observeInitialOwner(Process& process, InitialOwnerObservation& output,
		std::weak_ptr<const RetainedImageMemory>& lifetime) {
		std::shared_ptr<const RetainedImageMemory> image;
		InitialOwnerObservation candidate;
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			image = process._imageMemory;
			if (!image || !image->matches(process.eternalID(), process._execImageSequence)) return -ENOENT;
			if (!process._pendingExecAttempts.empty() || process._activeExecAttempt) return -EBUSY;
			candidate.binding = {1, process.id(), image->_processIdentity, image->_imageSequence};
		}
		struct stat metadata{};
		if (fstat(image->_memory.fd(), &metadata)) return -errno;
		candidate.memoryDescriptor = image->_memory.fd();
		candidate.memoryDevice = static_cast<uint64_t>(metadata.st_dev);
		candidate.memoryInode = static_cast<uint64_t>(metadata.st_ino);
		output = candidate;
		lifetime = image;
		return 0;
	}

	struct SelectedExecObservation {
		InitialOwnerObservation memory;
		uint64_t lastExecAttempt = 0;
		dserver_cs_state_t signing{};
		bool acceptedSigningImage = false;
		dserver_process_info_t credentials{};
		bool tainted = false;
	};

	struct ReplacementCaptureObservation {
		bool current = false;
		bool unpublished = false;
		bool suppliedDomainMatchesSelected = false;
		std::weak_ptr<const void> attempt;
		std::weak_ptr<BlockingCancellationDomain> domain;
	};

	struct PendingExecObservation {
		uint64_t imageSequence = 0, execSequence = 0;
		uint64_t sourceDevice = 0, sourceInode = 0, sourceSize = 0;
		std::array<uint8_t, 32> sourceDigest{};
		bool credentialPlan = false, startupBound = false;
		std::weak_ptr<const void> attempt;
		std::weak_ptr<BlockingCancellationDomain> domain;
	};

	// Inspect the exact already-issued checkout after its real Bind completed.
	// This test-only observation creates no preparation, admission or owner.
	static int observePendingExec(Process& process, const std::shared_ptr<Thread>& thread,
		uint64_t processIdentity, uint64_t attempt, PendingExecObservation& output) {
		PendingExecObservation candidate;
		std::shared_ptr<const Filesystem::ReadableObject> image;
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask || !thread) return -ESRCH;
			auto main = process._threads.find(process.nsid());
			if (process.eternalID() != processIdentity || main == process._threads.end() ||
				main->second.lock() != thread || thread->nsid() != process.nsid()) return -ESRCH;
			if (!process._hasSelectedStartupFilesystemLocked() || !process._replacementImageMemoryCapture)
				return -EOPNOTSUPP;
			const auto& selected = process._pendingSelectedExec;
			auto pending = process._pendingExecAttempts.find(attempt);
			if (!attempt || !selected || selected->attempt != attempt ||
				selected->threadIdentity != thread->eternalID() || selected->thread.lock() != thread ||
				selected->session != process._developmentFilesystem ||
				selected->imageSequence != process._execImageSequence ||
				selected->execSequence + 1 != attempt || process._lastExecAttempt != attempt ||
				process._pendingExecAttempts.size() != 1 || pending == process._pendingExecAttempts.end() ||
				!selected->image || pending->second != selected->image || !selected->executable ||
				selected->executable->source() != selected->image || process._preparedExec ||
				process._activeSelectedExec || process._activeExecAttempt || process._activeExecImage ||
				process._execReplacementReady || !process._imageMemory ||
				!process._imageMemory->matches(processIdentity, process._execImageSequence)) return -ESTALE;
			if (selected->executable->policy() != Filesystem::ExecutablePrivilegePolicy::OrdinaryOnly)
				return -EOPNOTSUPP;
			if (int error = process._selectedExecStartupStatusLocked(*selected)) return error;
			if (!selected->startup->environment || selected->startupAdmitted ||
				selected->startup->disposition != dserver_exec_startup_ordinary_restore) return -ESTALE;
			candidate.imageSequence = process._execImageSequence;
			candidate.execSequence = process._lastExecAttempt;
			candidate.sourceSize = selected->executable->payload().size;
			candidate.sourceDigest = selected->executable->payload().digest;
			candidate.credentialPlan = selected->credentialPlan.has_value();
			candidate.startupBound = true;
			candidate.attempt = selected;
			candidate.domain = selected->blockingDomain;
			image = selected->image;
		}
		struct stat metadata{};
		if (fstat(image->descriptor(), &metadata)) return -errno;
		if (!S_ISREG(metadata.st_mode) || metadata.st_size <= 0) return -EINVAL;
		if (static_cast<uint64_t>(metadata.st_size) != candidate.sourceSize) return -ESTALE;
		candidate.sourceDevice = static_cast<uint64_t>(metadata.st_dev);
		candidate.sourceInode = static_cast<uint64_t>(metadata.st_ino);
		output = std::move(candidate);
		return 0;
	}

	// Read the already selected production attempt at the fixture's forwarding
	// submission boundary. This creates no startup authority and retains no
	// strong owner after returning. Thread liveness/current-call observations
	// belong to the caller; this helper reads only Process-protected state.
	static int observeReplacementCapture(Process& process, const std::shared_ptr<Thread>& thread,
		const BlockingWorkProvenance& identity,
		const std::shared_ptr<BlockingCancellationDomain>& suppliedDomain,
		ReplacementCaptureObservation& output) {
		ReplacementCaptureObservation candidate;
		std::shared_lock lock(process._rwlock);
		if (process._dead || !process._dtapeTask) return -ESRCH;
		if (!process._hasSelectedStartupFilesystemLocked() ||
			!process._replacementImageMemoryCapture || !process._pidfd) return -EOPNOTSUPP;
		if (!thread || thread->eternalID() != identity.threadIdentity ||
			thread->nsid() != process.nsid()) return -ESRCH;
		auto main = process._threads.find(process.nsid());
		if (main == process._threads.end() || main->second.lock() != thread) return -ESRCH;
		if (identity.phase != BlockingWorkPhase::ReplacementCapture ||
			identity.kind != BlockingWorkKind::CaptureMemory || !identity.attempt ||
			process.eternalID() != identity.processIdentity ||
			process._activeExecAttempt != identity.attempt ||
			process._execImageSequence != identity.imageSequence ||
			process._lastExecAttempt != identity.execSequence) return -ESTALE;
		const auto& selected = process._activeSelectedExec;
		if (!selected || selected->attempt != identity.attempt ||
			selected->threadIdentity != identity.threadIdentity || selected->thread.lock() != thread ||
			selected->session != process._developmentFilesystem ||
			!selected->image || selected->image != process._activeExecImage ||
			process._preparedExec || process._pendingSelectedExec ||
			!process._pendingExecAttempts.empty()) return -ESTALE;
		if (int error = process._selectedExecStartupStatusLocked(*selected)) return error;
		candidate.current = true;
		candidate.unpublished = !process._imageMemory && !process._execReplacementReady &&
			!selected->startupAdmitted;
		candidate.suppliedDomainMatchesSelected = suppliedDomain &&
			selected->blockingDomain == suppliedDomain &&
			!selected->blockingDomain.owner_before(suppliedDomain) &&
			!suppliedDomain.owner_before(selected->blockingDomain);
		candidate.attempt = selected;
		candidate.domain = selected->blockingDomain;
		output = std::move(candidate);
		return 0;
	}

	// Read-only observation for the explicitly selected replacement fixture.
	// Its existing stream peers hold the guest before checkout and again after
	// guest entry. Observe the current owner, admission epoch and signing state
	// together; never import an owner, clear a phase, or grant an execution.
	// Success requires all preparation/checkout/completion owners to be idle.
	// Credential contention returns EAGAIN without suspending or changing output.
private:
	static int observeCredentialsLocked(Process& process, SelectedExecObservation& candidate) {
		if (process._groups.size() > DSERVER_GROUPS_MAX) return -EOVERFLOW;
		if (!dtape_task_try_lock_credentials(process._dtapeTask)) return -EAGAIN;
		dtape_credentials_t ids{};
		bool publish = false;
		const auto status = dtape_task_credentials_locked(process._dtapeTask, dserver_credential_get,
			0, 0, &ids, &publish);
		if (status == dtape_credential_success)
			candidate.tainted = dtape_task_is_tainted_locked(process._dtapeTask);
		dtape_task_unlock_credentials(process._dtapeTask);
		if (status != dtape_credential_success || publish) return -EINVAL;
		candidate.credentials.eternal_id = process.eternalID();
		candidate.credentials.real_uid = ids.real_uid;
		candidate.credentials.effective_uid = ids.effective_uid;
		candidate.credentials.saved_uid = ids.saved_uid;
		candidate.credentials.real_gid = ids.real_gid;
		candidate.credentials.effective_gid = ids.effective_gid;
		candidate.credentials.saved_gid = ids.saved_gid;
		candidate.credentials.group_count = process._groups.size();
		std::copy(process._groups.begin(), process._groups.end(), candidate.credentials.groups);
		return 0;
	}

public:
	// Fixture only. The authenticated completion request has been decoded
	// but has not been dispatched. Never wait on another task or publish.
	static int observeBeforeCompletion(Process& process, const std::shared_ptr<Thread>& thread,
		uint64_t identity, uint64_t attempt, SelectedExecObservation& output) {
		std::shared_lock lock(process._rwlock, std::try_to_lock);
		if (!lock.owns_lock()) return -EAGAIN;
		if (process._dead || !process._dtapeTask || !thread || process.eternalID() != identity)
			return -ESRCH;
		auto main = process._threads.find(process.nsid());
		if (main == process._threads.end() || main->second.lock() != thread ||
			thread->nsid() != process.nsid() || !attempt || !process._execReplacementReady ||
			process._activeExecAttempt != attempt || process._lastExecAttempt != attempt ||
			process._execImageSequence != attempt || !process._imageMemory ||
			!process._imageMemory->matches(identity, attempt)) return -ESTALE;
		if (int error = process._selectedExecCompletionStatusLocked(attempt)) return error;
		SelectedExecObservation candidate{};
		if (int error = observeCredentialsLocked(process, candidate)) return error;
		candidate.lastExecAttempt = attempt;
		output = candidate;
		return 0;
	}

	static int observeSelectedExecIdle(Process& process, SelectedExecObservation& output,
		std::weak_ptr<const RetainedImageMemory>& lifetime) {
		std::shared_ptr<const RetainedImageMemory> image;
		SelectedExecObservation candidate;
		{
			std::shared_lock lock(process._rwlock);
			if (process._dead || !process._dtapeTask) return -ESRCH;
			if (!process._hasSelectedStartupFilesystemLocked() || !process._replacementImageMemoryCapture)
				return -EOPNOTSUPP;
			if (!process._pendingExecAttempts.empty() || process._activeExecAttempt ||
				process._execReplacementReady || process._preparedExec || process._pendingSelectedExec ||
				process._activeSelectedExec || process._activeExecImage) return -EBUSY;
			image = process._imageMemory;
			if (!image || !image->matches(process.eternalID(), process._execImageSequence)) return -ENOENT;
			if (int error = observeCredentialsLocked(process, candidate)) return error;
			candidate.memory.binding = {process._execImageSequence ? 2u : 1u, process.id(),
				image->_processIdentity, image->_imageSequence};
			candidate.lastExecAttempt = process._lastExecAttempt;
			candidate.signing = process._csState;
			candidate.acceptedSigningImage = process._csImage && !process._csMayRegister;
		}
		struct stat metadata{};
		if (fstat(image->_memory.fd(), &metadata)) return -errno;
		candidate.memory.memoryDescriptor = image->_memory.fd();
		candidate.memory.memoryDevice = static_cast<uint64_t>(metadata.st_dev);
		candidate.memory.memoryInode = static_cast<uint64_t>(metadata.st_ino);
		output = candidate;
		lifetime = image;
		return 0;
	}

	static int read(Process& process, const std::shared_ptr<Thread>& thread, int receivedWriter,
		std::shared_ptr<const RetainedImageMemory> image, uintptr_t address,
		size_t requested, size_t& transferred) {
		FD captured;
		Filesystem::ProcessOperation operation;
		if (int error = process._selectReadonlyFilesystemDescriptor(thread, receivedWriter, captured, operation))
			return error;
		return process._readFilesystemToMemory(std::move(operation), std::move(image), address,
			requested, transferred, std::move(captured));
	}
};
}
#endif
