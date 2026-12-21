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

#include <darlingserver/process.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/registry.hpp>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/uio.h>
#include <darlingserver/logging.hpp>
#include <darlingserver/code-signing.hpp>
#include <darlingserver/system-config.hpp>
#include <darlingserver/iosurface.hpp>
#include <darlingserver/readable-object.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/supervisor-standard-observation.hpp>
#include <darlingserver/exec-standard-plan.hpp>
#include <darlingserver/exec-startup.h>
#include <darlingserver/config.hpp>
#include <kern/cs_blobs.h>

#include <fstream>
#include <optional>
#include <sstream>
#include <dirent.h>
#include <cstdio>
#include <cstring>

#include <sys/mman.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <atomic>
#include <algorithm>
#include <string>
#include <limits>
#include <new>
#include <vector>

#include "procmap-query.h"

static DarlingServer::Log processLog("process");

int DarlingServer::Process::_nativeWorkStatus(const NativeWorkOutcome& outcome,
	int publicationStatus) noexcept {
	if (outcome.error) return outcome.error;
	if (outcome.stop == NativeWorkStop::None) return publicationStatus;
	if (publicationStatus) return publicationStatus;
	if (outcome.stop == NativeWorkStop::TimedOut) return -ETIMEDOUT;
	// Guest operation contexts stop only for lifecycle retirement. A stopped
	// operation whose selection is still current is an internal failure, never
	// an empty successful result or a new guest cancellation errno.
	return -EIO;
}

DarlingServer::Process::Process(ID id, NSID nsid, Architecture architecture, FD pipe, bool forkChild, NSID):
	_pid(id),
	_nspid(nsid),
	_spawnPortsEligible(forkChild),
	_forkCheckinState(forkChild ? ForkCheckinState::Pending : ForkCheckinState::NotForkChild),
	_architecture(architecture)
{
	FD pidfd(pipe.fd() >= 0 ? pipe.extract() : syscall(SYS_pidfd_open, _pid, 0));
	if (pidfd.fd() < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to open pidfd for process");
	}

	_pidfd = std::make_shared<FD>(std::move(pidfd));
	_procDirectory = FD(open(("/proc/" + std::to_string(id)).c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
};

DarlingServer::Process::PendingRegistration DarlingServer::Process::prepare(ID id, NSID nsid, Architecture architecture, FD pipe, bool forkChild, NSID forkParentNSID) {
	PendingRegistration pending;
	pending._process = std::shared_ptr<Process>(new Process(id, nsid, architecture, std::move(pipe), forkChild, forkParentNSID));
	pending._forkChild = forkChild;
	pending._forkParentNSID = forkParentNSID;
	// Allocate this owner and dispatch node before acquiring any dtape object.
	// The callback context stays owned until final task disposal, even when
	// releasing our reference is not itself the final task release.
	pending._process->_primaryRelease = Thread::prepareKernelCleanup([weakProcess = std::weak_ptr<Process>(pending._process)] {
		auto process = weakProcess.lock();
		if (!process) std::terminate();
		process->_releasePrimaryResources();
	});
	return pending;
}

void DarlingServer::Process::PendingRegistration::_rollback() noexcept {
	std::unique_ptr<PreparedKernelWork> work;
	bool release = false;
	if (!_committed && _process) {
		std::unique_lock lock(_process->_rwlock);
		work = std::move(_process->_primaryRelease);
		if (work && _process->_dtapeTask) {
			_process->_dead = true;
			_process->_selfReference = _process;
			release = true;
		}
	}
	if (release) Thread::postKernelCleanup(std::move(work));
	_process.reset();
}

DarlingServer::Process::PendingRegistration::~PendingRegistration() {
	_rollback();
}

DarlingServer::Process::PendingRegistration& DarlingServer::Process::PendingRegistration::operator=(PendingRegistration&& other) noexcept {
	if (this != &other) {
		_rollback();
		_process = std::move(other._process);
		_forkChild = other._forkChild;
		_forkParentNSID = other._forkParentNSID;
		_initializationAttempted = other._initializationAttempted;
		_initializationComplete = other._initializationComplete;
		_committed = other._committed;
	}
	return *this;
}

void DarlingServer::Process::PendingRegistration::initialize(EternalID reservedID) {
	if (!_process || !_process->_primaryRelease || _initializationAttempted) {
		throw std::logic_error("Invalid pending Process initialization");
	}
	_initializationAttempted = true;
	_process->_setEternalID(reservedID);
	_process->_initialize(_forkChild, _forkParentNSID);
	_initializationComplete = true;
}

void DarlingServer::Process::PendingRegistration::commit() noexcept {
	if (!_process) return;
	if (!_initializationComplete) std::terminate();
	_committed = true;
}

void DarlingServer::Process::_initialize(bool forkChild, NSID forkParentNSID) {

	// we could use stat instead of status, but it's more complicated with comm potentially getting in the way of parsing (it can include whitespace and parentheses)
	std::ifstream statusFile("/proc/" + std::to_string(_pid) + "/status");
	std::string line;

	std::shared_ptr<Process> parentProcess = nullptr;

	while (std::getline(statusFile, line)) {
		if (line.substr(0, sizeof("PPid") - 1) == "PPid") {
			auto pos = line.find_last_of('\t');
			std::string id;

			if (pos != line.npos) {
				id = line.substr(pos + 1);
			}

			if (id.empty()) {
				throw std::runtime_error("Failed to parse parent process ID");
			}

			if (auto maybeParentProcess = processRegistry().lookupEntryByID(std::stoi(id))) {
				parentProcess = *maybeParentProcess;
				_parentProcess = parentProcess;
			}

			break;
		}
	}

	if (forkChild && forkParentNSID > 0) {
		// the process that called fork() may have died before this check-in, in which case the kernel
		// already reports the container's reaper as the parent
		auto maybeForker = processRegistry().lookupEntryByNSID(forkParentNSID);
		// A live fork parent must also be the native parent observed for this
		// child. A claimed namespace ID alone cannot select another task.
		if (!parentProcess || parentProcess != (maybeForker ? *maybeForker : nullptr))
			throw ForkParentGone{};
		// PPid now describes the adopter. It can have different credentials,
		// ports and filesystem state. Abort before creating a task or publishing
		// a Process, including when the registry slot is only reserved.
		if (!maybeForker || !*maybeForker) throw ForkParentGone{};
		parentProcess = *maybeForker;
		_parentProcess = parentProcess;
	}

	// Construction runs on the native server loop. The final task reference can
	// require IPC teardown, so release it in a kernel microthread and keep its
	// Process context alive until that release has completed.
	// The selected task can change during an exec. Prepare storage for the
	// exact retained task before taking that reference, and keep its owner in
	// the job independently of the child.
	auto retainedParentTask = std::make_shared<dtape_task_t*>(nullptr);
	auto parentCleanup = parentProcess ? Thread::prepareKernelCleanup([parentProcess, retainedParentTask] {
		dtape_task_release(*retainedParentTask);
	}) : nullptr;
	auto releaseParentTask = [work = std::move(parentCleanup)](dtape_task_t*) mutable noexcept {
		Thread::postKernelCleanup(std::move(work));
	};
	std::unique_ptr<dtape_task_t, decltype(releaseParentTask)> parentTask(nullptr, std::move(releaseParentTask));

	if (parentProcess) {
		std::shared_lock parentLock(parentProcess->_rwlock);
		// notifyDead marks the process before scheduling its task's final release.
		// A selected parent that has already died cannot supply a safe snapshot.
		if (parentProcess->_dead || !parentProcess->_dtapeTask) {
			if (forkChild && forkParentNSID > 0) throw ForkParentGone{};
			throw std::system_error(ESRCH, std::generic_category(), "Parent exited before process registration");
		}
		// Exec replaces _dtapeTask under this lock. Retain one task for both
		// inheritance calls below, without holding the Process lock while they
		// acquire task locks. The guard also releases it if construction throws.
		dtape_task_retain(parentProcess->_dtapeTask);
		*retainedParentTask = parentProcess->_dtapeTask;
		parentTask.reset(parentProcess->_dtapeTask);

		// inherit vchroot from parent process
		_vchrootDescriptor = parentProcess->_vchrootDescriptor;
		_cachedVchrootPath = parentProcess->_cachedVchrootPath;

		// inherit groups from parent process
		_groups = parentProcess->_groups;
		_responsibleProcess = parentProcess->_responsibleProcess;
		_materializeDatalessFiles = parentProcess->_materializeDatalessFiles;

		// a forked process runs the same code as its parent, in the same sandbox,
		// but has not denied attachment itself
		_csState = parentProcess->_csState;
		_csState.darling_flags = CodeSigning::darlingFlagsInheritedByFork(_csState.darling_flags);
		_csImage = parentProcess->_csImage;

		// fork does not change a task's architecture, only exec does. The task of a program run
		// under an emulator was registered by the host-native loader, so its fork child reports a
		// different architecture than its parent's task has.
		if (forkChild) {
			_forkParentWaitGeneration = parentProcess->_forkWaitGeneration;
			_architecture = parentProcess->_architecture;
			// Keep the image description from this same parent-state selection.
			// Looking it up again at check-in could instead describe a later exec.
			_executablePath = parentProcess->_executablePath;
			_executableUuid = parentProcess->_executableUuid;
		}
	} else {
		_resetCodeSigningState();

		// the first process has no parent to inherit from, so it may register once
		_csMayRegister = (_nspid == 1);
	}

	// PendingRegistration already owns this callback context and its cleanup
	// dispatch. A failed constructor can no longer leave a dangling raw this.
	_dtapeTask = dtape_task_create(parentTask.get(), _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
	if (!_dtapeTask) {
		throw std::system_error(ENOMEM, std::generic_category(), "Failed to create process task");
	}
	if (parentTask && forkChild) {
		// a fork child's dyld does not run again to report its image information (an exec reports it anew)
		dtape_task_inherit_dyld_info(_dtapeTask, parentTask.get());
	}
	parentTask.reset();
	_dtapeForkWaitSemaphore = dtape_semaphore_create(_dtapeTask, 0);
	if (!_dtapeForkWaitSemaphore) {
		throw std::system_error(ENOMEM, std::generic_category(), "Failed to create process fork semaphore");
	}

	processLog.info() << "New process created with ID " << _pid << " and NSID " << _nspid;
};

DarlingServer::Process::Process(KernelProcessConstructorTag tag):
	_pid(-1),
	_nspid(0)
{
#if __x86_64__
	_architecture = Architecture::x86_64;
#elif __i386__
	_architecture = Architecture::i386;
#elif __aarch64__
	_architecture = Architecture::ARM64;
#elif __arm__
	_architecture = Architecture::ARM32;
#else
	#error Unknown architecture
#endif
	_resetCodeSigningState();
	_dtapeTask = dtape_task_attach_kernel_context(this);
};

DarlingServer::Process::~Process() {
	try {
		processLog.info() << *this << ": process being destroyed" << processLog.endLog;
	} catch (...) {
		// Optional diagnostics cannot prevent ownership retirement.
	}
	_closeMapsDescriptor();
	_closeSmapsDescriptor();
};

DarlingServer::Process::ID DarlingServer::Process::id() const {
	return _pid;
};

DarlingServer::Process::NSID DarlingServer::Process::nsid() const {
	return _nspid;
};

DarlingServer::EternalID DarlingServer::Process::eternalID() const {
	return _eid;
};

int DarlingServer::Process::procDirectory() const {
	return _procDirectory.fd();
};

void DarlingServer::Process::_setEternalID(EternalID eid) {
	_eid = eid;
};

std::vector<std::shared_ptr<DarlingServer::Thread>> DarlingServer::Process::threads() const {
	std::vector<std::shared_ptr<DarlingServer::Thread>> result;
	std::shared_lock lock(_rwlock);

	for (auto& [nsid, maybeThread]: _threads) {
		if (auto thread = maybeThread.lock()) {
			result.push_back(thread);
		}
	}

	return result;
};

std::string DarlingServer::Process::vchrootPath() const {
	std::shared_lock lock(_rwlock);
	return _cachedVchrootPath;
};

void DarlingServer::Process::setVchrootDirectory(std::shared_ptr<FD> directoryDescriptor) {
	// Prepare the complete candidate before replacing either published field.
	// Keep the temporary buffer owned if readlink or string allocation fails.
	std::unique_ptr<char[]> tmp(new char[4096]);

	auto fdPath = "/proc/self/fd/" + std::to_string(directoryDescriptor->fd());
	auto len = readlink(fdPath.c_str(), tmp.get(), 4095);

	if (len < 0) {
		throw std::system_error(errno, std::generic_category(), "readlink");
	}

	std::string path(tmp.get(), len);
	{
		std::unique_lock lock(_rwlock);
		_vchrootDescriptor.swap(directoryDescriptor);
		_cachedVchrootPath.swap(path);
	}
	// The former descriptor and path are released after unlocking. Readers
	// which retained the old descriptor continue to own that reference.
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::currentProcess() {
	auto thread = Thread::currentThread();
	if (!thread) {
		return nullptr;
	}

	return thread->process();
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::parentProcess() const {
	return _parentProcess.lock();
};

DarlingServer::Process::NSID DarlingServer::Process::responsibleProcessID() const {
	std::shared_ptr<Process> responsible;
	{
		std::shared_lock lock(_rwlock);
		responsible = _responsibleProcess.lock();
	}
	return responsible && !responsible->isDead() ? responsible->nsid() : nsid();
};

namespace {

std::optional<DarlingServer::Process::ID> kernelParentID(DarlingServer::Process::ID processID) {
	std::ifstream status("/proc/" + std::to_string(processID) + "/status");
	std::string line;
	while (std::getline(status, line)) {
		if (line.compare(0, 5, "PPid:") == 0) {
			std::istringstream parentField(line.substr(5));
			DarlingServer::Process::ID parentID;
			if (parentField >> parentID && parentID > 0) {
				return parentID;
			}
			break;
		}
	}
	return std::nullopt;
}

} // namespace

bool DarlingServer::Process::setResponsibleProcess(const std::shared_ptr<Process>& responsible) {
	if (responsible.get() == this || responsible->isDead() || id() <= 0) {
		return false;
	}
	uint32_t callerUID = 0, responsibleUID = 0;
	if (guestUID(callerUID) != 0 || responsible->guestUID(responsibleUID) != 0 ||
		callerUID != responsibleUID) return false;

	// An entitled service can adopt a child or a service started alongside it by launchd.
	// Use the kernel parent because fork check-in receives a guest-supplied parent PID.
	auto parentID = kernelParentID(id());
	if (!parentID || *parentID != responsible->id()) {
		auto init = processRegistry().lookupEntryByNSID(1);
		if (!init || parentID != (*init)->id() || kernelParentID(responsible->id()) != parentID) {
			return false;
		}
	}

	std::unique_lock lock(_rwlock);
	_responsibleProcess = responsible;
	return true;
};

bool DarlingServer::Process::maySetProcessResponsibility() const {
	std::shared_lock lock(_rwlock);
	return _csImage && _csImage->maySetProcessResponsibility && (_csState.flags & CS_VALID);
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::kernelProcess() {
	static std::shared_ptr<Process> process = [&]() {
		auto proc = std::make_shared<Process>(KernelProcessConstructorTag());
		processRegistry().registerEntry(proc, true);
		return proc;
	}();
	return process;
};

bool DarlingServer::Process::startSuspended() const {
	std::shared_lock lock(_rwlock);
	return _startSuspended;
};

void DarlingServer::Process::setStartSuspended(bool startSuspended) {
	std::unique_lock lock(_rwlock);
	_startSuspended = startSuspended;
};

bool DarlingServer::Process::stoppedAtStart() const {
	std::shared_lock lock(_rwlock);
	return _stoppedAtStart;
};

void DarlingServer::Process::setStoppedAtStart(bool stoppedAtStart) {
	std::unique_lock lock(_rwlock);
	_stoppedAtStart = stoppedAtStart;
};

bool DarlingServer::Process::datalessMaterialization() const {
	std::shared_lock lock(_rwlock);
	return _materializeDatalessFiles;
};

void DarlingServer::Process::setDatalessMaterialization(bool allowed) {
	std::unique_lock lock(_rwlock);
	_materializeDatalessFiles = allowed;
};

bool DarlingServer::Process::_readOrWriteMemory(bool isWrite, uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode) const {
	struct iovec local;
	struct iovec remote;
	const auto func = isWrite ? process_vm_writev : process_vm_readv;
	static DarlingServer::Log processMemoryAccessLog("procmem");

	if (isDead()) {
		processMemoryAccessLog.error()
			<< "Failed to "
			<< (isWrite ? "write " : "read ")
			<< length
			<< " byte(s) at 0x"
			<< std::hex << remoteAddress << std::dec
			<< " in process "
			<< id()
			<< " ("
			<< nsid()
			<< "): process dead"
			<< processMemoryAccessLog.endLog;
		if (errorCode) {
			*errorCode = ESRCH;
		}
		return false;
	}

	local.iov_base = localBuffer;
	local.iov_len = length;

	remote.iov_base = (void*)remoteAddress;
	remote.iov_len = length;

	ssize_t transferred = func(id(), &local, 1, &remote, 1, 0);
	if (transferred < 0 || static_cast<size_t>(transferred) != length) {
		// Linux may stop at an inaccessible page after copying a prefix. These
		// boolean helpers promise a complete transfer, not a byte count.
		int code = transferred < 0 ? errno : EFAULT;
		processMemoryAccessLog.error()
			<< "Failed to "
			<< (isWrite ? "write " : "read ")
			<< length
			<< " byte(s) at 0x"
			<< std::hex << remoteAddress << std::dec
			<< " in process "
			<< id()
			<< " ("
			<< nsid()
			<< "): "
			<< code
			<< " ("
			<< strerror(code)
			<< ")"
			<< processMemoryAccessLog.endLog;
		if (errorCode) {
			*errorCode = code;
		}
		return false;
	} else {
		processMemoryAccessLog.debug()
			<< "Successfully "
			<< (isWrite ? "wrote " : "read ")
			<< length
			<< " byte(s) at 0x"
			<< std::hex << remoteAddress << std::dec
			<< " in process "
			<< id()
			<< " ("
			<< nsid()
			<< ")"
			<< processMemoryAccessLog.endLog;
		if (errorCode) {
			*errorCode = 0;
		}
		return true;
	}
};

bool DarlingServer::Process::readMemory(uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode) const {
	return _readOrWriteMemory(false, remoteAddress, localBuffer, length, errorCode);
};

bool DarlingServer::Process::writeMemory(uintptr_t remoteAddress, const void* localBuffer, size_t length, int* errorCode) const {
	// the const_cast is safe; when writing to a process' memory, localBuffer is not modified
	return _readOrWriteMemory(true, remoteAddress, const_cast<void*>(localBuffer), length, errorCode);
};

int DarlingServer::Process::notifyCheckin(Architecture architecture, bool isFork, bool fromMainThread) {
	{
		std::unique_lock lock(_rwlock);
		if (_dead) return -ESRCH;
		// Initial/fork/thread registration cannot select a pending managed
		// exec. A matched replacement must carry its exact attempt identity.
		if ((isFork || fromMainThread) &&
			(!_pendingExecAttempts.empty() || _activeExecAttempt != 0)) return -EPROTO;
		if (isFork) {
			if (!fromMainThread || _forkCheckinState == ForkCheckinState::NotForkChild) return -EPROTO;
			if (_forkCheckinState == ForkCheckinState::Complete) return 0;
			// Consume the constructor-bound transition before releasing the lock.
			// Duplicate or concurrent requests must not wake a later fork waiter.
			_forkCheckinState = ForkCheckinState::Complete;
		}
	}
	if (isFork) {
		// only a fork child's check-in: its parent waits in fork() for exactly this one. a check-in
		// from an exec'd image whose exec has not been reported yet must not wake the parent, or the
		// parent's next fork() returns before that child has checked in and inherited its ports.
		// notify the parent process (if we have one) that we've arrived
		if (auto parent = _parentProcess.lock()) {
			// when the forking process was gone, the process above is only the reaper that inherited this child;
			// it did not fork it and does not wait for it, so it must not be woken for it (its next fork() would
			// return before that child has checked in and inherited its ports)
			if (!_forkParentGone) {
				{
					// the parent may have died (or be dying) before we checked in;
					// its fork-wait semaphore is gone then and there's no one left to wake up
					std::shared_lock parentLock(parent->_rwlock);
					// A delayed child belongs to the old task's waiter. Never
					// leave a credit for the next fork after a parent exec.
					if (!_ordinaryForkOperation && parent->_dtapeForkWaitSemaphore &&
						parent->_forkWaitGeneration == _forkParentWaitGeneration) {
						dtape_semaphore_up(parent->_dtapeForkWaitSemaphore);
					}
				}
				parent->_notifyListeningKqchannels(NOTE_FORK, nsid());
			}
		}
	}
	return 0;
};

int DarlingServer::Process::beginExecReplacement(Architecture architecture, bool fromMainThread,
	uint64_t processIdentity, ExecAttemptID attempt, int imageFD) {
	using TaskOwner = std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)>;
	using ThreadOwner = std::unique_ptr<dtape_thread_t, decltype(&dtape_thread_release)>;
	using SemaphoreOwner = std::unique_ptr<dtape_semaphore_t, decltype(&dtape_semaphore_destroy)>;
	using TaskContext = NativeContextOwners<dtape_task_t, Process>::Entry;
	using ThreadContext = NativeContextOwners<dtape_thread_t, Thread>::Entry;

	// These owners outlive both native locks. Construction and final release
	// may wait in duct-tape, so neither runs while a Process/Thread lock is held.
	std::shared_ptr<Thread> mainThread;
	std::shared_ptr<const Filesystem::ReadableObject> sourceImage;
	std::shared_ptr<const RetainedImageMemory> retiredMemory;
	std::shared_ptr<const RetainedImageMemory> replacementMemory;
	std::shared_ptr<ReplacementImageMemoryCapture> memoryCapture;
	std::shared_ptr<Filesystem::ProcessState> memoryFilesystem;
	std::shared_ptr<FD> memoryLifetime;
	std::shared_ptr<BlockingCancellationDomain> replacementImageLifetime, replacementDomain;
	std::shared_ptr<BlockingCancellationDomain> retiredImageLifetime, retiredDomain;
	std::unique_ptr<TaskContext> predecessorTaskContext, candidateTaskContext;
	std::unique_ptr<ThreadContext> predecessorThreadContext, candidateThreadContext;
	BlockingWorkOptions captureOptions;
	Filesystem::ReadableObject presentedImage;
	decltype(_pendingExecAttempts) retiredAttempts;
	TaskOwner retainedTask(nullptr, dtape_task_release);
	TaskOwner replacementTask(nullptr, dtape_task_release);
	ThreadOwner replacementThread(nullptr, dtape_thread_release);
	SemaphoreOwner forkWait(nullptr, dtape_semaphore_destroy);
	SemaphoreOwner perform(nullptr, dtape_semaphore_destroy);
	SemaphoreOwner reply(nullptr, dtape_semaphore_destroy);
	SemaphoreOwner interruptEnter(nullptr, dtape_semaphore_destroy);
	SemaphoreOwner interruptExit(nullptr, dtape_semaphore_destroy);
	std::unique_lock lock(_rwlock);
	if (_dead || !_dtapeTask) return -ESRCH;
	if (!processIdentity || !attempt || imageFD < -1) return -EINVAL;
	switch (architecture) {
		case Architecture::i386:
		case Architecture::x86_64:
		case Architecture::ARM32:
		case Architecture::ARM64: break;
		default: return -EINVAL;
	}
	if (processIdentity != eternalID()) return -ESRCH;
	if (!fromMainThread) return -EPERM;
	if (_activeExecAttempt != 0) return -EBUSY;
	if (_activeSelectedExec) return -ESTALE;
	auto pending = _pendingExecAttempts.find(attempt);
	if (pending == _pendingExecAttempts.end()) return -ESTALE;
	sourceImage = pending->second;
	if (_hasSelectedStartupFilesystemLocked() &&
		(!_pendingSelectedExec || _pendingSelectedExec->attempt != attempt ||
		_pendingSelectedExec->image != sourceImage || !_pendingSelectedExec->credentialPlan ||
		_pendingSelectedExec->session != _developmentFilesystem)) return -ESTALE;
	if (_hasSelectedStartupFilesystemLocked()) {
		if (int error = _selectedExecStartupStatusLocked(*_pendingSelectedExec)) return error;
	}
	auto mainEntry = _threads.find(_nspid);
	if (mainEntry == _threads.end() || !(mainThread = mainEntry->second.lock())) return -ESRCH;
	lock.unlock();
	try {
		replacementImageLifetime = std::make_shared<BlockingCancellationDomain>();
		replacementDomain = std::make_shared<BlockingCancellationDomain>(replacementImageLifetime);
		predecessorTaskContext = std::make_unique<TaskContext>(shared_from_this());
		candidateTaskContext = std::make_unique<TaskContext>(shared_from_this());
		predecessorThreadContext = std::make_unique<ThreadContext>(mainThread);
		candidateThreadContext = std::make_unique<ThreadContext>(mainThread);
	}
	catch (const std::bad_alloc&) { return -ENOMEM; }
	if (sourceImage) {
		if (imageFD < 0) return -EINVAL;
		int code = Filesystem::ReadableObject::pin(imageFD, presentedImage);
		if (code < 0) return code;
		bool matches = false;
		code = sourceImage->matches(presentedImage.descriptor(), matches);
		if (code < 0) return code;
		if (!matches) return -ESTALE;
	} else if (imageFD >= 0) {
		return -EINVAL;
	}

	// Acquire the two locks together; other thread operations can consult
	// Process state while holding their Thread lock.
	std::unique_lock threadLock(mainThread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (_dead || !_dtapeTask || mainThread->_dead || !mainThread->_dtapeThread) return -ESRCH;
	if (_activeExecAttempt != 0) return -EBUSY;
	if (_activeSelectedExec) return -ESTALE;
	if (_pendingExecAttempts.find(attempt) == _pendingExecAttempts.end()) return -ESTALE;
	if (_hasSelectedStartupFilesystemLocked() &&
		(!_pendingSelectedExec || _pendingSelectedExec->attempt != attempt ||
		_pendingSelectedExec->image != sourceImage || !_pendingSelectedExec->credentialPlan ||
		_pendingSelectedExec->session != _developmentFilesystem)) return -ESTALE;
	if (_hasSelectedStartupFilesystemLocked()) {
		if (int error = _selectedExecStartupStatusLocked(*_pendingSelectedExec)) return error;
	}
	mainEntry = _threads.find(_nspid);
	if (mainEntry == _threads.end() || mainEntry->second.lock() != mainThread) return -ESRCH;

	// The first replacement also registers the original contexts. Later
	// replacements find their predecessors already registered as candidates.
	// These pins survive disposal of a newer current native context.
	_nativeTaskContexts.bind(predecessorTaskContext, _dtapeTask);
	mainThread->_nativeThreadContexts.bind(predecessorThreadContext, mainThread->_dtapeThread);

	// Every pending checkout belongs to the replaced image. Select exactly
	// this attempt before any suspending work, retiring the entire old cohort.
	_activeExecAttempt = attempt;
	_execImageSequence = attempt;
	retiredImageLifetime = std::move(_blockingImageLifetime);
	_blockingImageLifetime = std::move(replacementImageLifetime);
	retiredDomain = std::move(_blockingImageDomain);
	_blockingImageDomain = std::move(replacementDomain);
	_activeExecImage = std::move(sourceImage);
	_activeSelectedExec = std::move(_pendingSelectedExec);
	_execReplacementReady = false;
	_pendingExecAttempts.swap(retiredAttempts);
	retiredMemory = std::move(_imageMemory);
	// Publish the new identities before requesting cancellation. Retained
	// old selections, including callbacks accepted later, consult their own
	// retired domain; the replacement's transition owner remains independent.
	retiredImageLifetime->requestCancellation(BlockingCancellationReason::ImageRetired);
	if (_activeSelectedExec)
		_activeSelectedExec->bindBlockingDomain->requestCancellation(BlockingCancellationReason::PhaseRetired);
	if (_hasSelectedStartupFilesystemLocked()) {
		memoryCapture = _replacementImageMemoryCapture;
		memoryFilesystem = _developmentFilesystem;
		memoryLifetime = _pidfd;
		captureOptions.provenance.processIdentity = eternalID();
		captureOptions.provenance.threadIdentity = mainThread->eternalID();
		captureOptions.provenance.imageSequence = _execImageSequence;
		captureOptions.provenance.execSequence = _lastExecAttempt;
		captureOptions.provenance.attempt = attempt;
		captureOptions.provenance.phase = BlockingWorkPhase::ReplacementCapture;
		captureOptions.provenance.kind = BlockingWorkKind::CaptureMemory;
		captureOptions.cancellationDomain = _activeSelectedExec->blockingDomain;
	}
	dtape_task_retain(_dtapeTask);
	retainedTask.reset(_dtapeTask);
	auto expectedThread = mainThread->_dtapeThread;
	threadLock.unlock();
	lock.unlock();
	predecessorTaskContext.reset();
	predecessorThreadContext.reset();
	retiredAttempts.clear();
	// Release the retired table's bucket allocation as well as its entries
	// before the following wait can discard this microthread stack.
	decltype(_pendingExecAttempts){}.swap(retiredAttempts);
	retiredMemory.reset();
	retiredDomain.reset();
	retiredImageLifetime.reset();

	// The loader is blocked in this exact replacement check-in. Capture its
	// new native address space using the independently retained supervisor
	// channel; neither a guest FD nor the retired image owner can supply it.
	if (memoryFilesystem) {
		if (architecture != Architecture::x86_64 || !memoryCapture) return -EOPNOTSUPP;
		if (!memoryLifetime || memoryLifetime->fd() < 0) return -ESRCH;
		struct CaptureOwners {
			std::shared_ptr<Process> process;
			std::shared_ptr<Thread> mainThread;
			std::shared_ptr<ReplacementImageMemoryCapture> capture;
			std::shared_ptr<Filesystem::ProcessState> filesystem;
			std::shared_ptr<FD> lifetime;
			Filesystem::ReadableObject presentedImage;
			TaskOwner task{nullptr, dtape_task_release};
			std::unique_ptr<TaskContext> candidateTaskContext;
			std::unique_ptr<ThreadContext> candidateThreadContext;
		};
		struct CaptureWork {
			std::shared_ptr<CaptureOwners> owners;
			std::unique_ptr<PreparedKernelWork> cleanup;
			RetainedImageMemory::CaptureBinding binding;
			BlockingWorkProvenance provenance;
			dtape_thread_t* nativeThread = nullptr;
			std::shared_ptr<const RetainedImageMemory> image;
			int error = 0;
			~CaptureWork() {
				// Let the prepared job own the final references before it can
				// run concurrently with this native destructor.
				owners.reset();
				Thread::postKernelCleanup(std::move(cleanup));
			}
		};
		auto publicationStatus = [](const CaptureWork& work, const BlockingCancellation* cancellation) -> int {
			const auto& process = work.owners->process;
			const auto& thread = work.owners->mainThread;
			const auto& identity = work.provenance;
			std::shared_lock processLock(process->_rwlock, std::defer_lock);
			std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
			std::lock(processLock, threadLock);
			if (process->_dead || !process->_dtapeTask ||
				!process->_filesystemThreadMatchesLocked(thread, identity.threadIdentity)) return -ESRCH;
			if (process->eternalID() != identity.processIdentity ||
				process->_activeExecAttempt != identity.attempt ||
				process->_execImageSequence != identity.imageSequence ||
				process->_lastExecAttempt != identity.execSequence ||
				process->_dtapeTask != work.owners->task.get() ||
				thread->_dtapeThread != work.nativeThread ||
				process->_developmentFilesystem != work.owners->filesystem ||
				process->_replacementImageMemoryCapture != work.owners->capture ||
				process->_pidfd != work.owners->lifetime) return -ESTALE;
			const auto reasons = cancellation ? cancellation->cancellationReasons() : 0;
			if (reasons & (static_cast<uint32_t>(BlockingCancellationReason::StackRetired) |
				static_cast<uint32_t>(BlockingCancellationReason::ThreadDied) |
				static_cast<uint32_t>(BlockingCancellationReason::OriginUnavailable))) return -ESRCH;
			return 0;
		};
		try {
			auto work = std::make_shared<CaptureWork>();
			work->owners = std::make_shared<CaptureOwners>();
			work->owners->process = shared_from_this();
			work->binding = {2, id(), processIdentity, attempt};
			work->provenance = captureOptions.provenance;
			work->nativeThread = expectedThread;
			// Abandoned work can be destroyed by the native blocking worker.
			// Prepare its kernel release before transferring the task retain,
			// and keep the Process context and every owner alive on that lane.
			work->cleanup = Thread::prepareKernelCleanup([process = shared_from_this(), owners = work->owners] {
				owners->task.reset();
			});
			work->owners->mainThread = std::move(mainThread);
			work->owners->capture = std::move(memoryCapture);
			work->owners->filesystem = std::move(memoryFilesystem);
			work->owners->lifetime = std::move(memoryLifetime);
			work->owners->presentedImage = std::move(presentedImage);
			work->owners->task = std::move(retainedTask);
			work->owners->candidateTaskContext = std::move(candidateTaskContext);
			work->owners->candidateThreadContext = std::move(candidateThreadContext);
			auto* result = work.get();
			auto submission = Thread::submitBlocking(std::move(captureOptions),
				[work = std::move(work), publicationStatus](const BlockingCancellation& cancellation) {
				auto status = [&] { return publicationStatus(*work, &cancellation); };
				if ((work->error = status())) return;
				NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
				const auto outcome = work->owners->capture->capture(context, work->binding,
					work->owners->lifetime->fd(), work->image);
				// The transport consumes or retires any attempted exchange before
				// returning. Only this current transition can publish its result.
				work->error = Process::_nativeWorkStatus(outcome, status());
			});
			if (!submission.completed()) {
				if (int error = publicationStatus(*result, nullptr)) return error;
			}
			// Retain the prepared cleanup and every input until the recheck has
			// unlocked; a current selection keeps its compatibility exception.
			auto completed = std::move(submission).completion();
			// Only this completed token permits recovering owners onto the
			// resumed stack. No ownership remains there during the actual wait.
			mainThread = std::move(result->owners->mainThread);
			memoryCapture = std::move(result->owners->capture);
			memoryFilesystem = std::move(result->owners->filesystem);
			memoryLifetime = std::move(result->owners->lifetime);
			presentedImage = std::move(result->owners->presentedImage);
			retainedTask = std::move(result->owners->task);
			candidateTaskContext = std::move(result->owners->candidateTaskContext);
			candidateThreadContext = std::move(result->owners->candidateThreadContext);
			result->cleanup.reset();
			if (result->error) return result->error;
			replacementMemory = std::move(result->image);
		} catch (const std::bad_alloc&) { return -ENOMEM; }
		catch (const std::system_error& error) { return error.code().value() > 0 ? -error.code().value() : -EIO; }
		if (!replacementMemory || !replacementMemory->matches(processIdentity, attempt)) return -ESTALE;
	}

	// The native image has already changed. On preparation failure the loader
	// must exit; the prior committed credentials remain observable, but the
	// old native image cannot be resumed. Never publish a partial replacement.
	replacementTask.reset(dtape_task_create(retainedTask.get(), _nspid, this,
		static_cast<dserver_rpc_architecture_t>(architecture)));
	if (!replacementTask) return -ENOMEM;
	{
		std::unique_lock contextLock(_rwlock);
		_nativeTaskContexts.bind(candidateTaskContext, replacementTask.get());
	}
	replacementThread.reset(dtape_thread_create(replacementTask.get(), mainThread->_nstid, mainThread.get()));
	if (!replacementThread) return -ENOMEM;
	{
		std::unique_lock contextLock(mainThread->_rwlock);
		mainThread->_nativeThreadContexts.bind(candidateThreadContext, replacementThread.get());
	}
	forkWait.reset(dtape_semaphore_create(replacementTask.get(), 0));
	if (!forkWait) return -ENOMEM;
	perform.reset(dtape_semaphore_create(replacementTask.get(), 1));
	if (!perform) return -ENOMEM;
	reply.reset(dtape_semaphore_create(replacementTask.get(), 0));
	if (!reply) return -ENOMEM;
	interruptEnter.reset(dtape_semaphore_create(replacementTask.get(), 0));
	if (!interruptEnter) return -ENOMEM;
	interruptExit.reset(dtape_semaphore_create(replacementTask.get(), 0));
	if (!interruptExit) return -ENOMEM;

	lock.lock();
	for (;;) {
		if (_dead || _activeExecAttempt != attempt || _dtapeTask != retainedTask.get()) return -ESRCH;
		std::shared_ptr<Thread> worker;
		for (auto it = _threads.begin(); it != _threads.end(); ++it) {
			if (it->first == static_cast<uint64_t>(_nspid) || !(worker = it->second.lock())) continue;
			// A pinned live entry can be detached before dropping the lock.
			// Expired weak entries are left for their in-progress destructor.
			worker->_process = nullptr;
			_threads.erase(it);
			break;
		}
		if (!worker) break;
		lock.unlock();
		worker->notifyDead();
		worker.reset();
		lock.lock();
	}
	lock.unlock();
	std::lock(lock, threadLock);
	if (_dead || _activeExecAttempt != attempt || _dtapeTask != retainedTask.get() ||
		mainThread->_dead || mainThread->_dtapeThread != expectedThread) return -ESRCH;
	mainEntry = _threads.find(_nspid);
	if (mainEntry == _threads.end() || mainEntry->second.lock() != mainThread) return -ESRCH;

	processLog.info() << *this << ": replacing process with a new task (with architecture \"" << architectureToString(architecture) << "\")" << processLog.endLog;
	// A native caller may still own the old S2C semaphore generation. Keep
	// that generation intact instead of replacing resources under its pin.
	if (mainThread->_s2cPins != 0) return -EBUSY;

	// All required objects exist. Swap their owning references as one locked
	// publication; the local owners now hold only the retired objects.
	auto retiredTask = _dtapeTask;
	_dtapeTask = replacementTask.release();
	replacementTask.reset(retiredTask);
	auto retiredThread = mainThread->_dtapeThread;
	mainThread->_dtapeThread = replacementThread.release();
	replacementThread.reset(retiredThread);
	auto publishSemaphore = [](dtape_semaphore_t*& destination, SemaphoreOwner& prepared) {
		auto retired = destination;
		destination = prepared.release();
		prepared.reset(retired);
	};
	publishSemaphore(_dtapeForkWaitSemaphore, forkWait);
	_forkWaitGeneration = attempt;
	_ordinaryForks.reset();
	_selectedForkChannels.clear();
	publishSemaphore(mainThread->_s2cPerformSempahore, perform);
	publishSemaphore(mainThread->_s2cReplySempahore, reply);
	publishSemaphore(mainThread->_s2cInterruptEnterSemaphore, interruptEnter);
	publishSemaphore(mainThread->_s2cInterruptExitSemaphore, interruptExit);

	_architecture = architecture;
	_forkCheckinState = ForkCheckinState::NotForkChild;
	_closeMapsDescriptor();
	// An offloaded smaps scan may hold the cursor lock; retire it on its next lookup.
	_smapsStale = true;
	mainThread->_cancelMarkedAddress = 0;
	mainThread->clearHardwareBreakpoints();
	_executableUuid = {};

	// Calls in flight and abandoned mappings belonged to the prior image.
	mainThread->_s2cReply = std::nullopt;
	mainThread->_s2cCallInFlight = false;
	mainThread->_s2cStaleReplyPending = false;
	mainThread->_s2cStaleReplyUsedInterrupt = false;
	mainThread->_s2cInterruptAbandoned = 0;
	mainThread->_s2cInterruptEntered = false;
	mainThread->_s2cStaleMappingLength = 0;
	mainThread->_s2cStaleMappingReusable = false;
	mainThread->_s2cStaleMappings.clear();
	mainThread->_s2cReusableStaleMappings.clear();

	// The loader has not verified the new image. Retain the existing policy
	// restrictions and allow its code-signing registration to run next.
	auto kept = CodeSigning::darlingFlagsKeptAcrossExec(_csState.darling_flags);
	_resetCodeSigningState();
	_csState.darling_flags |= kept;
	_csMayRegister = true;
	_completeSpawnExecCheckoutLocked(attempt);
	threadLock.unlock();
	lock.unlock();

	interruptExit.reset();
	interruptEnter.reset();
	reply.reset();
	perform.reset();
	forkWait.reset();
	replacementThread.reset();
	replacementTask.reset();
	retainedTask.reset();

	lock.lock();
	if (_dead || _activeExecAttempt != attempt || _execImageSequence != attempt) return -ESRCH;
	if (memoryFilesystem) {
		if (_developmentFilesystem != memoryFilesystem || _replacementImageMemoryCapture != memoryCapture ||
			_pidfd != memoryLifetime || !replacementMemory ||
			!replacementMemory->matches(processIdentity, _execImageSequence)) return -ESTALE;
		_imageMemory = std::move(replacementMemory);
	}
	_execReplacementReady = true;
	lock.unlock();
	IOSurfaceRegistry::sharedInstance().forgetProcess(id());
	return 0;
};

int DarlingServer::Process::_selectedExecStartupStatusLocked(const PreparedExec& selected) const {
	if (!selected.credentialPlan || !selected.startup || !selected.startup->admission ||
		!selected.startup->standardDescriptors ||
		selected.startup->version != DSERVER_EXEC_STARTUP_CONTRACT_VERSION) return -EPROTO;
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
	const auto& metadata = selected->executable->metadata();
	const auto& plan = *selected->credentialPlan;
	// This route still admits ordinary execution only. Keeping metadata and a
	// future-capable credential plan does not activate executable privilege.
	if (selected->executable->policy() != Filesystem::ExecutablePrivilegePolicy::OrdinaryOnly ||
		(metadata.mode & 06000) || plan.policy != dtape_exec_credential_policy_ordinary) return -EOPNOTSUPP;
	if (plan.executable_uid != metadata.uid || plan.executable_gid != metadata.gid ||
		plan.executable_mode != metadata.mode) return -ESTALE;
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
		bool completed = false, selected = false, publish = false;
		{
			std::unique_lock lock(_rwlock);
			if (_dead || !_dtapeTask) return -ESRCH;
			if (!processIdentity || !attempt) return -EINVAL;
			if (processIdentity != eternalID()) return -ESRCH;
			if (_activeExecAttempt != attempt) return -ESTALE;
			if (!_execReplacementReady) return -EBUSY;
			if (_hasSelectedStartupFilesystemLocked() &&
				(!_imageMemory || !_imageMemory->matches(processIdentity, _execImageSequence) ||
				_execImageSequence != attempt)) return -ESTALE;
			selected = _hasSelectedStartupFilesystemLocked();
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
			if (dtape_task_try_lock_credentials(task.get())) {
				if (selected) {
					int error = _applySelectedExecCredentialsLocked(attempt, publish);
					if (error) {
						dtape_task_unlock_credentials(task.get());
						return error;
					}
				} else {
					// Legacy completion retains its existing ordinary saved-ID effect.
					dtape_task_credentials_on_exec_locked(task.get());
				}
				if (retiredFilesystem) _completeDevelopmentFilesystemExecLocked(*retiredFilesystem);
				_activeExecAttempt = 0;
				retiredImage = std::move(_activeExecImage);
				retiredSelected = std::move(_activeSelectedExec);
				_execReplacementReady = false;
				if (retiredSelected)
					retiredSelected->blockingDomain->requestCancellation(BlockingCancellationReason::AttemptRetired);
				dtape_task_unlock_credentials(task.get());
				completed = true;
			}
		}
		if (!completed) {
			// Selected completion cannot suspend with these retirement owners
			// on the caller's discardable stack. The exact attempt stays active.
			if (selected) return -EAGAIN;
			dtape_task_wait_for_credentials(task.get());
			continue;
		}
		if (publish) dtape_task_publish_credentials(task.get());
		_notifyListeningKqchannels(NOTE_EXEC, 0, attempt);
		return 0;
	}
};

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
	if (prepared->executable->policy() != Filesystem::ExecutablePrivilegePolicy::OrdinaryOnly ||
		(prepared->executable->metadata().mode & 06000)) return -EOPNOTSUPP;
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
			const auto& metadata = prepared->executable->metadata();
			dtape_exec_credential_plan_t plan{};
			if (!dtape_task_plan_exec_credentials_locked(_dtapeTask, metadata.uid, metadata.gid,
				metadata.mode, dtape_exec_credential_policy_ordinary, &plan)) error = -EINVAL;
			else {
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

void DarlingServer::Process::noteExecFailed(ExecAttemptID attempt) {
	decltype(_pendingExecAttempts)::node_type retired;
	std::shared_ptr<PreparedExec> retiredSelected;
	{
		std::unique_lock lock(_rwlock);
		retired = _pendingExecAttempts.extract(attempt);
		if (_pendingSelectedExec && _pendingSelectedExec->attempt == attempt)
			retiredSelected = std::move(_pendingSelectedExec);
		if (retiredSelected)
			retiredSelected->blockingDomain->requestCancellation(BlockingCancellationReason::AttemptRetired);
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
		retired = _pendingExecAttempts.extract(attempt);
		if (_pendingSelectedExec && _pendingSelectedExec->attempt == attempt)
			retiredSelected = std::move(_pendingSelectedExec);
		if (retiredSelected)
			retiredSelected->blockingDomain->requestCancellation(BlockingCancellationReason::AttemptRetired);
	}
	// Object destruction can close descriptors. Keep it outside the native
	// Process lock and finish it before the caller sends its acknowledgement.
	return 0;
};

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
	if (!_hasSelectedStartupFilesystemLocked() || _architecture != Architecture::x86_64 ||
		!_execForkCheckinCompleteLocked() || !_replacementImageMemoryCapture ||
		_csState.code_signing_policy != dserver_code_signing_policy_enforce)
		return -EOPNOTSUPP;
	if (!selected || selected->attempt != attempt || selected->session != _developmentFilesystem ||
		!selected->image || !selected->executable || selected->executable->source() != selected->image ||
		!selected->credentialPlan) return -ESTALE;
	if (!_filesystemThreadMatchesLocked(thread, selected->threadIdentity) ||
		selected->thread.owner_before(thread) || thread.owner_before(selected->thread)) return -ESRCH;
	const auto& metadata = selected->executable->metadata();
	const auto& plan = *selected->credentialPlan;
	if (selected->executable->policy() != Filesystem::ExecutablePrivilegePolicy::OrdinaryOnly ||
		(metadata.mode & 06000) || plan.policy != dtape_exec_credential_policy_ordinary) return -EOPNOTSUPP;
	if (plan.executable_uid != metadata.uid || plan.executable_gid != metadata.gid ||
		plan.executable_mode != metadata.mode) return -ESTALE;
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
			if (int error = _selectedExecStandardObservationStatusLocked(*selected)) return error;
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
	if (!dtape_task_try_lock_credentials(_dtapeTask)) return -EAGAIN;
	dtape_credentials_t current{};
	bool publish = false;
	const auto status = dtape_task_credentials_locked(_dtapeTask, dserver_credential_get, 0, 0,
		&current, &publish);
	const auto& before = selected.credentialPlan->before;
	const bool matches = status == dtape_credential_success &&
		current.real_uid == before.real_uid && current.effective_uid == before.effective_uid &&
		current.saved_uid == before.saved_uid && current.real_gid == before.real_gid &&
		current.effective_gid == before.effective_gid && current.saved_gid == before.saved_gid &&
		dtape_task_is_tainted_locked(_dtapeTask) == selected.credentialPlan->before_tainted &&
		_groups == selected.credentials.supplementaryGroups;
	dtape_task_unlock_credentials(_dtapeTask);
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
		std::shared_ptr<const ExecStandardPlan> expectedPlan, plan;
		std::shared_ptr<const ExecStandardConfirmation> expectedConfirmation;
		std::shared_ptr<ExecStandardConfirmation> confirmation;
		std::shared_ptr<ReplacementImageMemoryCapture> capture;
		std::shared_ptr<FD> lifetime, expectedSupervisorLifetime;
		std::shared_ptr<const RetainedImageMemory> imageMemory;
		std::shared_ptr<const SupervisorStandardObservation> expectedSupervisorStandards, supervisorStandards;
		std::shared_ptr<Filesystem::ExecStandardDescriptors> classifiedSupervisorStandards;
		SupervisorStandardObservation::Binding supervisorBinding{};
		FD imageInput, environmentInput;
		std::array<FD, 3> standardInputs;
		std::array<FD, 3> replyPlanDescriptors;
		std::array<uint32_t, 3> standardFlags{};
		Filesystem::ExecStandardDescriptors::Observation standardObservation{};
		Filesystem::ExecStandardDescriptors::Observation supervisorObservation{};
		Filesystem::ReadableObject image, environment;
		bool dispositionEnabled = false;
		int error = 0;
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
	if (work->capture)
		work->classifiedSupervisorStandards = std::make_shared<Filesystem::ExecStandardDescriptors>();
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
		work->candidate->admission = ExecAdmission::prepare(processIdentity, attempt, *work->selected->credentialPlan);
		if (!work->candidate->admission) return -EINVAL;
		work->candidate->disposition = work->candidate->admission->disposition();
		if (int error = work->candidate->admission->status(processIdentity, attempt,
			*work->selected->credentialPlan, work->candidate->disposition)) return error;
		if (int error = execRuntimeRoot(work->candidate->runtimeRoot)) return error;
	}
	if ((work->expected ? work->expected->runtimeRoot.size() : work->candidate->runtimeRoot.size()) > rootCapacity)
		return -ERANGE;
	auto startupStatus = [](const StartupWork& work, uint64_t processIdentity, ExecAttemptID attempt,
		uint32_t phase, const BlockingCancellation* cancellation) {
		std::shared_lock lock(work.process->_rwlock, std::defer_lock);
		std::shared_lock threadLock(work.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		int error = work.process->_execStartupStatusLocked(work.thread,
			processIdentity, attempt, phase, work.selected);
		if (error) return error;
		if (work.selected->startup != work.expected ||
			work.selected->standardPlan != work.expectedPlan ||
			work.selected->standardConfirmation != work.expectedConfirmation) return -ESTALE;
		if (phase == dserver_exec_startup_admit &&
			work.selected->admittedStandardDescriptors != work.expectedStandards) return -ESTALE;
		if (work.capture && (work.process->_replacementImageMemoryCapture != work.capture ||
			work.process->_pidfd != work.lifetime || work.process->_imageMemory != work.imageMemory ||
			(phase == dserver_exec_startup_admit &&
				(work.selected->admittedSupervisorStandards != work.expectedSupervisorStandards ||
					work.selected->admittedSupervisorLifetime != work.expectedSupervisorLifetime))))
			return -ESTALE;
		constexpr auto unavailable = static_cast<uint32_t>(BlockingCancellationReason::StackRetired) |
			static_cast<uint32_t>(BlockingCancellationReason::OriginUnavailable);
		// Epoch/attempt/phase invalidation chooses the existing protocol
		// status. Only the loss of this exact recipient needs the fallback.
		return (cancellation && (cancellation->cancellationReasons() & unavailable)) ? -ESRCH : 0;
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
			work->error = Filesystem::ExecStandardDescriptors::observe(work->standardInputs,
				work->standardFlags, work->standardObservation);
			if (work->error || (work->error = publicationStatus())) return;
			work->error = Filesystem::ReadableObject::pin(work->imageInput.fd(), work->image);
			if (work->error || (work->error = publicationStatus())) return;
			work->error = Filesystem::ReadableObject::pin(work->environmentInput.fd(), work->environment);
			if (work->error || (work->error = publicationStatus())) return;
			work->imageInput = FD();
			work->environmentInput = FD();
			bool same = false;
			work->error = work->selected->image->matches(work->image.descriptor(), same);
			if (!work->error && !same) work->error = -ESTALE;
			if (work->error || (work->error = publicationStatus())) return;
			if (work->expected) {
				work->error = work->expected->environment->matches(work->environment.descriptor(), same);
				if (!work->error && !same) work->error = -ESTALE;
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
				const auto outcome = work->capture->observeStandards(context, work->supervisorBinding,
					work->imageMemory, work->lifetime->fd(), work->supervisorStandards);
				work->error = Process::_nativeWorkStatus(outcome, publicationStatus());
				if (work->error) return;
			}
			if ((work->error = publicationStatus())) return;
			if (!work->supervisorStandards || !work->supervisorStandards->matches(
				work->capture, work->imageMemory, work->supervisorBinding)) {
				work->error = -ESTALE;
				return;
			}
			const auto& slots = work->supervisorStandards->slots();
			for (size_t index = 0; index < slots.size(); ++index) {
				const auto& native = slots[index];
				auto& observed = work->supervisorObservation.slots[index];
				observed.open = native.present != 0;
				observed.descriptorFlags = native.descriptorFlags;
				observed.statusFlags = static_cast<int>(native.statusFlags);
				observed.device = static_cast<dev_t>(native.device);
				observed.inode = static_cast<ino_t>(native.inode);
				observed.mode = static_cast<mode_t>(native.mode);
				observed.specialDevice = static_cast<dev_t>(native.specialDevice);
			}
			if (phase == dserver_exec_startup_admit && work->dispositionEnabled) {
				if (work->expectedPlan) work->plan = work->expectedPlan;
				else if ((work->error = ExecStandardPlan::prepare(ExecStandardPlan::Mode::PreserveExisting,
					work->standards, work->supervisorStandards, work->lifetime, nullptr,
					std::move(work->standardInputs), work->plan))) return;
				// These exact received objects retain OFD state. The plan's
				// table classification is validated before any output is sent.
				work->error = work->plan->duplicate(work->replyPlanDescriptors);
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
		if (result->selected->startup != result->expected) return -ESTALE;
		if (result->selected->standardPlan != result->expectedPlan ||
			result->selected->standardConfirmation != result->expectedConfirmation) return -ESTALE;
		if (phase == dserver_exec_startup_admit &&
			result->selected->admittedStandardDescriptors != result->expectedStandards) return -ESTALE;
		if (result->capture && (_replacementImageMemoryCapture != result->capture ||
			_pidfd != result->lifetime || _imageMemory != result->imageMemory ||
			(phase == dserver_exec_startup_admit &&
				(result->selected->admittedSupervisorStandards != result->expectedSupervisorStandards ||
					result->selected->admittedSupervisorLifetime != result->expectedSupervisorLifetime)) ||
			!result->supervisorStandards || !result->supervisorStandards->matches(
				result->capture, result->imageMemory, result->supervisorBinding))) return -ESTALE;
		if (int error = _execStartupCredentialsLocked(*result->selected)) return error;
		if (int error = _captureExecStandardDescriptorsLocked(result->standardObservation, attempt,
			*result->standards)) return error;
		if (result->capture) {
			if (int error = _captureExecStandardDescriptorsLocked(result->supervisorObservation, attempt,
				*result->classifiedSupervisorStandards)) return error;
			if (!result->classifiedSupervisorStandards->sameObservation(*result->standards)) return -ESTALE;
		}
		if (result->expectedStandards && !result->expectedStandards->sameObservation(*result->standards))
			return -ESTALE;
		if (phase == dserver_exec_startup_admit && result->dispositionEnabled) {
			if (!result->plan || !result->plan->matches(result->expectedStandards ?
				result->expectedStandards : result->standards, result->supervisorStandards, result->lifetime))
				return -ESTALE;
			if (int error = result->plan->status()) return error;
			outputPlanKind = dserver_exec_standard_plan_preserve;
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

void DarlingServer::Process::registerKqchan(std::shared_ptr<Kqchan> kqchan) {
	std::unique_lock lock(_rwlock);

	_kqchannels[kqchan->_idForProcess()] = kqchan;
};

void DarlingServer::Process::unregisterKqchan(std::shared_ptr<Kqchan> kqchan) {
	std::unique_lock lock(_rwlock);

	_kqchannels.erase(kqchan->_idForProcess());
};

bool DarlingServer::Process::waitForChildAfterFork() {
	// this function is always called within a microthread
	return dtape_semaphore_down_simple(_dtapeForkWaitSemaphore);
};

void DarlingServer::Process::registerListeningKqchan(std::shared_ptr<Kqchan::Process> kqchan) {
	std::unique_lock lock(_rwlock);
	uintptr_t id = static_cast<std::shared_ptr<Kqchan>>(kqchan)->_idForProcess();
	// The fork-wait generation is published with the task under this lock.
	// Unlike _execImageSequence, it never advances before the new PID version.
	_listeningKqchannels[id] = {kqchan, _forkWaitGeneration};
};

void DarlingServer::Process::unregisterListeningKqchan(uintptr_t kqchanID) {
	std::unique_lock lock(_rwlock);
	_listeningKqchannels.erase(kqchanID);
};

void DarlingServer::Process::_notifyListeningKqchannels(uint32_t event, int64_t data, ExecAttemptID execGeneration) {
	decltype(_listeningKqchannels) listeningKqchannels;

	// we do NOT want to be holding our rwlock when we notify the kqchannels; that can lead to deadlocks
	{
		std::shared_lock lock(_rwlock);
		listeningKqchannels = _listeningKqchannels;
	}

	for (auto& [id, watch]: listeningKqchannels) {
		// Completion may follow task publication. A watch on the new task
		// must not receive its own activation or a delayed earlier one.
		if (event == NOTE_EXEC && watch.taskGeneration >= execGeneration)
			continue;
		auto kqchan = watch.channel.lock();

		if (!kqchan) {
			continue;
		}

		kqchan->_notify(event, data);
	}
};

bool DarlingServer::Process::is64Bit() const {
	return _architecture == Architecture::x86_64 || _architecture == Architecture::ARM64;
};

DarlingServer::Process::Architecture DarlingServer::Process::architecture() const {
	return _architecture;
};

void DarlingServer::Process::logToStream(Log::Stream& stream) const {
	stream << "[P:" << _pid << "(" << _nspid << ")]";
};

// the fields of /proc/<pid>/stat and /proc/<pid>/task/<tid>/stat that we use
struct ProcStat {
	unsigned long long minorFaults;
	unsigned long long majorFaults;
	// in clock ticks
	unsigned long long userTime;
	unsigned long long systemTime;
};

static bool readProcStat(const std::string& path, ProcStat& stat) {
	std::ifstream file(path);
	std::string line;
	if (!std::getline(file, line)) {
		return false;
	}

	// the command name is parenthesized and may itself contain spaces and parentheses, so parse after the last ')';
	// the fields after it start with the state (field 3)
	auto endOfComm = line.rfind(')');
	if (endOfComm == std::string::npos) {
		return false;
	}

	std::istringstream fields(line.substr(endOfComm + 1));
	std::string field;
	stat = {};
	for (int index = 3; index <= 15; ++index) {
		if (!(fields >> field)) {
			return false;
		}
		unsigned long long value = std::strtoull(field.c_str(), nullptr, 10);
		if (index == 10) {
			stat.minorFaults = value;
		} else if (index == 12) {
			stat.majorFaults = value;
		} else if (index == 14) {
			stat.userTime = value;
		} else if (index == 15) {
			stat.systemTime = value;
		}
	}
	return true;
};

// calls `callback` with the ID of each thread of the host process; false if the threads can't be listed
template<class F>
static bool forEachHostThread(pid_t pid, F callback) {
	DIR* dir = opendir(("/proc/" + std::to_string(pid) + "/task").c_str());
	if (!dir) {
		return false;
	}
	while (auto entry = readdir(dir)) {
		char* end = nullptr;
		unsigned long tid = std::strtoul(entry->d_name, &end, 10);
		if (end != entry->d_name && *end == '\0') {
			callback(static_cast<pid_t>(tid));
		}
	}
	closedir(dir);
	return true;
};

// the host process whose /proc entries describe this task: the server itself for the kernel task
pid_t DarlingServer::Process::statisticsPID() const {
	return (_pid < 0) ? getpid() : _pid;
};

bool DarlingServer::Process::cpuTimes(CPUTimes& times) const {
	if (isDead()) {
		return false;
	}

	long ticksPerSecond = sysconf(_SC_CLK_TCK);
	if (ticksPerSecond <= 0) {
		ticksPerSecond = 100;
	}
	uint64_t nsPerTick = 1000000000ULL / ticksPerSecond;

	// the threads first, so that time they use in between does not count as that of exited threads
	// (the threads of the kernel task are not threads of Linux: all time of the server is that of the task)
	unsigned long long liveUser = 0;
	unsigned long long liveSystem = 0;
	if (_pid >= 0 && !forEachHostThread(statisticsPID(), [&](pid_t tid) {
		ProcStat stat;
		if (readProcStat("/proc/" + std::to_string(statisticsPID()) + "/task/" + std::to_string(tid) + "/stat", stat)) {
			liveUser += stat.userTime;
			liveSystem += stat.systemTime;
		}
	})) {
		return false;
	}

	// the process-wide counters also include the time of the threads that have exited
	ProcStat total;
	if (!readProcStat("/proc/" + std::to_string(statisticsPID()) + "/stat", total)) {
		return false;
	}

	times.liveUserNs = liveUser * nsPerTick;
	times.liveSystemNs = liveSystem * nsPerTick;
	times.terminatedUserNs = (total.userTime > liveUser) ? (total.userTime - liveUser) * nsPerTick : 0;
	times.terminatedSystemNs = (total.systemTime > liveSystem) ? (total.systemTime - liveSystem) * nsPerTick : 0;
	return true;
};

bool DarlingServer::Process::eventCounts(EventCounts& counts) const {
	if (isDead()) {
		return false;
	}

	ProcStat total;
	if (!readProcStat("/proc/" + std::to_string(statisticsPID()) + "/stat", total)) {
		return false;
	}

	counts.faults = total.minorFaults + total.majorFaults;
	// the faults that had to read from storage
	counts.pageins = total.majorFaults;
	counts.contextSwitches = 0;

	forEachHostThread(statisticsPID(), [&](pid_t tid) {
		std::ifstream status("/proc/" + std::to_string(statisticsPID()) + "/task/" + std::to_string(tid) + "/status");
		std::string line;
		while (std::getline(status, line)) {
			unsigned long long value = 0;
			if (sscanf(line.c_str(), "voluntary_ctxt_switches: %llu", &value) == 1 || sscanf(line.c_str(), "nonvoluntary_ctxt_switches: %llu", &value) == 1) {
				counts.contextSwitches += value;
			}
		}
	});

	return true;
};

DarlingServer::Process::MemoryInfo DarlingServer::Process::memoryInfo() const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryInfo");
	}

	MemoryInfo info {};
	std::ifstream file("/proc/" + std::to_string(statisticsPID()) + "/statm");

	if (!(file >> info.virtualSize >> info.residentSize)) {
		// the process died after the check above
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryInfo");
	}

	info.virtualSize *= sysconf(_SC_PAGESIZE);
	info.residentSize *= sysconf(_SC_PAGESIZE);

	// CHECKME: can different processes have different page sizes on Linux?
	info.pageSize = sysconf(_SC_PAGESIZE);

	// TODO
	info.regionCount = 0;

	// the breakdown: Linux has no counterpart of the compressor, so swap is the stand-in
	// for compressed memory in the footprint, and the rest follows Mach's definitions of
	// "internal" (anonymous) and "external" (file-backed) pages
	uint64_t rssAnon = 0, rssFile = 0, rssShmem = 0, vmSwap = 0, vmHwm = 0;
	bool haveBreakdown = false;
	{
		std::ifstream status("/proc/" + std::to_string(statisticsPID()) + "/status");
		std::string line;
		while (std::getline(status, line)) {
			unsigned long long kb = 0;
			char name[16] = {0};
			if (sscanf(line.c_str(), "%15[A-Za-z]: %llu kB", name, &kb) != 2) {
				continue;
			}
			if (strcmp(name, "RssAnon") == 0) {
				rssAnon = kb * 1024;
				haveBreakdown = true;
			} else if (strcmp(name, "RssFile") == 0) {
				rssFile = kb * 1024;
			} else if (strcmp(name, "RssShmem") == 0) {
				rssShmem = kb * 1024;
			} else if (strcmp(name, "VmSwap") == 0) {
				vmSwap = kb * 1024;
			} else if (strcmp(name, "VmHWM") == 0) {
				vmHwm = kb * 1024;
			}
		}
	}

	if (haveBreakdown) {
		info.internalSize = rssAnon + rssShmem;
		info.externalSize = rssFile;
		info.swappedSize = vmSwap;
	} else {
		// no per-type counters (kernels before 4.5): count everything resident as anonymous
		info.internalSize = info.residentSize;
	}
	info.physFootprint = info.internalSize + info.swappedSize;

	// The kernel's high-water mark can lag the resident size it has just reported by a
	// few pages (per-thread counter batching), so both peaks are also kept monotonic
	// here: a peak never goes down between queries.
	auto raisePeak = [](std::atomic<uint64_t>& peak, uint64_t value) {
		uint64_t current = peak.load(std::memory_order_relaxed);
		while (current < value && !peak.compare_exchange_weak(current, value, std::memory_order_relaxed)) {
		}
		return std::max(current, value);
	};
	info.residentSizePeak = raisePeak(_residentSizePeak, std::max(vmHwm, info.residentSize));
	info.physFootprintPeak = raisePeak(_physFootprintPeak, info.physFootprint);

	return info;
};

// parses the "start-end perms offset" prefix of a `/proc/<pid>/maps` line
static bool parseMapsLine(const std::string& line, uintptr_t& start, uintptr_t& end, char (&perms)[8], uintptr_t& offset) {
	unsigned long long startValue = 0;
	unsigned long long endValue = 0;
	unsigned long long offsetValue = 0;
	char permsValue[8] = {0};

	if (sscanf(line.c_str(), "%llx-%llx %7s %llx", &startValue, &endValue, permsValue, &offsetValue) != 4) {
		return false;
	}

	start = startValue;
	end = endValue;
	offset = offsetValue;
	memcpy(perms, permsValue, sizeof(perms));
	return true;
};

// runs PROCMAP_QUERY on a `/proc/<pid>/maps` descriptor; returns 0 or an errno value
static int procmapQuery(int mapsFd, uint64_t address, uint64_t flags, struct procmap_query& query) {
	memset(&query, 0, sizeof(query));
	query.size = sizeof(query);
	query.query_flags = flags;
	query.query_addr = address;
	return (ioctl(mapsFd, PROCMAP_QUERY, &query) == 0) ? 0 : errno;
};

static int procmapProtection(uint64_t vmaFlags) {
	int protection = 0;
	if (vmaFlags & PROCMAP_QUERY_VMA_READABLE) {
		protection |= PROT_READ;
	}
	if (vmaFlags & PROCMAP_QUERY_VMA_WRITABLE) {
		protection |= PROT_WRITE;
	}
	if (vmaFlags & PROCMAP_QUERY_VMA_EXECUTABLE) {
		protection |= PROT_EXEC;
	}
	return protection;
};

// set once the running kernel turns out not to support PROCMAP_QUERY
static std::atomic<bool> procmapQueryUnsupported(false);

// the lowest address of the only mappings PROCMAP_QUERY leaves out: the x86_64 gate area ("[vsyscall]", at
// 0xffffffffff600000), which `/proc/<pid>/maps` lists above everything a task can map
static constexpr uintptr_t procmapGateAreaLowest = static_cast<uintptr_t>(1) << (sizeof(uintptr_t) * 8 - 1);

int DarlingServer::Process::_selectBlockingImageWork(BlockingWorkKind kind, BlockingWorkOptions& output) const {
	BlockingWorkOptions selected;
	{
		// The calling Thread may inspect another Process. Its identity belongs
		// to the origin, while the image domain and epochs belong to the target.
		auto origin = Thread::currentThread();
		selected.provenance.threadIdentity = origin ? origin->eternalID() : EternalIDInvalid;
	}
	{
		std::shared_lock lock(_rwlock);
		if (_dead) return -ESRCH;
		// Native exec may already have changed the address space while its
		// server replacement still owns a predecessor maps descriptor. A new
		// lookup cannot be admitted to that uncertain image and become valid later.
		if (!_pendingExecAttempts.empty() || (_activeExecAttempt && !_execReplacementReady)) return -EFAULT;
		selected.provenance.processIdentity = eternalID();
		selected.provenance.imageSequence = _execImageSequence;
		selected.provenance.execSequence = _lastExecAttempt;
		selected.provenance.phase = BlockingWorkPhase::ImageOperation;
		selected.provenance.kind = kind;
		selected.cancellationDomain = _blockingImageDomain;
	}
	output = std::move(selected);
	return 0;
};

bool DarlingServer::Process::_blockingImageWorkCurrentLocked(const BlockingWorkProvenance& provenance) const noexcept {
	return !_dead && _pendingExecAttempts.empty() && (!_activeExecAttempt || _execReplacementReady) &&
		provenance.processIdentity == eternalID() &&
		provenance.imageSequence == _execImageSequence && provenance.execSequence == _lastExecAttempt;
};

void DarlingServer::Process::_closeMapsDescriptor() {
	std::unique_lock lock(_mapsMutex);
	if (_mapsFd >= 0) {
		close(_mapsFd);
		_mapsFd = -1;
	}
};

//
// Looks up the VMA that covers `address` (or, with `coveringOrNext`, the first one above it) with PROCMAP_QUERY.
//
// Returns `found` with the region, `absent` if the kernel says no region covers (or follows) the address, or
// `unavailable` if the lookup could not be done at all. The caller parses the text of `/proc/<pid>/maps` for
// `unavailable`, and for `absent` only where that text lists more: the gate area ("[vsyscall]") that PROCMAP_QUERY
// does not report.
//
DarlingServer::Process::RegionQuery DarlingServer::Process::_queryRegion(const BlockingCancellation& cancellation,
	uintptr_t address, bool coveringOrNext, uintptr_t& start, uintptr_t& end, int& protection,
	bool& shared, uint64_t& offset, uint64_t* device, uint64_t* inode) const {
	if (cancellation.retirementRequested() || procmapQueryUnsupported.load(std::memory_order_relaxed)) {
		return RegionQuery::unavailable;
	}

	NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
	std::unique_lock lock(_mapsMutex, std::defer_lock);
	if (!context.lock(lock).succeeded()) return RegionQuery::unavailable;
	if (cancellation.retirementRequested()) return RegionQuery::unavailable;

	// a cached descriptor can go stale (e.g. its address space is gone after an exec); retry once with a fresh one
	for (int attempt = 0; attempt < 2; ++attempt) {
		if (cancellation.retirementRequested()) return RegionQuery::unavailable;
		bool fresh = false;

		if (_mapsFd < 0) {
			_mapsFd = open(("/proc/" + std::to_string(_pid) + "/maps").c_str(), O_RDONLY | O_CLOEXEC);
			if (cancellation.retirementRequested()) return RegionQuery::unavailable;
			if (_mapsFd < 0) {
				return RegionQuery::unavailable;
			}
			fresh = true;
		}

		struct procmap_query query;
		if (cancellation.retirementRequested()) return RegionQuery::unavailable;
		int error = procmapQuery(_mapsFd, address, coveringOrNext ? PROCMAP_QUERY_COVERING_OR_NEXT_VMA : 0, query);
		if (cancellation.retirementRequested()) return RegionQuery::unavailable;

		if (error == 0) {
			start = query.vma_start;
			end = query.vma_end;
			protection = procmapProtection(query.vma_flags);
			shared = (query.vma_flags & PROCMAP_QUERY_VMA_SHARED) != 0;
			offset = query.vma_offset;
			if (device) {
				*device = ((uint64_t)query.dev_major << 32) | query.dev_minor;
			}
			if (inode) {
				*inode = query.inode;
			}
			return RegionQuery::found;
		}

		if (error == ENOENT) {
			return RegionQuery::absent;
		}

		close(_mapsFd);
		_mapsFd = -1;

		// ENOTTY: the kernel predates PROCMAP_QUERY; EINVAL on a fresh descriptor: it rejects this layout of the query
		if (error == ENOTTY || (fresh && error == EINVAL)) {
			procmapQueryUnsupported.store(true, std::memory_order_relaxed);
			return RegionQuery::unavailable;
		}

		if (fresh) {
			return RegionQuery::unavailable;
		}
	}

	return RegionQuery::unavailable;
};

void DarlingServer::Process::_closeSmapsDescriptor() {
	std::unique_lock lock(_smapsMutex);
	if (_smaps.fd >= 0) {
		close(_smaps.fd);
	}
	_smaps = SmapsCursor();
};

//
// Reads `/proc/<pid>/smaps` forward from the cursor until the counts of the mapping that starts at `startAddress` are
// parsed. `found` tells whether that mapping was reached; the return value is false if the file could not be read or
// cancellation was observed. A canceled scan never publishes a partial count.
// An explicit request alone does not retire this image; only lifecycle
// retirement stops the scan or refuses its eventual completed result.
//
// The reads are small and the parsing stops at the last count that is needed, so the kernel, which writes the text of
// one mapping at a time as the file is read, does not produce the text of mappings that were not asked for yet (their
// counts would be out of date by the time they are asked for).
//
bool DarlingServer::Process::_scanSmaps(const BlockingCancellation& cancellation, uintptr_t startAddress,
	uint64_t& privateKiB, uint64_t& sharedKiB, bool& found) const {
	found = false;
	auto canceled = [&] {
		if (!cancellation.retirementRequested()) return false;
		privateKiB = 0;
		sharedKiB = 0;
		found = false;
		return true;
	};

	for (;;) {
		if (canceled()) return false;
		if (_smaps.haveRegion) {
			if (_smaps.regionStart > startAddress) {
				// the mapping is not there any more (or was never)
				return true;
			}
			if (_smaps.regionStart == startAddress && _smaps.regionComplete) {
				privateKiB = _smaps.privateKiB;
				sharedKiB = _smaps.sharedKiB;
				_smaps.regionServed = true;
				found = true;
				return true;
			}
		}

		auto lineEnd = _smaps.pending.find('\n');
		if (lineEnd == std::string::npos) {
			char chunk[128];
			ssize_t count;
			do {
				if (canceled()) return false;
				count = read(_smaps.fd, chunk, sizeof(chunk));
			} while (count < 0 && errno == EINTR);
			if (canceled()) return false;
			if (count <= 0) {
				// the end of the file (or an error, e.g. the address space is gone): there is no such mapping after the cursor
				return count == 0;
			}
			_smaps.pending.append(chunk, count);
			continue;
		}

		std::string line = _smaps.pending.substr(0, lineEnd);
		_smaps.pending.erase(0, lineEnd + 1);
		if (canceled()) return false;

		// a mapping's header line starts with a (lowercase hexadecimal) address; the field lines, with a capitalized name
		if (!line.empty() && ((line[0] >= '0' && line[0] <= '9') || (line[0] >= 'a' && line[0] <= 'f'))) {
			uintptr_t start;
			uintptr_t end;
			char perms[8];
			uintptr_t offset;
			const bool parsed = parseMapsLine(line, start, end, perms, offset);
			if (canceled()) return false;
			if (parsed) {
				_smaps.haveRegion = true;
				_smaps.regionStart = start;
				_smaps.privateKiB = 0;
				_smaps.sharedKiB = 0;
				_smaps.regionComplete = false;
				_smaps.regionServed = false;
			}
			continue;
		}

		if (!_smaps.haveRegion || _smaps.regionStart != startAddress) {
			continue;
		}

		char field[32];
		unsigned long long kib;
		const bool parsed = sscanf(line.c_str(), "%31[^:]: %llu kB", field, &kib) == 2;
		if (canceled()) return false;
		if (!parsed) {
			continue;
		}
		if (strcmp(field, "Private_Clean") == 0 || strcmp(field, "Private_Dirty") == 0) {
			_smaps.privateKiB += kib;
			if (field[8] == 'D') {
				// the last of the counts (Shared_* come before Private_*)
				_smaps.regionComplete = true;
			}
		} else if (strcmp(field, "Shared_Clean") == 0 || strcmp(field, "Shared_Dirty") == 0) {
			_smaps.sharedKiB += kib;
		}
	}
};

bool DarlingServer::Process::regionResidency(uintptr_t startAddress, uint64_t& privatePages, uint64_t& sharedPages) const {
	BlockingWorkOptions options;
	if (_selectBlockingImageWork(BlockingWorkKind::ResidentPages, options)) {
		return false;
	}

	struct Counts {
		BlockingWorkProvenance provenance;
		uint64_t privateKiB = 0;
		uint64_t sharedKiB = 0;
		bool found = false;
	};
	auto countsOwner = std::make_shared<Counts>();
	countsOwner->provenance = options.provenance;
	auto* counts = countsOwner.get();

	// the kernel walks the page tables of a mapping to count its pages for smaps, which takes long for big mappings
	auto submission = Thread::submitBlocking(std::move(options),
		[this, keepAlive = shared_from_this(), startAddress, counts = std::move(countsOwner)](const BlockingCancellation& cancellation) {
		if (cancellation.retirementRequested()) return;
		{
			std::shared_lock processLock(_rwlock);
			if (!_blockingImageWorkCurrentLocked(counts->provenance) || cancellation.retirementRequested()) return;
		}
		// Exec takes the Process lock before closing its map descriptor. Never
		// reacquire that lock while a map or smaps cursor lock is owned here.
		if (cancellation.retirementRequested()) return;
		NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
		std::unique_lock lock(_smapsMutex, std::defer_lock);
		if (!context.lock(lock).succeeded()) return;
		if (cancellation.retirementRequested()) return;
		auto discardCursor = [&] {
			if (_smaps.fd >= 0) close(_smaps.fd);
			_smaps = SmapsCursor();
		};
		auto canceled = [&] {
			if (!cancellation.retirementRequested()) return false;
			counts->privateKiB = 0;
			counts->sharedKiB = 0;
			counts->found = false;
			discardCursor();
			return true;
		};

		if (_smapsStale.exchange(false)) {
			// an exec replaced the address space that the cursor reads
			discardCursor();
		}
		if (canceled()) return;

		// Reading on from where the previous call stopped serves a walk over the mappings in ascending order.
		// Anything else (an earlier mapping, the same mapping again, a mapping that was not found) starts reading the
		// file from its start, which also gives the counts as they are now.
		bool resumable = _smaps.fd >= 0 && _smaps.haveRegion && (startAddress > _smaps.regionStart || (startAddress == _smaps.regionStart && !_smaps.regionServed));

		auto restart = [&]() {
			if (canceled()) return false;
			discardCursor();
			if (canceled()) return false;
			_smaps.fd = open(("/proc/" + std::to_string(_pid) + "/smaps").c_str(), O_RDONLY | O_CLOEXEC);
			if (canceled()) return false;
			return _smaps.fd >= 0;
		};

		if (!resumable && !restart()) {
			return;
		}

		bool readable = _scanSmaps(cancellation, startAddress, counts->privateKiB, counts->sharedKiB, counts->found);
		if (canceled()) return;

		if (!counts->found && resumable) {
			if (!restart()) {
				return;
			}
			readable = _scanSmaps(cancellation, startAddress, counts->privateKiB, counts->sharedKiB, counts->found);
			if (canceled()) return;
		}

		if (!readable) {
			// A failed scan cannot publish counts or leave a resumable cursor.
			counts->found = false;
			discardCursor();
		}
	});

	if (!submission.completed()) {
		std::shared_lock lock(_rwlock);
		if (!_blockingImageWorkCurrentLocked(counts->provenance)) return false;
	}
	auto completed = std::move(submission).completion();

	if (!counts->found || completed.retirementRequested()) return false;
	const uint64_t pageKiB = sysconf(_SC_PAGESIZE) / 1024;
	std::shared_lock lock(_rwlock);
	if (!_blockingImageWorkCurrentLocked(counts->provenance) ||
		completed.retirementRequested() || !counts->found) {
		return false;
	}

	privatePages = counts->privateKiB / pageKiB;
	sharedPages = counts->sharedKiB / pageKiB;
	return true;
};

DarlingServer::Process::MemoryRegionInfo DarlingServer::Process::memoryRegionInfo(uintptr_t address) const {
	BlockingWorkOptions options;
	if (int error = _selectBlockingImageWork(BlockingWorkKind::MappingLookup, options)) {
		if (error == -ESRCH)
			throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryRegionInfo");
		throw std::system_error(-error, std::generic_category());
	}

	struct Lookup {
		BlockingWorkProvenance provenance;
		std::optional<MemoryRegionInfo> info;
	};
	auto listedOwner = std::make_shared<Lookup>();
	listedOwner->provenance = options.provenance;
	auto* listed = listedOwner.get();
	// The ioctl and text fallback share one blocking-work owner and target epoch.
	// Both paths retain their inputs and results outside discardable caller frames.
	auto submission = Thread::submitBlocking(std::move(options),
		[this, keepAlive = shared_from_this(), address, listed = std::move(listedOwner)](const BlockingCancellation& cancellation) {
		if (cancellation.retirementRequested()) return;
		{
			std::shared_lock processLock(_rwlock);
			if (!_blockingImageWorkCurrentLocked(listed->provenance) || cancellation.retirementRequested()) return;
		}
		MemoryRegionInfo info = {};
		uintptr_t endAddress;
		const auto queried = _queryRegion(cancellation, address, false, info.startAddress, endAddress,
			info.protection, info.shared, info.mapOffset, &info.device, &info.inode);
		if (cancellation.retirementRequested()) return;
		switch (queried) {
			case RegionQuery::found:
				info.pageCount = (endAddress - info.startAddress) / sysconf(_SC_PAGESIZE);
				if (!cancellation.retirementRequested()) listed->info = info;
				return;

			case RegionQuery::absent:
				// A hole needs no full text scan. Only the gate area is omitted
				// by PROCMAP_QUERY and can still be found in the text fallback.
				if (address < procmapGateAreaLowest) return;
				break;

			case RegionQuery::unavailable:
				break;
		}

		// Producing maps text can require walking many preceding mappings.
		if (cancellation.retirementRequested()) return;
		std::ifstream file("/proc/" + std::to_string(_pid) + "/maps");
		if (cancellation.retirementRequested()) return;
		std::string line;

		for (;;) {
			if (cancellation.retirementRequested()) return;
			if (!std::getline(file, line)) break;
			if (cancellation.retirementRequested()) return;
			char perms[8];
			uintptr_t mapOffset;

			const bool parsed = parseMapsLine(line, info.startAddress, endAddress, perms, mapOffset);
			if (cancellation.retirementRequested()) return;
			if (!parsed) {
				processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
				continue;
			}

			if (endAddress <= address || info.startAddress > address) {
				continue;
			}

			info.pageCount = (endAddress - info.startAddress) / sysconf(_SC_PAGESIZE);

			info.mapOffset = mapOffset;

			info.protection = 0;

			if (strchr(perms, 'r')) {
				info.protection |= PROT_READ;
			}
			if (strchr(perms, 'w')) {
				info.protection |= PROT_WRITE;
			}
			if (strchr(perms, 'x')) {
				info.protection |= PROT_EXEC;
			}

			info.shared = strchr(perms, 's') != nullptr;

			// the "major:minor inode" fields that follow the offset
			unsigned int deviceMajor = 0;
			unsigned int deviceMinor = 0;
			unsigned long long inode = 0;
			if (sscanf(line.c_str(), "%*x-%*x %*s %*x %x:%x %llu", &deviceMajor, &deviceMinor, &inode) == 3) {
				info.device = ((uint64_t)deviceMajor << 32) | deviceMinor;
				info.inode = inode;
			}

			if (cancellation.retirementRequested()) return;
			listed->info = info;
			return;
		}

		// here, while we hold a reference: the process may be gone by the time the call is resumed
		if (!cancellation.retirementRequested())
			processLog.warning() << *this << ": Address 0x" << std::hex << address << " not found in \"/proc/" << std::dec << _pid << "/maps\"" << processLog.endLog;
	});

	if (!submission.completed()) {
		std::shared_lock lock(_rwlock);
		if (_dead) {
			throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryRegionInfo");
		}
		if (!_blockingImageWorkCurrentLocked(listed->provenance)) {
			throw std::system_error(EFAULT, std::generic_category());
		}
	}
	auto completed = std::move(submission).completion();

	std::shared_lock lock(_rwlock);
	if (_dead) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call memoryRegionInfo");
	}
	if (_blockingImageWorkCurrentLocked(listed->provenance) &&
		!completed.retirementRequested() && listed->info) {
		return *listed->info;
	}

	throw std::system_error(EFAULT, std::generic_category());
};

#if DSERVER_EXTENDED_DEBUG

void DarlingServer::Process::_registerName(uint32_t name, uintptr_t pointer) {
	std::unique_lock lock(_rwlock);
	_registeredNames[name] = pointer;
};

void DarlingServer::Process::_unregisterName(uint32_t name) {
	std::unique_lock lock(_rwlock);
	_registeredNames.erase(name);
};

void DarlingServer::Process::_addPortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID) {
	std::unique_lock lock(_rwlock);
	auto& members = _portSetMembers[portSetID];
	members.insert(portID);
};

void DarlingServer::Process::_removePortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID) {
	std::unique_lock lock(_rwlock);
	if (_portSetMembers.find(portSetID) != _portSetMembers.end()) {
		auto& members = _portSetMembers[portSetID];
		members.erase(portID);
		if (members.empty()) {
			_portSetMembers.erase(portSetID);
		}
	}
};

void DarlingServer::Process::_clearPortSet(dtape_port_set_id_t portSetID) {
	std::unique_lock lock(_rwlock);
	_portSetMembers.erase(portSetID);
};

#endif

std::shared_ptr<DarlingServer::Process> DarlingServer::Process::tracerProcess() const {
	std::shared_lock lock(_rwlock);
	return _tracerProcess.lock();
};

bool DarlingServer::Process::setTracerProcess(std::shared_ptr<Process> tracerProcess) {
	std::unique_lock lock(_rwlock);
	if (!_tracerProcess.expired()) {
		return false;
	}
	_tracerProcess = tracerProcess;
	return true;
};

bool DarlingServer::Process::clearTracerProcess(std::shared_ptr<Process> tracerProcess) {
	std::unique_lock lock(_rwlock);
	auto current = _tracerProcess.lock();
	if (current && current != tracerProcess) {
		return false;
	}
	_tracerProcess.reset();
	return true;
};

void DarlingServer::Process::_resetCodeSigningState() {
	static std::atomic<uint64_t> nextGeneration{1};
	auto config = SystemConfig::sharedInstance().current();

	memset(&_csState, 0, sizeof(_csState));
	_csState.version = DSERVER_CS_STATE_VERSION;
	_csState.size = sizeof(_csState);
	_csState.status = dserver_cs_status_unregistered;
	_csState.code_signing_policy = config.code_signing_policy;
	_csState.csr_active_config = config.csr_active_config;
	_csState.generation = nextGeneration++;
	_csImage = nullptr;
	_csMayRegister = false;
};

int DarlingServer::Process::guestUID(uint32_t& uid) {
	dtape_credentials_t result;
	int code = credentials(dserver_credential_get, 0, 0, result);
	if (code == 0) uid = result.effective_uid;
	return code;
};

int DarlingServer::Process::credentials(uint32_t operation, uint32_t first, uint32_t second, dtape_credentials_t& result, bool* tainted) {
	for (;;) {
		// Exec replaces the task under _rwlock. Keep it stable through the
		// transition, but never suspend a microthread while holding this native
		// lock. A contended attempt waits outside it, then selects the task again.
		std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)> task(nullptr, dtape_task_release);
		dtape_credential_status_t status = dtape_credential_invalid;
		bool publish = false;
		bool applied = false;
		{
			std::shared_lock lock(_rwlock);
			if (_dead || !_dtapeTask) return -ESRCH;
			if ((_activeExecAttempt != 0 || (_hasSelectedStartupFilesystemLocked() &&
				!_pendingExecAttempts.empty())) && operation != dserver_credential_get) return -EBUSY;
			dtape_task_retain(_dtapeTask);
			task.reset(_dtapeTask);
			if (dtape_task_try_lock_credentials(task.get())) {
				status = dtape_task_credentials_locked(task.get(), operation, first, second, &result, &publish);
				if (status == dtape_credential_success && tainted) {
					*tainted = dtape_task_is_tainted_locked(task.get());
				}
				dtape_task_unlock_credentials(task.get());
				applied = true;
			}
		}
		if (!applied) {
			dtape_task_wait_for_credentials(task.get());
			continue;
		}

		// Notification takes the task lock again; final release may retire the
		// Process context. Both therefore run after releasing _rwlock.
		if (publish) dtape_task_publish_credentials(task.get());
		switch (status) {
			case dtape_credential_success: return 0;
			case dtape_credential_invalid: return -EINVAL;
			case dtape_credential_denied: return -EPERM;
			case dtape_credential_unsupported: return -EOPNOTSUPP;
		}
		return -EINVAL;
	}
};

int DarlingServer::Process::credentialSnapshot(dserver_process_info_t& result) {
	for (;;) {
		std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)> task(nullptr, dtape_task_release);
		dserver_process_info_t snapshot = {};
		bool complete = false;
		{
			// This lock fixes task selection and groups. The task-lock attempt
			// cannot suspend while holding the native Process lock.
			std::shared_lock lock(_rwlock);
			if (_dead || !_dtapeTask || !_pidfd) return -ESRCH;
			if (int status = processLifetimeStatus(_pidfd->fd()); status != 0) return status;
			if (_groups.size() > DSERVER_GROUPS_MAX) return -EOVERFLOW;
			dtape_task_retain(_dtapeTask);
			task.reset(_dtapeTask);
			if (dtape_task_try_lock_credentials(task.get())) {
				dtape_credentials_t ids;
				bool publish = false;
				auto status = dtape_task_credentials_locked(task.get(), dserver_credential_get,
					0, 0, &ids, &publish);
				if (status == dtape_credential_success) {
					snapshot.eternal_id = eternalID();
					snapshot.real_uid = ids.real_uid;
					snapshot.effective_uid = ids.effective_uid;
					snapshot.saved_uid = ids.saved_uid;
					snapshot.real_gid = ids.real_gid;
					snapshot.effective_gid = ids.effective_gid;
					snapshot.saved_gid = ids.saved_gid;
					snapshot.group_count = _groups.size();
					snapshot.is_64_bit = is64Bit();
					std::copy(_groups.begin(), _groups.end(), snapshot.groups);
					complete = true;
				}
				dtape_task_unlock_credentials(task.get());
				if (!complete) return -EINVAL;
				if (int status = processLifetimeStatus(_pidfd->fd()); status != 0) return status;
			}
		}
		if (complete) {
			result = snapshot;
			return 0;
		}
		// Waiting on a retained old task is only a readiness hint. A task may
		// have been replaced or the Process may have died; retry selection.
		dtape_task_wait_for_credentials(task.get());
	}
};

dserver_cs_state_t DarlingServer::Process::codeSigningState() const {
	std::shared_lock lock(_rwlock);
	auto state = _csState;
	state.audit_pidversion = !_dead && _dtapeTask ? dtape_task_pidversion(_dtapeTask) : 0;
	return state;
};

std::shared_ptr<const DarlingServer::CodeSigning::Image> DarlingServer::Process::codeSigningImage() const {
	std::shared_lock lock(_rwlock);
	return _csImage;
};

bool DarlingServer::Process::codeSigningImageForAuditVersion(uint32_t version,
	std::shared_ptr<const CodeSigning::Image>& image) const {
	std::shared_lock lock(_rwlock);
	if (version == 0 || _dead || !_dtapeTask || dtape_task_pidversion(_dtapeTask) != version)
		return false;
	image = _csImage;
	return true;
}

std::pair<uint64_t, std::vector<uint8_t>> DarlingServer::Process::imageLaunchRequirement() const {
	std::shared_lock lock(_rwlock);
	return {_csState.generation, _imageLaunchRequirement};
}

bool DarlingServer::Process::registerLaunchCodeSigningImage(
	std::shared_ptr<const CodeSigning::Image> image, uint64_t generation) {
	return registerCodeSigningImage(std::move(image), -1, 0, 0,
		dserver_code_signing_policy_off, generation);
}

bool DarlingServer::Process::registerCodeSigningImage(std::shared_ptr<const CodeSigning::Image> image,
	int sourceFD, uint64_t imageOffset, uint64_t observedGeneration, uint32_t observedPolicy,
	std::optional<uint64_t> launchGeneration) {
	std::shared_ptr<PreparedExec> selected;
	ExecAttemptID attempt = 0;
	{
		std::shared_lock lock(_rwlock);
		if (_dead || !image) return false;
		if (_hasSelectedStartupFilesystemLocked() && _activeExecAttempt) {
			selected = _activeSelectedExec;
			attempt = _activeExecAttempt;
			if (!selected || !selected->executable || selected->attempt != attempt ||
				selected->session != _developmentFilesystem || selected->image != _activeExecImage ||
				selected->executable->source() != _activeExecImage || _execImageSequence != attempt ||
				!_execReplacementReady || sourceFD < 0 || imageOffset != 0 ||
				observedPolicy != dserver_code_signing_policy_enforce ||
				_csState.code_signing_policy != observedPolicy || _csState.generation != observedGeneration)
				return false;
		}
	}
	if (selected) {
		bool matches = false;
		if (selected->image->matches(sourceFD, matches) || !matches) return false;
	}
	std::unique_lock lock(_rwlock);
	if (_dead) return false;
	if (selected) {
		if (!_hasSelectedStartupFilesystemLocked() || _activeSelectedExec != selected ||
			_activeExecAttempt != attempt || _execImageSequence != attempt || !_execReplacementReady ||
			selected->session != _developmentFilesystem || _activeExecImage != selected->image ||
			_csState.generation != observedGeneration || _csState.code_signing_policy != observedPolicy)
			return false;
	} else if (_hasSelectedStartupFilesystemLocked() && _activeExecAttempt) {
		return false;
	}

	if (launchGeneration) {
		if (_imageLaunchRequirement.empty() || !_csMayRegister || *launchGeneration != _csState.generation) {
			return false;
		}
	} else if (!_imageLaunchRequirement.empty()) {
		return false;
	}

	// registering once per exec only matters when a code signing policy is in effect
	if (!image || (!_csMayRegister && (_csState.code_signing_policy == dserver_code_signing_policy_enforce ||
			image->maySetProcessResponsibility))) {
		return false;
	}
	_csMayRegister = false;

	auto policy = _csState.code_signing_policy;
	auto csr = _csState.csr_active_config;
	auto generation = _csState.generation;
	auto kept = CodeSigning::darlingFlagsKeptAcrossExec(_csState.darling_flags);

	_csState = image->state;
	_csState.code_signing_policy = policy;
	_csState.csr_active_config = csr;
	_csState.generation = generation;
	_csState.darling_flags = (image->state.darling_flags & DSERVER_CS_TRUST_STORE) | kept;
	_csImage = (image->state.status == dserver_cs_status_valid) ? image : nullptr;
	if (selected) {
		selected->registeredImage = image;
		selected->signingGeneration = generation;
	}

	return true;
};

uint32_t DarlingServer::Process::updateCodeSigningFlags(uint32_t set, uint32_t clear) {
	std::unique_lock lock(_rwlock);

	// only a validly signed process has flags to change; clearing CS_VALID is permanent
	if (_csState.status == dserver_cs_status_valid) {
		_csState.flags = (_csState.flags | set) & ~clear;
	}

	return _csState.flags;
};

void DarlingServer::Process::denyAttach() {
	std::unique_lock lock(_rwlock);
	_csState.darling_flags |= DSERVER_CS_DENY_ATTACH;
};

void DarlingServer::Process::markSandboxed() {
	std::unique_lock lock(_rwlock);
	_csState.darling_flags |= DSERVER_CS_SANDBOXED;
};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Process::_pickS2CThread(void) const {
	if (isDead()) {
		return nullptr;
	}

	// if we're the process for the current thread (i.e. we're the current process), use the current thread
	auto worker = Thread::currentThread();
	if (currentProcess().get() == this) {
		return worker;
	}
	if (worker && worker->_channelMemoryTarget && worker->_channelMemoryTarget->process().get() == this) {
		return worker->_channelMemoryTarget;
	}

	// otherwise, pick any thread to perform the call

	std::shared_ptr<Thread> thread = nullptr;

	{
		std::shared_lock lock(_rwlock);
		for (auto& [id, weakThread]: _threads) {
			thread = weakThread.lock();
			if (thread) {
				break;
			}
		}
	}

	return thread;
};

std::string DarlingServer::Process::executablePath() const {
	std::shared_lock lock(_rwlock);
	return _executablePath;
};

void DarlingServer::Process::setExecutablePath(std::string path) {
	std::unique_lock lock(_rwlock);
	_executablePath = std::move(path);
	if (_dtapeTask) {
		dtape_task_set_executable_path(_dtapeTask, _executablePath.c_str());
	}
};

std::array<uint8_t, 16> DarlingServer::Process::executableUuid() const {
	std::shared_lock lock(_rwlock);
	return _executableUuid;
};

void DarlingServer::Process::setExecutableUuid(const std::array<uint8_t, 16>& uuid) {
	std::unique_lock lock(_rwlock);
	_executableUuid = uuid;
	if (_dtapeTask) {
		dtape_task_set_executable_uuid(_dtapeTask, uuid.data());
	}
};

uint32_t DarlingServer::Process::executablePlatform() const {
	std::shared_lock lock(_rwlock);
	return _executablePlatform;
};

void DarlingServer::Process::setExecutablePlatform(uint32_t platform) {
	std::unique_lock lock(_rwlock);
	_executablePlatform = platform;
};

uintptr_t DarlingServer::Process::allocatePages(size_t pageCount, int protection, uintptr_t addressHint, bool fixed, bool overwrite) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->allocatePages(pageCount, protection, addressHint, fixed, overwrite);
};

void DarlingServer::Process::freePages(uintptr_t address, size_t pageCount) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->freePages(address, pageCount);
};

uintptr_t DarlingServer::Process::mapFile(int fd, size_t pageCount, int protection, uintptr_t addressHint, size_t pageOffset, bool fixed, bool overwrite) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->mapFile(fd, pageCount, protection, addressHint, pageOffset, fixed, overwrite);
};

void DarlingServer::Process::changeProtection(uintptr_t address, size_t pageCount, int protection, bool keepExecutable) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	if (keepExecutable && !(protection & PROT_EXEC)) {
		BlockingWorkOptions options;
		if (int error = _selectBlockingImageWork(BlockingWorkKind::MappingLookup, options)) {
			throw std::system_error(-error, std::generic_category());
		}
		const uintptr_t pageSize = sysconf(_SC_PAGESIZE);
		const uintptr_t end = address + pageCount * pageSize;

		std::vector<std::pair<uintptr_t, uintptr_t>> executable;
		{
			struct Lookup {
				BlockingWorkProvenance provenance;
				std::shared_ptr<Thread> thread;
				std::vector<std::pair<uintptr_t, uintptr_t>> executable;
			};
			auto listedOwner = std::make_shared<Lookup>();
			listedOwner->provenance = options.provenance;
			listedOwner->thread = std::move(thread);
			auto* listed = listedOwner.get();
			// The scan, selected S2C thread and spans survive a discarded caller
			// stack. Only a completed scan for the same image may reach S2C.
			auto submission = Thread::submitBlocking(std::move(options),
				[this, keepAlive = shared_from_this(), address, end, listed = std::move(listedOwner)](const BlockingCancellation& cancellation) {
				if (cancellation.retirementRequested()) return;
				{
					std::shared_lock processLock(_rwlock);
					if (!_blockingImageWorkCurrentLocked(listed->provenance) || cancellation.retirementRequested()) return;
				}
				for (uintptr_t cursor = address; cursor < end; ) {
					if (cancellation.retirementRequested()) return;
					uintptr_t start;
					uintptr_t regionEnd;
					int regionProtection;
					bool shared;
					uint64_t offset;
					const auto queried = _queryRegion(cancellation, cursor, true, start, regionEnd,
						regionProtection, shared, offset);
					if (cancellation.retirementRequested()) return;
					if (queried != RegionQuery::found || start >= end) break;
					if (regionProtection & PROT_EXEC) {
						listed->executable.emplace_back(std::max(start, address), std::min(regionEnd, end));
					}
					cursor = regionEnd;
				}
			});
			if (!submission.completed()) {
				std::shared_lock processLock(_rwlock);
				if (_dead) throw std::system_error(ESRCH, std::generic_category());
				if (!_blockingImageWorkCurrentLocked(listed->provenance)) {
					throw std::system_error(EFAULT, std::generic_category());
				}
			}
			auto completed = std::move(submission).completion();
			{
				std::shared_lock processLock(_rwlock);
				if (_dead) throw std::system_error(ESRCH, std::generic_category());
				if (!_blockingImageWorkCurrentLocked(listed->provenance) || completed.retirementRequested()) {
					throw std::system_error(EFAULT, std::generic_category());
				}
			}
			executable = std::move(listed->executable);
			thread = std::move(listed->thread);
		} // Release completed native-work captures before the S2C calls can suspend.

		if (!executable.empty()) {
			uintptr_t position = address;
			for (auto [start, executableEnd]: executable) {
				if (position < start) {
					thread->changeProtection(position, (start - position) / pageSize, protection);
				}
				thread->changeProtection(start, (executableEnd - start) / pageSize, protection | PROT_EXEC);
				position = executableEnd;
			}
			if (position < end) {
				thread->changeProtection(position, (end - position) / pageSize, protection);
			}
			return;
		}
		return thread->changeProtection(address, pageCount, protection);
	}

	return thread->changeProtection(address, pageCount, protection);
};

void DarlingServer::Process::syncMemory(uintptr_t address, size_t size, int sync_flags) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->syncMemory(address, size, sync_flags);
};

uintptr_t DarlingServer::Process::getNextRegion(uintptr_t address) const {
	BlockingWorkOptions options;
	if (int error = _selectBlockingImageWork(BlockingWorkKind::NextRegion, options)) {
		if (error == -ESRCH)
			throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call getNextRegion");
		return 0;
	}

	struct Lookup {
		BlockingWorkProvenance provenance;
		uintptr_t next = 0;
	};
	auto nextOwner = std::make_shared<Lookup>();
	nextOwner->provenance = options.provenance;
	auto* next = nextOwner.get();
	auto submission = Thread::submitBlocking(std::move(options),
		[this, keepAlive = shared_from_this(), address, next = std::move(nextOwner)](const BlockingCancellation& cancellation) {
		if (cancellation.retirementRequested()) return;
		{
			std::shared_lock processLock(_rwlock);
			if (!_blockingImageWorkCurrentLocked(next->provenance) || cancellation.retirementRequested()) return;
		}
		if (address != UINTPTR_MAX) {
			uintptr_t start;
			uintptr_t end;
			int protection;
			bool shared;
			uint64_t offset;

			// The covering VMA can start below the query; in that case the
			// next lookup starts at its end. Both calls retain the same epoch.
			bool found = _queryRegion(cancellation, address + 1, true, start, end,
				protection, shared, offset) == RegionQuery::found;
			if (cancellation.retirementRequested()) return;
			if (found && start <= address) {
				found = _queryRegion(cancellation, end, true, start, end,
					protection, shared, offset) == RegionQuery::found;
				if (cancellation.retirementRequested()) return;
			}
			if (found) {
				next->next = start;
				return;
			}
		}

		if (cancellation.retirementRequested()) return;
		std::ifstream file("/proc/" + std::to_string(_pid) + "/maps");
		if (cancellation.retirementRequested()) return;
		std::string line;

		for (;;) {
			if (cancellation.retirementRequested()) return;
			if (!std::getline(file, line)) break;
			if (cancellation.retirementRequested()) return;
			uintptr_t startAddress;
			uintptr_t endAddress;
			uintptr_t mapOffset;
			char perms[8];

			const bool parsed = parseMapsLine(line, startAddress, endAddress, perms, mapOffset);
			if (cancellation.retirementRequested()) return;
			if (!parsed) {
				processLog.warning() << "Encountered malformed `/proc/<pid>/maps` entry? Definitely a bug (on our part)." << processLog.endLog;
				continue;
			}

			if (startAddress <= address) {
				continue;
			}

			// /proc/<pid>/maps is sorted in ascending order, so as soon as we find a line with a starting address greater than `address`, that's the next region

			if (cancellation.retirementRequested()) return;
			next->next = startAddress;
			return;
		}
	});

	if (!submission.completed()) {
		std::shared_lock lock(_rwlock);
		if (_dead) {
			throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call getNextRegion");
		}
		if (!_blockingImageWorkCurrentLocked(next->provenance)) return 0;
	}
	auto completed = std::move(submission).completion();

	std::shared_lock lock(_rwlock);
	if (_dead) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call getNextRegion");
	}
	if (!_blockingImageWorkCurrentLocked(next->provenance) || completed.retirementRequested()) return 0;
	return next->next;
};

void DarlingServer::Process::notifyDead() {
	auto self = shared_from_this();
	decltype(_threads) threads;
	decltype(_kqchannels) retiredChannels;
	decltype(_pendingExecAttempts) retiredAttempts;
	std::shared_ptr<const Filesystem::ReadableObject> retiredImage;
	std::shared_ptr<Filesystem::ProcessState> retiredFilesystem;
	std::shared_ptr<const RetainedImageMemory> retiredMemory;
	std::shared_ptr<ReplacementImageMemoryCapture> retiredMemoryCapture;
	std::shared_ptr<PreparedExec> retiredPreparation;
	std::shared_ptr<PreparedExec> retiredPendingSelected, retiredActiveSelected;
	std::shared_ptr<BlockingCancellationDomain> retiredImageLifetime, retiredBlockingDomain;
	struct ReleaseOnExit {
		std::unique_ptr<PreparedKernelWork> work;
		~ReleaseOnExit() { Thread::postKernelCleanup(std::move(work)); }
	} release;
	{
		std::unique_lock lock(_rwlock);
		if (_dead) {
			return;
		}

		try {
			processLog.info() << *this << ": process dying" << processLog.endLog;
		} catch (...) {
		}
		_selfReference = self;
		_dead = true;
		_ordinaryForks.reset();
		_selectedForkChannels.clear();
		release.work = std::move(_primaryRelease);
		_pendingExecAttempts.swap(retiredAttempts);
		_activeExecAttempt = 0;
		retiredImage = std::move(_activeExecImage);
		retiredFilesystem = std::move(_developmentFilesystem);
		retiredMemory = std::move(_imageMemory);
		retiredMemoryCapture = std::move(_replacementImageMemoryCapture);
		retiredPreparation = std::move(_preparedExec);
		retiredPendingSelected = std::move(_pendingSelectedExec);
		retiredActiveSelected = std::move(_activeSelectedExec);
		_execReplacementReady = false;
		retiredImageLifetime = std::move(_blockingImageLifetime);
		retiredBlockingDomain = std::move(_blockingImageDomain);
		// Invalidate Process publication first. Accepted callbacks and late
		// admissions keep their own domain owner until their native function
		// returns; this request never stands in for completion or disposal.
		if (retiredImageLifetime)
			retiredImageLifetime->requestCancellation(BlockingCancellationReason::ProcessDied);
		if (retiredPreparation)
			retiredPreparation->blockingDomain->requestCancellation(BlockingCancellationReason::ProcessDied);
		if (retiredPendingSelected)
			retiredPendingSelected->blockingDomain->requestCancellation(BlockingCancellationReason::ProcessDied);
		if (retiredActiveSelected)
			retiredActiveSelected->blockingDomain->requestCancellation(BlockingCancellationReason::ProcessDied);
		// A dead Process cannot accept a new Thread. Transfer the weak map
		// without allocating; delayed Thread destructors accept retired slots.
		_threads.swap(threads);
		_kqchannels.swap(retiredChannels);
	}
	// Callback selections retain their own lineage. Drop these local owners
	// outside the native lock before any further cleanup can suspend.
	retiredBlockingDomain.reset();
	retiredImageLifetime.reset();

	std::exception_ptr failure;
	auto attempt = [&failure](auto&& operation) {
		try { operation(); }
		catch (...) { if (!failure) failure = std::current_exception(); }
	};
	// Last channel owners are released outside the Process lock. Native IPC
	// teardown follows Thread notification on the prepared kernel lane.
	attempt([&] { retiredChannels.clear(); });
	attempt([&] { IOSurfaceRegistry::sharedInstance().forgetProcess(id()); });
	attempt([&] { _notifyListeningKqchannels(NOTE_EXIT, 0); });

	// notify all our threads that we're dead
	for (auto [id, maybeThread]: threads) {
		auto thread = maybeThread.lock();
		if (!thread) {
			continue;
		}
		attempt([&] { thread->notifyDead(); });
	}

	if (release.work) {
		Thread::postKernelCleanup(std::move(release.work));
	} else {
		// Kernel bootstrap objects retain their historical dispatch path.
		attempt([&] { Thread::kernelAsync([self] { self->_releasePrimaryResources(); }); });
	}
	attempt([&] { processRegistry().unregisterEntry(self); });
	if (failure) std::rethrow_exception(failure);
};

void DarlingServer::Process::_dispose(dtape_task_t* task) {
	std::shared_ptr<Process> retiredReference;
	std::unique_ptr<PreparedKernelWork> retiredRelease;
	std::unique_ptr<NativeContextOwners<dtape_task_t, Process>::Entry> retiredContext;
	{
		std::unique_lock lock(_rwlock);
		retiredContext = _nativeTaskContexts.detach(task);
		// Exec replaces the task while retaining this Process context. Destroying
		// its predecessor retires only that context's pin, never the replacement.
		if (_dtapeTask != task) {
			return;
		}
		_dtapeTask = nullptr;
		retiredReference = std::move(_selfReference);
		retiredRelease = std::move(_primaryRelease);
	}
};

void DarlingServer::Process::_releasePrimaryResources() {
	dtape_semaphore_t* semaphore;
	dtape_task_t* native;
	{
		std::unique_lock lock(_rwlock);
		semaphore = std::exchange(_dtapeForkWaitSemaphore, nullptr);
		native = _dtapeTask;
	}
	if (native) dtape_task_dying(native);
	if (semaphore) dtape_semaphore_destroy(semaphore);
	if (native) dtape_task_release(native);
}

bool DarlingServer::Process::isDead() const {
	std::shared_lock lock(_rwlock);
	return _dead;
};

std::vector<uint32_t> DarlingServer::Process::groups() const {
	std::shared_lock lock(_rwlock);
	return _groups;
};

int DarlingServer::Process::setGroups(std::vector<uint32_t> groups) {
	if (groups.size() > DSERVER_GROUPS_MAX) return -EINVAL;
	for (;;) {
		std::unique_ptr<dtape_task_t, decltype(&dtape_task_release)> task(nullptr, dtape_task_release);
		int result = -EINVAL;
		bool completed = false;
		{
			// Keep task selection, permission and group publication together.
			// A failed task-lock attempt waits only after releasing this lock.
			std::unique_lock lock(_rwlock);
			if (_dead || !_dtapeTask) return -ESRCH;
			if (_activeExecAttempt != 0 || (_hasSelectedStartupFilesystemLocked() &&
				!_pendingExecAttempts.empty())) return -EBUSY;
			dtape_task_retain(_dtapeTask);
			task.reset(_dtapeTask);
			if (dtape_task_try_lock_credentials(task.get())) {
				dtape_credentials_t credentials;
				bool publish = false;
				auto status = dtape_task_credentials_locked(task.get(), dserver_credential_get,
					0, 0, &credentials, &publish);
				if (status == dtape_credential_success) {
					result = credentials.effective_uid == 0 ? 0 : -EPERM;
					if (result == 0) {
						// The incoming vector was allocated before either lock. Swap
						// cannot throw, and old storage is freed after unlocking.
						_groups.swap(groups);
					}
				}
				dtape_task_unlock_credentials(task.get());
				completed = true;
			}
		}
		if (completed) return result;
		dtape_task_wait_for_credentials(task.get());
	}
};
