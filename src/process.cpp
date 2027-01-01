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
#include <darlingserver/supervisor-transport.hpp>
#include <darlingserver/server.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/exec-replacement-admission.hpp>
#include <darlingserver/credential-projection.hpp>
#include <darlingserver/registry.hpp>
#include <sys/syscall.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <sys/uio.h>
#include <darlingserver/logging.hpp>
#include <darlingserver/code-signing.hpp>
#include <darlingserver/system-config.hpp>
#include <darlingserver/iosurface.hpp>
#include <darlingserver/readable-object.hpp>
#include <darlingserver/retained-image-memory.hpp>
#ifdef DSERVER_OBSERVED_USER_COMMAND
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/startup-composefs-selection.hpp>
#include <darlingserver/session-terminal.hpp>
#endif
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

#include "linux-syscalls.h"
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
	const bool usesPipe = pipe.fd() >= 0;
	FD pidfd(usesPipe ? pipe.extract() : syscall(SYS_pidfd_open, _pid, 0));
	if (pidfd.fd() < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to open pidfd for process");
	}

	_pidfd = std::make_shared<FD>(std::move(pidfd));
	if (usesPipe) {
		// Keep the existing exit notification contract. Pin the registered
		// process here, never by reopening its numeric PID during exec.
		FD subject(syscall(SYS_pidfd_open, _pid, 0));
		if (subject.fd() >= 0) _execPidfd = std::make_shared<FD>(std::move(subject));
	} else {
		_execPidfd = _pidfd;
	}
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
#ifdef DSERVER_OBSERVED_USER_COMMAND
	const auto& startup = Server::sharedInstance().startupFilesystem();
	if (!parentTask || _pid == startup._initialProcess) {
		// Only the enrolled loader may create the first guest task. Resolve
		// identity from the permanently dropped server, never the RPC body.
		auto resources = std::atomic_load(&startup._initialResources);
		const uid_t uid = getuid();
		const gid_t gid = getgid();
		if (parentTask || forkChild || !_execPidfd || !startup._writable || !resources ||
			!resources->initial || !resources->replacement || !resources->replacement->holdsCompletion() ||
			!StartupComposefsSelection::validInvokingIds(uid, gid) || startup.status() ||
			startup.initialProcessStatus(_pid) ||
			ExecNativeObservers::matchProcessPins(startup._initialProcessFD.fd(), _execPidfd->fd(), _pid))
			throw std::system_error(EPERM, std::generic_category(), "Invalid command registration");
		_dtapeTask = dtape_task_create_invoking(_nspid, this,
			static_cast<dserver_rpc_architecture_t>(_architecture), uid, gid);
	} else
#endif
	{
		_dtapeTask = dtape_task_create(parentTask.get(), _nspid, this, static_cast<dserver_rpc_architecture_t>(_architecture));
	}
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

std::string DarlingServer::Process::_nativeRootPath(const FD& directory) {
	// Prepare the complete candidate before replacing either published field.
	// Keep the temporary buffer owned if readlink or string allocation fails.
	std::unique_ptr<char[]> tmp(new char[4096]);

	auto fdPath = "/proc/self/fd/" + std::to_string(directory.fd());
	auto len = readlink(fdPath.c_str(), tmp.get(), 4096);

	if (len < 0) {
		throw std::system_error(errno, std::generic_category(), "readlink");
	}

	if (len == 4096) throw std::system_error(ENAMETOOLONG, std::generic_category());
	return std::string(tmp.get(), len);
}

void DarlingServer::Process::setVchrootDirectory(std::shared_ptr<FD> directoryDescriptor) {
	auto path = _nativeRootPath(*directoryDescriptor);
	{
		std::unique_lock lock(_rwlock);
#ifdef DSERVER_OBSERVED_USER_COMMAND
		if (_developmentFilesystem) throw std::system_error(EPERM, std::generic_category());
#endif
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

bool DarlingServer::Process::signalsReported() const {
	std::shared_lock lock(_rwlock);
	return _dtapeTask && (dtape_task_sigexc_enabled(_dtapeTask) || (_classicTraced && !_tracerProcess.expired()));
};

void DarlingServer::Process::setStoppedAtStart(bool stoppedAtStart) {
	std::unique_lock lock(_rwlock);
	if (stoppedAtStart && !_stoppedAtStart) {
		_stopAtStartUnreported = true;
		_continuedFromStartUnreported = false;
	} else if (!stoppedAtStart && _stoppedAtStart) {
		_stopAtStartUnreported = false;
		_continuedFromStartUnreported = true;
	}
	_stoppedAtStart = stoppedAtStart;
};

DarlingServer::Process::StartStopEvent DarlingServer::Process::startStopEvent(bool stopped, bool continued, bool consume) {
	std::unique_lock lock(_rwlock);
	if (stopped && _stoppedAtStart && _stopAtStartUnreported) {
		if (consume)
			_stopAtStartUnreported = false;
		return StartStopEvent::Stopped;
	}
	if (continued && _continuedFromStartUnreported) {
		if (consume)
			_continuedFromStartUnreported = false;
		return StartStopEvent::Continued;
	}
	return StartStopEvent::None;
};

bool DarlingServer::Process::startStopPending(bool stopped, bool continued) const {
	std::shared_lock lock(_rwlock);
	if (stopped && _startSuspended)
		return true;
	if (continued && _stoppedAtStart)
		return true;
	return false;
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

	// Synchronous memory transfers must participate in the same seal as
	// asynchronous image work. Select the complete owner and its seal under
	// one lock, then release Process before performing any native transfer.
	std::shared_ptr<BlockingCancellationDomain> lifetime;
	std::shared_ptr<const RetainedImageMemory> image;
	{
		std::shared_lock lock(_rwlock);
		if (_dead || !_blockingImageLifetime) {
			if (errorCode) *errorCode = ESRCH;
			return false;
		}
		if (_memoryMode != SupervisorMemoryMode::WriteOnly) {
			const RetainedImageMemory::CaptureBinding binding{
				_execImageSequence ? 2u : 1u, id(), eternalID(), _execImageSequence};
			if (_memoryMode != SupervisorMemoryMode::IndependentReadWrite || !_imageMemory ||
				_imageMemory->_mode != _memoryMode || !_imageMemory->matches(eternalID(), _execImageSequence) ||
				!_imageMemory->_read || !_imageMemory->_read->matches(binding)) {
				if (errorCode) *errorCode = ESTALE;
				return false;
			}
			image = _imageMemory;
		}
		lifetime = _blockingImageLifetime;
		if (lifetime->tryEnroll() != BlockingWorkAdmission::Accepted) {
			if (errorCode) *errorCode = EBUSY;
			return false;
		}
	}

	local.iov_base = localBuffer;
	local.iov_len = length;

	remote.iov_base = (void*)remoteAddress;
	remote.iov_len = length;

	ssize_t transferred;
	int transferError;
	if (image) {
		int status;
		if (isWrite) {
			const auto result = image->deliver(remoteAddress, static_cast<const uint8_t*>(localBuffer), length);
			status = result.error ? result.error : result.transferred == length ? 0 : -EFAULT;
		} else {
			status = image->_read->read(remoteAddress, localBuffer, length);
		}
		transferred = status ? -1 : static_cast<ssize_t>(length);
		transferError = -status;
	} else {
		transferred = func(id(), &local, 1, &remote, 1, 0);
		transferError = errno;
	}
	lifetime->finishEnrolled();
	if (transferred < 0 || static_cast<size_t>(transferred) != length) {
		// Linux may stop at an inaccessible page after copying a prefix. These
		// boolean helpers promise a complete transfer, not a byte count.
		int code = transferred < 0 ? transferError : EFAULT;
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

bool DarlingServer::Process::readProtectedMemory(uintptr_t remoteAddress, void* localBuffer, size_t length) const {
	// process_vm_readv() respects the page protection; /proc/<pid>/mem, like a debugger's access, does not
	if (isDead()) {
		return false;
	}
	int fd = open(("/proc/" + std::to_string(id()) + "/mem").c_str(), O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return false;
	}
	size_t done = 0;
	while (done < length) {
		ssize_t count = pread(fd, static_cast<char*>(localBuffer) + done, length - done, static_cast<off_t>(remoteAddress + done));
		if (count < 0 && errno == EINTR) {
			continue;
		}
		if (count <= 0) {
			break;
		}
		done += count;
	}
	close(fd);
	return done == length;
};

bool DarlingServer::Process::writeMemory(uintptr_t remoteAddress, const void* localBuffer, size_t length, int* errorCode) const {
	// the const_cast is safe; when writing to a process' memory, localBuffer is not modified
	return _readOrWriteMemory(true, remoteAddress, const_cast<void*>(localBuffer), length, errorCode);
};

#include "process-checkin.inc"

#include "process-replacement.inc"

#include "process-admission.inc"

#include "process-repair.inc"

#include "process-completion.inc"

#include "process-checkout.inc"

#include "process-startup.inc"

void DarlingServer::Process::registerKqchan(std::shared_ptr<Kqchan> kqchan) {
	std::unique_lock lock(_rwlock);

	_kqchannels[kqchan->_idForProcess()] = kqchan;
};

void DarlingServer::Process::unregisterKqchan(std::shared_ptr<Kqchan> kqchan) {
	std::unique_lock lock(_rwlock);

	_kqchannels.erase(kqchan->_idForProcess());
};

bool DarlingServer::Process::registerListeningKqchan(std::shared_ptr<Kqchan::Process> kqchan) {
	std::unique_lock lock(_rwlock);
	if (_dead) {
		// its exit has been announced already (or is being, to those registered before)
		return false;
	}
	uintptr_t id = static_cast<std::shared_ptr<Kqchan>>(kqchan)->_idForProcess();
	// The fork-wait generation is published with the task under this lock.
	// Unlike _execImageSequence, it never advances before the new PID version.
	_listeningKqchannels[id] = {kqchan, _forkWaitGeneration};
	return true;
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
	// the state (field 3) and, from Linux 3.5, the exit code (field 52: the wait status of a process that has
	// exited, readable until it is reaped)
	char state;
	bool hasExitCode;
	int exitCode;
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
	for (int index = 3; index <= 52; ++index) {
		if (!(fields >> field)) {
			return index > 15;
		}
		unsigned long long value = std::strtoull(field.c_str(), nullptr, 10);
		if (index == 3) {
			stat.state = field[0];
		} else if (index == 52) {
			stat.hasExitCode = true;
			stat.exitCode = static_cast<int>(std::strtol(field.c_str(), nullptr, 10));
		} else if (index == 10) {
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

// a Linux signal number as Darwin numbers it (0 for one Darwin doesn't have)
static int darwinSignal(int linuxSignal) {
	static const unsigned char darwin[32] = {
		0, 1, 2, 3, 4, 5, 6, 10 /* BUS */, 8, 9, 30 /* USR1 */, 11, 31 /* USR2 */, 13, 14, 15,
		0 /* STKFLT */, 20 /* CHLD */, 19 /* CONT */, 17 /* STOP */, 18 /* TSTP */, 21, 22, 16 /* URG */,
		24, 25, 26, 27, 28, 23 /* IO */, 0 /* PWR */, 12 /* SYS */,
	};
	return (linuxSignal > 0 && linuxSignal < 32) ? darwin[linuxSignal] : 0;
};

// the wait status of the process once it has exited, as XNU keeps it in p_xstat for NOTE_EXITSTATUS (the same
// layout as Linux's: the exit code << 8, or the signal | 0x80 for a core dump), or -1 if it isn't known. Linux 6.15+
// gives it through the pidfd once the process is reaped (PIDFD_INFO_EXIT); before that /proc has it while the process
// is a zombie. Read through the process's own /proc directory, so a reused PID can't answer.
int DarlingServer::Process::_exitWaitStatus() const {
	// struct pidfd_info as of PIDFD_INFO_SIZE_VER0; the kernel fills what fits
	struct PidfdInfo {
		uint64_t mask;
		uint64_t cgroupid;
		uint32_t ids[11];
		int32_t exitCode;
	};
	static_assert(sizeof(PidfdInfo) == 64, "PIDFD_INFO_SIZE_VER0");
	constexpr uint64_t pidfdInfoExit = 1ull << 3; // PIDFD_INFO_EXIT
	const unsigned long pidfdGetInfo = _IOWR(0xff, 11, PidfdInfo); // PIDFD_GET_INFO

	int linuxStatus = -1;
	// twice: a zombie found in neither place has just been reaped, and the pidfd now has its status
	for (int attempt = 0; attempt < 2 && linuxStatus < 0; ++attempt) {
		PidfdInfo info {};
		info.mask = pidfdInfoExit;
		// (_pidfd is the process's lifetime pipe for some processes; the ioctl then fails)
		if (_pidfd && ioctl(_pidfd->fd(), pidfdGetInfo, &info) == 0 && (info.mask & pidfdInfoExit)) {
			linuxStatus = info.exitCode;
			break;
		}
		ProcStat stat;
		if (_procDirectory.fd() < 0 || !readProcStat("/proc/self/fd/" + std::to_string(_procDirectory.fd()) + "/stat", stat)) {
			continue;
		}
		if ((stat.state == 'Z' || stat.state == 'X') && stat.hasExitCode) {
			linuxStatus = stat.exitCode;
		} else {
			// still running: an exec into a program that isn't Darling's, or the last thread left before the exit
			return -1;
		}
	}
	if (linuxStatus < 0) {
		return -1;
	}

	int signal = linuxStatus & 0x7f;
	if (signal == 0) {
		return linuxStatus & 0xff00;
	}
	int darwin = darwinSignal(signal);
	return darwin ? (darwin | (linuxStatus & 0x80)) : -1;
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

// The traced processes with the wait status of those that are gone, by NSID. Not kept in the Process: its parent may
// reap it, and report the status, after the Process has been retired.
struct TraceeStatus {
	std::weak_ptr<DarlingServer::Process> tracer;
	std::optional<int> status;
};
static std::mutex traceeStatusLock;
static std::unordered_map<DarlingServer::Process::NSID, TraceeStatus> traceeStatuses;

void DarlingServer::Process::noteTraceeStatus(NSID nsid, const std::shared_ptr<Process>& reaper, int status) {
	std::unique_lock lock(traceeStatusLock);
	auto entry = traceeStatuses.find(nsid);
	if (entry == traceeStatuses.end()) {
		return;
	}
	auto tracer = entry->second.tracer.lock();
	if (!tracer || tracer == reaper) {
		traceeStatuses.erase(entry);
	} else if (!entry->second.status) {
		entry->second.status = status;
	}
};

std::optional<int> DarlingServer::Process::takeTraceeStatus(NSID nsid, const std::shared_ptr<Process>& tracer) {
	std::unique_lock lock(traceeStatusLock);
	auto entry = traceeStatuses.find(nsid);
	if (entry == traceeStatuses.end() || !entry->second.status || !tracer || entry->second.tracer.lock() != tracer) {
		return std::nullopt;
	}
	auto status = entry->second.status;
	traceeStatuses.erase(entry);
	return status;
};

bool DarlingServer::Process::setTracerProcess(std::shared_ptr<Process> tracerProcess) {
	std::unique_lock lock(_rwlock);
	// Serialize attachment with protected exec publication and retirement.
	// An in-flight selected image must explicitly permit ordinary tracing.
	auto allowsTracer = [](const std::shared_ptr<PreparedExec>& selected) {
		return !selected || ExecObservers::permitsAttach(selected->credentialPlan);
	};
	if (!dtape_task_allows_external_observers(_dtapeTask) ||
		!_tracerProcess.expired() || _execPublication || !allowsTracer(_pendingSelectedExec) ||
		!allowsTracer(_activeSelectedExec)) {
		return false;
	}
	_tracerProcess = tracerProcess;

	std::unique_lock statusLock(traceeStatusLock);
	for (auto entry = traceeStatuses.begin(); entry != traceeStatuses.end();) {
		entry = entry->second.tracer.expired() ? traceeStatuses.erase(entry) : std::next(entry);
	}
	traceeStatuses.insert_or_assign(_nspid, TraceeStatus { tracerProcess, std::nullopt });
	return true;
};

void DarlingServer::Process::setClassicTraced() {
	std::unique_lock lock(_rwlock);
	_classicTraced = true;
};

bool DarlingServer::Process::classicTraced() const {
	std::shared_lock lock(_rwlock);
	return _classicTraced && !_tracerProcess.expired();
};

DarlingServer::Process::ClassicStop DarlingServer::Process::beginClassicStop(int bsdSignal) {
	auto parent = parentProcess();
	dtape_task_t* task;

	{
		std::shared_lock lock(_rwlock);
		// a process under a debugger that takes its signals as exceptions is not stopped here
		if (!_classicTraced || _tracerProcess.expired() || !_dtapeTask || dtape_task_sigexc_enabled(_dtapeTask)) {
			return ClassicStop::None;
		}
		if (_classicStopped) {
			return ClassicStop::Busy;
		}
		task = _dtapeTask;
	}

	// suspended before the stop is published: a tracer that resumes as soon as it can must find the suspension
	dtape_task_classic_suspend(task);

	std::unique_lock lock(_rwlock);
	auto tracer = _tracerProcess.lock();
	if (!_classicTraced || !tracer || _classicStopped) {
		// detached meanwhile, or another thread was first
		auto result = (_classicTraced && tracer) ? ClassicStop::Busy : ClassicStop::None;
		lock.unlock();
		dtape_task_classic_unsuspend(task);
		return result;
	}
	_classicStopped = true;
	_classicResumeSignal = 0;
	dtape_task_classic_report(task, bsdSignal);
	// a tracer that is the parent may block in the Linux wait4(2), which only learns of Linux stops. sent under the
	// lock, so that it comes before the SIGCONT of the resume
	if (tracer == parent) {
		::kill(id(), SIGSTOP);
	}
	lock.unlock();
	::kill(tracer->id(), SIGCHLD);
	return ClassicStop::Stopped;
};

int DarlingServer::Process::classicResumeSignal() const {
	std::shared_lock lock(_rwlock);
	return _classicResumeSignal;
};

int DarlingServer::Process::resumeClassicStop(int bsdSignal, bool detach) {
	bool stoppedInLinux = parentProcess() == tracerProcess();
	std::unique_lock lock(_rwlock);

	if (!_classicStopped || !_dtapeTask) {
		return EBUSY;
	}

	// before the stop ends: the SIGCONT must not undo the SIGSTOP of the next stop
	if (stoppedInLinux) {
		// marked as the debugger's resume, which the target's handler does not report as a signal
		siginfo_t info = {};
		info.si_signo = SIGCONT;
		info.si_code = -100 /* SIGEXC_SI_RESUME */;
		syscall(SYS_rt_sigqueueinfo, id(), SIGCONT, &info);
	}
	_classicStopped = false;
	_classicResumeSignal = bsdSignal;
	if (detach) {
		_classicTraced = false;
		_tracerProcess.reset();
	}
	auto task = _dtapeTask;
	dtape_task_classic_clear_report(task);
	lock.unlock();
	dtape_task_classic_unsuspend(task);
	return 0;
};

bool DarlingServer::Process::clearTracerProcess(std::shared_ptr<Process> tracerProcess) {
	std::unique_lock lock(_rwlock);
	auto current = _tracerProcess.lock();
	if (current && current != tracerProcess) {
		return false;
	}
	_tracerProcess.reset();

	std::unique_lock statusLock(traceeStatusLock);
	traceeStatuses.erase(_nspid);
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

#include "process-credentials.inc"

dserver_cs_state_t DarlingServer::Process::codeSigningState() const {
	std::shared_lock lock(_rwlock);
	auto state = _csState;
	// Request mldr's sealed snapshot only for this pending registration.
	// The configured policy for subsequent images is unchanged.
	if (_execPublication && _execReplacementReady)
		state.code_signing_policy = dserver_code_signing_policy_enforce;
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

bool DarlingServer::Process::_publicationAcceptedLocked() const {
	if (!_execPublication) return !_publishedExec;
	if (!_publishedExec || !_publishedExec->supervisor ||
		!_publishedExec->supervisor->matches(_execPidfd, eternalID(), _activeExecAttempt) ||
		_publishedExec->attempt != _activeExecAttempt ||
		_publishedExec->imageSequence != _execImageSequence || _publishedExec->image != _activeExecImage ||
		!_publishedExec->predecessorIPCRetired || !_publishedExec->credentialPlan ||
		_publishedExec->credentialPlan->policy != dtape_exec_credential_policy_trusted_set_id ||
		_publishedExec->credentials.supplementaryGroups != _groups) return false;
	// Registration verified the sealed image for this exact replacement.
	// Credential activation still requires independent restricted admission.
	return _tracerProcess.expired() && _activeExecImage && _activeExecAttempt && _execImageSequence == _activeExecAttempt &&
		!_activeSelectedExec && !_csMayRegister && _csImage &&
		_publishedExec->signingGeneration == _csState.generation &&
		!_publishedExec->registeredImage.owner_before(_csImage) && !_csImage.owner_before(_publishedExec->registeredImage) &&
		_csState.status == dserver_cs_status_valid && (_csState.flags & CS_VALID);
}

DarlingServer::ExecRegistration DarlingServer::Process::_registrationLocked() const {
	return {_csState.generation, _activeExecAttempt, _execImageSequence,
		_execPublication ? static_cast<uint32_t>(dserver_code_signing_policy_enforce) :
			static_cast<uint32_t>(_csState.code_signing_policy), _hasSelectedStartupFilesystemLocked(),
		_execReplacementReady, _activeExecImage, _execPublication};
}

DarlingServer::Process::SigningRequest DarlingServer::Process::signingRequest() const {
	std::shared_lock lock(_rwlock);
	return {_registrationLocked(), _imageLaunchRequirement};
}

bool DarlingServer::Process::registerCodeSigningImage(std::shared_ptr<const CodeSigning::Image> image,
	int sourceFD, uint64_t imageOffset, const SigningRequest& request) {
	const auto& observed = request.registration;
	const bool launch = !request.requirement.empty();
	const bool enforce = observed.policy == dserver_code_signing_policy_enforce;
	if (!image || !observed.accepts(sourceFD, imageOffset, enforce, launch)) return false;
	if (observed.publication && (image->state.status != dserver_cs_status_valid ||
		!(image->state.flags & CS_VALID))) return false;

	std::unique_lock lock(_rwlock);
	if (_dead || !observed.current(_registrationLocked()) ||
		request.requirement != _imageLaunchRequirement ||
		(!_csMayRegister && (launch || enforce || image->maySetProcessResponsibility))) return false;

	auto selected = _activeSelectedExec;
	if (observed.selected && observed.attempt) {
		if (!selected || !selected->executable || selected->attempt != observed.attempt ||
			selected->session != _developmentFilesystem || selected->image != observed.source ||
			selected->executable->source() != observed.source) return false;
	} else if (selected) {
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
	if (auto prepared = selected ? selected : _publishedExec) {
		prepared->registeredImage = image;
		prepared->signingGeneration = generation;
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

uintptr_t DarlingServer::Process::mapFile(int fd, size_t pageCount, int protection, uintptr_t addressHint, size_t pageOffset, bool fixed, bool overwrite, bool copyOnWrite) {
	auto thread = _pickS2CThread();

	if (!thread) {
		throw std::system_error(ESRCH, std::generic_category());
	}

	return thread->mapFile(fd, pageCount, protection, addressHint, pageOffset, fixed, overwrite, copyOnWrite);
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

bool DarlingServer::Process::hasLockedMemory() const {
	std::ifstream status("/proc/" + std::to_string(_pid) + "/status");
	std::string line;

	while (std::getline(status, line)) {
		if (line.compare(0, 6, "VmLck:") == 0) {
			return std::strtoull(line.c_str() + 6, nullptr, 10) != 0;
		}
	}
	return true;
};

int DarlingServer::Process::openMappedFile(uint64_t device, uint64_t inode, bool writable, uint64_t& size) const {
	if (isDead()) {
		throw std::system_error(ESRCH, std::generic_category(), "dead process; can't call openMappedFile");
	}

	// The mapping's file can only be found through a descriptor of the process: `/proc/<pid>/map_files` needs a capability.
	// A descriptor is the same file when its device and inode match those of the mapping.
	std::string directory = "/proc/" + std::to_string(_pid) + "/fd";
	DIR* fds = opendir(directory.c_str());
	if (!fds) {
		return -1;
	}

	int result = -1;
	while (struct dirent* entry = readdir(fds)) {
		if (entry->d_name[0] < '0' || entry->d_name[0] > '9') {
			continue;
		}

		std::string path = directory + "/" + entry->d_name;
		struct stat st;
		if (stat(path.c_str(), &st) < 0 || st.st_ino != inode || (((uint64_t)major(st.st_dev) << 32) | minor(st.st_dev)) != device) {
			continue;
		}

		// a new open file description of the same file, not a duplicate of the process's (whose offset and flags are the process's)
		int fd = open(path.c_str(), (writable ? O_RDWR : O_RDONLY) | O_CLOEXEC);
		if (fd < 0) {
			continue;
		}
		if (fstat(fd, &st) < 0 || st.st_size <= 0) {
			close(fd);
			continue;
		}
		size = st.st_size;
		result = fd;
		break;
	}
	closedir(fds);
	return result;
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
	std::shared_ptr<PreparedExec> retiredPendingSelected, retiredActiveSelected, retiredPublished;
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
		_execPublication.reset();
		retiredFilesystem = std::move(_developmentFilesystem);
		retiredMemory = std::move(_imageMemory);
		retiredMemoryCapture = std::move(_replacementImageMemoryCapture);
		retiredPreparation = std::move(_preparedExec);
		retiredPendingSelected = std::move(_pendingSelectedExec);
		retiredActiveSelected = std::move(_activeSelectedExec);
		retiredPublished = std::move(_publishedExec);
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
	attempt([&] {
		int waitStatus = _exitWaitStatus();
		_notifyListeningKqchannels(waitStatus < 0 ? NOTE_EXIT : (NOTE_EXIT | NOTE_EXITSTATUS), waitStatus < 0 ? 0 : waitStatus);
	});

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
	std::unique_lock lock(_rwlock);
	auto* semaphore = std::exchange(_dtapeForkWaitSemaphore, nullptr);
	auto* native = _dtapeTask;
	auto* actions = _discardSpawnExecOptionsLocked();
	lock.unlock();

	if (actions) dtape_spawn_port_actions_destroy(actions);
	if (native) dtape_task_dying(native);
	if (semaphore) dtape_semaphore_destroy(semaphore);
	if (native) dtape_task_release(native);
}

bool DarlingServer::Process::isDead() const {
	std::shared_lock lock(_rwlock);
	return _dead;
};
