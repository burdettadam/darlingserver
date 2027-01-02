#include <sys/ioctl.h>
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <sys/un.h>
#endif
#include <darlingserver/process.hpp>
#include <darlingserver/native-beneath.hpp>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <charconv>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/readable-object.hpp>
#include <darlingserver/recorded-stat-projection.hpp>
#include <darlingserver/readonly-filesystem-protocol.h>
#include <darlingserver/thread.hpp>
#include <darlingserver/server.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/config.hpp>
#include <darlingserver/filesystem-descriptor-lease.hpp>
#include <cerrno>
#include <limits>
#include <new>
#include <system_error>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

static_assert(NativePipe::readAccess == DSERVER_READONLY_FILESYSTEM_ACCESS_READ);
static_assert(NativePipe::writeAccess == DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE);

namespace {
constexpr uint32_t retiredCallerReasons =
	static_cast<uint32_t>(BlockingCancellationReason::StackRetired) |
	static_cast<uint32_t>(BlockingCancellationReason::ThreadDied);

int captureDescriptor(int descriptor, FD& output) {
	int retained;
	do { retained = fcntl(descriptor, F_DUPFD_CLOEXEC, 0); } while (retained < 0 && errno == EINTR);
	if (retained < 0) return -errno;
	output = FD(retained);
	return 0;
}

ReadonlyDescriptorMetadata descriptorMetadata(const RecordedStatus& recorded) {
	return {static_cast<uint32_t>(recorded.metadata.kind), recorded.metadata.uid,
		recorded.metadata.gid, recorded.metadata.mode, recorded.nativeSize, recorded.logicalLinks,
		recorded.metadata.contentRevision};
}

uint32_t nativePipeAccess(int flags) {
	if (flags & O_PATH) return 0;
	if ((flags & O_ACCMODE) == O_RDONLY) return NativePipe::readAccess;
	if ((flags & O_ACCMODE) == O_WRONLY) return NativePipe::writeAccess;
	return 0;
}
}

ReadonlyDescriptorLease::~ReadonlyDescriptorLease() noexcept {
	// Process entry retirement and failed-publication unwinding happen after
	// native locks are released. The Server outlives its Processes/monitors.
	// Foreign writer holders must not keep a retired Process's reader alive.
	if (_registered) Server::sharedInstance().retireMonitor(std::move(_monitor));
}

int Process::_selectedExecAdmissionStatusLocked() const {
	if (int error = _filesystemAdmissionStatusLocked()) return error;
    if (_selectedForkRecord && _selectedForkRecord->supervised) return -EBUSY;
    if (_supervisedForkOrigin && (!_supervisedForkOrigin->finalization ||
            !_supervisedForkOrigin->finalization->committed() || _supervisedForkOrigin->childIdentity != eternalID())) {
        return -EBUSY;
    }
	const ExecRouting::Session session{_hasSelectedStartupFilesystemLocked(),
		_architecture == Architecture::x86_64, _execForkCheckinCompleteLocked(),
		static_cast<bool>(_replacementImageMemoryCapture),
		_csState.code_signing_policy == dserver_code_signing_policy_enforce};
	if (int error = session.status()) return error;
	if (!Config::hasMldrPathOverride() || !_imageMemory ||
		!_imageMemory->matches(eternalID(), _execImageSequence)) return -EOPNOTSUPP;
	if (_pendingSelectedExec || _activeSelectedExec) return -ESTALE;
	return 0;
}

int Process::_inheritedExecSourceStatusLocked(const PreparedExec& selected) const {
    if (selected.inheritedFork != _supervisedForkOrigin) return -ESTALE;
    if (!selected.inheritedFork) return 0;
    if (!selected.inheritedFork->finalization || !selected.inheritedFork->finalization->committed() ||
            selected.inheritedFork->childIdentity != eternalID() ||
            !selected.executable || selected.executable->policy() != ExecutablePrivilegePolicy::OrdinaryOnly ||
            selected.canonicalExecutablePath.empty() || selected.canonicalExecutablePath.front() != '/')
        return -EPERM;
#ifdef DSERVER_SUDO_EXEC_TARGET
    if (selected.canonicalExecutablePath != DSERVER_SUDO_EXEC_TARGET) return -EPERM;
#elif defined(DSERVER_ORDINARY_FORK_TARGET)
    if (selected.canonicalExecutablePath != DSERVER_ORDINARY_FORK_TARGET) return -EPERM;
#elif defined(DSERVER_OBSERVED_USER_COMMAND) && defined(DARLINGSERVER_INIT_PROCESS)
    if (selected.canonicalExecutablePath != DARLINGSERVER_INIT_PROCESS) return -EPERM;
#endif
    return 0;
}

int Process::_selectReadonlyFilesystem(const std::shared_ptr<Thread>& thread,
	const InertPipe::WriterIdentity* writer, ProcessOperation& output, bool directoryProtocol, bool waitForCredentials) {
	ProcessOperation operation;
	if (int error = _selectDevelopmentFilesystem(thread, nullptr, operation, waitForCredentials); error) return error;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		if (directoryProtocol && (!_imageMemory || !_imageMemory->matches(eternalID(), _execImageSequence)))
			return -EOPNOTSUPP;
		if (writer) {
			for (const auto& entry : operation.session->handles) {
				if (!entry.reserved && entry.lease && entry.lease->_pipe->matches(*writer)) {
					operation.object = entry.object;
					operation.description = entry.description;
					if (directoryProtocol) operation.directoryDescription = entry.directoryDescription;
					operation.lease = entry.lease;
					break;
				}
			}
			if (!operation.lease || !operation.object ||
				(!operation.description && !operation.directoryDescription)) return -EBADF;
		}
	}
	output = std::move(operation);
	return 0;
}

int Process::readonlyFilesystemStatus(const std::shared_ptr<Thread>& thread) {
	ProcessOperation operation;
	return _selectReadonlyFilesystem(thread, nullptr, operation);
}

int Process::readonlyFilesystemCapabilities(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup, uint32_t& capabilities) {
	FilesystemPeer peer;
	if (int error = _filesystemPeer(thread, startup, peer); error) return error;
	if (peer == FilesystemPeer::DevelopmentStat) {
		capabilities = DSERVER_READONLY_FILESYSTEM_CAP_DEVELOPMENT_PATH_STAT;
		return 0;
	}
	if (peer == FilesystemPeer::Managed) {
		ProcessOperation operation;
		if (int error = _selectReadonlyFilesystem(thread, nullptr, operation, false, false); error) return error;
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
        if (_terminalPin && _terminalOwner==eternalID() && _terminalImage.lock()==_imageMemory && _imageMemory &&
            _execImageSequence==1 && operation.credentials.effectiveUid==0)
            capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_ASSIGNED_TTY;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        if ((capabilities & DSERVER_READONLY_FILESYSTEM_CAP_ASSIGNED_TTY) &&
            operation.session->startupIdentity && _assignedTerminalLocked(thread, operation))
            capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_TERMINAL_PREPARE;
#endif
		if (_imageMemory && _imageMemory->matches(eternalID(), _execImageSequence)) {
			if (operation.session->startupIdentity)
				capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_SESSION_PTY |
					DSERVER_READONLY_FILESYSTEM_CAP_SESSION_ACCOUNTING;
			capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_GUEST_READ_DELIVERY |
				DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS;
			if (_architecture == Architecture::x86_64)
				capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_ENUMERATION |
					DSERVER_READONLY_FILESYSTEM_CAP_PATH_QUERIES |
					DSERVER_READONLY_FILESYSTEM_CAP_EXEC_PREPARE;
			if (thread->id() == id() && thread->nsid() == nsid() && !_selectedExecAdmissionStatusLocked())
				capabilities |= DSERVER_READONLY_FILESYSTEM_CAP_MANAGED_EXEC |
					DSERVER_READONLY_FILESYSTEM_CAP_EXEC_STARTUP;
		}
	} else if (peer == FilesystemPeer::Native) {
		// Legacy callers can negotiate the appended dispatcher without being
		// told that managed open/read or descriptor operations were admitted.
		capabilities = DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH |
			DSERVER_READONLY_FILESYSTEM_CAP_CWD | DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH |
			DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH;
	} else return -EOPNOTSUPP;
	return 0;
}

int Process::_selectReadonlyFilesystemDescriptor(const std::shared_ptr<Thread>& thread, int descriptor,
	FD& captured, ProcessOperation& output) {
	if (int error = captureDescriptor(descriptor, captured); error) return error;
	InertPipe::WriterIdentity writer;
	if (int error = InertPipe::inspectWriter(captured.fd(), writer); error) return error;
	return _selectReadonlyFilesystem(thread, &writer, output);
}

int Process::_commitReadonlyFilesystemDescription(const ProcessOperation& operation,
	RegularOpenDescription::PreparedOperation& prepared) {
	if (operation.description.get() != &prepared._description) return -EBADF;
	// The description lock is acquired first, outside Process/Thread locks.
	// No other Process path waits for that lock while retaining these locks.
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(operation.thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
	prepared.commit();
	return 0;
}

int Process::readonlyFilesystemClassify(const std::shared_ptr<Thread>& thread, int descriptor,
	ReadonlyDescriptorDisposition& output) {
	FD captured;
	if (int error = captureDescriptor(descriptor, captured); error) return error;
	const int flags = fcntl(captured.fd(), F_GETFL);
	if (flags < 0) return -errno;
	struct stat status{};
	if (fstat(captured.fd(), &status) != 0) return -errno;
	if (!thread) return -ESRCH;
	const bool fifo = S_ISFIFO(status.st_mode);
	const InertPipe::WriterIdentity writer{status.st_dev, status.st_ino};
	std::shared_ptr<NativePipe> nativePipe;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _filesystemAdmissionStatusLocked(); error) return error;
		if (!_filesystemThreadMatchesLocked(thread, thread->eternalID())) return -ESRCH;
		if (!fifo) {
			output = ReadonlyDescriptorDisposition::Native;
			return 0;
		}
		bool owned = false;
		if (_developmentFilesystem) {
			for (const auto& entry : _developmentFilesystem->handles) {
				if (!entry.reserved && entry.nativePipe && entry.nativePipe->matches(status.st_dev, status.st_ino)) {
					// Preserve the older whole-pipe classifier for pipes created
					// by its existing RPC. Startup grants contain one direction.
					if (entry.nativePipeAccess != (NativePipe::readAccess | NativePipe::writeAccess)) {
						const auto access = nativePipeAccess(flags);
						if (!access || !(entry.nativePipeAccess & access)) return -EBADF;
					}
					nativePipe = entry.nativePipe;
					break;
				}
				if (!entry.reserved && entry.lease && entry.lease->_pipe->matches(writer)) {
					owned = true;
					break;
				}
			}
		}
		// Only server-created ordinary pipes have positive native provenance.
		// An absent record, foreign lease or reopened managed endpoint never
		// authorizes native fallback. A managed lease still requires its writer.
		if (!nativePipe && (!owned || (flags & O_ACCMODE) != O_WRONLY || (flags & O_PATH))) return -EBADF;
	}
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nativePipe ? nullptr : &writer, operation); error) return error;
	operation.nativePipe = std::move(nativePipe);
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		output = operation.nativePipe ? ReadonlyDescriptorDisposition::Native : ReadonlyDescriptorDisposition::Managed;
	}
	return 0;
}

// Only the disposable supervisor's private, single-user accounting file.
// No creation, truncation, caller-supplied name or privileged guest access.
static int sessionAccountingFile(const OperationCredentials& ids, bool writable, FD& output) {
	const uid_t owner = geteuid();
	const gid_t group = getegid();
	if (!owner || !group || owner != getuid() || group != getgid() ||
			ids.realUid != owner || ids.effectiveUid != owner ||
			ids.realGid != group || ids.effectiveGid != group) return -EPERM;
	FD root(open("/", O_DIRECTORY | O_PATH | O_CLOEXEC));
	if (!root) return -errno;
	int fd = NativePath::beneath(root.fd(), "run/darling/accounting", O_DIRECTORY | O_PATH, false);
	if (fd < 0) return fd;
	FD directory(fd);
	struct statfs fs{};
	struct stat mount{}, parent{}, info{};
	if (fstatfs(fd, &fs) || fstat(fd, &mount) || lstat("/run/darling", &parent)) return -errno;
	if (fs.f_type != TMPFS_MAGIC || mount.st_dev == parent.st_dev ||
			!S_ISDIR(parent.st_mode) || parent.st_uid || (parent.st_mode & 0022) ||
			mount.st_uid || (mount.st_mode & 07777) != 0711) return -EPERM;
	fd = NativePath::beneath(directory.fd(), "utmpx", (writable ? O_RDWR : O_RDONLY) | O_NONBLOCK);
	if (fd < 0) return fd;
	FD pending(fd);
	if (fstat(fd, &info)) return -errno;
	if (!S_ISREG(info.st_mode) || info.st_dev != mount.st_dev || info.st_nlink != 1 ||
			info.st_uid != owner || info.st_gid != group || (info.st_mode & 07777) != 0600) return -EPERM;
	if (fcntl(fd, F_SETFL, 0)) return -errno;
	output = std::move(pending);
	return 0;
}

int Process::openSessionAccounting(const std::shared_ptr<Thread>& thread, bool writable, FD& output) {
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation, true); error) return error;
	FD pending;
	if (int error = sessionAccountingFile(operation.credentials, writable, pending)) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
	output = std::move(pending);
	return 0;
}

bool Process::_assignedTerminalLocked(const std::shared_ptr<Thread>& thread, const ProcessOperation& operation) const {
    return _terminalPin && _terminalOwner==eternalID() && _terminalImage.lock()==_imageMemory &&
            _imageMemory && _imageMemory->matches(eternalID(),1) && _execImageSequence==1 &&
            thread->id()==id() && thread->nsid()==nsid() && !_supervisedForkOrigin &&
            _forkCheckinState==ForkCheckinState::NotForkChild && !_selectedExecAdmissionStatusLocked() &&
            !_readonlyFilesystemPublicationStatusLocked(operation) && !_selectedForkRecord;
}

int Process::openSessionPty(const std::shared_ptr<Thread>& thread, uint32_t number, bool metadataOnly, FD& output,
    uint32_t* guestUid, uint64_t device, uint64_t inode, uint32_t requestedUid, uint32_t requestedGid) {
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation, true); error) return error;
	const uid_t owner = geteuid();
	if (!operation.session->startupIdentity || !owner || owner != getuid() ||
        operation.credentials.realUid!=owner) return -EPERM;
    const bool assigned=number==DSERVER_SESSION_PTY_ASSIGNED;
    const bool restricted=operation.credentials.effectiveUid!=owner;
    const bool master=number==DSERVER_SESSION_PTY_MASTER;
    const bool allocating=restricted && master && !metadataOnly;
    if ((assigned && (!restricted || metadataOnly)) || (restricted && operation.credentials.effectiveUid!=0))
        return -EPERM;
    const auto& session = *operation.session->startupIdentity;
    // Device numbers are selectors only. A mutation is confined to the
    // live command pin and can only take the verified effective identity.
    if (guestUid && (!restricted || assigned || master || !metadataOnly ||
        requestedGid != UINT32_MAX || (requestedUid != UINT32_MAX &&
        requestedUid != operation.credentials.effectiveUid))) return -EPERM;
    decltype(_terminalPin) pin, assignedPin, command;
    if (restricted) {
        std::shared_lock lock(_rwlock,std::defer_lock);
        std::shared_lock threadLock(thread->_rwlock,std::defer_lock);
        std::lock(lock,threadLock);
        if (!_assignedTerminalLocked(thread, operation)) return -EPERM;
        assignedPin=_terminalPin;
        if (assignedPin != session.input) return -ESTALE;
        std::lock_guard terminalLock(session.terminalLock);
        command=session.command;
        if (assigned) {
            pin=assignedPin;
            number=pin->second;
            if (number>=DSERVER_SESSION_PTY_ASSIGNED) return -EPERM;
        } else if (allocating) {
            if (command) return -EBUSY;
        } else {
            if (!command || (!master && (number!=command->second || number==assignedPin->second))) return -EPERM;
            if (!master) pin=command;
        }
    }
        // Only the supervisor's per-session devpts instance is eligible. Never
	// resolve a guest-supplied pathname or fall back to the host multiplexer.
	FD root(open("/", O_DIRECTORY | O_PATH | O_CLOEXEC));
	if (!root) return -errno;
	int fd = NativePath::beneath(root.fd(), "run/darling/pts", O_DIRECTORY | O_PATH, false);
	if (fd < 0) return fd;
	FD directory(fd);
	struct statfs fs{};
	struct stat mount{}, inherited{};
	if (fstatfs(fd, &fs) || fstat(fd, &mount) || lstat("/dev/pts", &inherited)) return -errno;
	if (fs.f_type != DEVPTS_SUPER_MAGIC || mount.st_dev == inherited.st_dev ||
			mount.st_uid || (mount.st_mode & 0022)) return -EPERM;
	char name[12] = "ptmx";

	if (!master) {
		auto result = std::to_chars(name, name + sizeof(name) - 1, number);
		if (result.ec != std::errc{}) return -EINVAL;
		*result.ptr = 0;
	}
	fd = NativePath::beneath(directory.fd(), name, metadataOnly ? O_PATH : O_RDWR | O_NOCTTY);
	if (fd < 0) return fd;
	FD pending(fd);
	struct stat info{};
	if (fstat(fd, &info)) return -errno;
	if (!S_ISCHR(info.st_mode) || info.st_dev != mount.st_dev ||
			(!master && (info.st_uid != owner || (info.st_mode & 0777) != 0600))) return -EPERM;
	decltype(_terminalPin) created;
    if (restricted) {
        if (getsid(id())!=id() || getpgid(id())!=id() || fcntl(fd,F_GETFD)!=FD_CLOEXEC) return -ESTALE;
        struct stat initial{};
        if (fstat(assignedPin->first.fd(),&initial) || !initial.st_nlink || initial.st_dev!=mount.st_dev) return -ESTALE;
        if (allocating) {
            unsigned index=0;
            if (ioctl(fd,TIOCGPTN,&index)) return -errno;
            if (index==assignedPin->second || index>=DSERVER_SESSION_PTY_ASSIGNED) return -ESTALE;
            char node[12]{};
            auto result=std::to_chars(node,node+sizeof(node)-1,index);
            if (result.ec!=std::errc{}) return -EINVAL;
            int ref=NativePath::beneath(directory.fd(),node,O_PATH);
            if (ref<0) return ref;
            FD replica(ref);
            struct stat st{};
            if (fstat(ref,&st) || !st.st_nlink || st.st_dev!=mount.st_dev || st.st_ino==initial.st_ino ||
                st.st_rdev==initial.st_rdev || !S_ISCHR(st.st_mode) || st.st_uid!=owner ||
                (st.st_mode&0777)!=0600 || fcntl(ref,F_GETFD)!=FD_CLOEXEC) return -EPERM;
            try { created=std::make_shared<const std::pair<FD,unsigned>>(std::move(replica),index); }
            catch(const std::bad_alloc&) { return -ENOMEM; }
        } else if (pin) {
            struct stat st{};
            if (fstat(pin->first.fd(),&st) || !st.st_nlink || !info.st_nlink || st.st_dev!=info.st_dev || st.st_ino!=info.st_ino ||
                st.st_rdev!=info.st_rdev || st.st_mode!=info.st_mode || st.st_uid!=info.st_uid ||
                st.st_gid!=info.st_gid) return -ESTALE;
        } else if (!master || !metadataOnly) return -EPERM;
    }
    std::unique_lock lock(_rwlock, std::defer_lock);
    std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
    std::lock(lock, threadLock);
    if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
    std::lock_guard terminalLock(session.terminalLock);
    if (!restricted && !master &&
        ((session.input && session.input->second == number) ||
         (session.command && session.command->second == number))) return -EACCES;
    if (guestUid && (device != info.st_dev || inode != info.st_ino)) return -ESTALE;
    if (restricted) {
        if (!_assignedTerminalLocked(thread, operation) || assignedPin!=_terminalPin || command!=session.command ||
            !_dtapeTask || !dtape_task_try_lock_credentials(_dtapeTask)) return -ESTALE;
        dtape_fork_credentials_t current{};
        bool tainted=false;
        dtape_task_copy_fork_credentials_locked(_dtapeTask,&current,&tainted);
        bool matches=tainted && current.ids.real_uid==owner && current.ids.effective_uid==0 &&
            current.ids.real_gid==operation.credentials.realGid && current.ids.effective_gid==operation.credentials.effectiveGid;
        if (matches) {
            if (created) session.command=std::move(created);
            if (guestUid) {
                if (requestedUid != UINT32_MAX) session.commandUid=current.ids.effective_uid;
                *guestUid=session.commandUid.value_or(UINT32_MAX);
            } else {
                output=std::move(pending);
            }
        }
        dtape_task_unlock_credentials(_dtapeTask);
        return matches ? 0 : -EPERM;
    }
    output = std::move(pending);
	return 0;
}

int Process::createNativePipe(const std::shared_ptr<Thread>& thread, FD& reader, FD& writer) {
	if (&reader == &writer) return -EINVAL;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation); error) return error;
	size_t slot; uint64_t serial;
	if (int error = _reserveDevelopmentHandle(operation, slot, serial); error) return error;
	FD pendingReader, pendingWriter;
	std::shared_ptr<NativePipe> nativePipe;
	int status = 0;
	try { nativePipe = NativePipe::create(pendingReader, pendingWriter); }
	catch (const std::bad_alloc&) { status = -ENOMEM; }
	catch (const std::system_error& error) { status = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { status = -EIO; }
	DevelopmentHandle internal;
	status = _completeDevelopmentHandle(operation, slot, serial, {}, {}, false, status, internal, {}, std::move(nativePipe));
	if (status) return status;
	// Only the O_PATH identity remains in the Process table. There is no
	// reader/writer monitor and no claim that HUP identifies the last inode
	// reference. This bounded slot survives selected exec and is retired with
	// the Process; closing either native alias does not retain an endpoint here.
	reader = std::move(pendingReader);
	writer = std::move(pendingWriter);
	return 0;
}

int Process::readonlyFilesystemOpen(const std::shared_ptr<Thread>& thread, const std::string& absolutePath,
	FD& writer, ReadonlyDescriptorMetadata& metadata, PathFinalSymlink finalSymlink) {
	return _readonlyFilesystemOpen(thread, absolutePath, writer, metadata, finalSymlink, false);
}

int Process::readonlyFilesystemOpenCwd(const std::shared_ptr<Thread>& thread, const std::string& path,
	FD& writer, ReadonlyDescriptorMetadata& metadata, PathFinalSymlink finalSymlink) {
	return _readonlyFilesystemOpen(thread, path, writer, metadata, finalSymlink, true);
}

int Process::_prepareReadonlyFilesystemLease(FD& writer, std::shared_ptr<ReadonlyDescriptorLease>& lease) {
	try {
		auto pipe = InertPipe::create(writer);
		lease = std::shared_ptr<ReadonlyDescriptorLease>(new ReadonlyDescriptorLease(std::move(pipe)));
		std::weak_ptr<Process> owner = shared_from_this();
		std::weak_ptr<ReadonlyDescriptorLease> weakLease = lease;
		lease->_monitor = std::make_shared<Monitor>(lease->_pipe->reader(), Monitor::Event::HangUp,
			false, false, [owner, weakLease](std::shared_ptr<Monitor>, Monitor::Event events) {
				if (!(events & Monitor::Event::HangUp)) return;
				auto process = owner.lock();
				auto retained = weakLease.lock();
				if (process && retained) process->_retireReadonlyFilesystemLease(retained);
			});
		Server::sharedInstance().addMonitor(lease->_monitor);
		lease->_registered = true;
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	catch (const std::system_error& error) { return error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (const std::length_error&) { return -EOVERFLOW; }
}

int Process::_inheritReadonlyFilesystemLease(const std::shared_ptr<ReadonlyDescriptorLease>& source,
	std::shared_ptr<ReadonlyDescriptorLease>& lease) {
	if (!source || !source->_pipe) return -EBADF;
	std::weak_ptr<Process> owner = weak_from_this();
	if (owner.expired()) return -ESRCH;
	try {
		// The kernel writer identity and open description are inherited, but
		// each Process must reap its own table. A distinct reader descriptor
		// lets epoll track the child's monitor independently of the parent's.
		FD reader(fcntl(source->_pipe->reader()->fd(), F_DUPFD_CLOEXEC, 0));
		if (reader.fd() < 0) return -errno;
		auto watchedReader = std::make_shared<FD>(std::move(reader));
		auto pending = std::shared_ptr<ReadonlyDescriptorLease>(new ReadonlyDescriptorLease(source->_pipe));
		std::weak_ptr<ReadonlyDescriptorLease> weakLease = pending;
		pending->_monitor = std::make_shared<Monitor>(std::move(watchedReader), Monitor::Event::HangUp,
			false, false, [owner, weakLease](std::shared_ptr<Monitor>, Monitor::Event events) {
				if (!(events & Monitor::Event::HangUp)) return;
				auto process = owner.lock();
				auto retained = weakLease.lock();
				if (process && retained) process->_retireReadonlyFilesystemLease(retained);
			});
		Server::sharedInstance().addMonitor(pending->_monitor);
		pending->_registered = true;
		lease = std::move(pending);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	catch (const std::system_error& error) { return error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (const std::length_error&) { return -EOVERFLOW; }
}

int Process::_readonlyFilesystemOpen(const std::shared_ptr<Thread>& thread, const std::string& path,
	FD& writer, ReadonlyDescriptorMetadata& metadata, PathFinalSymlink finalSymlink, bool allowRelative) {
	if (finalSymlink != PathFinalSymlink::Follow && finalSymlink != PathFinalSymlink::Reject) return -EINVAL;
	if (path.size() >= readonlyDescriptorPathCapacity) return -ENAMETOOLONG;
	if (path.empty() || (!allowRelative && path.front() != '/') || path.find('\0') != std::string::npos) return -EINVAL;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation); error) return error;
	size_t slot; uint64_t serial;
	if (int error = _reserveDevelopmentHandle(operation, slot, serial); error) return error;

	FD pendingWriter;
	RecordedReference opened;
	RecordedStatus recorded;
	std::shared_ptr<RegularOpenDescription> description;
	std::shared_ptr<ReadonlyDescriptorLease> lease;
	int status = _prepareFilesystemOpen(operation, path, DataAccess::Read, nullptr, opened, description, finalSymlink);
	try {
		if (!status) status = operation.session->authority.status(opened, recorded);
		if (!status && recorded.metadata.kind != Records::Kind::Regular) status = -EOPNOTSUPP;
		if (!status) status = _prepareReadonlyFilesystemLease(pendingWriter, lease);
	} catch (const std::bad_alloc&) { status = -ENOMEM; }
	catch (const std::system_error& error) { status = -error.code().value(); }
	catch (const std::length_error&) { status = -EOVERFLOW; }

	DevelopmentHandle internal;
	// The returned alias starts CLOEXEC; the client can set its own descriptor
	// flag or duplicate it. The shared lease survives selected exec while any
	// writer remains, and its existing monitor retires the final-writer close.
	status = _completeDevelopmentHandle(operation, slot, serial, std::move(opened), std::move(description),
		false, status, internal, lease);
	if (status) return status;
	writer = std::move(pendingWriter);
	metadata = descriptorMetadata(recorded);
	return 0;
}

int Process::_selectReadonlyFilesystemNode(const std::shared_ptr<Thread>& thread, int descriptor,
	FD& captured, ProcessOperation& output, bool requireDirectory, bool waitForCredentials) {
	if (int error = captureDescriptor(descriptor, captured); error) return error;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation, true, waitForCredentials); error) return error;
	struct stat observed{};
	const int flags = fcntl(captured.fd(), F_GETFL);
	if (flags < 0 || fstat(captured.fd(), &observed) < 0) return -errno;
	if (!S_ISFIFO(observed.st_mode) || (flags & O_PATH)) return -EBADF;
	const InertPipe::WriterIdentity writer{observed.st_dev, observed.st_ino};
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		for (const auto& entry : operation.session->handles) {
			if (entry.reserved) continue;
			if (entry.nativePipe && entry.nativePipe->matches(observed.st_dev, observed.st_ino)) {
				const auto access = nativePipeAccess(flags);
				if (!access || !(entry.nativePipeAccess & access)) return -EBADF;
				operation.nativePipe = entry.nativePipe;
				operation.nativePipeAccess = access;
				break;
			}
			if (entry.lease && entry.lease->_pipe->matches(writer)) {
				if ((flags & O_ACCMODE) != O_WRONLY) return -EBADF;
				operation.object = entry.object;
				operation.description = entry.description;
				operation.directoryDescription = entry.directoryDescription;
				operation.lease = entry.lease;
				break;
			}
		}
		if (!operation.nativePipe && (!operation.lease || !operation.object ||
			(bool(operation.description) == bool(operation.directoryDescription)))) return -EBADF;
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		if (requireDirectory && !operation.directoryDescription) return -ENOTDIR;
	}
	output = std::move(operation);
	return 0;
}

int Process::readonlyFilesystemOpenPath(const std::shared_ptr<Thread>& thread, const std::string& path,
	uint32_t options, PathFinalSymlink policy, FD& writer, ReadonlyDescriptorMetadata& metadata) {
	return _readonlyFilesystemOpenNode(thread, path, nullptr, options, policy, writer, metadata);
}

int Process::readonlyFilesystemOpenAt(const std::shared_ptr<Thread>& thread, int directory, const std::string& path,
	uint32_t options, PathFinalSymlink policy, FD& writer, ReadonlyDescriptorMetadata& metadata) {
	return _readonlyFilesystemOpenNode(thread, path, &directory, options, policy, writer, metadata);
}

int Process::_readonlyFilesystemOpenNode(const std::shared_ptr<Thread>& thread, const std::string& path,
	const int* directory, uint32_t options, PathFinalSymlink policy, FD& writer, ReadonlyDescriptorMetadata& metadata) {
	if ((options & ~(DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY | DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK)) ||
		(policy != PathFinalSymlink::Follow && policy != PathFinalSymlink::Reject)) return -EINVAL;
	if (path.size() >= readonlyDescriptorPathCapacity) return -ENAMETOOLONG;
	if (path.empty() || path.find('\0') != std::string::npos) return -EINVAL;
	const bool relativeDirectory = directory && path.front() != '/';
	FD captured;
	ProcessOperation operation;
	int error = relativeDirectory ? _selectReadonlyFilesystemNode(thread, *directory, captured, operation, true) :
		_selectReadonlyFilesystem(thread, nullptr, operation, true);
	if (error) return error;
	size_t slot; uint64_t serial;
	if ((error = _reserveDevelopmentHandle(operation, slot, serial))) return error;
	RecordedReference opened;
	RecordedStatus recorded;
	FD pendingWriter;
	std::shared_ptr<RegularOpenDescription> description;
	std::shared_ptr<DirectoryOpenDescription> directoryDescription;
	std::shared_ptr<ReadonlyDescriptorLease> lease;
	int status = 0;
	try {
		PathResolver resolver(operation.context);
		PathSelection selected;
		ResolveOptions resolveOptions; resolveOptions.finalSymlink = policy;
		status = resolver.resolve(path, operation.credentials, resolveOptions, selected,
			relativeDirectory ? &operation.object : nullptr);
		if (!status) status = operation.session->authority.status(selected.object, recorded);
		if (!status && (options & DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY) &&
			recorded.metadata.kind != Records::Kind::Directory) status = -ENOTDIR;
		if (!status && recorded.metadata.kind == Records::Kind::Directory) {
			status = operation.session->authority.openDirectoryRetained(selected.object, operation.credentials, opened);
			if (!status) {
				directoryDescription = std::shared_ptr<DirectoryOpenDescription>(new DirectoryOpenDescription);
				directoryDescription->_nonblocking = options & DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK;
			}
		} else if (!status && recorded.metadata.kind == Records::Kind::Regular) {
			status = RegularOpenDescription::prepare(DataAccess::Read, description);
			if (!status) status = resolver.openSelected(selected, operation.credentials, DataAccess::Read, opened);
			if (!status) {
				description->bind(operation.session->authority, opened);
				description->_nonblocking = options & DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK;
			}
		} else if (!status) status = -EOPNOTSUPP;
		if (!status) status = _prepareReadonlyFilesystemLease(pendingWriter, lease);
	} catch (const std::bad_alloc&) { status = -ENOMEM; }
	catch (const std::system_error& exception) { status = exception.code().value() > 0 ? -exception.code().value() : -EIO; }
	catch (const std::length_error&) { status = -EOVERFLOW; }
	DevelopmentHandle internal;
	status = _completeDevelopmentHandle(operation, slot, serial, std::move(opened), std::move(description),
		false, status, internal, lease, {}, std::move(directoryDescription));
	if (status) return status;
	writer = std::move(pendingWriter);
	metadata = descriptorMetadata(recorded);
	return 0;
}

int Process::readonlyFilesystemStatAt(const std::shared_ptr<Thread>& thread, int directory,
	const std::string& path, PathFinalSymlink policy, darling_recorded_path_stat& output) {
	if (policy != PathFinalSymlink::Follow && policy != PathFinalSymlink::Retain) return -EINVAL;
	if (path.size() >= readonlyDescriptorPathCapacity) return -ENAMETOOLONG;
	if (path.empty() || path.find('\0') != std::string::npos) return -EINVAL;
	ProcessOperation operation; FD captured;
	const bool relative = path.front() != '/';
	int error = relative ? _selectReadonlyFilesystemNode(thread, directory, captured, operation, true) :
		_selectReadonlyFilesystem(thread, nullptr, operation, true);
	if (error) return error;
	RecordedStatus recorded; darling_recorded_path_stat candidate{};
	if ((error = PathResolver(operation.context).status(path, operation.credentials, policy, recorded,
		relative ? &operation.object : nullptr))) return error;
	if ((error = recordedPathStat(recorded, candidate))) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
	if ((error = _readonlyFilesystemPublicationStatusLocked(operation))) return error;
	output = candidate;
	return 0;
}

int Process::_selectReadonlyFilesystemPathQuery(const std::shared_ptr<Thread>& thread,
	const std::string& path, const int* directory, FD& captured, ProcessOperation& output, bool waitForCredentials) {
	if (path.size() >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) return -ENAMETOOLONG;
	if (path.empty()) return -ENOENT;
	if (path.find('\0') != std::string::npos) return -EINVAL;
	// Only a relative explicit anchor consumes a descriptor. Absolute paths
	// and retained Process/Thread cwd queries never inspect an unused dirfd.
	return directory && path.front() != '/' ?
		_selectReadonlyFilesystemNode(thread, *directory, captured, output, true, waitForCredentials) :
		_selectReadonlyFilesystem(thread, nullptr, output, true, waitForCredentials);
}

int Process::readonlyFilesystemReadlink(const std::shared_ptr<Thread>& thread, const std::string& path,
	const int* directory, uint32_t requested, std::string& output) {
	if (requested > DSERVER_READONLY_FILESYSTEM_READLINK_LIMIT) return -EINVAL;
	ProcessOperation operation; FD captured;
	int error = _selectReadonlyFilesystemPathQuery(thread, path, directory, captured, operation);
	if (error) return error;
	std::string candidate;
	if ((error = PathResolver(operation.context).readlink(path, operation.credentials, candidate,
		directory && path.front() != '/' ? &operation.object : nullptr))) return error;
	// A zero count still resolves the retained final link. No terminator is
	// added, and truncation never changes a description or directory cursor.
	if (candidate.size() > DSERVER_READONLY_FILESYSTEM_READLINK_LIMIT) return -ENAMETOOLONG;
	if (candidate.size() > requested) candidate.resize(requested);
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
	if ((error = _readonlyFilesystemPublicationStatusLocked(operation))) return error;
	output = std::move(candidate);
	return 0;
}

int Process::readonlyFilesystemAccess(const std::shared_ptr<Thread>& thread, const std::string& path,
	const int* directory, int mask, CredentialBasis basis, PathFinalSymlink policy) {
	if ((mask & ~7) || (basis != CredentialBasis::Real && basis != CredentialBasis::Effective) ||
		(policy != PathFinalSymlink::Follow && policy != PathFinalSymlink::Retain)) return -EINVAL;
	ProcessOperation operation; FD captured;
	int error = _selectReadonlyFilesystemPathQuery(thread, path, directory, captured, operation);
	if (error) return error;
	if ((error = PathResolver(operation.context).access(path, operation.credentials, mask,
		directory && path.front() != '/' ? &operation.object : nullptr, basis, policy))) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
	return _readonlyFilesystemPublicationStatusLocked(operation);
}

int Process::readonlyFilesystemPrepareExec(std::shared_ptr<Thread> thread, std::string&& path,
	FD& image, uint64_t& imageSize) {
	ProcessOperation operation; FD unused;
	int error = _selectReadonlyFilesystemPathQuery(thread, path, nullptr, unused, operation, false);
	if (error) return error;
	struct Preparation {
		ProcessOperation operation;
		std::shared_ptr<ReplacementImageMemoryCapture> supervisor;
        std::shared_ptr<const SupervisedForkOrigin> inheritedFork;
        std::string canonicalPath;
		std::string path;
		std::shared_ptr<const ExecutableImage> image;
		int error = 0;
	};
	auto publicationStatus = [](Process& process, const Preparation& work,
		const BlockingCancellation* cancellation) {
		std::shared_lock lock(process._rwlock, std::defer_lock);
		std::shared_lock threadLock(work.operation.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		int error = process._readonlyFilesystemPublicationStatusLocked(work.operation);
        if (!error && (work.inheritedFork != process._supervisedForkOrigin ||
                (work.inheritedFork && (!work.inheritedFork->finalization ||
                    !work.inheritedFork->finalization->committed() || work.inheritedFork->childIdentity != process.eternalID()))))
            error = -ESTALE;
		const bool requested = cancellation && cancellation->cancellationRequested();
		if (!error && requested && (cancellation->cancellationReasons() & retiredCallerReasons)) error = -ESRCH;
		return error;
	};
	// Copying and hashing a bounded image may block. The selected operation
	// retains its immutable authority and credentials without a Process lock.
	auto work = std::make_shared<Preparation>();
	{
		std::shared_lock lock(_rwlock);
		if (_architecture != Architecture::x86_64) return -EOPNOTSUPP;
        work->inheritedFork = _supervisedForkOrigin;
        if ((work->inheritedFork || (_selectedForkRecord && _selectedForkRecord->supervised)) &&
                (error = _selectedExecAdmissionStatusLocked())) return error;
		if (thread->id() != id() || thread->nsid() != nsid()) return -EOPNOTSUPP;
		// Only a selected, immutable startup session with the independently
		// enrolled escrow can stage a restricted candidate. Checkout still
		// requires its own admission. Staging cannot issue credentials.
		if (operation.session && ExecStandardDescriptors::sameOwner(operation.session, _developmentFilesystem) &&
			operation.session->startupIdentity && operation.session->startupNull &&
			_csState.code_signing_policy == dserver_code_signing_policy_enforce &&
			_replacementImageMemoryCapture && _replacementImageMemoryCapture->standardObservationEnabled() &&
			_replacementImageMemoryCapture->standardDispositionEnabled() &&
			_replacementImageMemoryCapture->standardPlanEscrowEnabled())
			work->supervisor = _replacementImageMemoryCapture;
	}
	work->operation = std::move(operation);
	work->path = std::move(path);
	operation = ProcessOperation{};
	// path aliases the caller's string, so even its moved-from allocation
	// is gone before this call can suspend the entire microthread stack.
	std::string{}.swap(path);
	thread.reset();
	auto* result = work.get();
	BlockingWorkOptions options;
	options.provenance.processIdentity = eternalID();
	options.provenance.threadIdentity = result->operation.threadIdentity;
	options.provenance.imageSequence = result->operation.imageSequence;
	options.provenance.execSequence = result->operation.execSequence;
	options.provenance.phase = BlockingWorkPhase::ExecPreparation;
	options.provenance.kind = BlockingWorkKind::PrepareExec;
	options.cancellationDomain = result->operation.blockingDomain;
	auto submission = Thread::submitBlocking(std::move(options),
		[process = shared_from_this(), work = std::move(work), publicationStatus](const BlockingCancellation& cancellation) {
		try {
			auto status = [&] { return publicationStatus(*process, *work, &cancellation); };
			if ((work->error = status())) return;
			NativeWorkContext context([cancellation]() noexcept { return cancellation.retirementRequested(); });
			PathSelection selected;
			const auto resolved = PathResolver(work->operation.context).resolve(context, work->path,
				work->operation.credentials, {}, selected);
			if ((work->error = Process::_nativeWorkStatus(resolved, status()))) return;
			auto& authority = work->operation.session->authority;
            if (work->inheritedFork) {
                // Report the exact retained names in the same immutable image
                // authority used for executable sealing, including link resolution.
                if (!selected.hasNamedLeaf()) { work->error = -EPERM; return; }
                if ((work->error = authority.directoryPath(selected.parent, PathResolver::maxPathBytes,
                        work->canonicalPath))) return;
                if (work->canonicalPath != "/") work->canonicalPath += '/';
                work->canonicalPath += selected.name;
#ifdef DSERVER_SUDO_EXEC_TARGET
                if (work->canonicalPath != DSERVER_SUDO_EXEC_TARGET) { work->error = -EPERM; return; }
#elif defined(DSERVER_ORDINARY_FORK_TARGET)
                if (work->canonicalPath != DSERVER_ORDINARY_FORK_TARGET) { work->error = -EPERM; return; }
#endif
            }
			const auto outcome = work->supervisor && !work->inheritedFork ?
				authority.prepareSupervisedExecutableImage(context, selected.object, work->operation.credentials,
					DSERVER_READONLY_FILESYSTEM_EXEC_IMAGE_LIMIT, work->image) :
				authority.prepareExecutableImage(context, selected.object, work->operation.credentials,
					DSERVER_READONLY_FILESYSTEM_EXEC_IMAGE_LIMIT, work->image);
			work->error = Process::_nativeWorkStatus(outcome, status());
		} catch (const std::bad_alloc&) { work->error = -ENOMEM; }
		catch (const std::system_error& error) { work->error = error.code().value() > 0 ? -error.code().value() : -EIO; }
		catch (...) { work->error = -EIO; }
	});
	if (!submission.completed()) {
		if (int error = publicationStatus(*this, *result, nullptr)) return error;
	}
	// Refusal keeps the selected inputs alive until the recheck has unlocked.
	// A current selection preserves the exception before any result is read.
	auto completed = std::move(submission).completion();
	if (result->error) return result->error;
	if (completed.cancellationRequested()) {
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(result->operation.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if ((error = _readonlyFilesystemPublicationStatusLocked(result->operation))) return error;
		if (completed.cancellationReasons() & retiredCallerReasons) return -ESRCH;
	}
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
	// Only the fixed first command may enter restricted preparation.
	// The service independently verifies its installed payload at Admit.
	if (result->image->policy() == ExecutablePrivilegePolicy::RestrictedCandidate &&
		(!result->supervisor || !result->supervisor->holdsCompletion() ||
			result->operation.execSequence || result->operation.imageSequence ||
			result->path != DARLINGSERVER_INIT_PROCESS)) return -EPERM;
#endif
	auto admitted = std::make_shared<PreparedExec>();
	admitted->executable = std::move(result->image);
	admitted->image = admitted->executable->source();
	admitted->session = result->operation.session;
    admitted->inheritedFork = result->inheritedFork;
    admitted->canonicalExecutablePath = std::move(result->canonicalPath);
	admitted->thread = result->operation.thread;
	admitted->threadIdentity = result->operation.threadIdentity;
	admitted->execSequence = result->operation.execSequence;
	admitted->imageSequence = result->operation.imageSequence;
	admitted->credentials = std::move(result->operation.credentials);
	FD candidate;
	if ((error = captureDescriptor(admitted->image->descriptor(), candidate))) return error;
	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(result->operation.thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
		if ((error = _readonlyFilesystemPublicationStatusLocked(result->operation))) return error;
        if ((error = _inheritedExecSourceStatusLocked(*admitted))) return error;
		if (completed.cancellationRequested() && (completed.cancellationReasons() & retiredCallerReasons)) return -ESRCH;
		if (result->supervisor && (_csState.code_signing_policy != dserver_code_signing_policy_enforce ||
			!ExecStandardDescriptors::sameOwner(result->supervisor, _replacementImageMemoryCapture) ||
			!ExecStandardDescriptors::sameOwner(admitted->session, _developmentFilesystem) ||
			!admitted->session->startupIdentity || !admitted->session->startupNull)) return -ESTALE;
		// Keep one Process-issued source, not a cache of arbitrary incoming
		// descriptors. Replaced preparation owners retire after unlocking.
		_preparedExec.swap(admitted);
		// Swap without closing a previous caller-owned output under either
		// native lock. candidate retires that old descriptor after unlock.
		std::swap(image, candidate);
		imageSize = _preparedExec->executable->payload().size;
	}
	return 0;
}

int Process::readonlyFilesystemMldrPath(std::shared_ptr<Thread> thread, std::string&& path,
	uint64_t destination, uint64_t capacity) {
	if (!capacity || path.empty() || path.front() != '/' || path.find('\0') != std::string::npos) return -EINVAL;
	if (path.size() >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) return -ENAMETOOLONG;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation, true, false)) return error;
	std::shared_ptr<const RetainedImageMemory> image;
	{
		std::shared_lock lock(_rwlock);
		if (int error = _selectedExecAdmissionStatusLocked()) return error;
		image = _imageMemory;
	}
	if (capacity <= path.size()) path.resize(static_cast<size_t>(capacity - 1));
	struct Delivery {
		ProcessOperation operation;
		std::shared_ptr<const RetainedImageMemory> image;
		std::string path;
		uint64_t destination;
		int error = 0;
	};
	auto publicationStatus = [](Process& process, const Delivery& work,
		const BlockingCancellation* cancellation) {
		std::shared_lock lock(process._rwlock, std::defer_lock);
		std::shared_lock threadLock(work.operation.thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		int error = process._readonlyFilesystemPublicationStatusLocked(work.operation);
		if (!error && (process._imageMemory != work.image ||
			!work.image->matches(process.eternalID(), work.operation.imageSequence))) error = -ESTALE;
		const bool requested = cancellation && cancellation->cancellationRequested();
		if (!error && requested && (cancellation->cancellationReasons() & retiredCallerReasons)) error = -ESRCH;
		return error;
	};
	auto work = std::make_shared<Delivery>(Delivery{std::move(operation), std::move(image),
		std::move(path), destination});
	operation = ProcessOperation{};
	std::string{}.swap(path);
	thread.reset();
	auto* result = work.get();
	BlockingWorkOptions options;
	options.provenance.processIdentity = eternalID();
	options.provenance.threadIdentity = result->operation.threadIdentity;
	options.provenance.imageSequence = result->operation.imageSequence;
	options.provenance.execSequence = result->operation.execSequence;
	options.provenance.phase = BlockingWorkPhase::ImageOperation;
	options.provenance.kind = BlockingWorkKind::LoaderPath;
	options.cancellationDomain = result->operation.blockingDomain;
	auto submission = Thread::submitBlocking(std::move(options),
		[process = shared_from_this(), work = std::move(work), publicationStatus](const BlockingCancellation& cancellation) {
		if ((work->error = publicationStatus(*process, *work, &cancellation))) return;
		const size_t length = work->path.size() + 1;
		const auto delivered = work->image->deliver(work->destination,
			reinterpret_cast<const uint8_t*>(work->path.c_str()), length);
		work->error = delivered.error ? delivered.error : delivered.transferred == length ? 0 : -EFAULT;
	});
	if (!submission.completed()) {
		if (int error = publicationStatus(*this, *result, nullptr)) return error;
	}
	// Refusal retains every moved owner through the recheck, before any write.
	// A current selection preserves the compatibility exception, not error==0.
	auto completed = std::move(submission).completion();
	return result->error;
}

int Process::legacyHeldOwner(const std::shared_ptr<Thread>& thread, const StartupFilesystem& startup,
	int descriptor, uint32_t& bound, uint32_t& uid, uint32_t& gid, uint32_t& permissions) {
	ExecAttemptID sequence, attempt;
	{
		std::shared_lock lock(_rwlock);
		sequence = _execImageSequence;
		attempt = _lastExecAttempt;
	}
	FilesystemPeer peer;
	if (int error = _filesystemPeer(thread, startup, peer)) return error;
	if (peer != FilesystemPeer::Native) return -EOPNOTSUPP;
	const ProtectedGeneration* generation = nullptr;
	if (int error = startup.protectedGeneration(generation)) return error;
	std::optional<GuestOwner> selected;
	if (generation) {
		Object held;
		if (int error = Object::pin(descriptor, held)) return error;
		if (int error = startup.legacyOwnerOf(held, selected)) return error;
	}
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _filesystemAdmissionStatusLocked()) return error;
	if (!_filesystemThreadMatchesLocked(thread, thread->eternalID())) return -ESRCH;
	if (_execImageSequence != sequence || _lastExecAttempt != attempt ||
		_developmentFilesystem || _lastFilesystemAttachment) return -ESTALE;
	bound = selected ? 1 : 0;
	const auto metadata = selected.value_or(GuestOwner{});
	uid = metadata.uid;
	gid = metadata.gid;
	permissions = metadata.permissions;
	return 0;
}

int Process::readonlyFilesystemDescriptorStat(const std::shared_ptr<Thread>& thread, int descriptor,
	darling_recorded_path_stat& output) {
	ProcessOperation operation; FD captured;
	if (int error = _selectReadonlyFilesystemNode(thread, descriptor, captured, operation)) return error;
	if (operation.nativePipe) return -EOPNOTSUPP;
	RecordedStatus recorded; darling_recorded_path_stat candidate{};
	if (int error = operation.session->authority.status(operation.object, recorded)) return error;
	if (int error = recordedPathStat(recorded, candidate)) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
	if (int error = _readonlyFilesystemPublicationStatusLocked(operation)) return error;
	output = candidate;
	return 0;
}

int Process::readonlyFilesystemDescriptorCwd(const std::shared_ptr<Thread>& thread, int descriptor, uint32_t request) {
	if (request != DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR &&
		request != DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR) return -EINVAL;
	ProcessOperation operation; FD captured;
	if (int error = _selectReadonlyFilesystemNode(thread, descriptor, captured, operation, true)) return error;
	return _changeFilesystemDirectoryReference(operation,
		request == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR, true);
}

int Process::readonlyFilesystemDescriptorPath(const std::shared_ptr<Thread>& thread, int descriptor,
	uint32_t capacity, std::string& output) {
	if (!capacity || capacity > DSERVER_READONLY_FILESYSTEM_DESCRIPTOR_PATH_CAPACITY) return -EINVAL;
	ProcessOperation operation; FD captured;
	if (int error = _selectReadonlyFilesystemNode(thread, descriptor, captured, operation)) return error;
	if (!operation.directoryDescription) return -EOPNOTSUPP;
	std::string candidate;
	if (int error = operation.session->authority.directoryPath(operation.object, capacity, candidate)) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
	if (int error = _readonlyFilesystemPublicationStatusLocked(operation)) return error;
	output.swap(candidate);
	return 0;
}

int Process::readonlyFilesystemClassifyNode(const std::shared_ptr<Thread>& thread, const StartupFilesystem& startup,
	int descriptor, ReadonlyDescriptorDisposition& route, uint32_t& kind, uint32_t& access) {
	ReadonlyDescriptorDisposition selected;
	if (int error = _readonlyFilesystemNamespace(thread, startup, selected)) return error;
	if (selected == ReadonlyDescriptorDisposition::Native) {
		FD captured;
		if (int error = captureDescriptor(descriptor, captured)) return error;
		route = selected; kind = access = 0;
		return 0;
	}
	// The RPC owns this received alias throughout classification. A native
	// regular file is eligible only if it matches this session's exact inode.
	struct stat observed{};
	if (fstat(descriptor, &observed)) return -errno;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    if (S_ISSOCK(observed.st_mode)) {
        // Check the received alias, never a caller-supplied socket number.
        // A local pair retains the creator as peer even after the other end
        // closes at exec. Neither a pathname nor an inherited peer qualifies.
        ProcessOperation op;
        if (int error = _selectReadonlyFilesystem(thread, nullptr, op, true)) return error;
        const int flags = fcntl(descriptor, F_GETFL);
        if (flags < 0) return -errno;
        if ((flags & (O_PATH | O_ACCMODE)) != O_RDWR || !getuid() || !getgid() ||
                observed.st_uid != getuid() || observed.st_gid != getgid()) return -EBADF;
        int type = 0;
        socklen_t size = sizeof(type);
        if (getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &type, &size) ||
                size != sizeof(type) || type != SOCK_STREAM) return -EBADF;
        sockaddr_un local{};
        size = sizeof(local);
        if (getsockname(descriptor, reinterpret_cast<sockaddr*>(&local), &size) ||
                size != offsetof(sockaddr_un, sun_path) || local.sun_family != AF_UNIX) return -EBADF;
        ucred peer{};
        size = sizeof(peer);
        if (getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &peer, &size) ||
                size != sizeof(peer) || peer.pid != id() || peer.uid != getuid() || peer.gid != getgid())
            return -EBADF;
        FD pin;
        if (int error = SupervisorTransport::pinChannelPeer(descriptor, pin)) return error;
        std::shared_lock lock(_rwlock, std::defer_lock);
        std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
        std::lock(lock, threadLock);
        if (int error = _readonlyFilesystemPublicationStatusLocked(op)) return error;
        if (!_usesStartupFilesystemLocked(startup) || !_execPidfd) return -ESTALE;
        if (int error = ExecNativeObservers::matchProcessPins(_execPidfd->fd(), pin.fd(), id())) return error;
        route = ReadonlyDescriptorDisposition::LocalStreamRead;
        kind = 0;
        access = DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
        return 0;
    }
#endif
	if (S_ISCHR(observed.st_mode)) {
        ProcessOperation op;
        if (int error=_selectReadonlyFilesystem(thread,nullptr,op,true)) return error;
        const uid_t owner=geteuid();
        const int flags=fcntl(descriptor,F_GETFL);
        if (!owner || getuid()!=owner || owner!=op.credentials.realUid || op.credentials.effectiveUid ||
            (flags & (O_PATH|O_ACCMODE))!=O_RDWR || observed.st_uid!=owner ||
            (observed.st_mode&0777)!=0600 || getsid(id())!=id() || getpgid(id())!=id()) return -EPERM;
        std::shared_lock lock(_rwlock,std::defer_lock);
        std::shared_lock threadLock(thread->_rwlock,std::defer_lock);
        std::lock(lock,threadLock);
        struct stat st{};
        if (!_assignedTerminalLocked(thread,op) || fstat(_terminalPin->first.fd(),&st) ||
            st.st_dev!=observed.st_dev || st.st_ino!=observed.st_ino || st.st_rdev!=observed.st_rdev ||
            st.st_mode!=observed.st_mode || st.st_uid!=observed.st_uid || st.st_gid!=observed.st_gid ||
            !_dtapeTask || !dtape_task_try_lock_credentials(_dtapeTask)) return -EBADF;
        dtape_fork_credentials_t current{};
        bool tainted=false;
        dtape_task_copy_fork_credentials_locked(_dtapeTask,&current,&tainted);
        const bool matches=tainted && current.ids.real_uid==owner && current.ids.effective_uid==0 &&
            current.ids.real_gid==op.credentials.realGid && current.ids.effective_gid==op.credentials.effectiveGid;
        if (matches) {
            route=ReadonlyDescriptorDisposition::AssignedTerminal;
            kind=0;
            access=DSERVER_READONLY_FILESYSTEM_ACCESS_READ|DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE;
        }
        dtape_task_unlock_credentials(_dtapeTask);
        return matches ? 0 : -EPERM;
    }
    if (S_ISREG(observed.st_mode)) {
		const int flags = fcntl(descriptor, F_GETFL);
		if (flags < 0) return -errno;
		const bool writable = (flags & O_ACCMODE) == O_RDWR;
		if ((flags & O_PATH) || (!writable && (flags & O_ACCMODE) != O_RDONLY)) return -EBADF;
		ProcessOperation operation;
		if (int error = _selectReadonlyFilesystem(thread, nullptr, operation, true); error) return error;
		FD reference;
		if (int error = sessionAccountingFile(operation.credentials, writable, reference)) return error;
		struct stat expected{};
		if (fstat(reference.fd(), &expected)) return -errno;
		if (observed.st_dev != expected.st_dev || observed.st_ino != expected.st_ino) return -EBADF;
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		route = ReadonlyDescriptorDisposition::SessionAccounting;
		kind = DSERVER_READONLY_FILESYSTEM_KIND_REGULAR;
		access = DSERVER_READONLY_FILESYSTEM_ACCESS_READ |
			(writable ? DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE : 0);
		return 0;
	}
	ProcessOperation operation; FD captured;
	if (int error = _selectReadonlyFilesystemNode(thread, descriptor, captured, operation)) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
	if (int error = _readonlyFilesystemPublicationStatusLocked(operation)) return error;
	route = operation.nativePipe ? ReadonlyDescriptorDisposition::OwnedPipe : ReadonlyDescriptorDisposition::Managed;
	kind = operation.nativePipe ? 0 : operation.directoryDescription ?
		DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY : DSERVER_READONLY_FILESYSTEM_KIND_REGULAR;
	access = operation.nativePipe ? operation.nativePipeAccess : DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
	return 0;
}

int Process::readonlyFilesystemDescriptorFlags(const std::shared_ptr<Thread>& thread, int descriptor,
	uint32_t request, uint32_t flags, uint32_t& kind, uint32_t& access, uint32_t& output) {
	if ((request != DSERVER_READONLY_FILESYSTEM_FLAGS_GET && request != DSERVER_READONLY_FILESYSTEM_FLAGS_SET) ||
		(request == DSERVER_READONLY_FILESYSTEM_FLAGS_GET && flags) ||
		(flags & ~(DSERVER_READONLY_FILESYSTEM_FLAG_APPEND | DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK))) return -EINVAL;
	ProcessOperation operation; FD captured;
	if (int error = _selectReadonlyFilesystemNode(thread, descriptor, captured, operation)) return error;
	if (operation.nativePipe) return -EOPNOTSUPP;
	const bool directory = bool(operation.directoryDescription);
	auto& mutex = directory ? operation.directoryDescription->_mutex : operation.description->_mutex;
	std::unique_lock descriptionLock(mutex);
	auto& append = directory ? operation.directoryDescription->_flags : operation.description->_flags;
	auto& nonblocking = directory ? operation.directoryDescription->_nonblocking : operation.description->_nonblocking;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
	if (int error = _readonlyFilesystemPublicationStatusLocked(operation)) return error;
	if (request == DSERVER_READONLY_FILESYSTEM_FLAGS_SET) {
		append = flags & DSERVER_READONLY_FILESYSTEM_FLAG_APPEND ? DescriptionFlags::Append : DescriptionFlags::None;
		nonblocking = flags & DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK;
	}
	kind = directory ? DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY : DSERVER_READONLY_FILESYSTEM_KIND_REGULAR;
	access = DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
	output = (append == DescriptionFlags::Append ? DSERVER_READONLY_FILESYSTEM_FLAG_APPEND : 0) |
		(nonblocking ? DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK : 0);
	return 0;
}

int Process::readonlyFilesystemDirectoryRead(const std::shared_ptr<Thread>& thread, int descriptor,
	uint64_t destination, uint64_t requested, uint64_t baseAddress, uint32_t layout, uint64_t& actual) {
	ProcessOperation operation; FD captured;
	if (int error = _selectReadonlyFilesystemNode(thread, descriptor, captured, operation, true)) return error;
	std::shared_ptr<const RetainedImageMemory> image;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
		if (int error = _directoryFilesystemPublicationStatusLocked(operation)) return error;
		image = _imageMemory;
	}
	return _enumerateFilesystemToMemory(std::move(operation), std::move(image), destination, requested,
		baseAddress, layout, actual, std::move(captured), true);
}

int Process::readonlyFilesystemDirectorySeek(const std::shared_ptr<Thread>& thread, int descriptor,
	int64_t offset, SeekOrigin origin, uint64_t& position) {
	ProcessOperation operation; FD captured;
	if (int error = _selectReadonlyFilesystemNode(thread, descriptor, captured, operation, true)) return error;
	return _seekFilesystemDirectory(operation, offset, origin, position, true);
}

int Process::readonlyFilesystemStatfsPath(const std::shared_ptr<Thread>& thread, const std::string& path,
	darling_recorded_statfs& output) {
	if (path.size() >= readonlyDescriptorPathCapacity) return -ENAMETOOLONG;
	if (path.empty() || path.find('\0') != std::string::npos) return -EINVAL;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation, true)) return error;
	PathSelection selected; darling_recorded_statfs candidate{};
	if (int error = PathResolver(operation.context).resolve(path, operation.credentials, {}, selected)) return error;
	if (int error = operation.session->authority.filesystemStatus(selected.object, candidate)) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
	if (int error = _directoryFilesystemPublicationStatusLocked(operation)) return error;
	output = candidate;
	return 0;
}

int Process::readonlyFilesystemStatfsDescriptor(const std::shared_ptr<Thread>& thread, int descriptor,
	darling_recorded_statfs& output) {
	ProcessOperation operation; FD captured;
	if (int error = _selectReadonlyFilesystemNode(thread, descriptor, captured, operation)) return error;
	if (operation.nativePipe) return -EOPNOTSUPP;
	darling_recorded_statfs candidate{};
	if (int error = operation.session->authority.filesystemStatus(operation.object, candidate)) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock); std::lock(lock, threadLock);
	if (int error = _directoryFilesystemPublicationStatusLocked(operation)) return error;
	output = candidate;
	return 0;
}

int Process::readonlyFilesystemClassifyDispatch(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup, int descriptor, ReadonlyDescriptorDisposition& output) {
	FD captured;
	if (int error = captureDescriptor(descriptor, captured); error) return error;
	ReadonlyDescriptorDisposition selectedRoute;
	if (int error = _readonlyFilesystemNamespace(thread, startup, selectedRoute); error) return error;
	if (selectedRoute == ReadonlyDescriptorDisposition::Native) {
		output = selectedRoute;
		return 0;
	}
	return readonlyFilesystemClassify(thread, captured.fd(), output);
}

int Process::readonlyFilesystemClassifyOwnedPipe(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup, int descriptor, ReadonlyDescriptorDisposition& output,
	uint32_t& access) {
	FD captured;
	if (int error = captureDescriptor(descriptor, captured); error) return error;
	ReadonlyDescriptorDisposition selected;
	if (int error = _readonlyFilesystemNamespace(thread, startup, selected); error) return error;
	if (selected == ReadonlyDescriptorDisposition::Native) {
		output = selected; access = 0;
		return 0;
	}
	if (int error = readonlyFilesystemClassify(thread, captured.fd(), selected); error) return error;
	if (selected == ReadonlyDescriptorDisposition::Managed) {
		output = selected; access = 0;
		return 0;
	}
	struct stat observed{};
	const int flags = fcntl(captured.fd(), F_GETFL);
	if (flags < 0 || fstat(captured.fd(), &observed) < 0) return -errno;
	const auto direction = nativePipeAccess(flags);
	// The older Native result includes other object kinds. Only the positive
	// pipe branch above can supply this new, separately negotiated result.
	if (!S_ISFIFO(observed.st_mode) || !direction) return -EOPNOTSUPP;
	output = ReadonlyDescriptorDisposition::OwnedPipe; access = direction;
	return 0;
}

int Process::readonlyFilesystemReadAt(const std::shared_ptr<Thread>& thread, int capturedWriter,
	uint64_t offset, size_t requested, std::vector<uint8_t>& output) {
	if (requested > readonlyDescriptorReadLimit) return -EINVAL;
	constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
	if (offset > maximum || requested > maximum - offset) return -EOVERFLOW;
	FD captured;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystemDescriptor(thread, capturedWriter, captured, operation); error) return error;
	std::vector<uint8_t> bytes;
	try {
		if (int error = operation.session->authority.read(operation.object, offset, requested, bytes); error) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		// Data is not copied to a remote mm. A changed Process/session/image or
		// revoked entry discards this private reply before it can be published.
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		output.swap(bytes);
	}
	return 0;
}

int Process::readonlyFilesystemReadGuest(const std::shared_ptr<Thread>& thread, int receivedWriter,
	std::vector<ReadDestination> destinations, uint32_t operation, int64_t offset, uint64_t& transferred) {
	const bool positional = operation == DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL;
	if ((!positional && operation != DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL) ||
		(positional ? offset < 0 : offset != 0)) return -EINVAL;
	FD captured;
	ProcessOperation selected;
	if (int error = _selectReadonlyFilesystemDescriptor(thread, receivedWriter, captured, selected)) return error;
	std::shared_ptr<const RetainedImageMemory> image;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _readonlyFilesystemPublicationStatusLocked(selected)) return error;
		image = _imageMemory;
		if (!image) return -EOPNOTSUPP;
		if (!image->matches(eternalID(), selected.imageSequence)) return -ESTALE;
	}
	size_t actual = 0;
	if (int error = _readFilesystemToMemory(std::move(selected), std::move(image),
		std::move(destinations), positional, static_cast<uint64_t>(offset), actual, std::move(captured), true)) return error;
	transferred = actual;
	return 0;
}

int Process::readonlyFilesystemRead(const std::shared_ptr<Thread>& thread, int capturedWriter,
	size_t requested, std::vector<uint8_t>& output) {
	if (requested > readonlyDescriptorReadLimit) return -EINVAL;
	FD captured;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystemDescriptor(thread, capturedWriter, captured, operation); error) return error;
	std::vector<uint8_t> bytes;
	RegularOpenDescription::PreparedOperation prepared(*operation.description);
	OpenDescriptionStatus before;
	if (int error = prepared.status(before); error) return error;
	constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
	if (before.offset > maximum || requested > maximum - before.offset) return -EOVERFLOW;
	try {
		if (int error = prepared.prepareRead(requested, bytes); error) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	// This existing trusted-vector path accepts the complete prepared result.
	// Guest memory delivery and its lifetime boundary remain a separate join.
	if (int error = prepared.acceptRead(bytes.size()); error) return error;
	if (int error = _commitReadonlyFilesystemDescription(operation, prepared); error) return error;
	output.swap(bytes);
	// This is the server's operation commit, not confirmation of client memory
	// delivery. A lost reply does not roll back or permit automatic retry.
	return 0;
}

int Process::readonlyFilesystemSeek(const std::shared_ptr<Thread>& thread, int capturedWriter,
	int64_t offset, SeekOrigin origin, uint64_t& output) {
	FD captured;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystemDescriptor(thread, capturedWriter, captured, operation); error) return error;
	RegularOpenDescription::PreparedOperation prepared(*operation.description);
	uint64_t next = 0;
	try {
		if (int error = prepared.seek(offset, origin, next); error) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	if (int error = _commitReadonlyFilesystemDescription(operation, prepared); error) return error;
	output = next;
	return 0;
}

int Process::readonlyFilesystemDescriptionStatus(const std::shared_ptr<Thread>& thread, int capturedWriter,
	ReadonlyDescriptorMetadata& metadata, OpenDescriptionStatus& status) {
	FD captured;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystemDescriptor(thread, capturedWriter, captured, operation); error) return error;
	RegularOpenDescription::PreparedOperation prepared(*operation.description);
	RecordedStatus recorded;
	OpenDescriptionStatus description;
	try {
		if (int error = operation.session->authority.status(operation.object, recorded); error) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	if (int error = prepared.status(description); error) return error;
	if (int error = _commitReadonlyFilesystemDescription(operation, prepared); error) return error;
	metadata = descriptorMetadata(recorded);
	status = description;
	return 0;
}

int Process::readonlyFilesystemRegularStat(const std::shared_ptr<Thread>& thread, int capturedWriter,
	darling_recorded_regular_stat& output) {
	FD captured;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystemDescriptor(thread, capturedWriter, captured, operation); error) return error;
	RecordedStatus recorded;
	darling_recorded_regular_stat values{};
	try {
		if (int error = operation.session->authority.status(operation.object, recorded); error) return error;
		if (int error = recordedRegularStat(recorded, values); error) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	if (!darling_recorded_regular_stat_valid_transport(&values)) return -EIO;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		output = values;
	}
	return 0;
}

/* The pathname metadata query is not an open. Traverse with the actual
 * effective credentials, then project the same authority-produced tuple as
 * fstat. No read grant, lease reservation, or native fallback is created. */
int Process::_readonlyFilesystemPathStat(const std::shared_ptr<Thread>& thread,
	const std::string& path, PathFinalSymlink finalSymlink, bool regularOnly,
	darling_recorded_path_stat& output, bool allowRelative) {
	if (finalSymlink != PathFinalSymlink::Follow && finalSymlink != PathFinalSymlink::Retain) return -EINVAL;
	if (path.size() >= readonlyDescriptorPathCapacity) return -ENAMETOOLONG;
	if (path.empty() || (!allowRelative && path.front() != '/') ||
		path.find('\0') != std::string::npos) return -EINVAL;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation); error) return error;
	RecordedStatus recorded;
	darling_recorded_path_stat values{};
	try {
		if (int error = PathResolver(operation.context).status(path, operation.credentials,
			finalSymlink, recorded); error) return error;
		if (int error = recordedPathStat(recorded, values, regularOnly); error) return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	if (!darling_recorded_path_stat_valid_transport(&values)) return -EIO;
	{
		std::shared_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _readonlyFilesystemPublicationStatusLocked(operation); error) return error;
		output = values;
	}
	return 0;
}

int Process::readonlyFilesystemPathStat(const std::shared_ptr<Thread>& thread,
	const std::string& absolutePath, PathFinalSymlink finalSymlink,
	darling_recorded_path_stat& output) {
	return _readonlyFilesystemPathStat(thread, absolutePath, finalSymlink, false, output);
}

int Process::readonlyFilesystemRegularPathStat(const std::shared_ptr<Thread>& thread,
	const std::string& absolutePath, darling_recorded_regular_stat& output) {
	darling_recorded_path_stat selected{};
	if (int error = _readonlyFilesystemPathStat(thread, absolutePath, PathFinalSymlink::Follow, true, selected); error)
		return error;
	output = selected.fields;
	return 0;
}

int Process::_readonlyFilesystemNamespace(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup, ReadonlyDescriptorDisposition& route) {
	FilesystemPeer peer;
	if (int error = _filesystemPeer(thread, startup, peer); error) return error;
	if (peer == FilesystemPeer::Native) route = ReadonlyDescriptorDisposition::Native;
	else if (peer == FilesystemPeer::Managed) route = ReadonlyDescriptorDisposition::Managed;
	else return -EOPNOTSUPP;
	return 0;
}

int Process::_filesystemPeer(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup, FilesystemPeer& peer) {
	if (!thread) return -ESRCH;
	if (startup._source != StartupFilesystem::Source::Legacy &&
		startup._source != StartupFilesystem::Source::Composefs) return -ENXIO;
	// Confinement checks can inspect native objects. Perform them before
	// Process/Thread locks, including protected input retained by Legacy.
	if (int error = startup.status(); error) return error;
	std::shared_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _filesystemAdmissionStatusLocked(); error) return error;
	if (!_filesystemThreadMatchesLocked(thread, thread->eternalID())) return -ESRCH;
	return ExecRouting::select(startup._source, startup._identity,
		_developmentFilesystem ? &_developmentFilesystem->startupIdentity : nullptr,
		_developmentFilesystem && _developmentFilesystem->writableReporting,
		_lastFilesystemAttachment != 0, peer);
}

int Process::readonlyFilesystemPathStatDispatch(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup, const std::string& path, PathFinalSymlink finalSymlink,
	ReadonlyDescriptorDisposition& route, darling_recorded_path_stat& output) {
	return _readonlyFilesystemPathStatDispatch(thread, startup, path, finalSymlink, route, output, false);
}

int Process::readonlyFilesystemPathStatCwd(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup, const std::string& path, PathFinalSymlink finalSymlink,
	ReadonlyDescriptorDisposition& route, darling_recorded_path_stat& output) {
	return _readonlyFilesystemPathStatDispatch(thread, startup, path, finalSymlink, route, output, true);
}

int Process::_readonlyFilesystemPathStatDispatch(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup, const std::string& path, PathFinalSymlink finalSymlink,
	ReadonlyDescriptorDisposition& route, darling_recorded_path_stat& output, bool allowRelative) {
	if (finalSymlink != PathFinalSymlink::Follow && finalSymlink != PathFinalSymlink::Retain) return -EINVAL;
	if (path.size() >= readonlyDescriptorPathCapacity) return -ENAMETOOLONG;
	if (path.empty() || path.find('\0') != std::string::npos) return -EINVAL;
	ReadonlyDescriptorDisposition selectedRoute;
	if (int error = _readonlyFilesystemNamespace(thread, startup, selectedRoute); error) return error;
	if (selectedRoute == ReadonlyDescriptorDisposition::Native) {
		output = {};
		route = selectedRoute;
		return 0;
	}
	// A selected startup binding cannot detach or rebind. The shared helper
	// selects credentials and context together, resolves once, then rechecks
	// that exact binding and image epoch before publishing the complete tuple.
	if (!allowRelative && path.front() != '/') return -EOPNOTSUPP;
	darling_recorded_path_stat selected{};
	if (int error = _readonlyFilesystemPathStat(thread, path, finalSymlink, false, selected, allowRelative); error) return error;
	output = selected;
	route = ReadonlyDescriptorDisposition::Managed;
	return 0;
}

int Process::readonlyFilesystemCwd(const std::shared_ptr<Thread>& thread,
	const StartupFilesystem& startup, uint32_t request, const std::string& path,
	ReadonlyDescriptorDisposition& route) {
	const bool change = request == DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR ||
		request == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR;
	if (!change && request != DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR &&
		request != DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY &&
		request != DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY) return -EINVAL;
	if (path.size() >= readonlyDescriptorPathCapacity) return -ENAMETOOLONG;
	if ((change ? path.empty() : !path.empty()) || path.find('\0') != std::string::npos) return -EINVAL;
	ReadonlyDescriptorDisposition selectedRoute;
	if (int error = _readonlyFilesystemNamespace(thread, startup, selectedRoute); error) return error;
	if (selectedRoute == ReadonlyDescriptorDisposition::Native) {
		route = selectedRoute;
		return 0;
	}
	if (request == DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY) return -EOPNOTSUPP;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystem(thread, nullptr, operation); error) return error;
	if (request == DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY) {
		route = ReadonlyDescriptorDisposition::Managed;
		return 0;
	}
	int error = change ? _changeFilesystemDirectory(operation, path,
		request == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR, nullptr, true) :
		_clearFilesystemThreadDirectory(operation, true);
	if (error) return error;
	route = ReadonlyDescriptorDisposition::Managed;
	return 0;
}

int Process::readonlyFilesystemSetStatusFlags(const std::shared_ptr<Thread>& thread, int capturedWriter,
	DescriptionFlags flags) {
	FD captured;
	ProcessOperation operation;
	if (int error = _selectReadonlyFilesystemDescriptor(thread, capturedWriter, captured, operation); error) return error;
	RegularOpenDescription::PreparedOperation prepared(*operation.description);
	if (int error = prepared.setFlags(flags); error) return error;
	return _commitReadonlyFilesystemDescription(operation, prepared);
}

void Process::_retireReadonlyFilesystemLease(const std::shared_ptr<ReadonlyDescriptorLease>& lease) {
	bool unreferenced = false;
	int status = lease->_pipe->unreferenced(unreferenced);
	if (status) throw std::system_error(-status, std::generic_category(), "Inspecting readonly descriptor lifetime");
	if (!unreferenced) return; // A queued event is only a hint; recheck the pipe.
	ProcessState::Entry retired;
	{
		std::unique_lock lock(_rwlock);
		if (!_developmentFilesystem) return;
		for (auto& entry : _developmentFilesystem->handles) {
			if (entry.lease == lease) {
				std::swap(retired, entry);
				break;
			}
		}
	}
	// Dropping the final entry/description/monitor can close native objects.
	// No Thread need remain alive, and no Process lock spans that retirement.
}
