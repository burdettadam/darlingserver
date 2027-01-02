#include <termios.h>
#include <sys/ioctl.h>
// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/external-supervisor.hpp>
#ifdef DSERVER_OBSERVED_APPARMOR
#include <darlingserver/observed-apparmor.hpp>
#endif
#include <darlingserver/native-null.hpp>
#include <darlingserver/session-terminal.hpp>
#include <darlingserver/startup-readiness.hpp>
#include <darlingserver/supervisor-record.hpp>
#include <linux/close_range.h>
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
#include <darlingserver/native-beneath.hpp>
#include <sys/statvfs.h>
#endif
#include <linux/magic.h>
#include <sys/vfs.h>
#include <algorithm>
#include <cstdio>
#include <darlingserver/native-startup-children.hpp>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <dirent.h>
#include <charconv>
#include <cstring>
#include <sys/stat.h>
#include <sys/wait.h>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-child-gate.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <darlingserver/native-standard-inspection.hpp>
#include <darlingserver/native-standard-metadata.hpp>
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/supervisor-transport.hpp>

namespace DarlingServer {
namespace {
int serviceStatus(NativeWorkOutcome result);
// The stack owner and its original budget outlive this borrowed wait activity.
struct NativeThreadActivity {
    NativeExecGenerationObserver& observer;
    const NativeWorkContext& budget;
    SupervisorTransport::PolicyWatches policy;
    NativeWorkContext guarded() const {
        // The wait owner retains these descriptors through synchronous work.
        return budget.withCancellation([policy = policy] {
            struct pollfd watches[]{{policy.revision, POLLIN, 0}, {policy.scope, POLLIN, 0}};
            return poll(watches, 2, 0) < 0 || watches[0].revents || watches[1].revents;
        });
    }
    static int service(void* context) {
        auto& self = *static_cast<NativeThreadActivity*>(context);
        return serviceStatus(self.observer.serviceNativeThreads(self.guarded()));
    }
    SupervisorTransport::WaitActivity activity() { return {service, this}; }
};

int serviceStatus(NativeWorkOutcome result) {
	if (result.stop == NativeWorkStop::Cancelled) return -ECANCELED;
	if (result.stop == NativeWorkStop::TimedOut) return -ETIMEDOUT;
	return result.error;
}
}
static int selectedImageRoot(const std::optional<ExternalSupervisor::MemoryLaunch>& launch) noexcept {
	return launch && launch->identity.procRoot.fd() >= 0 ? launch->identity.procRoot.fd() : AT_FDCWD;
}

int ExternalSupervisor::prepareLaunch(const decltype(SupervisorEnrollment::manifest)& verifiedManifest,
	pid_t caller, int callerPin, int callerImage, ucred launcher, FD launcherPin,
	pid_t child, FD childPin, FD serverImage, std::optional<ExternalSupervisor>& session,
	FD initialLoader, std::optional<MemoryLaunch> memoryLaunch, std::optional<StartupWriterPin> writer) {
	if (session) return -EBUSY;
	if (int error = SupervisorDescendants::verifyLaunch(caller, callerPin, callerImage,
		launcher.pid, launcherPin, child, childPin, serverImage, writer ? &*writer : nullptr,
		selectedImageRoot(memoryLaunch), memoryLaunch ? memoryLaunch->enrollmentTracer() : 0)) return error;

	SupervisorEnrollment expected;
	expected.nativeProcess = child;
	expected.manifest = verifiedManifest;
	if (!validEnrollment(expected)) return -EINVAL;
	FD lifetime(fcntl(callerPin, F_DUPFD_CLOEXEC, 3));
	if (lifetime.fd() < 0) return -errno;
	FD image(fcntl(callerImage, F_DUPFD_CLOEXEC, 3));
	if (image.fd() < 0) return -errno;
	session.emplace(launcher, expected, std::move(launcherPin), std::move(childPin), std::move(serverImage),
		ExternalSupervisor::LaunchCaller{caller, std::move(lifetime), std::move(image)}, std::move(initialLoader),
		std::move(memoryLaunch));
	session->_writer = std::move(writer);
	// Pinning the loader can fail even after the launch record was verified.
	// Never publish a failed session or leave the caller stuck at EBUSY.
	if (int error = session->status()) {
		session.reset();
		return error;
	}
	return 0;
}

int ExternalSupervisor::pinLoader(FD source, FD& target) {
	if (source.fd() < 0) return 0; // Enrollment without initial capture.
	int flags = fcntl(source.fd(), F_GETFD);
	if (flags < 0) return -errno;
	if (!(flags & FD_CLOEXEC)) return -EINVAL;
	flags = fcntl(source.fd(), F_GETFL);
	if (flags < 0) return -errno;
	if (!(flags & O_PATH)) return -EINVAL;
	if (int error = moveAboveStdio(source)) return error;
	target = std::move(source);
	return 0;
}

int ExternalSupervisor::validateLaunch() const {
	if (_loaderStatus) return _loaderStatus;
	if (_memoryLaunchStatus) return _memoryLaunchStatus;
	if (_memoryLaunch) {
		if (_memoryLaunch->identity.uid != _launcher.uid || _memoryLaunch->identity.gid != _launcher.gid)
			return -ESTALE;
		if (int error = memorySourceStatus()) return error;
	}
	if (!validEnrollment(_expected) ||
		_launcher.pid <= 0 || _launcher.pid == _expected.nativeProcess ||
		_launcher.pid == getpid() || _expected.nativeProcess == getpid()) return -EINVAL;
	if (_writer) {
		if (int error = _writer->verify(_launcher, _expected.nativeProcess, _child.fd(),
				_memoryLaunch ? _memoryLaunch->enrollmentTracer() : 0)) return error;
	}
	return checkCaller();
}

int ExternalSupervisor::prepareMemoryLaunch(std::optional<MemoryLaunch>& launch) {
	if (!launch) return 0;
	const auto& identity = launch->identity;
	if (!identity.uid || identity.uid == static_cast<uid_t>(-1) ||
		!identity.gid || identity.gid == static_cast<gid_t>(-1) ||
		identity.groups.size() > 65536 || !launch->validateInitialImage) return -EINVAL;
	for (int descriptor : {identity.userNamespace.fd(), launch->verifiedInitialImage.fd()}) {
		const int flags = fcntl(descriptor, F_GETFD);
		if (flags < 0) return -errno;
		if (!(flags & FD_CLOEXEC)) return -EINVAL;
	}
	struct statfs filesystem{};
	if (fstatfs(identity.userNamespace.fd(), &filesystem)) return -errno;
	if (filesystem.f_type != NSFS_MAGIC) return -EINVAL;
	if (identity.procRoot.fd() >= 0) {
		if (int error = NativeExecGenerationObserver::validateProcRoot(identity.procRoot.fd())) return error;
		if (int error = moveAboveStdio(launch->identity.procRoot)) return error;
	}
	if (int error = moveAboveStdio(launch->identity.userNamespace)) return error;
	if (int error = moveAboveStdio(launch->verifiedInitialImage)) return error;
	const int status = launch->validateInitialImage(launch->verifiedInitialImage.fd());
	return status > 0 ? -EPROTO : status;
}

int ExternalSupervisor::memorySourceStatus() const {
	if (!_memoryLaunch) return -EOPNOTSUPP;
	if (_memoryLaunchStatus) return _memoryLaunchStatus;
	if (_memoryLaunch->restricted) {
		if (int error = _memoryLaunch->restricted->status(_expected.manifest, _memoryLaunch->commandLine,
				_launcher.uid, _launcher.gid)) return error;
	}
#ifdef DSERVER_OBSERVED_APPARMOR
	if (int error = ObservedAppArmor::policyStatus(_memoryLaunch->policyRevision, _memoryLaunch->scopeChanges)) return error;
#endif
	if (_initialLoader.fd() < 0) return -EBADF;
	if (_memoryLaunch->identity.procRoot.fd() >= 0)
		if (int error = NativeExecGenerationObserver::validateProcRoot(_memoryLaunch->identity.procRoot.fd())) return error;
	const int flags = fcntl(_memoryLaunch->verifiedInitialImage.fd(), F_GETFD);
	if (flags < 0) return -errno;
	if (!(flags & FD_CLOEXEC)) return -EINVAL;
	const int status = _memoryLaunch->validateInitialImage(_memoryLaunch->verifiedInitialImage.fd());
	return status > 0 ? -EPROTO : status;
}

// Only the observed image and its channel change. The launch policy,
// requesting connection, server pins and server credentials remain in place.
struct ExternalSupervisor::ChildReplacementScope {
	ExternalSupervisor& owner;
	InstalledFork& installed;
	ChildReplacementScope* const previous;
	const pid_t process;
	const char* const target;
	std::string ordinaryArguments;
	const NativeStandardSnapshot& inherited;
	std::optional<NativeStandardSnapshot> redirected;
	const NativeStandardSnapshot& expectedStreams() const noexcept {
		return redirected ? *redirected : inherited;
	}

	// The parent stays held. Only an ordinary child can redirect an
	// inherited slot, and only before the first loader instruction.
	int bindStreams(NativeStandardSnapshot sample, uid_t owner) {
		if (redirected || ordinaryArguments.empty() || !owner || owner == uid_t(-1)) return -ESTALE;
		if (int error = inherited.verifyFlags()) return error;
		for (size_t i = 0; i < sample.slots.size(); ++i) {
			int fd = sample.slots[i].fd();
			if (fd < 0 || inherited.slots[i].fd() < 0 || sample.descriptorFlags[i]) return -EPERM;
			int alias = dserver_native_standard_verify_alias(inherited.slots[i].fd(), fd);
			if (!alias) {
				if (sample.flags[i] != inherited.flags[i] ||
						sample.descriptorFlags[i] != inherited.descriptorFlags[i]) return -ESTALE;
				continue;
			}
			if (alias != -ESTALE) return alias;
			struct stat info{};
			if (fstat(fd, &info)) return -errno;
			if (sample.flags[i] & O_PATH) return -EPERM;
			const int direction = sample.flags[i] & O_ACCMODE;
			if (S_ISFIFO(info.st_mode)) {
				// The server independently requires its retained NativePipe
				// identity and access for each FIFO at Bind, Admit and Confirm.
				if (direction != (i ? O_WRONLY : O_RDONLY)) return -EPERM;
				continue;
			}
			if (int error = sessionReplicaStatus(fd, sample.flags[i], owner)) return error;
		}
		redirected.emplace(std::move(sample));
		return 0;
	}
	FD creator, control;
	std::shared_ptr<const void> session;
	const std::optional<uint64_t> identity;
	const uint64_t sequence, event;
	const SupervisorStandardProtocol::Binding last;
	bool completed = false;

	ChildReplacementScope(ExternalSupervisor& source, InstalledFork& fork, pid_t child, FD pin,
			std::shared_ptr<const void> childSession, const char* line, const NativeStandardSnapshot& issued) :
		owner(source), installed(fork), previous(source._childScope), process(child), target(line), inherited(issued),
		creator(std::move(source._child)), control(std::move(source._replacement)),
		session(std::move(source._memoryObserverSession)), identity(source._initialIdentity),
		sequence(source._memorySequence), event(source._nativeMemoryEvent), last(source._last) {
		owner._child = std::move(pin);
		owner._replacement = std::move(installed.replacement);
		owner._memoryObserverSession = std::move(childSession);
		owner._initialIdentity = installed.childIdentity;
		owner._memorySequence = owner._nativeMemoryEvent = 0;
		owner._last = {};
		owner._childScope = this;
	}
	ChildReplacementScope(const ChildReplacementScope&) = delete;
	ChildReplacementScope& operator=(const ChildReplacementScope&) = delete;
	~ChildReplacementScope() {
		owner._childScope = previous;
		owner._child = std::move(creator);
		// Never revive a retired session, even on an exception.
		if (completed && owner._replacement && control) {
			owner._memoryObserverSession = std::move(session);
			owner._initialIdentity = identity;
			owner._memorySequence = sequence;
			owner._nativeMemoryEvent = event;
			owner._last = last;
			installed.replacement = std::move(owner._replacement);
			owner._replacement = std::move(control);
		} else {
			owner._replacement = {};
			owner._memoryObserverSession.reset();
			owner._initialIdentity.reset();
			owner._memorySequence = owner._nativeMemoryEvent = 0;
			owner._last = {};
		}
	}
};

pid_t ExternalSupervisor::observedProcess() const noexcept {
	return _childScope ? _childScope->process : _expected.nativeProcess;
}

NativeExecGenerationObserver::LaunchBinding ExternalSupervisor::memoryBinding() const {
	return {_parent.fd(), _child.fd(), _launcher, observedProcess(),
		_memoryLaunch->identity, _initialLoader.fd()};
}

static int prepareLaunchObserver(const ExternalSupervisor::MemoryLaunch& launch,
		const FD& parentPin, pid_t parentPid, const FD& childPin, pid_t childPid,
		std::unique_ptr<NativeExecGenerationObserver>& output) {
	const auto& selected = launch.identity;
	FD parent(fcntl(parentPin.fd(), F_DUPFD_CLOEXEC, 3));
	if (parent.fd() < 0) return -errno;
	FD child(fcntl(childPin.fd(), F_DUPFD_CLOEXEC, 3));
	if (child.fd() < 0) return -errno;
	FD user(fcntl(selected.userNamespace.fd(), F_DUPFD_CLOEXEC, 3));
	if (user.fd() < 0) return -errno;
	FD proc;
	if (selected.procRoot.fd() >= 0) {
		proc = FD(fcntl(selected.procRoot.fd(), F_DUPFD_CLOEXEC, 3));
		if (proc.fd() < 0) return -errno;
	}
	NativeExecGenerationObserver::CaptureIdentity profile{
		selected.uid, selected.gid, selected.groups, std::move(user), std::move(proc), selected.singleTask};
	return NativeExecGenerationObserver::prepare(std::move(child), childPid,
		std::move(parent), parentPid, output, std::move(profile));
}

int ExternalSupervisor::prepareMemoryObserver(std::unique_ptr<NativeExecGenerationObserver>& output,
	const NativeWorkContext& context) {
	if (!_memoryLaunch) return -EOPNOTSUPP;
	if (!_spent || _initial.fd() < 0 || _replacement.fd() < 0) return -ENOTCONN;
	if (output && !_memoryLaunch->birthSession) return -EBUSY;
#ifdef DSERVER_OBSERVED_APPARMOR
	if (_memoryLaunch->deliverInitialImage && !_memoryLaunch->birthSession) return retire(-EPERM);
#endif
	if (_memoryObserverSession || _initialIdentity || _nativeMemoryEvent) return -EALREADY;
	if (int error = status()) return retire(error);
	if (int error = memorySourceStatus()) return retire(error);
	try {
		if (awaitingObserver()) {
			const auto budget = _releaseRequester.context(context.withDeadline(_releaseDeadline));
			if (int error = serviceStatus(budget.checkpoint())) return retire(error);
		}
		if (_memoryLaunch->birthSession) {
			if (!output || output->_session != _memoryLaunch->birthSession) return retire(-ESTALE);
			auto& birth = *output;
			if (!birth.ownerThread() || birth._birth != NativeExecGenerationObserver::Birth::Matched ||
					birth._retired || !birth._attached || birth._event) return retire(-ESTALE);
			if (int error = ExecNativeObservers::matchProcessPins(birth._parent.fd(), _parent.fd(), _launcher.pid))
				return retire(error);
			if (int error = ExecNativeObservers::matchProcessPins(birth._child.lifetime.fd(), _child.fd(), _expected.nativeProcess))
				return retire(error);
			_memoryLaunch->birthSession.reset();
		} else if (int error = prepareLaunchObserver(*_memoryLaunch, _parent, _launcher.pid,
				_child, _expected.nativeProcess, output)) return retire(error);
		_memoryObserverSession = output->_session;
		if (_releaseControl) {
			if (int error = releaseObservedChild(context)) {
				output->beginRetirement();
				return retire(error);
			}
		}
		return 0;
	} catch (const std::bad_alloc&) {
		if (output) output->beginRetirement();
		return retire(-ENOMEM);
	} catch (...) {
		if (output) output->beginRetirement();
		return retire(-EIO);
	}
}

// Both tasks must match the pinned server at enrollment. At initial
// capture only the launcher must still match. These are rejection checks
// only. A pidfd continues to refer to a task across exec.
namespace {
using LaunchProfile = NativeExecGenerationObserver::CaptureIdentity;

int checkOrdinaryProfile(int task, const LaunchProfile& expected, char* buffer) {
	if (int error = NativeProcessIdentity::matchUserNamespace(task, expected.userNamespace.fd()))
		return error;
	std::string_view status;
	if (int error = NativeProc::readRecord("status", buffer, NativeProcessIdentity::statusCapacity, status, task))
		return error;
#ifdef DSERVER_OBSERVED_APPARMOR
	int nnp;
	if (int error = ExecNativeObservers::field(status, "NoNewPrivs:", nnp)) return error;
	if (nnp != 1) return -EPERM;
#endif
	return NativeProcessIdentity::credentials(status, expected.uid, expected.gid, expected.groups);
}

int checkOrdinaryProfile(int task, const LaunchProfile& expected) try {
	std::unique_ptr<char[]> buffer(new char[NativeProcessIdentity::statusCapacity]);
	return checkOrdinaryProfile(task, expected, buffer.get());
} catch (const std::bad_alloc&) { return -ENOMEM; }

// Only the service-selected launch profile supplies the expected credentials.
// Recheck the caller after exec and both waiting descendants before enrollment.
// These observations do not establish uninterrupted observer exclusion.
const LaunchProfile* enrollmentProfile(const std::optional<ExternalSupervisor::MemoryLaunch>& launch) {
	return launch && launch->deliverInitialImage ? &launch->identity : nullptr;
}

int checkImages(int image, std::initializer_list<pid_t> processes, int root = AT_FDCWD,
		const LaunchProfile* expected = nullptr) {
	if (root != AT_FDCWD)
		if (int error = NativeExecGenerationObserver::validateProcRoot(root)) return error;
	for (pid_t pid : processes) {
		FD task;
		if (int error = NativeProc::openTask(pid, root, task)) return error;
		if (int error = NativeProc::matchExecutable(image, task.fd())) return error;
		if (expected) {
			if (int error = checkOrdinaryProfile(task.fd(), *expected)) return error;
		}
	}
	return 0;
}

int pinChild(pid_t parent, pid_t& child, FD& pin, pid_t sibling = -1, pid_t expectedTracer = 0) {
	if (int error = NativeProc::openChild(parent, child, pin, sibling)) return error;
	return ExecNativeObservers::inspect(pin.fd(), child, parent, nullptr, expectedTracer);
}
}

int NativeChild::OrdinaryServer::Task::verify(pid_t parent, int executable, uid_t uid, gid_t gid) {
	if (!lifetime) {
		if (int error = NativeProc::openLeaderChild(parent, pid, lifetime)) return error;
	}
	if (int error = NativePidfd::checkDirectIdentity(lifetime.fd(), parent, pid, uid, gid)) return error;
	if (int error = checkImages(executable, {pid})) return error;
	pid_t current;
	if (int error = NativeProc::readChildren(parent, current)) return error;
	if (current != pid) return -ESTALE;
	if (int error = NativePidfd::checkDirectIdentity(lifetime.fd(), parent, pid, uid, gid)) return error;
	return processLifetimeStatus(lifetime.fd());
}

int NativeChild::OrdinaryServer::verifyRuntime(int loader, uid_t uid, gid_t gid) {
	if (!server.lifetime) return -ENODATA;
	if (int error = processLifetimeStatus(server.lifetime.fd())) return error;
	if (int error = init.verify(server.pid, loader, uid, gid)) return error;
	return ExecNativeObservers::inspectRuntime(server.lifetime.fd(), server.pid, init.lifetime.fd(), init.pid);
}

int NativeChild::verifyOrdinaryImage(pid_t pid, FD& lifetime, int executable, uid_t uid, gid_t gid) {
	if (int error = verifyDirect(pid, lifetime)) return error;
	if (int error = checkImages(executable, {pid})) return error;
	if (int error = NativePidfd::checkDirectIdentity(lifetime.fd(), getpid(), pid, uid, gid)) return error;
	return verifyDirect(pid, lifetime);
}

static int observeChain(int callerPin, pid_t caller, int callerImage, int serverImage,
	SupervisorDescendants& output, const StartupWriterPin* writer, int imageRoot, pid_t expectedTracer) {
	const pid_t sibling = writer ? writer->pid : -1;
	if (output.serverPin.fd() >= 0 || output.childPin.fd() >= 0) return -EBUSY;
	if (caller <= 1) return -EINVAL;
	if (int error = ExecNativeObservers::inspect(callerPin, caller)) return error;
	if (int error = checkImages(callerImage, {caller}, imageRoot)) return error;
	SupervisorDescendants observed;
	if (int error = pinChild(caller, observed.server, observed.serverPin)) return error;
	if (int error = pinChild(observed.server, observed.child, observed.childPin, sibling, expectedTracer)) return error;
	if (int error = checkImages(serverImage, {observed.server, observed.child}, imageRoot)) return error;
	pid_t server, child;
	if (int error = NativeProc::readChildren(caller, server)) return error;
	if (int error = NativeProc::readChildren(observed.server, child, sibling)) return error;
	if (server != observed.server || child != observed.child) return -ESTALE;
	if (int error = checkImages(callerImage, {caller}, imageRoot)) return error;
	if (int error = ExecNativeObservers::inspectLaunch(observed.serverPin.fd(), server,
		observed.childPin.fd(), child, expectedTracer)) return error;
	if (int error = ExecNativeObservers::inspectLaunch(callerPin, caller, observed.serverPin.fd(), server)) return error;
	if (int error = processLifetimeStatus(observed.childPin.fd())) return error;
	output = std::move(observed);
	return 0;
}

int SupervisorDescendants::observe(int callerPin, pid_t caller, int callerImage, int serverImage,
	SupervisorDescendants& output) {
	return observeChain(callerPin, caller, callerImage, serverImage, output, nullptr, AT_FDCWD, 0);
}

int SupervisorDescendants::verifyLaunch(pid_t caller, int callerPin, int callerImage,
	pid_t server, FD& launcherPin, pid_t child, FD& childPin, FD& serverImage, const StartupWriterPin* writer, int imageRoot, pid_t expectedTracer) {
	if (caller <= 1 || server <= 1 || child <= 1 ||
		caller == server || caller == child || server == child ||
		caller == getpid() || server == getpid() || child == getpid()) return -EINVAL;
	// The service may have started with any of its standard streams closed.
	// Keep the transferred launch record separate from all three slots.
	for (auto* handle : {&launcherPin, &childPin, &serverImage})
		if (int error = moveAboveStdio(*handle)) return error;
	if (int error = ExecNativeObservers::inspectLaunch(callerPin, caller, launcherPin.fd(), server))
		return error;
	if (int error = ExecNativeObservers::inspectLaunch(launcherPin.fd(), server, childPin.fd(), child, expectedTracer))
		return error;

	SupervisorDescendants observed;
	if (writer) {
		if (int error = NativePidfd::checkDirectIdentity(writer->lifetime.fd(), server,
				writer->pid, writer->ids.uid, writer->ids.gid)) return error;
		if (int error = checkImages(serverImage.fd(), {writer->pid}, imageRoot)) return error;
	}
	if (int error = observeChain(callerPin, caller, callerImage, serverImage.fd(), observed, writer, imageRoot, expectedTracer))
		return error;
	if (observed.server != server || observed.child != child) return -ESTALE;
	if (int error = ExecNativeObservers::matchProcessPins(launcherPin.fd(), observed.serverPin.fd(), server))
		return error;
	if (int error = ExecNativeObservers::matchProcessPins(childPin.fd(), observed.childPin.fd(), child))
		return error;
	if (int error = processLifetimeStatus(callerPin)) return error;
	return 0;
}

int ExternalSupervisor::checkCaller() const {
	if (!_caller) return 0;
	if (int error = ExecNativeObservers::inspectLaunch(callerFd(), _caller->pid, _parent.fd(), _launcher.pid))
		return error;
	if (int error = checkImages(_caller->image.fd(), {_caller->pid}, selectedImageRoot(_memoryLaunch),
			enrollmentProfile(_memoryLaunch))) return error;
	return processLifetimeStatus(callerFd());
}

int ExternalSupervisor::checkServerImages() const {
	if (_writer) {
		if (int error = _writer->verify(_launcher, _expected.nativeProcess, _child.fd(),
				_memoryLaunch ? _memoryLaunch->enrollmentTracer() : 0)) return error;
		if (int error = checkImages(_serverImage.fd(), {_writer->pid}, selectedImageRoot(_memoryLaunch))) return error;
	}
	return checkImages(_serverImage.fd(), {_launcher.pid, _expected.nativeProcess}, selectedImageRoot(_memoryLaunch),
			enrollmentProfile(_memoryLaunch));
}

// Only the original writer lifetime matters after enrollment. The startup
// child topology need not survive the launch of additional guest processes.
int ExternalSupervisor::writerStatus() const {
	return _writer ? processLifetimeStatus(writerFd(), MissingLifetime::InvalidDescriptor) : 0;
}

int ExternalSupervisor::status() const {
	if (!_spent) {
		if (int error = validateLaunch()) return error;
		return ExecNativeObservers::inspectLaunch(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess,
			_memoryLaunch ? _memoryLaunch->enrollmentTracer() : 0);
	}
	if (_replacement.fd() < 0) return -ENOTCONN;
	if (int error = SupervisorTransport::channelShutdownStatus(_replacement.fd())) return error;
	if (int error = writerStatus()) return error;
	if (int error = ExecNativeObservers::inspectSession(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess,
			_memoryLaunch ? _memoryLaunch->enrollmentTracer() : 0)) return error;
	return writerStatus();
}

int ExternalSupervisor::runtimeStatus() const {
	if (awaitingObserver()) return -EAGAIN;
	if (_replacement.fd() < 0) return -ENOTCONN;
	if (int error = SupervisorTransport::channelShutdownStatus(_replacement.fd())) return error;
	if (int error = writerStatus()) return error;
	if (int error = ExecNativeObservers::inspectRuntime(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess)) return error;
	return writerStatus();
}

namespace {
bool wouldRetry(int error) {
	return error == -EINTR || error == -EAGAIN || error == -EWOULDBLOCK;
}
}

int SupervisorEndpoint::listenNative(gid_t group, FD& output) {
	if (geteuid() || getegid()) return -EPERM;
	FD directory;
	if (int error = runtimeDirectory(directory)) return error;
	return listenAt(directory.fd(), group, output);
}

int SupervisorEndpoint::waitPending(int listener, int callerPin, NativeWorkContext::Clock::time_point deadline,
	const NativeWorkContext& context, int childPin, int launcherPin, int writerPin) {
	if (callerPin < 0) return -EBADF;
	if (int error = listenerStatus(listener)) return error;
	return serviceStatus(SupervisorTransport::waitCapture(context.withDeadline(deadline),
		listener, childPin, launcherPin, POLLIN, callerPin, -1, writerPin));
}

int ExternalSupervisor::waitForPeer(int fd, short events, const NativeWorkContext& budget, int paired,
        SupervisorTransport::WaitActivity activity) const {
	SupervisorTransport::PolicyWatches watches{-1, -1};
#ifdef DSERVER_OBSERVED_APPARMOR
	if (_memoryObserverSession) {
		if (!_memoryLaunch || _memoryLaunch->policyRevision.fd() < 0 || _memoryLaunch->scopeChanges.fd() < 0) return -ENODATA;
		watches = {_memoryLaunch->policyRevision.fd(), _memoryLaunch->scopeChanges.fd()};
	}
#endif
	if (_childScope) {
		if (paired >= 0 && paired != _childScope->control.fd()) return -ESTALE;
		paired = _childScope->control.fd();
	}
	return serviceStatus(SupervisorTransport::waitCapture(budget, fd, _child.fd(), _parent.fd(),
		events, callerFd(), paired, writerFd(), watches, activity));
}

// Readiness can lapse before a nonblocking accept or receive. Retry only
// unconsumed input, retaining the original deadline and both process pins.
template<class Read>
int ExternalSupervisor::awaitInput(int fd, const NativeWorkContext& budget, Read read, int paired,
        SupervisorTransport::WaitActivity activity) const {
	if (fd < 0) return -EBADF;
	for (;;) {
		if (int error = waitForPeer(fd, POLLIN, budget, paired >= 0 ? paired : fd == _initial.fd() ? _replacement.fd() : -1, activity))
			return error;
		int error = read();
		if (!wouldRetry(error)) return error;
	}
}

// Role lookups use numeric task IDs. Check both original pidfds after
// the lookups, then the policy revision, without rearming its watch.
// These are rejection checks, not authority to publish credentials.
int ExternalSupervisor::observerStatus() const {
	if (!_memoryObserverSession || !_memoryLaunch) return -ESTALE;
#ifdef DSERVER_OBSERVED_APPARMOR
	if (int error = ObservedAppArmor::checkRole(syscall(SYS_gettid), ObservedAppArmor::supervisorLabel)) return error;
	if (int error = ObservedAppArmor::checkRole(_launcher.pid, ObservedAppArmor::runtimeLabel)) return error;
	if (int error = ObservedAppArmor::checkRole(_expected.nativeProcess, ObservedAppArmor::runtimeLabel)) return error;
	for (auto* scope = _childScope; scope; scope = scope->previous)
		if (int error = ObservedAppArmor::checkRole(scope->process, ObservedAppArmor::runtimeLabel)) return error;
#endif
	for (auto* scope = _childScope; scope; scope = scope->previous) {
		if (int error = processLifetimeStatus(scope->creator.fd())) return error;
		if (int error = SupervisorTransport::channelShutdownStatus(scope->control.fd())) return error;
	}
	if (int error = processLifetimeStatus(_parent.fd())) return error;
	if (int error = processLifetimeStatus(_child.fd())) return error;
	if (int error = writerStatus()) return error;
#ifdef DSERVER_OBSERVED_APPARMOR
	return ObservedAppArmor::policyStatus(_memoryLaunch->policyRevision, _memoryLaunch->scopeChanges);
#else
	return 0;
#endif
}

// SOCK_SEQPACKET sends the entire reply or none of it. Retain the original
// evidence and rights across backpressure. Never retry a validation error.
template<class Validate, class Send>
int ExternalSupervisor::sendReply(int fd, const NativeWorkContext& budget, Validate validate, Send send) const {
	for (;;) {
		if (int error = waitForPeer(fd, POLLOUT, budget))
			return error;
		if (int error = validate()) return error;
		if (int error = _memoryObserverSession ? observerStatus() : writerStatus()) return error;
		if (int error = serviceStatus(budget.checkpoint())) return error;
		const int error = send();
		if (!wouldRetry(error)) return error;
	}
}

static int copyLaunchDescriptor(const FD& source, FD& target) {
	int fd;
	do { fd = fcntl(source.fd(), F_DUPFD_CLOEXEC, 3); } while (fd < 0 && errno == EINTR);
	if (fd < 0) return -errno;
	target = FD(fd);
	return 0;
}

int ExternalSupervisor::LaunchAuthority::checkRequest(const Request& requester, Clock::time_point deadline) const {
	if (_attempt || _busy) return -EBUSY;
	if (_listener.fd() < 0) return -EBADF;
	if (!_selection || (_selection->deliverInitialImage && !_selection->initialImage)) return -ENODATA;
	const auto& selected = _selection->selection;
	const int error = _selection->initialImage
		? requester.checkOrdinary(selected.launcherUid, selected.launcherGid)
		: requester.status();
	if (error) return error;
	return Clock::now() >= deadline ? -ETIMEDOUT : 0;
}

int ExternalSupervisor::LaunchAuthority::StartIntent::receive(const Request& requester, Clock::time_point limit) {
	return receiveMarker(requester, limit, Request::startMarker);
}

int ExternalSupervisor::LaunchAuthority::StartIntent::receiveMarker(const Request& requester,
		Clock::time_point limit, char marker, bool command) {
	if (retained.channel() >= 0) return -EBUSY;
	if (!selection()) return -ENODATA;
	const auto end = requester.retainedAt() + SupervisorTransport::timeout;
	deadline = limit < end ? limit : end;
	if (int error = owner.checkRequest(requester, deadline)) return error;
	const auto* installed = installation();
	if (!command && installed && installed->requiresSelectedCommand) return -EPERM;
	if (command && (!installed || !installed->deliverInitialImage ||
			!installed->commandLine)) return -EPERM;
	if (int error = requester.receiveOrdinaryMarker(marker, command ? installed->commandLine : nullptr)) return error;
	retained = requester;
	return 0;
}

int ExternalSupervisor::LaunchAuthority::StartIntent::begin() {
	if (retained.channel() < 0) return -ENODATA;
	if (owner._selection && owner._selection->deliverInitialImage) {
		discard();
		return -EPERM;
	}
	return beginAuthorized(Clock::time_point::max());
}

int ExternalSupervisor::LaunchAuthority::StartIntent::beginAuthorized(Clock::time_point dispatchLimit, Preparation restricted) {
	if (retained.channel() < 0) return -ENODATA;
	return owner.prepareInputs(std::move(retained), deadline, dispatchLimit, std::move(restricted));
}

int ExternalSupervisor::LaunchAuthority::begin(Request requester, Clock::time_point limit) {
	if (_selection && _selection->initialImage) {
		StartIntent intent(*this);
		if (int error = intent.receive(requester, limit)) return error;
		return intent.begin();
	}
	const auto end = requester.retainedAt() + SupervisorTransport::timeout;
	return prepareInputs(std::move(requester), limit < end ? limit : end);
}

int ExternalSupervisor::LaunchAuthority::prepareInputs(Request requester, Clock::time_point enrollmentDeadline,
	Clock::time_point dispatchLimit, Preparation restricted) {
	const auto deadline = std::min(enrollmentDeadline, dispatchLimit);
	if (int error = checkRequest(requester, deadline)) return error;
	if (bool(restricted) != _selection->privateCommand.has_value()) return -EPERM;
	if (restricted && (!restricted->matches(requester) || !_selection->deliverInitialImage || !_selection->initialImage ||
			!(restricted->command == *_selection->privateCommand))) return -ESTALE;
	Attempt inputs;
	inputs.restricted = std::move(restricted);
	inputs.deadline = deadline;
	inputs.enrollmentDeadline = enrollmentDeadline;
	if (int result = copyLaunchDescriptor(_selection->caller, inputs.callerImage)) return result;
	if (int result = copyLaunchDescriptor(_selection->server, inputs.serverImage)) return result;
	if (_selection->loader.fd() >= 0 || _selection->initialImage)
		if (int result = copyLaunchDescriptor(_selection->loader, inputs.initialLoader)) return result;
	if (_selection->initialImage)
		if (int result = copyLaunchDescriptor(*_selection->initialImage, inputs.verifiedInitialImage.emplace())) return result;
	if (int result = checkRequest(requester, deadline)) return result;
	inputs.requester = std::move(requester);
	_attempt.emplace(std::move(inputs));
	return 0;
}

// Compare the independent launch profile with Linux's connection-time
// supplementary groups. No group from the socket is installed or added to
// the profile. The live requester and its primary IDs are checked separately.
static int matchConnectorGroups(int channel, const std::vector<uint32_t>& expected,
		const std::optional<StartupWriterIds>& writer) try {
#ifdef SO_PEERGROUPS
	if (expected.size() > StartupComposefsSelection::maxGroups) return -E2BIG;
	if (writer && writer->inGroups(expected)) return -EINVAL;
	std::vector<gid_t> observed(expected.empty() ? 1 : expected.size());
	socklen_t bytes = observed.size() * sizeof(gid_t);
	if (getsockopt(channel, SOL_SOCKET, SO_PEERGROUPS, observed.data(), &bytes))
		return errno == ERANGE ? -ESTALE : -errno;
	if (bytes != expected.size() * sizeof(gid_t) ||
			!std::equal(expected.begin(), expected.end(), observed.begin())) return -ESTALE;
	return 0;
#else
	return -EOPNOTSUPP;
#endif
} catch (const std::bad_alloc&) { return -ENOMEM; }

int ExternalSupervisor::LaunchAuthority::checkPreparedGroups(const std::vector<gid_t>& expected) const {
	Request peer;
	if (int error = observePrepared(peer)) return error;
	return matchConnectorGroups(peer.channel(), expected, _selection->writer);
}

pid_t ExternalSupervisor::LaunchAuthority::createCaller(
	NativeExecGenerationObserver::CaptureIdentity identity, int (*validate)(int),
	CallerDelivery& delivery, bool escrowStandardPlans, const NativeWorkContext& context, CallerWatch* watch) {
	if (!_attempt || _attempt->caller || _attempt->memory) return -EALREADY;
	if (_busy || delivery) return -EBUSY;
	if (!_attempt->verifiedInitialImage) return -ENODATA;
	if (!_selection->selection.matchesLauncher(identity.uid, identity.gid)) return -ESTALE;
	Operation creation(_busy);
	// A failing predicate must not unwind past a gated child.
	// Do not copy the request into the child. Its reset() drops our pins.
	const auto checkpoint = [this, &context]() noexcept {
		try {
			if (int error = serviceStatus(context.checkpoint())) return error;
			if (!_attempt || _attempt->requester.status()) return -ECANCELED;
#ifdef DSERVER_OBSERVED_APPARMOR
			if (_attempt->memory) {
				if (int error = ObservedAppArmor::policyStatus(_attempt->memory->policyRevision, _attempt->memory->scopeChanges)) return error;
			}
#endif
			return NativeWorkContext::Clock::now() >= _attempt->deadline ? -ETIMEDOUT : 0;
		}
		catch (const std::bad_alloc&) { return -ENOMEM; }
		catch (...) { return -EIO; }
	};
	if (int error = checkpoint()) return error;
	if (int error = matchConnectorGroups(_attempt->requester.channel(), identity.groups, _selection->writer)) return error;
	BirthReport serverReport, childReport;
	FD serverInput, childInput;
	auto link = [](BirthReport& report, FD& input) {
		int pair[2];
		if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return -errno;
		input = FD(pair[0]);
		report.channel = FD(pair[1]);
		if (int error = moveAboveStdio(input)) return error;
		if (int error = moveAboveStdio(report.channel)) return error;
		return enableStartupCredentials(input.fd());
	};
	if (int error = link(serverReport, serverInput)) return error;
	if (int error = link(childReport, childInput)) return error;
	if (bool(_attempt->restricted) != _selection->privateCommand.has_value()) return -EPERM;
	auto& image = *_attempt->verifiedInitialImage;
	const int flags = fcntl(_attempt->callerImage.fd(), F_GETFL);
	if (flags < 0) return -errno;
	if (!(flags & O_PATH)) return -EINVAL;
#if (defined(DSERVER_QUALIFY_UID_OUTPUT) || defined(DSERVER_QUALIFY_HELD_CREDENTIALS)) && !defined(DSERVER_QUALIFY_SUDO_COMMAND)
	identity.singleTask = true;
#endif
	std::optional<MemoryLaunch> candidate(MemoryLaunch{std::move(identity),
		std::move(image), validate, escrowStandardPlans, _selection->deliverInitialImage});
	candidate->commandLine = _selection->commandLine;
	if (candidate->deliverInitialImage && (!escrowStandardPlans || !_selection->writer)) {
		image = std::move(candidate->verifiedInitialImage);
		return -EOPNOTSUPP;
	}
	if (int error = prepareMemoryLaunch(candidate)) {
		image = std::move(candidate->verifiedInitialImage);
		return error;
	}
#ifdef DSERVER_OBSERVED_APPARMOR
	if (int error = ObservedAppArmor::pinPolicy(candidate->policyRevision, candidate->scopeChanges,
			bool(_attempt->restricted))) {
		image = std::move(candidate->verifiedInitialImage);
		return error;
	}
#endif
	_attempt->serverReport = std::move(serverInput);
	_attempt->childReport = std::move(childInput);
	candidate->restricted = std::move(_attempt->restricted);
	_attempt->memory = std::move(candidate);
	_attempt->verifiedInitialImage.reset();

	// Keep the caller behind a private gate until the owner has verified
	// the direct child. No listener, process ID or client input releases it.
	NativeChild::Gate gate;
	FD lifetime;
#ifdef DSERVER_OBSERVED_APPARMOR
	// Prepare the cancellation predicate before a live child needs reaping.
	NativeWorkContext ready;
	int waitError = 0;
	try {
		ready = NativeWorkContext([&]() noexcept {
			waitError = checkpoint();
			return waitError != 0;
		})
			.withDeadline(_attempt->deadline);
	} catch (const std::bad_alloc&) { _attempt.reset(); return -ENOMEM; }
	const pid_t child = gate.create(lifetime, NativeChild::Birth::Observed);
#else
	const pid_t child = gate.create(lifetime);
#endif
	if (child < 0) { _attempt.reset(); return child; }
	if (!child) {
#ifdef DSERVER_OBSERVED_APPARMOR
		// Drop the supervisor-only role before caller setup or NSS. The
		// server and its loader must be born under the runtime restrictions.
		if (ObservedAppArmor::stackRole(false)) _exit(125);
#endif
		_listener = {};
		_selection.reset();
		// NativeChild uses a private descriptor table. Move this child's
		// copies out before closing all remaining per-attempt resources.
		CallerDelivery prepared{std::move(_attempt->callerImage),
			std::move(_attempt->memory->verifiedInitialImage), std::move(_attempt->serverImage),
			std::move(serverReport), std::move(childReport),
			std::move(_attempt->memory->identity)};
		_attempt.reset();
#ifdef DSERVER_OBSERVED_APPARMOR
		gate.announceReady();
#endif
		gate.awaitRelease();
		delivery = std::move(prepared);
		return 0;
	}
	int error = retainCallerPin(child, lifetime);
#ifdef DSERVER_OBSERVED_APPARMOR
	auto checkCaller = [&]() noexcept -> int {
		if (int status = ObservedAppArmor::checkRole(child, ObservedAppArmor::runtimeLabel)) return status;
		if (int status = ExecNativeObservers::inspect(_attempt->caller->lifetime.fd(), child, getpid())) return status;
		return checkpoint();
	};
	if (!error) error = gate.awaitReady([&](int fd) {
		const auto outcome = SupervisorTransport::waitCapture(ready, fd,
			_attempt->caller->lifetime.fd(), -1, POLLIN);
		return waitError ? waitError : serviceStatus(outcome);
	});
	if (!error) error = checkCaller();
#else
	const auto& checkCaller = checkpoint;
#endif
	if (!error && watch) {
		error = watch->attach(*this);
		if (error > 0) error = -EPROTO;
	}
	const bool attached = watch && !error;
	// The policy window covers the entire gated dispatch. A pending
	// notice carries no rights and never establishes guest readiness.
	const bool notify = attached && _attempt->deadline < _attempt->enrollmentDeadline;
	if (notify) {
		error = checkpoint();
		if (!error) error = sendSupervisorPacket(_attempt->requester.channel(), &Request::enrollmentPending, 1);
	}
	if (!error) error = gate.release(checkCaller);
	if (!error) {
		// Both limits were fixed at request retention. Never start a new
		// budget here, even when policy work consumed most of the window.
		if (notify) _attempt->deadline = _attempt->enrollmentDeadline;
		return child;
	}
	// EOF alone cannot retire a stopped child. Keep the creation pin
	// until the bounded wait completes, including after a failed release.
	if (attached) watch->rollback();
	gate.close();
	NativeChild::killAndReap(child, _attempt->caller ? _attempt->caller->lifetime.fd() : lifetime.fd());
	_attempt.reset();
	return error;
}

int ExternalSupervisor::LaunchAuthority::retainCaller(pid_t pid, FD lifetime) {
	if (_busy) return -EBUSY;
	return retainCallerPin(pid, lifetime);
}

int ExternalSupervisor::LaunchAuthority::retainCallerPin(pid_t pid, FD& lifetime) {
	if (!_attempt || _attempt->caller) return -EALREADY;
	if (_attempt->verifiedInitialImage) return -ENODATA;
	if (int error = NativeChild::verifyDirect(pid, lifetime)) return error;
	_attempt->caller.emplace(LaunchCaller{pid, std::move(lifetime), std::move(_attempt->callerImage)});
	return 0;
}

int ExternalSupervisor::LaunchAuthority::copyCallerLifetime(FD& output) const {
	if (output.fd() >= 0) return -EBUSY;
	if (!_attempt || !_attempt->caller) return -ENODATA;
	return copyLaunchDescriptor(_attempt->caller->lifetime, output);
}

pid_t ExternalSupervisor::LaunchAuthority::CallerDelivery::precloneServer(ServerStart& start) {
	if (start.pin || start.readiness || start.release) return -EBUSY;
	if (!profile || !executable || !initialImage || !serverExecutable || !server.channel || !child.channel)
		return -ENODATA;
	int flags = fcntl(serverExecutable.fd(), F_GETFL);
	if (flags < 0) return -errno;
	if (!(flags & O_PATH)) return -EINVAL;
	if (int error = moveAboveStdio(serverExecutable)) return error;
	const pid_t service = getppid(), caller = getpid();
	if (service <= 1 || getuid() || geteuid() || getgid() || getegid() ||
			prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -EPERM;
	if (int error = SupervisorTransport::channelPairStatus(server.channel.fd(), child.channel.fd(),
			{service, 0, 0})) return error;
	int ends[2];
	if (pipe2(ends, O_CLOEXEC)) return -errno;
	FD reader(ends[0]), writer(ends[1]), pin;
	if (int error = moveAboveStdio(reader)) return error;
	if (int error = moveAboveStdio(writer)) return error;
	NativeChild::Gate gate;
#ifdef DSERVER_OBSERVED_APPARMOR
	const pid_t pid = gate.create(pin, NativeChild::Birth::Observed);
#else
	const pid_t pid = gate.create(pin);
#endif
	if (pid < 0) return pid;
	if (!pid) {
		reader = {};
		server.channel = {};
		executable = {};
		initialImage = {};
		profile.reset();
		if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != caller) _exit(125);
		gate.awaitRelease();
		if (getppid() != caller) _exit(125);
		start.readiness = std::move(writer);
		return 0;
	}
	child.channel = {};
	serverExecutable = {};
	FD release = gate.takeWriter();
	int error = NativeChild::verifyDirect(pid, pin);
	if (!error) error = moveAboveStdio(release);
	if (!error && getppid() != service) error = -ESTALE;
	if (error) {
		NativeChild::killAndReap(pid, pin.fd());
		return error;
	}
	start = {std::move(pin), std::move(reader), std::move(release)};
	return pid;
}

[[noreturn]] void ExternalSupervisor::LaunchAuthority::CallerDelivery::execWaitingOwner(
		uid_t uid, gid_t gid, int stateDirectory, pid_t serverPid, ServerStart start) && noexcept {
	// Keep the creation handle for rollback. The ordinary exec path consumes
	// its arguments and checks all IDs, groups, capabilities and namespace
	// again after the permanent drop. No fallback or retry after either call.
	FD copy;
	if (!NativeChild::verifyDirect(serverPid, start.pin) && start.readiness && start.release &&
			!child.channel && server.channel && profile && profile->uid == uid && profile->gid == gid &&
			StartupComposefsSelection::validInvokingIds(uid, gid) &&
			prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 &&
			!copyLaunchDescriptor(start.pin, copy) &&
#ifdef DSERVER_OBSERVED_APPARMOR
			// Enter the tighter client role before dropping IDs. A failed
			// transition uses the same withdrawal and bounded reap below.
			!ObservedAppArmor::stackRole(true) &&
#endif
			!setresgid(gid, gid, gid) && !setresuid(uid, uid, uid)) {
		std::move(*this).execOrdinaryOwner(stateDirectory, std::move(copy),
			std::move(start.readiness), std::move(start.release));
	}

	// The waiting child may still have the setup identity. Withdraw by
	// closing the sole writer, without requiring permission to signal it.
	start.release = {};
	if (!start.pin || serverPid <= 1) _exit(EX_OSERR);
	siginfo_t status{};
	NativeChild::reapBounded(serverPid, start.pin.fd(), status);
	if (status.si_pid == serverPid && status.si_code == CLD_EXITED && status.si_status == 125)
		_exit(126);
	_exit(EX_OSERR);
}

int ExternalSupervisor::LaunchAuthority::CallerDelivery::execOrdinaryOwner(int stateDirectory, FD serverPin, FD readiness, FD release) && try {
	CallerDelivery launch = std::move(*this);
	if (!launch.profile || !launch.executable || !launch.initialImage) return -ENODATA;
	const auto& expected = *launch.profile;
	const pid_t service = getppid();
	if (service <= 1 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -EPERM;
	FD self(open("/proc/self", O_PATH | O_DIRECTORY | O_CLOEXEC));
	if (!self) return -errno;
	if (int error = checkOrdinaryProfile(self.fd(), expected)) return error;
	struct stat cli{};
	if (fstat(launch.executable.fd(), &cli)) return -errno;
	if (cli.st_mode & (S_ISUID | S_ISGID)) return -EPERM;
	if (fchdir(stateDirectory)) return -errno;
	std::string state;
	if (!SupervisorRecord::ordinaryDirectory(state)) return -EPERM;
	const bool waiting = bool(serverPin);
	if (waiting != bool(readiness) || waiting != bool(release) || waiting == bool(launch.child.channel)) return -EINVAL;
	// Never pass setup descriptors or the initial guest image to the CLI.
	if (syscall(SYS_close_range, 3U, ~0U, CLOSE_RANGE_CLOEXEC)) return -errno;
	FD first, second;
	if (int error = launch.server.passToExec(service, first)) return error;
	if (waiting) {
		pid_t child;
		if (serverPin.fd() < 3 || readiness.fd() < 3 || release.fd() < 3) return -EINVAL;
		if (int error = NativePidfd::query(serverPin.fd(), child, getpid())) return error;
		if (int error = NativeChild::verifyDirect(child, serverPin)) return error;
		second = FD(fcntl(serverPin.fd(), F_DUPFD, 3));
		if (!second) return -errno;
	} else {
		if (int error = launch.child.passToExec(service, second)) return error;
		if (int error = SupervisorTransport::channelPairStatus(first.fd(), second.fd(), {service, 0, 0}))
			return error;
	}
	auto a = std::to_string(first.fd()), b = std::to_string(second.fd());
	auto c = std::to_string(readiness.fd()), gate = std::to_string(release.fd());
	std::string directory = "STATE_DIRECTORY=" + state;
	char name[] = "darling", mode[] = "--supervised-start", wait[] = "--supervised-wait";
	char* arguments[]{name, waiting ? wait : mode, a.data(), b.data(), waiting ? c.data() : nullptr,
		waiting ? gate.data() : nullptr, nullptr};
	char* environment[]{directory.data(), nullptr};
	if (getppid() != service) return -ESTALE;
	if (waiting && (fcntl(readiness.fd(), F_SETFD, 0) || fcntl(release.fd(), F_SETFD, 0))) return -errno;
	execveat(launch.executable.fd(), "", arguments, environment, AT_EMPTY_PATH);
	return -errno;
} catch (const std::bad_alloc&) { return -ENOMEM; }

// Only the directly launched CLI receives both channels. Check both
// against its live parent and reject aliases before publishing either.
int ExternalSupervisor::LaunchAuthority::CallerDelivery::recoverReports(FD first, FD second) {
	if (server.channel || child.channel) return -EBUSY;
	const pid_t service = getppid();
	BirthReport launcher, target;
	if (int error = launcher.recover(std::move(first), service)) return error;
	if (int error = target.recover(std::move(second), service)) return error;
	if (int error = SupervisorTransport::channelPairStatus(
			launcher.channel.fd(), target.channel.fd(), {service, 0, 0})) return error;
	if (service != getppid()) return -ESTALE;
	server = std::move(launcher);
	child = std::move(target);
	return 0;
}

int ExternalSupervisor::LaunchAuthority::bindReported(pid_t& launcher, pid_t& child,
		const NativeWorkContext& context, std::unique_ptr<NativeExecGenerationObserver>* observer) try {
	if (observer && *observer) return -EBUSY;
	if (_busy) return -EBUSY;
	if (&launcher == &child) return -EINVAL;
	if (!_attempt || _attempt->processes) return -EALREADY;
	if (!_attempt->caller || !_attempt->memory) return -ENODATA;
	Operation binding(_busy);
	auto& record = *_attempt;
	if (!record.serverReport || !record.childReport) return -EALREADY;
	// Consume both endpoints together, including on exception. Retain the
	// caller pin for the owner until its reaper confirms termination.
	FD serverInput(std::move(record.serverReport)), childInput(std::move(record.childReport));
	const auto& caller = *record.caller;
	const auto& selected = _selection->selection;
	const auto budget = record.requester.context(context.withDeadline(record.deadline));
	ProcessPins pins{};
	std::optional<StartupWriterPin> stagedWriter;
	auto receive = [&](int socket, pid_t parent, int parentPin, pid_t& pid, FD& pin,
			const StartupWriterIds* writer = nullptr) {
		if (int error = serviceStatus(SupervisorTransport::waitCapture(
			budget, socket, parentPin, -1, POLLIN, caller.lifetime.fd()))) return error;
		const ucred sender{parent, selected.launcherUid, selected.launcherGid};
		return receiveStartupBirth(socket, sender, writer, pid, pin, stagedWriter,
			record.memory->enrollmentTracer());
	};
	// A partial transfer cannot be retried or combined with another launch.
	int error = receive(serverInput.fd(), caller.pid, caller.lifetime.fd(), pins.launcher, pins.launcherPin);
#ifdef DSERVER_OBSERVED_APPARMOR
	// At this point only the authenticated CLI has reported a server. The
	// server must still be at its private gate, before cloning namespace init.
	if (!error && record.memory->deliverInitialImage) {
		if (syscall(SYS_gettid) != getpid() || !record.memory->escrowStandardPlans || !_selection->writer)
			return -EPERM;
		if (int status = serviceStatus(SupervisorTransport::waitCapture(budget, childInput.fd(),
				pins.launcherPin.fd(), -1, POLLIN, caller.lifetime.fd()))) return status;
		char marker = 0;
		FD first, second;
		if (int status = receiveSupervisorPacket(childInput.fd(), {pins.launcher, 0, 0},
				&marker, sizeof(marker), 0, first, second)) return status;
		if (marker != 'B') return -EPROTO;
		if (int status = checkImages(record.serverImage.fd(), {pins.launcher}, selectedImageRoot(record.memory))) return status;
		if (int status = ObservedAppArmor::checkRole(pins.launcher, ObservedAppArmor::runtimeLabel)) return status;
		if (int status = ObservedAppArmor::policyStatus(record.memory->policyRevision, record.memory->scopeChanges)) return status;
		if (!observer) return -EPERM;
		if (int status = prepareLaunchObserver(*record.memory, caller.lifetime, caller.pid,
				pins.launcherPin, pins.launcher, *observer)) return status;
		marker = 'A';
		if (int status = sendSupervisorPacket(childInput.fd(), &marker, sizeof(marker))) return status;
		if (int status = serviceStatus((*observer)->followStartupFork(budget))) return status;
		record.memory->birthSession = (*observer)->_session;
	}
#endif
	if (!error) error = receive(childInput.fd(), pins.launcher, pins.launcherPin.fd(), pins.child, pins.childPin,
		_selection->writer ? &*_selection->writer : nullptr);
	if (!error && record.memory->birthSession)
		error = (*observer)->matchStartupFork(pins.launcherPin.fd(), pins.launcher,
			pins.childPin.fd(), pins.child);
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR)
    if (!error && record.memory->birthSession) error=(*observer)->captureInitWait();
#endif
	if (!error) error = serviceStatus(budget.checkpoint());
	if (error) return error;
	launcher = pins.launcher;
	child = pins.child;
	record.writer = std::move(stagedWriter);
	record.processes.emplace(std::move(pins));
	return 0;
} catch (const std::bad_alloc&) { return -ENOMEM; }
catch (...) { return -EIO; }

int ExternalSupervisor::LaunchAuthority::bind(ProcessPins processes, NativeWorkContext::Clock::time_point limit) {
	if (_busy) return -EBUSY;
	if (!_attempt || _attempt->processes) return -EALREADY;
	if (!_attempt->caller) return -ENODATA;
	if (_attempt->memory || _selection->writer) return -EPERM;
	if (limit < _attempt->deadline) _attempt->deadline = limit;
	_attempt->processes.emplace(std::move(processes));
	return 0;
}

int ExternalSupervisor::LaunchAuthority::retireIfStopped() {
	if (_busy) return -EBUSY;
	if (!_attempt) return -ENODATA;
	int result = 0;
	if (_attempt->requester.status()) result = -ECANCELED;
	else if (NativeWorkContext::Clock::now() >= _attempt->deadline) result = -ETIMEDOUT;
	else if (_attempt->caller)
		result = processLifetimeStatus(_attempt->caller->lifetime.fd(), MissingLifetime::InvalidDescriptor);
	if (!result && _attempt->writer)
		result = processLifetimeStatus(_attempt->writer->lifetime.fd(), MissingLifetime::InvalidDescriptor);
	if (!result && _attempt->processes) {
		const auto& pins = *_attempt->processes;
		result = processLifetimeStatus(pins.childPin.fd(), MissingLifetime::InvalidDescriptor);
		if (!result) {
			result = processLifetimeStatus(pins.launcherPin.fd(), MissingLifetime::InvalidDescriptor);
			if (result == -ESRCH) result = -EPIPE;
		}
	}
	if (result) _attempt.reset();
	return result;
}

int ExternalSupervisor::LaunchAuthority::rejectUnregistered(int fd) const {
	if (*this || _busy) return -EBUSY;
	if (fd < 0 || fd != listener()) return -EBADF;
	FD control;
	return SupervisorEndpoint::acceptReady(fd, control);
}

int ExternalSupervisor::LaunchAuthority::enroll(
	std::optional<ExternalSupervisor>& session, const NativeWorkContext& context) try {
	if (session) return -EBUSY;
	if (!_attempt) return -EALREADY;
	if (_busy) return -EBUSY;
	if (!_attempt->processes) return -ENODATA;
	Operation enrollment(_busy);
	auto record = std::move(*_attempt);
	_attempt.reset();
	auto& caller = *record.caller;
	auto& pins = *record.processes;
	const int listener = _listener.fd();
	const auto deadline = record.deadline;
	const auto budget = record.requester.context(context.withDeadline(deadline));
	if (int error = serviceStatus(budget.checkpoint())) return error;
	// Reject stale or transposed pins before waiting. Defer the full image,
	// parentage and observer checks until the server reaches enrollment.
	auto checkPin = [](int fd, pid_t expected, pid_t parent) -> int {
		if (fd < 0) return -EBADF;
		int pid;
		if (int error = ExecNativeObservers::lifetimePid(fd, pid, parent)) return error;
		return pid == expected ? 0 : -ESTALE;
	};
	if (int error = checkPin(caller.lifetime.fd(), caller.pid, getpid())) return error;
	if (int error = checkPin(pins.launcherPin.fd(), pins.launcher, caller.pid)) return error;
	if (int error = checkPin(pins.childPin.fd(), pins.child, pins.launcher)) return error;
	if (int error = SupervisorEndpoint::waitPending(listener, caller.lifetime.fd(), deadline, budget,
		pins.childPin.fd(), pins.launcherPin.fd(), record.writer ? record.writer->lifetime.fd() : -1))
		return error;
	const auto& selected = _selection->selection;
	// Only a reported launch can bind a service-created caller.
	const bool reported = record.memory.has_value();
	if (int error = prepareLaunch(selected.generation.manifestDigest, caller.pid, caller.lifetime.fd(),
		caller.image.fd(), {pins.launcher, selected.launcherUid, selected.launcherGid}, std::move(pins.launcherPin), pins.child,
		std::move(pins.childPin), std::move(record.serverImage), session,
		std::move(record.initialLoader), std::move(record.memory), std::move(record.writer))) return error;
	session->_requireChildRelease = reported;
	if (reported && session->_memoryLaunch->escrowStandardPlans) {
		session->_releaseRequester = record.requester;
		session->_releaseDeadline = deadline;
	}
	if (int error = session->acceptEnrollment(listener, budget)) {
		session.reset();
		return error;
	}
	// Only unsuccessful attempts are retryable. An established session
	// retires its endpoint so even a new connection is refused.
	_listener = {};
	return 0;
} catch (const std::bad_alloc&) {
	// The deadline context can throw while being copied or checked, even
	// after prepareLaunch has constructed the provisional session.
	session.reset();
	return -ENOMEM;
} catch (...) {
	session.reset();
	return -EIO;
}

int ExternalSupervisor::acceptEnrollment(int listener, const NativeWorkContext& context) {
	if (_spent) return -EALREADY;
	const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
	if (int error = status()) return retire(error);
	if (int error = SupervisorEndpoint::listenerStatus(listener)) return retire(error);
	FD connection;
	if (int error = awaitInput(listener, budget, [&] {
		return SupervisorEndpoint::acceptReady(listener, connection);
	})) return retire(error);
	return enroll(std::move(connection), budget);
}

int ExternalSupervisor::enroll(FD connection, const NativeWorkContext& context) {
	if (_spent) return -EALREADY;
	_spent = true;
	int result = enrollOnce(std::move(connection), context);
	if (result || !_releaseControl) _caller.reset();
	if (result) _writer.reset();
	return result;
}

// Enrollment authenticated the waiting server. Keep the original request
// deadline and all lifetime pins until the same peer releases the child.
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
// Bind the authenticated server peers to the opposite
// ends to the three actual slots at the first loader stop before reading.
static int checkPrivateStreams(const std::array<FD, 3>& peers, const NativeStandardSnapshot& sample, bool reopened = false) {
	std::array<struct stat, 3> ends{};
	for (size_t i = 0; i < peers.size(); ++i) {
		struct stat slot{};
		struct statfs fs{};
		if (fstatfs(peers[i].fd(), &fs) || fstat(peers[i].fd(), &ends[i]) ||
				fstat(sample.slots[i].fd(), &slot)) return -errno;
		if (fs.f_type != PIPEFS_MAGIC || !S_ISFIFO(slot.st_mode) ||
				slot.st_dev != ends[i].st_dev || slot.st_ino != ends[i].st_ino ||
				sample.descriptorFlags[i]) return -ESTALE;
		const int expected = i ? O_WRONLY : O_RDONLY;
		if (reopened ? !NativePipe::sameEndpointFlags(expected, sample.flags[i]) :
				sample.flags[i] != expected) return -ESTALE;
		if (int error = NativeStandardSnapshot::verifyFlags(peers[i].fd(), i ? O_RDONLY : O_WRONLY)) return error;
		for (size_t j = 0; j < i; ++j)
			if (slot.st_dev == ends[j].st_dev && slot.st_ino == ends[j].st_ino) return -EINVAL;
	}
	return 0;
}

#if defined(DSERVER_QUALIFY_HELD_STREAMS) && !defined(DSERVER_QUALIFY_SUDO_COMMAND)
// Check the pinned endpoint without consuming any input. POLLIN alongside
// POLLHUP would mean buffered bytes survived the last writer.
static int checkPipeClosure(int fd, short events, short expected, const NativeWorkContext& budget) {
	pollfd input{fd, events, 0};
	int ready;
	do {
		if (int error = serviceStatus(budget.checkpoint())) return error;
		ready = poll(&input, 1, 0);
	} while (ready < 0 && errno == EINTR);
	if (ready < 0) return -errno;
	return ready == 1 && input.revents == expected ? 0 : -EBUSY;
}
#endif

#ifdef DSERVER_QUALIFY_SUDO_COMMAND
// The only input source is a disposable VM account provisioned independently
// of the client. No caller paths, environment, terminal or response bytes.
static int answerFixturePrompt(int input, const NativeWorkContext& budget) {
	FD fixture;
	struct stat info{};
	if (int error = SupervisorRecord::openRecord({"run", "credentials", "darling-exec-supervisor.service"},
			"sudo-fixture", fixture, info)) return error;
	if (info.st_gid || (info.st_mode & 07777) != 0400 || info.st_nlink != 1 || info.st_size != 9)
		return -EPERM;
	struct Response {
		char bytes[10]{};
		~Response() { explicit_bzero(bytes, sizeof(bytes)); }
	} response;
	ssize_t count = read(fixture.fd(), response.bytes, sizeof(response.bytes));
	if (count < 0) return -errno;
	if (count != 9 || response.bytes[8] != '\n') return -EINVAL;
	for (size_t i = 0; i < 8; ++i) {
		const char c = response.bytes[i];
		if (c != '.' && c != '/' && !(c >= '0' && c <= '9') &&
				!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z')) return -EINVAL;
	}
	if (int error = serviceStatus(budget.checkpoint())) return error;
	// The original read pin is still held. One atomic write, no retries.
	count = write(input, response.bytes, 9);
	return count < 0 ? -errno : count == 9 ? 0 : -EIO;
}
#endif

// After terminal reap and release of all pins, EAGAIN indicates a leaked writer.
static int checkStreamOutput(int fd, std::string_view expected, const NativeWorkContext& budget) {
	if (fcntl(fd, F_SETFL, O_NONBLOCK)) return -errno;
	for (;;) {
		if (int error = serviceStatus(budget.checkpoint())) return error;
		char bytes[32];
		ssize_t count = read(fd, bytes, sizeof(bytes));
		if (count < 0 && errno == EINTR) continue;
		if (count < 0) return -errno;
		if (!count) return expected.empty() ? 0 : -ENODATA;
		if (expected.substr(0, count) != std::string_view(bytes, count)) return -EBADMSG;
		expected.remove_prefix(count);
	}
}
#ifdef DSERVER_ORDINARY_FORK_TARGET
static int checkTimingOutput(int fd, const NativeWorkContext& budget) {
	char line[53];
	if (fcntl(fd, F_SETFL, O_NONBLOCK)) return -errno;
	for (size_t offset = 0; offset < sizeof(line);) {
		if (int error = serviceStatus(budget.checkpoint())) return error;
		ssize_t n = read(fd, line + offset, sizeof(line) - offset);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return n ? -errno : -ENODATA;
		offset += n;
	}
	std::string_view text(line, sizeof(line));
	for (std::string_view label : {" real ", " user ", " sys\n"}) {
		auto value = text.substr(0, 12);
		const auto first = value.find_first_not_of(' ');
		if (first > 8 || value[9] != '.' || text.substr(12, label.size()) != label) return -EBADMSG;
		for (size_t i = first; i < value.size(); ++i)
			if (i != 9 && (value[i] < '0' || value[i] > '9')) return -EBADMSG;
		text.remove_prefix(12 + label.size());
	}
	return checkStreamOutput(fd, {}, budget);
}
#endif
#endif

int ExternalSupervisor::releaseObservedChild(const NativeWorkContext& context) {
	const auto budget = _releaseRequester.context(context.withDeadline(_releaseDeadline));
	const int socket = _releaseControl.fd();
#ifdef DSERVER_QUALIFY_UID_OUTPUT
	if (!_memoryLaunch->deliverInitialImage || _memoryLaunch->restricted || !_launcher.uid) return -EPERM;
#endif
	auto live = [&]() -> int {
		if (int error = processLifetimeStatus(callerFd())) return error;
		if (int error = processLifetimeStatus(_parent.fd())) return error;
		if (int error = processLifetimeStatus(_child.fd())) return error;
		if (int error = writerStatus()) return error;
		return SupervisorTransport::channelShutdownStatus(_initial.fd(), _replacement.fd());
	};
	if (int error = sendReply(socket, budget, live, [&] {
		if (int error = memorySourceStatus()) return error;
#ifdef DSERVER_OBSERVED_APPARMOR
		if (!_caller) return -ESTALE;
		if (int error = ObservedAppArmor::checkRole(_caller->pid, ObservedAppArmor::clientLabel)) return error;
		if (int error = ObservedAppArmor::checkRole(_launcher.pid, ObservedAppArmor::runtimeLabel)) return error;
		if (int error = ObservedAppArmor::checkRole(_expected.nativeProcess, ObservedAppArmor::runtimeLabel)) return error;
		if (int error = live()) return error;
		if (int error = ObservedAppArmor::policyStatus(_memoryLaunch->policyRevision, _memoryLaunch->scopeChanges)) return error;
#endif
		const int image = _memoryLaunch->verifiedInitialImage.fd();
		const auto marker = _memoryLaunch->deliverInitialImage ? supervisorObserverHeldCompletion : supervisorObserverAttached;
		return sendSupervisorPacket(socket, &marker, sizeof(marker),
			&image, _memoryLaunch->deliverInitialImage ? 1 : 0);
	})) return error;
	uint8_t marker = 0;
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
	if (int error = awaitInput(socket, budget, [&] {
		FD unused; return receiveSupervisorPacket(socket,_launcher,&marker,1,1,_sessionMaster,unused);
    })) return error;
    if (marker!='T' || !_sessionMaster) return -EPROTO;
    if (int error = live()) return error;
#endif
    if (int error = awaitInput(socket, budget, [&] {
        return receiveSupervisorPacket3(socket, _launcher, &marker, 1, 3, _streamPeers);
	})) return error;
	if (marker != 'P') return -EPROTO;
	if (int error = live()) return error;
#endif
	if (int error = awaitInput(socket, budget, [&] {
		FD first, second;
		return receiveSupervisorPacket(socket, _launcher, &marker, sizeof(marker), 0, first, second);
	})) return error;
	if (marker != supervisorChildReleased) return -EPROTO;
	if (int error = serviceStatus(budget.checkpoint())) return error;
	if (int error = live()) return error;
	_releaseControl = {};
	_releaseRequester = {};
	_caller.reset();
	return 0;
}

static int createSupervisorChannels(std::array<FD, 2>& local, std::array<FD, 2>& remote) {
    for (unsigned i = 0; i < 2; ++i) {
        if (local[i].fd() >= 0 || remote[i].fd() >= 0) return -EINVAL;
        int pair[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return -errno;
        local[i] = FD(pair[0]);
        remote[i] = FD(pair[1]);
        if (int error = moveAboveStdio(local[i])) return error;
        if (int error = moveAboveStdio(remote[i])) return error;
        int enable = 1;
        if (setsockopt(local[i].fd(), SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable))) return -errno;
    }
    return 0;
}

int ExternalSupervisor::enrollOnce(FD connection, const NativeWorkContext& context) {
	const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
	if (int error = validateLaunch()) return error;
	ExecNativeObservers::PairObservation evidence;
	if (int error = evidence.begin(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess,
		ExecNativeObservers::ThreadPolicy::Single, _memoryLaunch ? _memoryLaunch->enrollmentTracer() : 0)) return error;
	if (int error = checkServerImages()) return error;
	int socket = connection.fd();
	// The kernel identifies the connecting server independently of the
	// enrollment packet. Compare against the retained launch pin before
	// receiving rights. A connection never establishes a launch record.
	FD peer;
	if (int error = SupervisorTransport::pinExpectedChannelPeer(socket, _launcher, peer)) return error;
	if (int error = ExecNativeObservers::matchProcessPins(_parent.fd(), peer.fd(), _launcher.pid))
		return error;
	SupervisorEnrollment request{};
	FD received, extra;
	if (int error = awaitInput(socket, budget, [&] {
		return receiveSupervisorPacket(socket, _launcher, &request, sizeof(request), 1, received, extra);
	})) return error;
	if (std::memcmp(&_expected, &request, sizeof(request))) return -ESTALE;
	if (int error = ExecNativeObservers::matchProcessPins(_child.fd(), received.fd(),
		_expected.nativeProcess)) return error;

    std::array<FD, 2> local, remote;
    if (int error = createSupervisorChannels(local, remote)) return error;
    const int channels[]{remote[0].fd(), remote[1].fd()};
	const bool observedRelease = _requireChildRelease && _memoryLaunch && _memoryLaunch->escrowStandardPlans;
	if (observedRelease) request.format = supervisorEscrowReply;
	if (int error = sendReply(socket, budget, [&] {
		if (int error = checkServerImages()) return error;
		if (int error = checkCaller()) return error;
		return evidence.recheck();
	}, [&] {
		return sendSupervisorPacket(socket, &request, sizeof(request), channels, 2);
	})) return error;
	if (_requireChildRelease) {
		// Drop our copies so peer shutdown remains visible during release.
		remote[0] = {};
		remote[1] = {};
		uint8_t marker = 0;
		if (int error = awaitInput(socket, budget, [&] {
			FD first, second;
			return receiveSupervisorPacket(socket, _launcher, &marker, sizeof(marker), 0, first, second);
		})) return error;
		const uint8_t expected = !observedRelease ? supervisorChildReleased :
			_memoryLaunch->deliverInitialImage ? supervisorChildWaitingForImage : supervisorChildWaiting;
		if (marker != expected) return -EPROTO;
		if (int error = serviceStatus(budget.checkpoint())) return error;
		if (int error = processLifetimeStatus(callerFd())) return error;
		if (int error = processLifetimeStatus(_parent.fd())) return error;
		if (int error = processLifetimeStatus(_child.fd())) return error;
		if (int error = writerStatus()) return error;
		if (int error = SupervisorTransport::channelShutdownStatus(local[0].fd(), local[1].fd())) return error;
	}
	if (observedRelease) _releaseControl = std::move(connection);
	_initial = std::move(local[0]);
	_replacement = std::move(local[1]);
	return 0;
}

namespace {
using Protocol = SupervisorStandardProtocol;

// A sample owns local aliases only while the service call is active.
// Metadata can identify a changed slot, but cannot distinguish a second
// open of the same device. Ask the kernel to compare the descriptions too.
struct StandardSample {
	NativeStandardSnapshot descriptions;
	Protocol::Slots slots{};

	int inspect(int lifetime, pid_t child) {
		if (int error = NativeStandardInspection::sample(lifetime, descriptions, child)) return error;
		return metadata();
	}
	int inspectHeld(const NativeExecGenerationObserver& observer,
		const NativeExecGenerationObserver::Generation& held,
		const NativeExecGenerationObserver::LaunchBinding& launch) {
		if (int error = NativeStandardInspection::sampleHeld(observer, held, launch, descriptions)) return error;
		return metadata();
	}
	int metadata() {
		for (unsigned i = 0; i < slots.size(); ++i) {
			const int fd = descriptions.slots[i].fd();
			if (fd < 0) continue;
			const auto alias = descriptions.descriptorFlags[i];
			NativeStandardMetadata metadata;
			if (int error = NativeStandardMetadata::read(fd, alias, metadata)) return error;
			if (descriptions.flags[i] != metadata.statusFlags) return -ESTALE;
			slots[i] = {1, alias, static_cast<uint32_t>(metadata.statusFlags), metadata.mode,
				metadata.device, metadata.inode, metadata.specialDevice};
		}
		return 0;
	}

	int compare(const StandardSample& next) const noexcept {
		if (slots != next.slots) return -ESTALE;
		return descriptions.compare(next.descriptions);
	}

	int verifyRepair(const NativeStandardSnapshot& issued, const StandardSample& installed) const noexcept {
		for (size_t i = 0; i < issued.slots.size(); ++i) {
			const int fd = issued.slots[i].fd();
			if (fd < 3 || issued.descriptorFlags[i] || descriptions.descriptorFlags[i]) return -EPROTO;
			// Every issued description must be private relative to the
			// inherited set, including aliases across different slots.
			for (const auto& original : descriptions.slots) {
				if (original.fd() < 0) continue;
				int error = dserver_native_standard_verify_alias(original.fd(), fd);
				if (!error) return -ESTALE;
				if (error != -ESTALE) return error;
			}
		}
		return issued.compare(installed.descriptions);
	}
};

int receiveRequest(int channel, const ucred& launcher, const Protocol::Binding& binding, bool privateIssue = false,
		const Protocol::Command* command = nullptr) {
	if (int error = SupervisorTransport::channelShutdownStatus(channel)) return error;
	if (command) {
		Protocol::CommandRequest expected{}, packet{};
		if (!privateIssue) return -EINVAL;
		if (int error = Protocol::encodeCommand(binding, *command, expected)) return error;
		FD first, second;
		if (int error = receiveSupervisorPacket(channel, launcher, &packet, sizeof(packet), 0, first, second)) return error;
		return std::memcmp(&packet, &expected, sizeof(packet)) ? -EPROTO : 0;
	}
	Protocol::Request expected{}, packet{};
	if (int error = Protocol::encode(binding, expected, privateIssue)) return error;
	FD first, second;
	if (int error = receiveSupervisorPacket(channel, launcher, &packet, sizeof(packet),
		0, first, second)) return error;
	return std::memcmp(&packet, &expected, sizeof(packet)) ? -EPROTO : 0;
}
}

int ExternalSupervisor::retire(int error) {
	// Release the request pins but keep the command classified as restricted.
	if (_memoryLaunch && _memoryLaunch->restricted) _memoryLaunch->restricted->retire();
	_detached.reset();
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
	_launchStreams.reset();
	_streamPeers = {};
#endif
	_releaseControl = {};
	_releaseRequester = {};
	_caller.reset();
	_writer.reset();
	_spent = true;
	_initial = {};
	_replacement = {};
	return error;
}

int ExternalSupervisor::awaitInitialRequest(SupervisorCaptureBinding& output,
	const NativeWorkContext& context) {
	if (_memoryLaunch) return retire(-EOPNOTSUPP);
	if (_initial.fd() < 0 || _replacement.fd() < 0) return -ENOTCONN;
	if (_initialIdentity || _last.imageSequence) return retire(-EALREADY);
	const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
	// The launcher can still be starting workers. Observe the transaction
	// from readiness through the receive, including all unconsumed retries.
	if (int error = serviceStatus(SupervisorTransport::waitCapture(budget, _initial.fd(), _child.fd(),
		_parent.fd(), POLLIN, callerFd(), _replacement.fd(), writerFd()))) return retire(error);
	return receiveInitialRequest(output, budget);
}

int ExternalSupervisor::receiveInitialRequest(SupervisorCaptureBinding& output,
	const NativeWorkContext& context) {
	if (_memoryLaunch) return retire(-EOPNOTSUPP);
	if (_initial.fd() < 0 || _replacement.fd() < 0) return -ENOTCONN;
	if (_initialIdentity || _last.imageSequence) return retire(-EALREADY);
	const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
	if (int error = serviceStatus(budget.checkpoint())) return retire(error);
	ExecNativeObservers::PairObservation evidence;
	if (int error = evidence.begin(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess))
		return retire(error);
	SupervisorCaptureBinding request{};
	FD first, second;
	if (int error = awaitInput(_initial.fd(), budget, [&] {
		return receiveSupervisorPacket(_initial.fd(), _launcher, &request, sizeof(request), 0, first, second);
	})) return retire(error);
	if (!request.initialFor(_expected.nativeProcess)) return retire(-EPROTO);
	// The child has already entered its loader. Only the launcher should
	// still match the executable pinned before enrollment.
	if (int error = checkImages(_serverImage.fd(), {_launcher.pid}, selectedImageRoot(_memoryLaunch))) return retire(error);
	if (int error = checkImages(_initialLoader.fd(), {_expected.nativeProcess}, selectedImageRoot(_memoryLaunch))) return retire(error);
	if (int error = evidence.recheck()) return retire(error);
	if (int error = serviceStatus(budget.checkpoint())) return retire(error);
	// The stop callback may outlive either peer. Sample both channels
	// together immediately before publishing the initial binding.
	if (int error = SupervisorTransport::channelShutdownStatus(_initial.fd(), _replacement.fd()))
		return retire(error);
	if (int error = writerStatus()) return retire(error);
	_initialIdentity = request.processIdentity;
	output = request;
	return 0;
}

// Receiving a valid request can take time. Recheck the policy after any
// wait and descriptor work, immediately before each supervisor-owned resume.
int ExternalSupervisor::resumeLoader(NativeExecGenerationObserver& observer,
	const NativeExecGenerationObserver::Generation& held, const NativeWorkContext& budget) const {
	if (int error = observerStatus()) return error;
	if (int error = serviceStatus(budget.checkpoint())) return error;
	return observer.resume(held, budget);
}

#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
// Inspect the stopped init's view, not just the manager's unit properties.
// Follow only the kernel root link relative to the pinned task directory.
static int checkHeldRoots(int task) {
	FD root(openat(task, "root", O_PATH | O_DIRECTORY | O_CLOEXEC));
	if (!root) return -errno;
#ifdef DSERVER_QUALIFY_EXEC_DECISION
	// The observed service has a private network. The stopped process
	// must share it, and cannot be in the VM manager's network namespace.
	FD network(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC));
	if (!network) return -errno;
	if (int error = NativeProcessIdentity::matchNamespace(task, "ns/net", network.fd())) return error;
	struct stat manager{}, service{};
	if (stat("/proc/1/ns/net", &manager) || fstat(network.fd(), &service)) return -errno;
	if (manager.st_dev == service.st_dev && manager.st_ino == service.st_ino) return -EPERM;

	struct statvfs system{};
	if (fstatvfs(root.fd(), &system)) return -errno;
	if (!(system.f_flag & ST_RDONLY)) return -EPERM;
	for (const char* path : {"var/lib", "ownership", "var/lib/darling"}) {
		const int fd = NativePath::beneath(root.fd(), path, O_PATH | O_DIRECTORY, false);
		if (fd < 0) return fd;
		FD state(fd);
		struct stat info{};
		struct statvfs volume{};
		if (fstat(fd, &info) || fstatvfs(fd, &volume)) return -errno;
		if (info.st_uid || (info.st_mode & 0022) ||
				(volume.f_flag & (ST_NOSUID | ST_NODEV)) != (ST_NOSUID | ST_NODEV)) return -EPERM;
		if (!strcmp(path, "var/lib/darling") && !(volume.f_flag & ST_RDONLY)) return -EPERM;
	}
#endif
	for (const char* name : {"usr", "etc", "home", "root", "run/user"}) {
		const int fd = NativePath::beneath(root.fd(), name, O_PATH | O_DIRECTORY, false);
		if (fd < 0) return fd;
		FD opened(fd);
		struct stat info{};
		struct statvfs mount{};
		if (fstat(fd, &info) || fstatvfs(fd, &mount)) return -errno;
		if (info.st_uid || !(mount.f_flag & ST_RDONLY)) return -EPERM;
		const bool dependencies = !strcmp(name, "usr") || !strcmp(name, "etc");
		if (!dependencies) {
			if (info.st_mode & 07777) return -EPERM;
			continue;
		}
		if (info.st_mode & 0022) return -EPERM;
		FD original;
		if (int error = SupervisorRecord::openParents({name}, original)) return error;
		struct stat expected{};
		if (fstat(original.fd(), &expected)) return -errno;
		if (info.st_dev != expected.st_dev || info.st_ino != expected.st_ino) return -ESTALE;
		if (!strcmp(name, "usr")) {
			for (const char* path : {"bin", "lib", "libexec/darling"}) {
				const int child = NativePath::beneath(fd, path, O_PATH | O_DIRECTORY);
				if (child < 0) return child;
				FD pin(child);
			}
		}
	}
	return 0;
}
#endif

static int matchStartupCommand(pid_t child, int root, std::string_view command, bool replacement,
		std::string* ordinaryArguments = nullptr, bool confirm = false) {
	FD task;
	if (int error = NativeProc::openTask(child, root, task)) return error;
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
	if (int error = checkHeldRoots(task.fd())) return error;
#endif
	char bytes[2 * PATH_MAX + 1024 + 64];
	std::string_view args;
	if (int error = NativeProc::readRecord("cmdline", bytes, sizeof(bytes), args, task.fd())) return error;
	if (ordinaryArguments) {
#ifdef DSERVER_ORDINARY_FORK_TARGET
		if (int error = SupervisorRecord::matchCommand(args, DSERVER_ORDINARY_FORK_COMMAND, true)) return error;
#endif
		return SupervisorRecord::bindOrdinaryReentry(args, SupervisorRecord::selectedExecutable(command),
			*ordinaryArguments, confirm);
	}
	return SupervisorRecord::matchCommand(args, command, replacement);
}

int ExternalSupervisor::waitLoaderExec(NativeExecGenerationObserver& observer,
	NativeExecGenerationObserver::Generation& output, const NativeWorkContext& context, LaunchStdio stdio) {
	if (!observer.ownerThread()) return -EPERM;
	if (stdio != LaunchStdio::Unspecified && stdio != LaunchStdio::Detached) return -EINVAL;
	if (stdio == LaunchStdio::Detached && (_initialIdentity || _nativeMemoryEvent || _detached)) return -EALREADY;
	NativeExecGenerationObserver::Generation image;
	if (int error = holdLoader(observer, nullptr, image, context)) return error;
	auto refuse = [&](int error) { observer.beginRetirement(); return retire(error); };
	if (!_initialIdentity && _memoryLaunch->restricted &&
			(stdio != LaunchStdio::Detached || !_memoryLaunch->commandLine)) return refuse(-EPERM);
	if (const char* line = _childScope ? _childScope->target : _memoryLaunch->commandLine) {
		if (int error = matchStartupCommand(observedProcess(), selectedImageRoot(_memoryLaunch),
				line, bool(_initialIdentity), _childScope && !_memoryLaunch->restricted ?
					&_childScope->ordinaryArguments : nullptr)) return refuse(error);
	}
	if (_childScope && !_memoryLaunch->restricted) {
		NativeStandardSnapshot sample;
		if (int error = NativeStandardInspection::sampleHeld(observer, image, memoryBinding(), sample)) return refuse(error);
		if (int error = _childScope->bindStreams(std::move(sample), _memoryLaunch->identity.uid)) return refuse(error);
	}
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
	{
		NativeStandardSnapshot sample;
		if (int error = NativeStandardInspection::sampleHeld(observer, image, memoryBinding(), sample)) return refuse(error);
		if (!_initialIdentity) {
			if (_launchStreams) return refuse(-EPERM);
#ifdef DSERVER_QUALIFY_HELD_STREAMS
			if (!_memoryLaunch->restricted || !_memoryLaunch->restricted->qualifyHeld) return refuse(-EPERM);
#else
			if (_memoryLaunch->restricted) return refuse(-EPERM);
#endif
			if (int error = checkPrivateStreams(_streamPeers, sample)) return refuse(error);
			_launchStreams.emplace(std::move(sample));
#if defined(DSERVER_QUALIFY_UID_OUTPUT) || defined(DSERVER_ORDINARY_FORK_TARGET)
			_streamPeers[0] = {};
#endif
		} else {
			if (!_launchStreams) return refuse(-ESTALE);
			const auto& expected = _childScope ? _childScope->inherited : *_launchStreams;
			if (int error = expected.compare(sample)) return refuse(error);
		}
	}
#else
	if (stdio == LaunchStdio::Detached || _detached) {
		NativeStandardSnapshot sample;
		if (int error = NativeStandardInspection::sampleHeld(observer, image, memoryBinding(), sample)) return refuse(error);
		if (stdio == LaunchStdio::Detached) {
			auto& detached = _detached.emplace();
			if (int error = NativeNull::capture(detached.device)) return refuse(error);
			if (int error = detached.device->verifyDetached(sample)) return refuse(error);
			detached.original = std::move(sample);
		} else if (int error = _detached->original.compare(sample)) return refuse(error);
	}
#endif
	output = image;
	return 0;
}

int ExternalSupervisor::holdForMemoryRequest(NativeExecGenerationObserver& observer,
	const NativeExecGenerationObserver::Generation& resumed,
	NativeExecGenerationObserver::Generation& output, const NativeWorkContext& context) {
	return holdLoader(observer, &resumed, output, context);
}

int ExternalSupervisor::holdLoader(NativeExecGenerationObserver& observer,
	const NativeExecGenerationObserver::Generation* resumed,
	NativeExecGenerationObserver::Generation& output, const NativeWorkContext& context) {
	if (!_memoryLaunch || !_memoryLaunch->escrowStandardPlans) return -EOPNOTSUPP;
	if (!observer.ownerThread()) return -EPERM;
	if (!_memoryObserverSession || observer._session != _memoryObserverSession) return -ESTALE;
	if (awaitingObserver() || _replacement.fd() < 0) return -ENOTCONN;
	if (resumed) {
		if (resumed == &output) return -EINVAL;
		if (observer._event <= _nativeMemoryEvent) return -ESTALE;
		if (int error = observer.resumedStatus(*resumed)) return error;
	} else if (observer._event != _nativeMemoryEvent || observer._held) return -EALREADY;

	auto refuse = [&](int error) { observer.beginRetirement(); return retire(error); };
	try {
		const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
		if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
		if (int error = memorySourceStatus()) return refuse(error);
		const int channel = _initialIdentity ? _replacement.fd() : _initial.fd();
		// Leave the packet for respondMemory. Readiness alone never
		// establishes its sender, requested access or image identity.
		if (resumed) {
			if (int error = awaitInput(channel, budget, [] { return 0; })) return refuse(error);
		}
		NativeExecGenerationObserver::Generation held;
		const auto result = resumed ? observer.hold(budget, *resumed, _initialLoader.fd(), held) :
			observer.waitExec(budget, _initialLoader.fd(), held);
		if (int error = serviceStatus(result)) return refuse(error);
		if (int error = observer.validateHeldForLaunch(held, memoryBinding())) return refuse(error);
		if (resumed && _childScope && !_memoryLaunch->restricted) {
			if (int error = matchStartupCommand(observedProcess(), selectedImageRoot(_memoryLaunch),
					_childScope->target, true, &_childScope->ordinaryArguments, true)) return refuse(error);
		}
		if (int error = observerStatus()) return refuse(error);
		if (int error = SupervisorTransport::channelShutdownStatus(channel,
			_initialIdentity ? -1 : _replacement.fd())) return refuse(error);
		if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
		output = held;
		return 0;
	} catch (const std::bad_alloc&) { return refuse(-ENOMEM); }
}

int ExternalSupervisor::respondInitialMemory(NativeExecGenerationObserver& observer,
	const NativeExecGenerationObserver::Generation& held, SupervisorCaptureBinding& output,
	const NativeWorkContext& context) {
	return respondMemory(true, observer, held, output, context);
}

int ExternalSupervisor::respondReplacementMemory(NativeExecGenerationObserver& observer,
	const NativeExecGenerationObserver::Generation& held, SupervisorCaptureBinding& output,
	const NativeWorkContext& context) {
	return respondMemory(false, observer, held, output, context);
}

int ExternalSupervisor::respondMemory(bool initial, NativeExecGenerationObserver& observer,
	const NativeExecGenerationObserver::Generation& held, SupervisorCaptureBinding& output,
	const NativeWorkContext& context) {
	if (!_memoryLaunch) return -EOPNOTSUPP;
	if (!observer.ownerThread()) return -EPERM;
	// Establish ownership before any cleanup can signal a tracee. A borrowed
	// observer from another launch cannot become this session's operation.
	if (!_memoryObserverSession || _memoryObserverSession != observer._session) return retire(-ESTALE);
	auto refuse = [&](int error) { observer.beginRetirement(); return retire(error); };
	if (!_spent || _replacement.fd() < 0 || (initial && _initial.fd() < 0)) return refuse(-ENOTCONN);
	if (initial ? bool(_initialIdentity) || _nativeMemoryEvent != 0 : !_initialIdentity)
		return refuse(-EALREADY);
	if (initial ? observer._event != 1 : observer._event <= _nativeMemoryEvent) return refuse(-ESTALE);
	try {
		const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
		const auto launch = memoryBinding();
		ExecNativeObservers::Detail::LauncherThreads serverThreads;
		auto validate = [&]() -> int {
			if (int error = serviceStatus(budget.checkpoint())) return error;
			if (int error = memorySourceStatus()) return error;
			if (int error = checkLauncher(serverThreads)) return error;
			if (int error = observer.validateHeldForLaunch(held, launch)) return error;
			return SupervisorTransport::channelShutdownStatus(initial ? _initial.fd() : _replacement.fd(),
				initial ? _replacement.fd() : -1);
		};
		if (int error = validate()) return refuse(error);
		SupervisorMemoryProtocol::Pair request{};
		FD first, second;
		const int channel = initial ? _initial.fd() : _replacement.fd();
		if (int error = awaitInput(channel, budget, [&] {
			return receiveSupervisorPacket(channel, _launcher, &request, sizeof(request), 0, first, second);
		})) return refuse(error);
		if (request.format != 5 || request.access != 3) return refuse(-EPROTO);
		const auto binding = request.image;
		if (initial ? !binding.initialFor(observedProcess()) :
				!binding.replacementFor(observedProcess(), *_initialIdentity)) return refuse(-EPROTO);
		if (_childScope && (initial || binding.imageSequence != 1)) return refuse(-ESTALE);
		if (!initial && binding.imageSequence <= _memorySequence) return refuse(-ESTALE);
		if (int error = validate()) return refuse(error);
		NativeExecGenerationObserver::MemoryPair pair;
		if (int error = serviceStatus(observer.acquireMemoryPair(budget, held, _initialLoader.fd(), pair))) return refuse(error);
		const int descriptors[]{pair.writer(), pair.reader()};
		if (int error = sendReply(channel, budget, [&] {
			if (int error = validate()) return error;
			return observer.validateIssuedPair(held, pair);
		}, [&] { return sendSupervisorPacket(channel, &request, sizeof(request), descriptors, 2); })) return refuse(error);
		// No fallible work follows publication. Keep native events, guest image
		// sequences and standards attempts as independent counters.
		if (initial) { _initialIdentity = binding.processIdentity; _initial = {}; }
		_memorySequence = binding.imageSequence;
		_nativeMemoryEvent = observer._event;
		output = binding;
		return 0;
	} catch (const std::bad_alloc&) { return refuse(-ENOMEM); }
}

// During restricted ExecComplete the loader owns exactly three temporary
// guard aliases, its connected RPC socket and the server lifetime watch.
// No guest-controlled file, directory or extra channel may cross this stop.
static int restrictedTable(const NativeExecGenerationObserver& observer,
		const NativeExecGenerationObserver::Generation& generation,
		const NativeExecGenerationObserver::LaunchBinding& launch, const NativeStandardSnapshot& issued,
		[[maybe_unused]] const SupervisorIssuedStandards::Endpoints& endpoints) {
	if (int error = observer.validateHeldForLaunch(generation, launch)) return error;
	FD task;
	if (int error = NativeProc::openTask(launch.child,
			launch.identity.procRoot.fd() >= 0 ? launch.identity.procRoot.fd() : AT_FDCWD, task)) return error;
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
	if (int error = checkHeldRoots(task.fd())) return error;
#endif
	FD table(openat(task.fd(), "fd", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (!table) return -errno;
	std::unique_ptr<DIR, int(*)(DIR*)> entries(fdopendir(table.fd()), closedir);
	if (!entries) return -errno;
	table.extract();
	unsigned pins = 0;
	bool rpc = false, watch = false;
	for (;;) {
		errno = 0;
		auto* entry = readdir(entries.get());
		if (!entry) {
			if (errno) return -errno;
			break;
		}
		const std::string_view name(entry->d_name);
		if (name == "." || name == "..") continue;
		unsigned slot;
		auto parsed = std::from_chars(name.data(), name.data() + name.size(), slot);
		if (parsed.ec != std::errc{} || parsed.ptr != name.data() + name.size()) return -EPROTO;
		if (slot < 3) continue; // sampled independently at the same hold
#ifdef SYS_pidfd_getfd
		FD fd(syscall(SYS_pidfd_getfd, launch.childPin, slot, 0));
#else
		FD fd;
		return -EOPNOTSUPP;
#endif
		if (!fd) return -errno;
		const int flags = NativeStandardSnapshot::readFlags(fd.fd());
		if (flags < 0) return flags;
		uint32_t descriptor = 0;
		if (int error = NativeStandardInspection::remoteFlags(launch.child, slot, flags, descriptor, task.fd())) return error;
		if (descriptor != DSERVER_EXEC_STANDARD_CLOEXEC) return -EPERM;
		struct stat info{};
		if (fstat(fd.fd(), &info)) return -errno;
#ifdef DSERVER_QUALIFY_HELD_STREAMS
		// Every pipe needs one distinct guard. Check the liveness FIFO separately.
		if (S_ISFIFO(info.st_mode)) {
			bool guard = false;
			for (size_t i = 0; i < issued.slots.size(); ++i) {
				int error = dserver_native_standard_verify_alias(issued.slots[i].fd(), fd.fd());
				if (error == -ESTALE) continue;
				if (error) return error;
				if (pins & (1u << i)) return -ESTALE;
				pins |= 1u << i;
				guard = true;
				break;
			}
			if (guard) continue;
		}
		if (!rpc && S_ISSOCK(info.st_mode)) {
#else
		if (S_ISCHR(info.st_mode)) {
			// Detached slots share one private description. Each of the
			// three CLOEXEC guard pins must alias that same description.
			if (++pins > 3) return -ESTALE;
			if (int error = dserver_native_standard_verify_alias(issued.slots[0].fd(), fd.fd())) return error;
		} else if (!rpc && S_ISSOCK(info.st_mode)) {
#endif
			int type = 0;
			socklen_t size = sizeof(type);
			if (getsockopt(fd.fd(), SOL_SOCKET, SO_TYPE, &type, &size)) return -errno;
			if (size != sizeof(type) || type != SOCK_DGRAM) return -EPROTO;
			sockaddr_un peer{};
			size = sizeof(peer);
			if (getpeername(fd.fd(), reinterpret_cast<sockaddr*>(&peer), &size)) return -errno;
			constexpr char path[] = "/var/lib/darling-owner/prefix/.darlingserver.sock";
			if (peer.sun_family != AF_UNIX || size != offsetof(sockaddr_un, sun_path) + sizeof(path) ||
					std::memcmp(peer.sun_path, path, sizeof(path))) return -ESTALE;
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
			sockaddr_un local{};
			size = sizeof(local);
			if (getsockname(fd.fd(), reinterpret_cast<sockaddr*>(&local), &size)) return -errno;
			if (size != offsetof(sockaddr_un, sun_path) + sizeof(endpoints.sender) ||
					local.sun_family != AF_UNIX || local.sun_path[0] ||
					std::memcmp(local.sun_path, endpoints.sender, sizeof(endpoints.sender))) return -ESTALE;
#endif
			rpc = true;
		} else if (!watch && S_ISFIFO(info.st_mode)) {
			if ((flags & (O_ACCMODE | O_NONBLOCK | O_ASYNC | O_PATH)) != (O_NONBLOCK | O_ASYNC) ||
					info.st_uid != launch.identity.uid || (info.st_mode & 07777) != 0400) return -EPERM;
			constexpr char path[] = "/var/lib/darling-owner/prefix/.darlingserver.alive";
			char link[sizeof(path)];
			ssize_t length = readlinkat(dirfd(entries.get()), entry->d_name, link, sizeof(link));
			if (length < 0) return -errno;
			if (length != sizeof(path) - 1 || std::memcmp(link, path, length)) return -ESTALE;
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
			if (info.st_nlink != 1 || info.st_dev != le64toh(endpoints.device) ||
					info.st_ino != le64toh(endpoints.inode)) return -ESTALE;
#endif
			watch = true;
		} else return -EPERM;
	}
#ifdef DSERVER_QUALIFY_HELD_STREAMS
	if (pins != 7) return -ENODATA;
#else
	if (pins != 3) return -ENODATA;
#endif
	if (!rpc || !watch) return -ENODATA;
	return observer.validateHeldForLaunch(generation, launch);
}

int ExternalSupervisor::verifyHeldRepair(const NativeExecGenerationObserver& observer,
	const Protocol::Binding& admit, const IssuedStandards& authority) const {
	if (!observer.ownerThread()) return -EPERM;
	if (!_memoryLaunch || _replacement.fd() < 0 || !_memoryObserverSession ||
		_memoryObserverSession != observer._session || !authority._confirmed ||
		!Protocol::sameBinding(admit, _last) || !Protocol::sameBinding(admit, authority._expected))
		return -ESTALE;
	if (int error = memorySourceStatus()) return error;
	NativeStandardSnapshot current;
	if (int error = NativeStandardInspection::sampleHeld(observer,
			authority._completion ? *authority._completion : *authority._confirmed,
			memoryBinding(), current)) return error;
	if (int error = authority._descriptions.compare(current)) return error;
	if (_childScope) {
		if (authority._state != IssuedStandards::State::Preserved || authority._preservedMask != 7)
			return -ESTALE;
		if (int error = _childScope->expectedStreams().compare(current)) return error;
	}
	if (authority._completion && restrictedImage()) {
#ifdef DSERVER_QUALIFY_HELD_STREAMS
		if (!hasRestrictedStreams()) return -ESTALE;
		if (int error = checkPrivateStreams(_streamPeers, current, true)) return error;
#else
		if (!_detached || !_detached->device) return -ESTALE;
		if (int error = _detached->device->verifyDetached(current)) return error;
#endif
		return restrictedTable(observer, *authority._completion, memoryBinding(), authority._descriptions, authority._endpoints);
	}
	return 0;
}

int ExternalSupervisor::checkLauncher(ExecNativeObservers::Detail::LauncherThreads& threads) const {
	if (int error = checkImages(_serverImage.fd(), {_launcher.pid}, selectedImageRoot(_memoryLaunch))) return error;
	auto inspect = [&] {
		return ExecNativeObservers::Detail::inspectTask(_parent.fd(), _launcher.pid, 0,
			ExecNativeObservers::ThreadPolicy::Server, &threads);
	};
	if (int error = inspect()) return error;
#ifdef DSERVER_OBSERVED_APPARMOR
	if (const auto* profile = enrollmentProfile(_memoryLaunch)) {
		// For a single leader inspectTask retains only the count and pidfd.
		if (threads.count == 1) {
			FD task;
			if (int error = NativeProc::openTask(_launcher.pid, selectedImageRoot(_memoryLaunch), task)) return error;
			if (int error = checkOrdinaryProfile(task.fd(), *profile)) return error;
		} else {
			std::unique_ptr<char[]> buffer(new char[NativeProcessIdentity::statusCapacity]);
			for (int i = 0; i < threads.count; ++i) {
				const auto& member = threads.members[i];
				if (int error = checkOrdinaryProfile(member.directory.fd(), *profile, buffer.get())) return error;
				if (int error = ObservedAppArmor::checkRole(member.tid, ObservedAppArmor::runtimeLabel)) return error;
			}
		}
		// Bracket numeric role checks with the original task directories and pidfd.
		return inspect();
	}
#endif
	return 0;
}

template<class Frame, class Encode, class Receive, class Current, class Held, class CheckInstalled>
int ExternalSupervisor::completeForkCheckin(NativeExecGenerationObserver& observer, InstalledFork& output,
        uint64_t parentIdentity, const NativeWorkContext& budget, Frame& response, Encode encode,
        Receive receive, Current current, Held pairHeld, CheckInstalled checkInstalled) {
    using Wire = SupervisorForkProtocol;
    const int channel = _replacement.fd();
    if (int error = serviceStatus(observer.resumeForkChildForCheckin(budget, output.creator,
            _initialLoader.fd(), output.memory))) return error;
    if (int error = encode(Wire::Phase::BoundAck, response)) return error;
    if (int error = sendReply(channel, budget, current, [&] {
        return sendSupervisorPacket(channel, &response, sizeof(response));
    })) return error;

    SupervisorMemoryProtocol::Pair capture{};
    FD first, second;
    if (int error = awaitInput(output.initial.fd(), budget, [&] {
        return receiveSupervisorPacket(output.initial.fd(), _launcher, &capture, sizeof(capture), 0, first, second);
    }, _childScope ? -1 : channel)) return error;
    if (capture.format != 5 || capture.access != 3 || !observer._offspring ||
            !capture.image.initialFor(observer._offspring->pid) ||
            capture.image.processIdentity == parentIdentity ||
            (_childScope && _childScope->identity && capture.image.processIdentity == *_childScope->identity))
        return -ESTALE;
    output.childIdentity = capture.image.processIdentity;
    if (int error = serviceStatus(observer.holdForkChildForCapture(budget, output.creator,
            _initialLoader.fd(), output.memory))) return error;
    if (int error = current()) return error;
    if (int error = serviceStatus(observer.exportForkMemoryPair(budget, output.creator, _initialLoader.fd(),
            output.memory, [&](int writer, int reader) {
        const int descriptors[]{writer, reader};
        return sendReply(output.initial.fd(), budget, pairHeld, [&] {
            return sendSupervisorPacket(output.initial.fd(), &capture, sizeof(capture), descriptors, 2);
        });
    }))) return error;
    output.initial = {}; // The inherited capture channel is one-shot.
    // Installation is acknowledged by the registered child's handler, after
    // its existing reservation has completed. Neither task runs at this point.
    if (int error = receive(Wire::Phase::Install)) return error;
    auto installedHeld = [&]() -> int {
        if (int error = current()) return error;
        if (int error = observer.validateExportedFork(output.creator, output.memory)) return error;
#ifdef DSERVER_OBSERVED_APPARMOR
        if (int error = ObservedAppArmor::checkRole(observer._offspring->pid, ObservedAppArmor::runtimeLabel))
            return error;
#endif
        if (int error = checkInstalled()) return error;
        return observer.validateExportedFork(output.creator, output.memory);
    };
    if (int error = encode(Wire::Phase::Installed, response)) return error;
    if (int error = sendReply(channel, budget, installedHeld, [&] {
        return sendSupervisorPacket(channel, &response, sizeof(response));
    })) return error;
    // Successful installation alone cannot release either task. Both checked
    // server owners must have delivered their actual fork replies.
    if (int error = receive(Wire::Phase::Finalized)) return error;
    if (int error = installedHeld()) return error;
    if (int error = serviceStatus(budget.checkpoint())) return error;
    return 0;
}

int ExternalSupervisor::holdInstalledFork(NativeExecGenerationObserver& observer,
        const Protocol::Binding& admit, IssuedStandards& authority, InstalledFork& result, const NativeWorkContext& context
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        , NativeExecGenerationObserver::TerminalSnapshot* prompt
#endif
        ) try {
    using Wire = SupervisorForkProtocol;
    if (!observer.ownerThread()) return -EPERM;
    if (result.operation || result.initial.fd() >= 0 || result.replacement.fd() >= 0) return -EBUSY;
    InstalledFork output;
    auto refuse = [&](int error) {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        if(error==-ESRCH && _streamPeers[2]) {
            error=[&]() -> int {
                char bytes[256]{};
                    const ssize_t n=read(_streamPeers[2].fd(),bytes,sizeof(bytes));
                    if(n<=0) return (-ENOMSG);
                    std::string_view msg(bytes,n);
                    if(msg.find("sudo: unable to allocate pty")!=msg.npos) {
                        if(msg.find("Stale")!=msg.npos) return -110;
                        if(msg.find("Input/output error")!=msg.npos) return -111;
                        if(msg.find("Bad file descriptor")!=msg.npos) return -112;
                        return -ENOSR;
                    }
                    if(msg.find("sudo: 1 incorrect password attempt")!=msg.npos) return (-EACCES);
                    if(msg.find("pam_open_session")!=msg.npos) return (-ENOLINK);
                    if(msg.find("unable to create sockets")!=msg.npos) {
                        if(msg.find("Bad file descriptor")!=msg.npos) return -91;
                        if(msg.find("Operation not supported")!=msg.npos) return -92;
                        if(msg.find("Permission denied")!=msg.npos) return -93;
                        if(msg.find("Operation not permitted")!=msg.npos) return -94;
                        if(msg.find("Invalid argument")!=msg.npos) return -95;
                        if(msg.find("Too many open files")!=msg.npos) return -96;
                        if(msg.find("Socket type not supported")!=msg.npos) return -97;
                        if(msg.find("Protocol not supported")!=msg.npos) return -98;
                        if(msg.find("Bad address")!=msg.npos) return -99;
                        if(msg.find("Inappropriate ioctl")!=msg.npos) return -100;
                        if(msg.find("Resource temporarily unavailable")!=msg.npos) return -101;
                        if(msg.find("No such file")!=msg.npos) return -102;
                        if(msg.find("Input/output error")!=msg.npos) return -103;
                        if(msg.find("Not a directory")!=msg.npos) return -104;
                        if(msg.find("Message too long")!=msg.npos) return -105;
                        return -90;
                    }
                    if(msg.find("unable to create pipe")!=msg.npos) return -91;
                    if(msg.find("sudo: dup")!=msg.npos) return -92;
                    if(msg.find("unable to fork")!=msg.npos) return -93;
                    if(msg.find("failed session initialization")!=msg.npos) return -94;
                    if(msg.find("unable to set handler")!=msg.npos) return -95;
                    if(msg.find("unable to add event")!=msg.npos) return -96;
                    if(msg.find("unable to allocate memory")!=msg.npos) return -97;
                    if(msg.find("unable to execute")!=msg.npos) return -98;
                    if(msg.find("unable to set")!=msg.npos) return -99;
                    if(msg.find("unable to open")!=msg.npos) return -100;
                    if(msg.find("unable to get")!=msg.npos) return -101;
                    if(msg.find("unable to change")!=msg.npos) return -102;
                    if(msg.find("unable to stat")!=msg.npos) return -103;
                    if(msg.find("unable to close")!=msg.npos) return -104;
                    if(msg.find("unable to write")!=msg.npos) return -105;
                    if(msg.find("sudo: ")==0) return -117;
                    return (-ETIME);
            }();
        }

#endif
        observer.beginRetirement();
        return retire(error);
    };
    if (!authority._confirmed || !authority._completion || !Protocol::sameBinding(admit, authority._expected))
        return refuse(-ESTALE);
    const auto& resumed = *authority._completion;
    if (!_memoryLaunch || !_memoryLaunch->deliverInitialImage || !_memoryLaunch->escrowStandardPlans ||
            _memoryLaunch->identity.singleTask || !_memoryObserverSession ||
            _memoryObserverSession != observer._session || _nativeMemoryEvent != observer._event ||
            !Protocol::sameBinding(admit, _last) || _replacement.fd() < 0) return refuse(-ESTALE);
    const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
    const int channel = _replacement.fd();
    NativeThreadActivity nativeEvents{observer, budget,
                {_memoryLaunch->policyRevision.fd(), _memoryLaunch->scopeChanges.fd()}};
    auto current = [&]() -> int {
        if (int error = serviceStatus(budget.checkpoint())) return error;
        if (int error = SupervisorTransport::channelShutdownStatus(channel)) return error;
        if (output.initial.fd() >= 0)
            if (int error = SupervisorTransport::channelShutdownStatus(output.initial.fd())) return error;
        if (output.replacement.fd() >= 0)
            if (int error = SupervisorTransport::channelShutdownStatus(output.replacement.fd())) return error;
        if (int error = memorySourceStatus()) return error;
        if (int error = observerStatus()) return error;
        return checkLauncher(authority._launcherThreads);
    };
    auto heldCreator = [&]() -> int {
        if (int error = current()) return error;
        NativeStandardSnapshot fresh;
        if (int error = NativeStandardInspection::sampleHeld(observer, output.creator, memoryBinding(), fresh))
            return error;
        return authority._descriptions.compare(fresh);
    };
    Wire::Frame request{};
    FD parent, extra;
    if (int error = current()) return refuse(error);
    if (int error = awaitInput(channel, budget, [&] {
        return receiveSupervisorPacket(channel, _launcher, &request, sizeof(request), 1, parent, extra);
    }, -1, nativeEvents.activity())) return refuse(error);
    const auto issuer = le64toh(request.issuer), operation = le64toh(request.operation);
    if (int error = Wire::match(request, admit, issuer, operation, Wire::Phase::Prepare)) return refuse(error);
    if (operation <= _lastForkOperation) return refuse(-ESTALE);
    if (int error = ExecNativeObservers::matchProcessPins(_child.fd(), parent.fd(), observedProcess()))
        return refuse(error);
    _lastForkOperation = operation;
    output.issuer = issuer;
    output.operation = operation;
    if (int error = serviceStatus(observer.hold(budget, resumed, _initialLoader.fd(), output.creator)))
        return refuse(error);
    if (int error = heldCreator()) return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    NativeExecGenerationObserver::TerminalSnapshot pins;
    struct stat user{},master{};
    {
        if (!_sessionMaster) return refuse(-EBADF);
        FD peer(ioctl(_sessionMaster.fd(),TIOCGPTPEER,O_RDWR|O_NOCTTY|O_CLOEXEC));
        if (!peer || fstat(peer.fd(),&user) || fstat(_sessionMaster.fd(),&master)) return refuse(-EBADF);
        if (!S_ISCHR(user.st_mode) || !S_ISCHR(master.st_mode) || user.st_dev!=master.st_dev ||
            user.st_uid!=_launcher.uid || (user.st_mode&0777)!=0600) return refuse(-ESTALE);
        if (!prompt) return refuse(-ESTALE);
        if (int error=observer.terminalSlots(output.creator,memoryBinding(),
                NativeStandardInspection::remoteFlags,user,nullptr,&master,&pins)) return refuse(error);
        if (int error=pins.verifyReopenedUser(*prompt)) return refuse(error);
        *prompt = {}; // The independent session peer owns restoration checks.
        if (int error=heldCreator()) return refuse(error);
        NativeExecGenerationObserver::TerminalSnapshot currentPins;
        if (int error=observer.terminalSlots(output.creator,memoryBinding(),
                NativeStandardInspection::remoteFlags,user,nullptr,&master,&currentPins)) return refuse(error);
        if (int error=pins.compare(currentPins)) return refuse(error);
        if (int error=heldCreator()) return refuse(error);
    }
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR)
    if (!observer._forkListener) return refuse(-ENODATA);
#else
    return refuse(-EOPNOTSUPP);
#endif

#endif
    std::array<FD, 2> local, remote;
    if (int error = createSupervisorChannels(local, remote)) return refuse(error);
    Wire::Frame response{};
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    Wire::RestorationPrepared prepared{};
    if (int error = Wire::encodeTerminals(admit, issuer, operation, pins.numbers, prepared)) return refuse(error);
#else
    if (int error = Wire::encode(admit, issuer, operation, Wire::Phase::Prepared, response)) return refuse(error);
#endif
    const int channels[]{remote[0].fd(), remote[1].fd()};
    if (int error = sendReply(channel, budget, heldCreator, [&] {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        return sendSupervisorPacket(channel, &prepared, sizeof(prepared), channels, 2);
#else
        return sendSupervisorPacket(channel, &response, sizeof(response), channels, 2);
#endif
    })) return refuse(error);
    output.initial = std::move(local[0]);
    output.replacement = std::move(local[1]);
    remote = {};
    if (int error = serviceStatus(observer.holdForkSyscall(budget, output.creator, _initialLoader.fd())))
        return refuse(error);
    if (int error = serviceStatus(observer.acquireForkMemoryPair(budget, output.creator,
            _initialLoader.fd(), output.memory))) return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    struct stat terminal{};
    if (!_sessionMaster || fstat(_sessionMaster.fd(),&terminal)) return refuse(-EBADF);
    if (int error=observer.verifyTerminalVacancy(output.creator,memoryBinding(),
            NativeStandardInspection::remoteFlags,terminal,output.memory)) return refuse(error);
#endif
    auto pairHeld = [&]() -> int {
        if (int error = current()) return error;
        if (int error = observer.validateForkMemoryPair(output.creator, output.memory)) return error;
#ifdef DSERVER_OBSERVED_APPARMOR
        if (int error = ObservedAppArmor::checkRole(observer._offspring->pid, ObservedAppArmor::runtimeLabel))
            return error;
#endif
        return observer.validateForkMemoryPair(output.creator, output.memory);
    };
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    if (int error=pairHeld()) return refuse(error);
#if defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
        FD reservation;
        auto verifyReservations=[&](size_t restored) -> int {
            if (int error=current()) return error;
            if (int error=ObservedAppArmor::checkRole(observer._offspring->pid,ObservedAppArmor::runtimeLabel))
                return error;
            return observer.checkForkReservations(output.creator,output.memory,memoryBinding(),operation,
                pins,NativeStandardInspection::remoteFlags,reservation,restored);
        };
    if (int error=verifyReservations(0)) return refuse(error);
    if (int error=pairHeld()) return refuse(error);
#endif
#endif
    if (int error = serviceStatus(observer.resumeForkCreator(budget, output.creator,
            _initialLoader.fd(), output.memory))) return refuse(error);

#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    {
#if defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
        // Private, fixed command qualification. Abort any partial restoration.
        if (int error=current()) return refuse(error);
        if (int error=serviceStatus(observer.receiveForkWait(budget,output.creator,
                output.memory,operation))) return refuse(error);
        if (int error=verifyReservations(0)) return refuse(error);
#if defined(DSERVER_QUALIFY_SUDO_EXIT) && !defined(DSERVER_QUALIFY_SUDO_DENIAL) && !defined(DSERVER_QUALIFY_SUDO_POLICY_DENIAL) && defined(SECCOMP_IOCTL_NOTIF_ADDFD)
        if (_launcher.uid==0 || !_sessionMaster || !reservation || !restrictedImage() ||
            _memoryLaunch->restricted->purpose != RestrictedPreparation::Purpose::Held ||
            !_memoryLaunch->restricted->qualifyHeld || !authority.taken() ||
            _streamPeers[0] || !_streamPeers[1] || !_streamPeers[2])
            return refuse(-EPERM);
        // Only the three descriptors pinned from this creator before this fork.
        // No slot or source is supplied by the notifying task.
        for (size_t i=0;i<pins.numbers.size();++i) {
            if (int error=verifyReservations(i)) return refuse(error);
            seccomp_notif_addfd add{};
            add.id=observer._pendingForkWait.id;
            add.flags=SECCOMP_ADDFD_FLAG_SETFD;
            add.srcfd=pins.descriptions.slots[i].fd();
            add.newfd=pins.numbers[i];
            add.newfd_flags=O_CLOEXEC;
            const int installed=ioctl(observer._forkListener.fd(),SECCOMP_IOCTL_NOTIF_ADDFD,&add);
            if (installed<0) return refuse(-errno);
            if (installed!=pins.numbers[i]) return refuse(-ESTALE);
            if (int error=verifyReservations(i+1)) return refuse(error);
        }
        if (int error=verifyReservations(pins.numbers.size())) return refuse(error);
#else
        return refuse(-EOPNOTSUPP);
#endif
        // Complete only the private invalid wait. Never execute its syscall.
        if (int error=current()) return refuse(error);
        if (int error=observer.checkPendingForkWait(output.creator,output.memory,operation))
            return refuse(error);
        seccomp_notif_resp wake{};
        wake.id=observer._pendingForkWait.id;
        if (ioctl(observer._forkListener.fd(),SECCOMP_IOCTL_NOTIF_SEND,&wake)) return refuse(-errno);
        observer._restoredOperation=operation;
        auto consumed=wake.id;
        if (ioctl(observer._forkListener.fd(),SECCOMP_IOCTL_NOTIF_ID_VALID,&consumed)!=-1 || errno!=ENOENT)
            return refuse(-ESTALE);
#else
        return refuse(-EOPNOTSUPP);
#endif
    }
#endif
    auto receive = [&](Wire::Phase phase) -> int {
        FD first, second;
        if (int error = current()) return error;
        if (int error = awaitInput(channel, budget, [&] {
            return receiveSupervisorPacket(channel, _launcher, &request, sizeof(request), 0, first, second);
        })) return error;
        return Wire::match(request, admit, issuer, operation, phase);
    };
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
    auto verifyStopped = [&](bool confirming) -> int {
        if (int error=pairHeld()) return error;
        if (int error=observer.checkRestoredPair(output.creator,output.memory,memoryBinding(),operation,
                pins,NativeStandardInspection::remoteFlags,reservation,user,master,terminal,confirming)) return error;
        return pairHeld();
    };
    if (int error=receive(Wire::Phase::ConfirmRestoration)) return refuse(error);
    if (int error=serviceStatus(observer.holdParentReceiver(budget,output.creator,
            _initialLoader.fd(),output.memory))) return refuse(error);
    Wire::RestorationReceipt proof{};
    if (int error=Wire::encodeTerminals(admit,issuer,operation,pins.numbers,proof)) return refuse(error);
    if (int error=sendReply(channel,budget,[&]{return verifyStopped(true);},[&]{
        return sendSupervisorPacket(channel,&proof,sizeof(proof));
    })) return refuse(error);
    if (int error=verifyStopped(true)) return refuse(error);
    if (int error=serviceStatus(observer.resumeConfirmedCreator(budget,output.creator,
            _initialLoader.fd(),output.memory,operation))) return refuse(error);
    if (int error=receive(Wire::Phase::ParentReady)) return refuse(error);
    if (int error=serviceStatus(observer.holdConfirmedCreator(budget,output.creator,
            _initialLoader.fd(),output.memory,operation))) return refuse(error);
    auto verifyTerminalSeparation=[&]() -> int { return verifyStopped(false); };
    if (int error=verifyTerminalSeparation()) return refuse(error);
#else
    if (int error = receive(Wire::Phase::ParentReady)) return refuse(error);
    if (int error = serviceStatus(observer.holdForkCreatorReady(budget, output.creator,
            _initialLoader.fd(), output.memory))) return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    // Both tasks must still be stopped. The creator must have its original
    // open descriptions, and the child must have no private terminal slots.
    auto verifyTerminalSeparation = [&]() -> int {
        if (int error=pairHeld()) return error;
        NativeExecGenerationObserver::TerminalSnapshot observed;
        if (int error=observer.terminalSlots(output.creator,memoryBinding(),
                NativeStandardInspection::remoteFlags,user,nullptr,&master,&observed,&output.memory)) return error;
        if (int error=pins.compare(observed)) return error;
        if (int error=observer.terminalSlots(output.creator,memoryBinding(),
                NativeStandardInspection::remoteFlags,terminal,&output.memory)) return error;
        return pairHeld();
    };
    if (int error=verifyTerminalSeparation()) return refuse(error);
#endif
#endif
    if (int error = Wire::encode(admit, issuer, operation, Wire::Phase::Birth, response)) return refuse(error);
    const int childPin = observer._offspring->lifetime.fd();
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    auto& validateBirth = verifyTerminalSeparation;
#else
    auto& validateBirth = pairHeld;
#endif
    if (int error = sendReply(channel, budget, validateBirth, [&] {
        return sendSupervisorPacket(channel, &response, sizeof(response), &childPin, 1);
    })) return refuse(error);
    // The same server must store the exact native child pin before check-in.
    if (int error = receive(Wire::Phase::Bound)) return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    if (int error=verifyTerminalSeparation()) return refuse(error);
#if defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
    // Preserve the exact verified command follower. No user tty or master
    // may cross this boundary. All child slots are still inert.
    constexpr auto follower = NativeExecGenerationObserver::TerminalSnapshot::Follower;
    const auto terminalSlots = pins.numbers;
    FD commandFollower = std::move(pins.descriptions.slots[follower]);
    const auto followerFlags = pins.descriptions.flags[follower];
#endif
    pins = {};
#else
    if (int error = pairHeld()) return refuse(error);
#endif
    auto encode = [&](Wire::Phase phase, Wire::Frame& frame) {
        return Wire::encode(admit, issuer, operation, phase, frame);
    };
    auto checkInstalled = [&]() -> int {
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
        if (int error=observer.verifyInstalledReservations(output.creator,output.memory,memoryBinding(),
                operation,terminalSlots,commandFollower.fd(),followerFlags,
                NativeStandardInspection::remoteFlags,reservation)) return error;
#endif
        return 0;
    };
    if (int error = completeForkCheckin(observer, output, admit.processIdentity, budget, response,
            encode, receive, current, pairHeld, checkInstalled)) return refuse(error);
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
    output.commandFollower=std::move(commandFollower);
    output.terminalReservation=std::move(reservation);
    output.terminalSlots=terminalSlots;
    output.followerFlags=followerFlags;
    output.terminalParent=admit;
#endif
    result = std::move(output);
    return 0;
} catch (const std::bad_alloc&) {
    observer.beginRetirement();
    return retire(-ENOMEM);
}

int ExternalSupervisor::serviceOrdinaryFork(NativeExecGenerationObserver& observer,
		const Protocol::Binding& admit, IssuedStandards& standards, const NativeWorkContext& budget) {
	if (!_memoryLaunch || _memoryLaunch->restricted || _memoryLaunch->identity.singleTask) return 0;
	pollfd request{_replacement.fd(), POLLIN, 0};
	if (poll(&request, 1, 0) < 0) return errno == EINTR ? 0 : -errno;
	if (request.revents & (POLLERR | POLLNVAL)) return -EPIPE;
	if (!(request.revents & POLLIN)) return 0;
	if (request.revents & POLLHUP) {
		// EOF can race the exit stop. Never silently discard a
		// queued request after the peer has disconnected.
		char byte;
		return recv(request.fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 0 ? 0 : -EPIPE;
	}
	if (request.revents != POLLIN) return -EPIPE;
	InstalledFork installed;
	if (int error = holdInstalledFork(observer, admit, standards, installed, budget)) return error;
	if (int error = holdCommandReplacement(observer, installed, standards, budget)) return error;
	if (int error = verifyHeldRepair(observer, admit, standards)) return error;
	if (int error = checkLauncher(standards._launcherThreads)) return error;
	if (int error = observerStatus()) return error;
	return observer.resume(*standards._completion, budget);
}

// The creator and all its helpers remain held. Only the finalized fork's
// child may continue its inherited image to the selected ordinary loader.
int ExternalSupervisor::holdCommandReplacement(NativeExecGenerationObserver& creator, InstalledFork& installed,
		IssuedStandards& creatorAuthority, const NativeWorkContext& context) {
	using Generation = NativeExecGenerationObserver::Generation;
	if (!creator.ownerThread()) return -EPERM;
	if ((_childScope && (_childScope->previous || !_childScope->redirected)) ||
			_detached || !_spent || !_initialIdentity || _initial || !_replacement ||
			!_memoryObserverSession || creator._session != _memoryObserverSession ||
			!_memoryLaunch || !_memoryLaunch->deliverInitialImage || !_memoryLaunch->escrowStandardPlans ||
			!creatorAuthority._completion ||
			!Protocol::sameBinding(creatorAuthority._expected, _last) || _last.processIdentity != *_initialIdentity ||
			!installed.issuer || !installed.operation || installed.operation != _lastForkOperation ||
			!installed.childIdentity || installed.childIdentity == *_initialIdentity ||
			installed.initial || !installed.replacement)
		return -ESTALE;
#ifdef DSERVER_QUALIFY_SUDO_COMMAND
	if (!restrictedImage() || _memoryLaunch->restricted->purpose != RestrictedPreparation::Purpose::Held ||
			!creatorAuthority.taken() || _streamPeers[0] || !_streamPeers[1] || !_streamPeers[2]) return -ESTALE;
	const char* target = DSERVER_SUDO_EXEC_TARGET;
#else
	// Ordinary re-entry uses the selected image unless a disposable build pins a child.
	// It has neither a restricted command nor a fresh credential grant.
	if (_memoryLaunch->restricted || _memoryLaunch->identity.singleTask ||
			creatorAuthority._state != IssuedStandards::State::Preserved ||
			!_memoryLaunch->commandLine || !*_memoryLaunch->commandLine) return -EPERM;
#ifdef DSERVER_ORDINARY_FORK_TARGET
	const char* target = DSERVER_ORDINARY_FORK_TARGET;
#else
	const char* target = _memoryLaunch->commandLine;
#endif
#endif
	if (int error = memorySourceStatus()) return error;
	if (int error = observerStatus()) return error;
	if (int error = checkLauncher(creatorAuthority._launcherThreads)) return error;
	if (int error = SupervisorTransport::channelShutdownStatus(_replacement.fd(), installed.replacement.fd()))
		return error;
	Generation renewed;
	NativeExecGenerationObserver* child = nullptr;
	if (int error = serviceStatus(creator.transferVerifiedForkChild(context, installed.creator,
			installed.memory, _initialLoader.fd(), renewed, child))) return error;
	creatorAuthority._completion = renewed;
	NativeStandardSnapshot current;
	if (int error = NativeStandardInspection::sampleHeld(creator, renewed, memoryBinding(), current)) return error;
	if (int error = creatorAuthority._descriptions.compare(current)) return error;
	FD pin;
	if (int error = copyLaunchDescriptor(child->_child.lifetime, pin)) return error;
	ChildReplacementScope scope(*this, installed, child->_child.pid, std::move(pin),
		child->_session, target, creatorAuthority._descriptions);
	// Preserve the outer session's original deadline and requester checks
	// even in native waits that do not read from the control channel.
	const auto budget = context.withCancellation([&scope, child, channel = _replacement.fd()] {
		// notifyDead closes the child's endpoint after exit. Once waitpid
		// has reaped it, only the creator's channel must remain live.
		return processLifetimeStatus(scope.creator.fd()) ||
			SupervisorTransport::channelShutdownStatus(scope.control.fd(), child->_child.terminal ? -1 : channel);
	});
	if (int error = observerStatus()) return error;
	if (int error = serviceStatus(child->continueInheritedImage(budget))) return error;
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR) && defined(__x86_64__) && defined(SECCOMP_IOCTL_NOTIF_ID_VALID)
    using ForkWire=SupervisorForkProtocol;
    ForkWire::CommandTerminal expected{},request{};
    if (int error=ForkWire::encodeCommandTerminal(installed.terminalParent,installed.issuer,
            installed.operation,child->_child.pid,installed.childIdentity,installed.terminalSlots[2],expected))
        return error;
    expected.parent.format=htole32(static_cast<uint32_t>(ForkWire::Phase::RequestCommandTerminal));
    FD extra,other;
    if (int error=awaitInput(_replacement.fd(),budget,[&]{
        return receiveSupervisorPacket(_replacement.fd(),_launcher,&request,sizeof(request),0,extra,other);
    })) return error;
    if (memcmp(&request,&expected,sizeof(request))) return -ESTALE;
    if (int error=serviceStatus(child->holdInheritedTerminalRequest(budget))) return error;
    auto heldTerminal=[&]() -> int {
        if (int error=observerStatus()) return error;
        if (int error=checkLauncher(creatorAuthority._launcherThreads)) return error;
        if (int error=ObservedAppArmor::checkRole(child->_child.pid,ObservedAppArmor::runtimeLabel)) return error;
        return child->verifyInheritedTerminalRequest(installed.terminalSlots,installed.commandFollower.fd(),
            installed.followerFlags,installed.terminalReservation,NativeStandardInspection::remoteFlags);
    };
    ForkWire::CommandTerminal response{};
    if (int error=ForkWire::encodeCommandTerminal(installed.terminalParent,installed.issuer,
            installed.operation,child->_child.pid,installed.childIdentity,installed.terminalSlots[2],response))
        return error;
    const int follower=installed.commandFollower.fd();
    if (int error=sendReply(_replacement.fd(),budget,heldTerminal,[&]{
        return sendSupervisorPacket(_replacement.fd(),&response,sizeof(response),&follower,1);
    })) return error;
    if (int error=heldTerminal()) return error;
    installed.terminalReservation={};
    {
        NativeSocketReceive::WaitAll pending;
        if (int error=serviceStatus(child->holdInheritedReceive(budget,installed.memory,installed.operation,pending))) return error;
        const NativeExecGenerationObserver::LaunchBinding creatorBinding{
            _parent.fd(),scope.creator.fd(),_launcher,_expected.nativeProcess,_memoryLaunch->identity,_initialLoader.fd()};
        auto verifyCreator=[&](const Generation& stop) -> int {
            if (int error=observerStatus()) return error;
            if (int error=checkLauncher(creatorAuthority._launcherThreads)) return error;
            if (int error=memorySourceStatus()) return error;
            NativeStandardSnapshot sample;
            if (int error=NativeStandardInspection::sampleHeld(creator,stop,creatorBinding,sample)) return error;
            return creatorAuthority._descriptions.compare(sample);
        };
        if (int error=verifyCreator(renewed)) return error;
        Generation afterSend;
        if (int error=serviceStatus(creator.serviceInheritedReceive(budget,renewed,_initialLoader.fd(),pending,afterSend))) return error;
        if (int error=verifyCreator(afterSend)) return error;
        bool complete=false;
        if (int error=pending.recheck(child->_child.lifetime.fd(),child->_child.pid,complete)) return error;
        if (!complete) return -ESTALE;
        creatorAuthority._completion=afterSend;
        installed.creator=afterSend;
    } // Drop the socket pin before the child can run.
    if (int error=serviceStatus(child->resumeInheritedTerminalRequest(budget))) return error;
    // The installed monitor forks the command before any new loader exec.
    ForkWire::InheritedFrame nested{};
    FD monitorPin, extraPin;
    if (int error = awaitInput(_replacement.fd(), budget, [&] {
        return receiveSupervisorPacket(_replacement.fd(), _launcher, &nested, sizeof(nested), 1, monitorPin, extraPin);
    })) return error;
    const ForkWire::InheritedParent inherited{{1, child->_child.pid, installed.childIdentity, 0}, installed.operation};
    const auto nestedIssuer = le64toh(nested.issuer), nestedOperation = le64toh(nested.operation);
    if (int error = ForkWire::matchInherited(nested, inherited, observedProcess(), nestedIssuer,
            nestedOperation, ForkWire::Phase::Prepare)) return error;
    if (_lastForkOperation != installed.operation || nestedOperation <= _lastForkOperation) return -ESTALE;
    auto monitorCurrent = [&]() -> int {
        if (int error = serviceStatus(budget.checkpoint())) return error;
        if (!creator.heldGeneration(installed.creator)) return -ESTALE;
        if (int error = observerStatus()) return error;
        if (int error = memorySourceStatus()) return error;
        if (int error = checkLauncher(creatorAuthority._launcherThreads)) return error;
        if (int error = ObservedAppArmor::checkRole(child->_child.pid, ObservedAppArmor::runtimeLabel)) return error;
        return ExecNativeObservers::matchProcessPins(_child.fd(), monitorPin.fd(), observedProcess());
    };
    if (int error = monitorCurrent()) return error;
    Generation monitorStop;
    if (int error = serviceStatus(child->holdMonitorFork(budget, installed.operation, memoryBinding(), monitorStop)))
        return error;
    auto monitorHeld = [&]() -> int {
        if (int error = monitorCurrent()) return error;
        return child->verifyMonitorTerminal(monitorStop, memoryBinding(), installed.terminalSlots[2],
            installed.commandFollower.fd(), installed.followerFlags, NativeStandardInspection::remoteFlags);
    };
    if (int error = monitorHeld()) return error;
    std::array<FD, 2> local, remote;
    if (int error = createSupervisorChannels(local, remote)) return error;
    ForkWire::InheritedFrame prepared{};
    if (int error = ForkWire::encodeInherited(inherited, observedProcess(), nestedIssuer,
            nestedOperation, ForkWire::Phase::Prepared, prepared)) return error;
    const int channels[]{remote[0].fd(), remote[1].fd()};
    _lastForkOperation = nestedOperation;
    if (int error = sendReply(_replacement.fd(), budget, monitorHeld, [&] {
        return sendSupervisorPacket(_replacement.fd(), &prepared, sizeof(prepared), channels, 2);
    })) return error;
    remote = {};
    if (int error = monitorHeld()) return error;
    if (int error = serviceStatus(child->observeMonitorFork(budget, monitorStop,
            installed.operation, memoryBinding()))) return error;
    if (int error = monitorCurrent()) return error;
    if (int error = ObservedAppArmor::checkRole(child->_offspring->pid, ObservedAppArmor::runtimeLabel))
        return error;
    InstalledFork command;
    command.creator = monitorStop;
    command.operation = nestedOperation;
    command.issuer = nestedIssuer;
    command.initial = std::move(local[0]);
    command.replacement = std::move(local[1]);
    if (int error = serviceStatus(child->acquireForkMemoryPair(budget, monitorStop,
            _initialLoader.fd(), command.memory))) return error;
    auto currentCommand = [&]() -> int {
        if (int error = monitorCurrent()) return error;
        if (_lastForkOperation != command.operation || !child->_offspring) return -ESTALE;
        if (int error = SupervisorTransport::channelShutdownStatus(command.replacement.fd(),
                command.initial.fd())) return error;
        return ObservedAppArmor::checkRole(child->_offspring->pid, ObservedAppArmor::runtimeLabel);
    };
    auto terminalPair = [&]() -> int {
        return child->verifyMonitorPair(monitorStop, command.memory, memoryBinding(), installed.terminalSlots[2],
            installed.commandFollower.fd(), installed.followerFlags, NativeStandardInspection::remoteFlags);
    };
    auto heldCommand = [&]() -> int {
        if (int error = currentCommand()) return error;
        if (int error = child->validateForkMemoryPair(monitorStop, command.memory)) return error;
        if (int error = terminalPair()) return error;
        return child->validateForkMemoryPair(monitorStop, command.memory);
    };
    auto receiveCommand = [&](ForkWire::Phase phase) -> int {
        if (int error = currentCommand()) return error;
        FD first, second;
        ForkWire::InheritedFrame packet{};
        if (int error = awaitInput(_replacement.fd(), budget, [&] {
            return receiveSupervisorPacket(_replacement.fd(), _launcher, &packet, sizeof(packet), 0, first, second);
        })) return error;
        return ForkWire::matchInherited(packet, inherited, observedProcess(), nestedIssuer, nestedOperation, phase);
    };
    auto encodeCommand = [&](ForkWire::Phase phase, ForkWire::InheritedFrame& frame) {
        return ForkWire::encodeInherited(inherited, observedProcess(), nestedIssuer, nestedOperation, phase, frame);
    };
    if (int error = heldCommand()) return error;
    if (int error = serviceStatus(child->resumeForkCreator(budget, monitorStop,
            _initialLoader.fd(), command.memory))) return error;
    if (int error = receiveCommand(ForkWire::Phase::ParentReady)) return error;
    if (int error = serviceStatus(child->holdForkCreatorReady(budget, monitorStop,
            _initialLoader.fd(), command.memory))) return error;
    ForkWire::InheritedFrame message{};
    if (int error = encodeCommand(ForkWire::Phase::Birth, message)) return error;
    const int commandPin = child->_offspring->lifetime.fd();
    if (int error = sendReply(_replacement.fd(), budget, heldCommand, [&] {
        return sendSupervisorPacket(_replacement.fd(), &message, sizeof(message), &commandPin, 1);
    })) return error;
    if (int error = receiveCommand(ForkWire::Phase::Bound)) return error;
    if (int error = heldCommand()) return error;
    if (int error = completeForkCheckin(*child, command, installed.childIdentity, budget, message,
            encodeCommand, receiveCommand, currentCommand, heldCommand, terminalPair)) return error;
    if (command.initial || !command.replacement || !command.childIdentity ||
            command.childIdentity == installed.childIdentity || _lastForkOperation != nestedOperation)
        return -ESTALE;
    if (int error = currentCommand()) return error;
    if (int error = terminalPair()) return error;
    Generation monitorRenewed;
    NativeExecGenerationObserver* executor = nullptr;
    if (int error = serviceStatus(child->transferMonitorCommand(budget, installed.operation,
            monitorStop, command.memory, memoryBinding(), monitorRenewed, executor))) return error;
    if (int error = monitorCurrent()) return error;
    if (!executor || !child->heldGeneration(monitorRenewed) || !executor->_child.stopped ||
            !executor->_creator || executor->_creator != child) return -ESTALE;
    if (int error = ObservedAppArmor::checkRole(executor->_child.pid, ObservedAppArmor::runtimeLabel))
        return error;
    FD commandLifetime;
    if (int error = copyLaunchDescriptor(executor->_child.lifetime, commandLifetime)) return error;
    {
        ChildReplacementScope commandScope(*this, command, executor->_child.pid, std::move(commandLifetime),
            executor->_session, target, creatorAuthority._descriptions);
        const auto commandBudget = budget.withCancellation([&commandScope, executor, channel = _replacement.fd()] {
            return processLifetimeStatus(commandScope.creator.fd()) ||
                SupervisorTransport::channelShutdownStatus(commandScope.control.fd(),
                    executor->_child.terminal ? -1 : channel);
        });
        if (int error = observerStatus()) return error;
        if (int error = serviceStatus(executor->continueInheritedImage(commandBudget))) return error;
        if (int error = runInstalledCommand(*executor, command, creatorAuthority, commandScope, commandBudget))
            return error;
    }
    // A completed command does not establish either ancestor's exit.
    if (!executor->_verifiedExit || !child->heldGeneration(monitorRenewed) ||
            !creator.heldGeneration(installed.creator)) return -ESTALE;
    auto verifyMonitor = [&]() -> int {
        if (int error = monitorCurrent()) return error;
        if (!child->completedMonitor(monitorRenewed, installed.operation)) return -ESTALE;
        if (int error = child->verifyMonitorTerminal(monitorRenewed, memoryBinding(),
                installed.terminalSlots[2], installed.commandFollower.fd(), installed.followerFlags,
                NativeStandardInspection::remoteFlags)) return error;
        // The monitor owns the last guest-side follower. Do not hold a
        // supervisor copy across its exit while the launcher waits for EOF.
        installed.commandFollower = {};
        return 0;
    };
    // Upstream exec_monitor sends the command status over its backchannel
    // and then calls _exit(EXIT_FAILURE). The command and launcher must both
    // exit zero independently; the monitor's status cannot stand in for either.
    constexpr int monitorExit = EXIT_FAILURE;
    int monitorStatus = -1;
    std::nullptr_t idle = nullptr;
    if (int error = serviceStatus(child->finishHeld(budget, monitorRenewed, child->_inheritedImage.fd(),
            NativeExecGenerationObserver::ExitMode::Execute, monitorStatus, verifyMonitor, idle,
            installed.operation, monitorExit))) return error;
    if (!child->_verifiedExit || !WIFEXITED(monitorStatus) || WEXITSTATUS(monitorStatus) != monitorExit) return -ECHILD;
    if (!creator.heldGeneration(installed.creator)) return -ESTALE;
    scope.completed = true;
    return 0;
#else
    return runInstalledCommand(*child, installed, creatorAuthority, scope, budget);
#endif
}

int ExternalSupervisor::runInstalledCommand(NativeExecGenerationObserver& command, InstalledFork& installed,
        IssuedStandards& creatorAuthority, ChildReplacementScope& scope, const NativeWorkContext& budget) {
    using Generation = NativeExecGenerationObserver::Generation;
    if (_childScope != &scope || scope.process != command._child.pid || &scope.installed != &installed ||
            _memoryObserverSession != command._session || !_initialIdentity ||
            *_initialIdentity != installed.childIdentity) return -ESTALE;
	Generation resumed, confirmed, completed;
	SupervisorCaptureBinding next;
	if (int error = captureLoaderImage(command, false, LaunchStdio::Unspecified, next, resumed, budget)) return error;
	const Protocol::Binding admit{3, observedProcess(), installed.childIdentity,
		next.imageSequence, next.imageSequence, dserver_exec_startup_admit, 0};
	if (int error = awaitInput(_replacement.fd(), budget, [] { return 0; })) return error;
	IssuedStandards standards;
	if (int error = respondStandardsWithObserver(command, resumed, admit, StandardMode::PreserveExisting,
			budget, &standards, &confirmed)) return error;
	if (int error = verifyHeldRepair(command, admit, standards)) return error;
	if (int error = resumeLoader(command, confirmed, budget)) return error;
	if (int error = holdRepairForCompletion(command, admit, standards, completed, budget)) return error;
	if (int error = verifyHeldRepair(command, admit, standards)) return error;
	if (int error = checkLauncher(creatorAuthority._launcherThreads)) return error;
	if (int error = observerStatus()) return error;
	if (int error = serviceStatus(budget.checkpoint())) return error;
#if defined(DSERVER_QUALIFY_SUDO_EXIT) || !defined(DSERVER_QUALIFY_SUDO_COMMAND)
	int status = -1;
	if (int error = serviceStatus(command.finishObserved(budget, completed, _initialLoader.fd(),
			NativeExecGenerationObserver::ExitMode::Execute, status, [&]() -> int {
				if (int error = observerStatus()) return error;
				if (int error = checkLauncher(creatorAuthority._launcherThreads)) return error;
				return verifyHeldRepair(command, admit, standards);
			}, [&] { return serviceOrdinaryFork(command, admit, standards, budget); }))) return error;
	if (!WIFEXITED(status) || WEXITSTATUS(status)) return -ECHILD;
#endif
	scope.completed = true;
	return 0;
}

int ExternalSupervisor::holdRepairForCompletion(NativeExecGenerationObserver& observer,
	const Protocol::Binding& admit, IssuedStandards& authority,
	NativeExecGenerationObserver::Generation& completion, const NativeWorkContext& context,
	std::optional<uint8_t>* reapedExit) {
	if (reapedExit && reapedExit->has_value()) return -EINVAL;
	if (!observer.ownerThread()) return -EPERM;
	if (authority._completion || !_memoryLaunch || !_memoryLaunch->escrowStandardPlans || _replacement.fd() < 0 ||
		!_memoryObserverSession || _memoryObserverSession != observer._session || !authority._confirmed ||
		!Protocol::sameBinding(admit, _last) || !Protocol::sameBinding(admit, authority._expected))
		return -ESTALE;
	auto refuse = [&](int error) {
		authority.discard();
		observer.beginRetirement();
		return retire(error);
	};
	const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
	const int channel = _replacement.fd();
	SupervisorIssuedStandards::Frame expected{}, response{}, request{};
	const bool preserve = authority._state == IssuedStandards::State::Preserved;
	if (preserve ? !_memoryLaunch->deliverInitialImage : !authority.taken()) return refuse(-ESTALE);
	if (int error = preserve ? SupervisorIssuedStandards::preservedStop(admit, authority._preservedMask, false, expected, response) :
			SupervisorIssuedStandards::completion(admit, expected, response)) return refuse(error);
#ifdef DSERVER_QUALIFY_SUPERVISED_TASK
	if (preserve != bool(_childScope) || !_memoryLaunch->restricted || !_memoryLaunch->deliverInitialImage)
		return refuse(-EPERM);
	if (!preserve) expected.format = htole32(SupervisorIssuedStandards::singleRequest);
#endif
	auto receive = [&]() -> int {
		void* packet = &request;
		size_t packetSize = sizeof(request);
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
		SupervisorIssuedStandards::TerminalRequest terminal{};
		if (restrictedImage()) {
			packet = &terminal;
			packetSize = sizeof(terminal);
		}
#endif
		if (int error = awaitInput(channel, budget, [&] {
			FD first, second;
			return receiveSupervisorPacket(channel, _launcher, packet, packetSize, 0, first, second);
		})) {
			return error;
		}
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
		if (restrictedImage()) {
			request = terminal.stop;
			const auto& endpoints = terminal.endpoints;
			if (endpoints.reserved || !endpoints.inode || endpoints.sender[0]) return -EPROTO;
			if (!authority._completion) authority._endpoints = endpoints;
			else if (std::memcmp(&authority._endpoints, &endpoints, sizeof(endpoints))) return -ESTALE;
		}
#endif
		return std::memcmp(&request, &expected, sizeof(request)) ? -ESTALE : 0;
	};
	if (int error = receive()) return refuse(error);
	try {
		ExecNativeObservers::Detail::LauncherThreads local;
		auto* threads = &local;
#ifdef DSERVER_OBSERVED_APPARMOR
		if (_memoryLaunch->deliverInitialImage) {
			threads = &authority._launcherThreads;
			if (threads->count < 1 || (threads->count > 1 && !threads->members)) return refuse(-ESTALE);
		}
#endif
		auto connected = [&]() -> int {
			if (int error = SupervisorTransport::channelShutdownStatus(channel)) return error;
			return checkLauncher(*threads);
		};
		if (int error = connected()) return refuse(error);
		NativeExecGenerationObserver::Generation held;
		if (int error = serviceStatus(observer.hold(budget, *authority._confirmed, _initialLoader.fd(), held)))
			return refuse(error);
		authority._completion = held;
		const bool installedRepair = !preserve && _memoryLaunch->deliverInitialImage;
		if (installedRepair != restrictedImage()) return refuse(-ESTALE);
		// Recheck the observed process and issued streams at the completion stop,
		// before either exchange sends its first credential reply.
		if (installedRepair && (observer._birth != NativeExecGenerationObserver::Birth::Matched ||
				!hasRestrictedStreams() || !_memoryLaunch->escrowStandardPlans || !authority.taken()))
			return refuse(-EPERM);
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
		if (installedRepair && !_memoryLaunch->restricted->qualifyHeld) return refuse(-EPERM);
#endif
		auto acknowledge = [&](bool published) -> int {
			SupervisorIssuedStandards::CredentialReply credentials{};
			if (installedRepair) {
				const auto& identity = _memoryLaunch->identity;
				if (int error = SupervisorIssuedStandards::credentialReply(admit, _memoryLaunch->restricted->command,
						identity.uid, identity.gid, published, credentials)) return error;
#ifdef DSERVER_QUALIFY_SUPERVISED_TASK
				credentials.stop.format = htole32(published ? SupervisorIssuedStandards::singleReceipt :
					SupervisorIssuedStandards::singleHold);
#elif defined(DSERVER_QUALIFY_HELD_CREDENTIALS)
				if (published) return -EPERM;
				credentials.stop.format = htole32(SupervisorIssuedStandards::terminalHold);
#endif
			}
			return sendReply(channel, budget, [&]() -> int {
				if (int status = connected()) return status;
#ifndef DSERVER_QUALIFY_HELD_CREDENTIALS
				if (installedRepair) {
					const auto& decision = _memoryLaunch->restricted;
					if (!decision || decision->purpose != RestrictedPreparation::Purpose::ExecutionSpent)
						return -EPERM;
					const auto& identity = _memoryLaunch->identity;
					if (int error = decision->status(_expected.manifest, _memoryLaunch->commandLine,
							identity.uid, identity.gid)) return error;
				}
#endif
				return verifyHeldRepair(observer, admit, authority);
			}, [&] {
				if (installedRepair) return sendSupervisorPacket(channel, &credentials, sizeof(credentials));
				return sendSupervisorPacket(channel, &response, sizeof(response));
			});
		};
#ifndef DSERVER_QUALIFY_HELD_CREDENTIALS
		// Spend the decision before a reply can reach the committing task.
		// An interrupted send retires this attempt; it cannot restore the grant.
		if (installedRepair) {
			const auto& identity = _memoryLaunch->identity;
			if (int error = _memoryLaunch->restricted->consumeExecution(_expected.manifest,
					_memoryLaunch->commandLine, identity.uid, identity.gid)) return refuse(error);
		}
#endif
		if (int error = acknowledge(false)) return refuse(error);
		// Keep ownership of this stop until the same server confirms token
		// publication. A timeout, wrong tuple or disconnect retires the target.
		if (int error = preserve ? SupervisorIssuedStandards::preservedStop(admit, authority._preservedMask, true, expected, response) :
				SupervisorIssuedStandards::publication(admit, expected, response, installedRepair)) return refuse(error);
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
		if (installedRepair) {
#ifdef DSERVER_QUALIFY_SUPERVISED_TASK
			expected.format = htole32(SupervisorIssuedStandards::singlePublication);
#else
			expected.format = htole32(SupervisorIssuedStandards::terminalPublication);
#endif
			if (int error = receive()) return refuse(error);
			if (int error = connected()) return refuse(error);
			if (int error = observerStatus()) return refuse(error);
			if (int error = verifyHeldRepair(observer, admit, authority)) return refuse(error);
			if (int error = observerStatus()) return refuse(error);
			if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
#ifdef DSERVER_QUALIFY_EXEC_DECISION
			const auto& identity = _memoryLaunch->identity;
			if (int error = _memoryLaunch->restricted->consumeExecution(_expected.manifest,
					_memoryLaunch->commandLine, identity.uid, identity.gid)) return refuse(error);
#endif
#ifdef DSERVER_QUALIFY_SUPERVISED_TASK
			// The receipt is not permission to resume. Require the locked
			// owner's final retirement packet and the original endpoints.
			if (int error = acknowledge(true)) return refuse(error);
			if (int error = SupervisorIssuedStandards::finalized(admit, false, 7, expected)) return refuse(error);
			expected.format = htole32(SupervisorIssuedStandards::singleFinal);
			if (int error = receive()) return refuse(error);
#ifndef DSERVER_QUALIFY_SUDO_COMMAND
			constexpr auto exitMode = NativeExecGenerationObserver::ExitMode::Execute;
#endif
#else
			// Never acknowledge release. Require the pinned native profile
			// at the irreversible exit stop and consume the actual SIGKILL.
			constexpr auto exitMode = NativeExecGenerationObserver::ExitMode::Terminate;
#endif
#ifdef DSERVER_QUALIFY_SUDO_COMMAND
			if (int error = connected()) return refuse(error);
			if (int error = verifyHeldRepair(observer, admit, authority)) return refuse(error);
			if (int error = observerStatus()) return refuse(error);
			if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
			NativeThreadActivity nativeEvents{observer, budget,
                {_memoryLaunch->policyRevision.fd(), _memoryLaunch->scopeChanges.fd()}};
            if (int error = observer.enableNativeThreads(held, _initialLoader.fd())) return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
            auto terminalStatus = [&]() -> int {
                pid_t sid=-1, fg=-1;
                if (int e=observerStatus()) return e;
                if (ioctl(_sessionMaster.fd(), TIOCGSID, &sid) || ioctl(_sessionMaster.fd(), TIOCGPGRP, &fg)) return -ENODEV;
                if (sid != _expected.nativeProcess || fg != sid) return -ESTALE;
                return observerStatus();
            };
            if (int error=terminalStatus()) return refuse(error);
            FD promptPeer(ioctl(_sessionMaster.fd(),TIOCGPTPEER,O_RDWR|O_CLOEXEC|O_NOCTTY));
            if (!promptPeer) return refuse(-errno);
            struct stat peer{};
            if (fstat(promptPeer.fd(),&peer) || !S_ISCHR(peer.st_mode) ||
                peer.st_uid!=_launcher.uid || (peer.st_mode&0777)!=0600) return refuse(-EPERM);
            struct termios initialTTY{};
            if(tcgetattr(promptPeer.fd(),&initialTTY) || !(initialTTY.c_lflag&ECHO) ||
               !(initialTTY.c_lflag&ICANON)) return refuse(-EIO);
#endif
            if (int error = observer.resume(held, nativeEvents.guarded())) return refuse(error);
			std::string_view prompt="[sudo] password for darling-sudo-test-auth: ";
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
            const int diagnostics=_sessionMaster.fd();
            const int promptInput = diagnostics;
#else
            const int diagnostics = _streamPeers[2].fd();
            const int promptInput = _streamPeers[0].fd();
#endif
            while (!prompt.empty()) {
                if (int error=awaitInput(diagnostics,budget,[&]() -> int {
                    char bytes[64];
                    ssize_t n=read(diagnostics,bytes,sizeof(bytes));
                    if(n<0) return -errno;
                    if(!n || prompt.substr(0,n)!=std::string_view(bytes,n)) return -EBADMSG;
                    prompt.remove_prefix(n);
                    return 0;
                },channel,nativeEvents.activity())) {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
                    if (error!=-ETIMEDOUT) return refuse(error);
                    struct termios current{};
                    if (tcgetattr(diagnostics,&current)) return refuse(-ENXIO);
                    return refuse((current.c_lflag&ECHO)?-ENOTTY:-ENOSTR);
#else
                    return refuse(error);
#endif
                }
            }
            // Reacquire the exact resumed image. A fork, signal or second
			// exec cannot stand in for the interrupt stop.
			NativeExecGenerationObserver::Generation prompted;
			if (int error = serviceStatus(observer.hold(budget, held, _initialLoader.fd(), prompted)))
                return refuse(error==-ETIMEDOUT ? -ETIME : error);
            held = prompted;
            if (int error = connected()) return refuse(error);
            if (int error = memorySourceStatus()) return refuse(error);
            NativeStandardSnapshot current;
            if (int error = NativeStandardInspection::sampleHeld(observer, held, memoryBinding(), current))
                return refuse(error);
            if (int error = authority._descriptions.compare(current)) return refuse(error);
            if (int error = checkPrivateStreams(_streamPeers, current, true)) return refuse(error);
            // Release the inspection duplicates before the eventual EOF checks.
            current = {};
            if (int error = waitForPeer(promptInput, POLLOUT, budget, channel)) return refuse(error);
            if (int error = observer.validateHeldForLaunch(held, memoryBinding())) return refuse(error);
            if (int error = connected()) return refuse(error);
            if (int error = observerStatus()) return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
            if (int error=terminalStatus()) return refuse(error);
            struct termios tty{};
            if(tcgetattr(diagnostics,&tty) || (tty.c_lflag&(ECHO|ECHONL))) return refuse(-EIO);
            struct stat session{},host{};
            if(stat("/run/darling/pts",&session) || stat("/dev/pts",&host) ||
                peer.st_dev!=session.st_dev || session.st_dev==host.st_dev) return refuse(-ESTALE);
            NativeExecGenerationObserver::TerminalSnapshot promptTerminal;
            if (int error=observer.terminalSlots(held,memoryBinding(),NativeStandardInspection::remoteFlags,
                    peer,nullptr,nullptr,&promptTerminal)) return refuse(error);
            int pending=-1;
            if (ioctl(diagnostics,FIONREAD,&pending) || pending ||
                ioctl(promptPeer.fd(),FIONREAD,&pending) || pending) return refuse(-EBADMSG);
            if (int error=terminalStatus()) return refuse(error);
            if (int error=observer.validateHeldForLaunch(held,memoryBinding())) return refuse(error);
#endif
            if (int error = answerFixturePrompt(promptInput, nativeEvents.guarded())) return refuse(error);
            _streamPeers[0] = {};
            if (int error = connected()) return refuse(error);
            if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
            authority._completion = held;
            InstalledFork installed;
#ifdef DSERVER_QUALIFY_SUDO_DENIAL
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
            promptTerminal = {};
#endif
            // Keep the prompted generation. Execute observes any attempted
            // process creation as a refusal instead of admitting a child.
            constexpr int expectedExit = 1;
#else
            if (int error = observer.resume(held, nativeEvents.guarded())) return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
            if (int error = holdInstalledFork(observer, admit, authority, installed, nativeEvents.guarded(), &promptTerminal)) {
                return refuse(error);
            }
#else
            if (int error = holdInstalledFork(observer, admit, authority, installed, nativeEvents.guarded())) return refuse(error);
#endif
            if (int error = holdCommandReplacement(observer, installed, authority, nativeEvents.guarded()))
                return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_EXIT
            constexpr int expectedExit = 0;
#endif
#endif
#ifdef DSERVER_QUALIFY_SUDO_EXIT
            int status = -1;
            if (int error = serviceStatus(observer.finishObserved(nativeEvents.guarded(), *authority._completion,
                    _initialLoader.fd(), NativeExecGenerationObserver::ExitMode::Execute, status, [&]() -> int {
                        if (int error = connected()) return error;
                        if (int error = observerStatus()) return error;
                        if (int error = memorySourceStatus()) return error;
                        NativeStandardSnapshot inherited;
                        if (int error = NativeStandardInspection::sampleHeld(observer, *authority._completion,
                                memoryBinding(), inherited)) return error;
                        return authority._descriptions.compare(inherited);
                    }))) return refuse(error);
            if (!WIFEXITED(status) || WEXITSTATUS(status) != expectedExit) return refuse(-ECHILD);
            if (int error = writerStatus()) return refuse(error);
            if (int error = memorySourceStatus()) return refuse(error);
            authority.discard();
            _launchStreams.reset();
            installed.replacement = {};
            _replacement = {};
            if (_parent.fd() < 0) return refuse(-EBADF);
            if (int error = serviceStatus(SupervisorTransport::waitCapture(
                    budget, _parent.fd(), -1, -1, POLLIN))) return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
// Reject trailing output or unconsumed input on every terminal exit.
            struct termios restored{};
            if (tcgetattr(promptPeer.fd(),&restored) || restored.c_iflag!=initialTTY.c_iflag ||
                restored.c_oflag!=initialTTY.c_oflag || restored.c_cflag!=initialTTY.c_cflag ||
                restored.c_lflag!=initialTTY.c_lflag || restored.c_line!=initialTTY.c_line ||
                memcmp(restored.c_cc,initialTTY.c_cc,sizeof(restored.c_cc)) ||
                cfgetispeed(&restored)!=cfgetispeed(&initialTTY) ||
                cfgetospeed(&restored)!=cfgetospeed(&initialTTY)) return refuse(-EIO);
            std::string_view ending="\r\n";
            while (!ending.empty()) {
                char bytes[4]{};
                ssize_t n=read(diagnostics,bytes,sizeof(bytes));
                if (n<0 && errno==EINTR) continue;
                if(n<=0 || ending.substr(0,n)!=std::string_view(bytes,n)) return refuse(-EBADMSG);
                ending.remove_prefix(n);
            }
            if (ioctl(diagnostics,FIONREAD,&pending) || pending ||
                ioctl(promptPeer.fd(),FIONREAD,&pending) || pending) return refuse(-EBADMSG);
            promptPeer={};
            _sessionMaster={};
#endif
#ifdef DSERVER_QUALIFY_SUDO_DENIAL
            if (int error = checkStreamOutput(_streamPeers[1].fd(), {}, budget)) return refuse(error);
#ifdef DSERVER_QUALIFY_SUDO_POLICY_DENIAL
            char hostname[256]{};
            if (gethostname(hostname, sizeof(hostname))) return refuse(-errno);
            if (!hostname[0] || hostname[sizeof(hostname) - 1]) return refuse(-EINVAL);
            const auto denial = std::string("Sorry, user darling-sudo-test-auth is not allowed "
                "to execute '/usr/bin/id -u' as root on ") + hostname + ".\n";
            if (int error = checkStreamOutput(_streamPeers[2].fd(), denial, budget)) return refuse(error);
            constexpr int verified = policyDenialVerified;
#else
            if (int error = checkStreamOutput(_streamPeers[2].fd(),
                    "sudo: 1 incorrect password attempt\n", budget)) return refuse(error);
            constexpr int verified = passwordDenialVerified;
#endif
#else
            if (int error = checkStreamOutput(_streamPeers[1].fd(),
                    "uid=0(root) gid=0(wheel) groups=0(wheel)\n", budget)) return refuse(error);
            if (int error = checkStreamOutput(_streamPeers[2].fd(), {}, budget)) return refuse(error);
            constexpr int verified = commandExitVerified;
#endif
            // Retain the selected session through binding validation and retirement.
            if (reapedExit) {
                *reapedExit = WEXITSTATUS(status);
                return 0;
            }
            return refuse(verified);
#else
            return refuse(commandReplacementHeld);
#endif
#else
			int status = 0;
			if (int error = serviceStatus(observer.finishObserved(budget, held, _initialLoader.fd(),
					exitMode, status, [&]() -> int {
						if (int error = connected()) return error;
						if (int error = verifyHeldRepair(observer, admit, authority)) return error;
						if (int error = observerStatus()) return error;
#ifdef DSERVER_QUALIFY_SINGLE_TASK
						// Empty input only. Never accept client input in this profile.
						_streamPeers[0] = {};
						if (int error = checkPipeClosure(authority._descriptions.slots[0].fd(),
								POLLIN, POLLHUP, budget)) return error;
#endif
						return 0;
					}))) return refuse(error);
			if (int error = writerStatus()) return refuse(error);
			if (int error = memorySourceStatus()) return refuse(error);
			if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
#ifdef DSERVER_QUALIFY_HELD_STREAMS
			// Drop our copies before checking the server's teardown. Keep only
			// the remaining opposite pipe ends.
			authority.discard();
			_launchStreams.reset();
			_replacement = {};
			_initial = {};
			if (_parent.fd() < 0) return refuse(-EBADF);
			if (int error = serviceStatus(SupervisorTransport::waitCapture(
					budget, _parent.fd(), -1, -1, POLLIN))) return refuse(error);
#ifdef DSERVER_QUALIFY_SINGLE_TASK
			if (!WIFEXITED(status) || WEXITSTATUS(status) != 1) return refuse(-ECHILD);
			if (int error = checkStreamOutput(_streamPeers[1].fd(), {}, budget)) return refuse(error);
			// Require one complete password conversation for the fixture account.
			constexpr std::string_view refusal =
				"[sudo] password for darling-sudo-test-auth: \n"
				"sudo: no password was provided\n"
				"sudo: a password is required\n";
			if (int error = checkStreamOutput(_streamPeers[2].fd(), refusal, budget)) return refuse(error);
			return refuse(emptyInputRefused);
#else
			// A writer sees POLLERR only after the last input reader closes.
			// Require empty output and EOF on both independent output pipes.
			if (int error = checkPipeClosure(_streamPeers[0].fd(), 0, POLLERR, budget)) return refuse(error);
			for (size_t i = 1; i < _streamPeers.size(); ++i)
				if (int error = checkStreamOutput(_streamPeers[i].fd(), {}, budget)) return refuse(error);
#endif
#endif
			return refuse(heldCredentialsVerified);
#endif
		}
#endif
		if (int error = receive()) return refuse(error);
#ifdef DSERVER_QUALIFY_HELD_CREDENTIALS
		if (installedRepair) {
			if (!_memoryLaunch->restricted) return refuse(-EPERM);
			const auto& identity = _memoryLaunch->identity;
			if (int error = _memoryLaunch->restricted->consumeExecution(_expected.manifest,
					_memoryLaunch->commandLine, identity.uid, identity.gid)) return refuse(error);
		}
#endif
		if (int error = acknowledge(true)) return refuse(error);
		if (_memoryLaunch->deliverInitialImage) {
			if (int error = SupervisorIssuedStandards::finalized(admit, preserve,
					preserve ? authority._preservedMask : 7, expected)) return refuse(error);
			if (int error = receive()) return refuse(error);
			if (int error = connected()) return refuse(error);
			if (int error = verifyHeldRepair(observer, admit, authority)) return refuse(error);
			if (int error = observerStatus()) return refuse(error);
			if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
		}
		completion = held;
	} catch (const std::bad_alloc&) { return refuse(-ENOMEM); }
	return 0;
}

int ExternalSupervisor::respondStandards(const Protocol::Binding admit, StandardMode mode,
	const NativeWorkContext& context, IssuedStandards* authority) {
	return respondStandardsOwned(admit, mode, context, authority, nullptr, nullptr);
}

int ExternalSupervisor::captureLoaderImage(NativeExecGenerationObserver& observer, bool initial, LaunchStdio stdio,
		SupervisorCaptureBinding& binding, NativeExecGenerationObserver::Generation& held,
		const NativeWorkContext& budget) {
	NativeExecGenerationObserver::Generation image;
	if (int error = waitLoaderExec(observer, image, budget, stdio)) return error;
	if (int error = serviceStatus(budget.checkpoint())) return error;
	if (int error = resumeLoader(observer, image, budget)) return error;
	if (int error = holdForMemoryRequest(observer, image, held, budget)) return error;
	if (int error = respondMemory(initial, observer, held, binding, budget)) return error;
	if (int error = serviceStatus(budget.checkpoint())) return error;
	return resumeLoader(observer, held, budget);
}

int ExternalSupervisor::bootstrapOrdinary(NativeExecGenerationObserver& observer,
	SupervisorCaptureBinding& replacement, const NativeWorkContext& context,
	OrdinaryCompletion completion, std::optional<uint8_t>& commandExit) {
	commandExit.reset();
	const bool command = completion == OrdinaryCompletion::CommandExit;
	if (!command && completion != OrdinaryCompletion::Confirm && completion != OrdinaryCompletion::SuccessfulExit)
		return -EINVAL;
	if (!observer.ownerThread()) return -EPERM;
	if (!_memoryObserverSession || observer._session != _memoryObserverSession) return -ESTALE;
	if (_initialIdentity || _nativeMemoryEvent || _last.imageSequence) return -EALREADY;
	if (!_memoryLaunch || !_memoryLaunch->escrowStandardPlans) return -EOPNOTSUPP;
	const bool issue = bool(_memoryLaunch->restricted);
	if (command) {
		if (!_memoryLaunch->deliverInitialImage || !_memoryLaunch->commandLine) return -EPERM;
		if (issue) {
			// Admission checks the live decision. Only publication consumes it.
			if (_memoryLaunch->restricted->purpose != RestrictedPreparation::Purpose::Execution)
				return -EPERM;
			if (int error = memorySourceStatus()) return error;
		}
	}
	std::optional<uint8_t> observedExit;
	bool sessionReaped = false;

	auto refuse = [&](int error) { observer.beginRetirement(); return retire(error); };
	try {
		const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
#ifdef DSERVER_QUALIFY_UID_OUTPUT
		if (completion != OrdinaryCompletion::SuccessfulExit || !_memoryLaunch->deliverInitialImage ||
				_memoryLaunch->restricted || !_streamPeers[0]) return refuse(-EPERM);
#endif
		using Generation = NativeExecGenerationObserver::Generation;
		Generation first, resumed;
		SupervisorCaptureBinding initial, next;
		const auto stdio = completion != OrdinaryCompletion::Confirm ?
			LaunchStdio::Detached : LaunchStdio::Unspecified;
		if (int error = captureLoaderImage(observer, true, stdio, initial, first, budget)) return refuse(error);
		if (int error = captureLoaderImage(observer, false, LaunchStdio::Unspecified, next, resumed, budget))
			return refuse(error);
		// respondMemory authenticated both requests. Derive the attempt
		// from the replacement, never from a client-supplied slot report.
		const Protocol::Binding admit{3, _expected.nativeProcess, initial.processIdentity,
			next.imageSequence, next.imageSequence, dserver_exec_startup_admit, 0};
		// Only readiness is retryable here. Once Admit has been consumed,
		// never repeat the exchange, even on a transient transport error.
		if (int error = awaitInput(_replacement.fd(), budget, [] { return 0; })) return refuse(error);
		const bool hold = _memoryLaunch->deliverInitialImage;
		if (issue && (!hold || !hasRestrictedStreams() ||
				(!command && completion != OrdinaryCompletion::SuccessfulExit)))
			return refuse(-EOPNOTSUPP);
#ifndef DSERVER_OBSERVED_APPARMOR
		if (issue) return refuse(-EOPNOTSUPP);
#endif
		IssuedStandards standards;
		Generation confirmed;
		if (int error = respondStandardsWithObserver(observer, resumed, admit,
				issue ? StandardMode::IssueStartupStreams : StandardMode::PreserveExisting,
				budget, hold ? &standards : nullptr,
				hold ? &confirmed : nullptr)) return refuse(error);
		if (hold) {
			// The loader must run to request ExecComplete. Only release the
			// second stop after the server finishes the same DTAPE transaction.
			if (int error = verifyHeldRepair(observer, admit, standards)) return refuse(error);
			if (int error = resumeLoader(observer, confirmed, budget)) return refuse(error);
			Generation completed;
			if (int error = holdRepairForCompletion(observer, admit, standards, completed, budget,
					command ? &observedExit : nullptr)) return refuse(error);
			// Never resume or wait twice when the supervised exit already ran.
			sessionReaped = observedExit.has_value();
			if (!sessionReaped && (command || completion == OrdinaryCompletion::SuccessfulExit)) {
				int status = 0;
				// A fork can be serviced while waiting for this image to exit.
				// Arm the group wait before resume so it can validate and deliver
				// the verified child's SIGCHLD to the original parent.
				if (!issue && !_memoryLaunch->identity.singleTask)
					if (int error = observer.enableNativeThreads(completed, _initialLoader.fd())) return refuse(error);
				auto serviceFork = [&] { return serviceOrdinaryFork(observer, admit, standards, budget); };
				if (int error = serviceStatus(observer.finishObserved(budget, completed, _initialLoader.fd(),
						NativeExecGenerationObserver::ExitMode::Execute, status, [&]() -> int {
							if (int error = SupervisorTransport::channelShutdownStatus(_replacement.fd())) return error;
							if (int error = checkLauncher(standards._launcherThreads)) return error;
							if (int error = verifyHeldRepair(observer, admit, standards)) return error;
							return observerStatus();
						}, serviceFork))) return refuse(error);
				if (!WIFEXITED(status)) return refuse(-ECHILD);
				if (command) observedExit = WEXITSTATUS(status);
				else if (WEXITSTATUS(status) != 0) return refuse(-ECHILD);
#if defined(DSERVER_QUALIFY_UID_OUTPUT) || defined(DSERVER_ORDINARY_FORK_TARGET)
				standards.discard();
				_launchStreams.reset();
#ifdef DSERVER_QUALIFY_ACCOUNT_NAME
				// Both fixtures use the same user and group name for 1000.
				// Reject a numeric fallback even when id exits zero.
				if (_launcher.uid != 1000 || _launcher.gid != 1000) return refuse(-EPERM);
				constexpr std::string_view expected = DSERVER_QUALIFY_ACCOUNT_NAME "\n";
#else
				const auto expected = std::to_string(_launcher.uid) + "\n";
#endif
				if (int error = checkStreamOutput(_streamPeers[1].fd(), expected, budget)) return refuse(error);
#ifdef DSERVER_ORDINARY_FORK_TARGET
				// The parent writes three fixed-width timing fields to stderr.
				if (int error = checkTimingOutput(_streamPeers[2].fd(), budget)) return refuse(error);
#else
				if (int error = checkStreamOutput(_streamPeers[2].fd(), {}, budget)) return refuse(error);
#endif
				_streamPeers = {};
#endif
			} else if (!sessionReaped) {
				if (int error = verifyHeldRepair(observer, admit, standards)) return refuse(error);
				if (int error = resumeLoader(observer, completed, budget)) return refuse(error);
			}
		} else if (completion == OrdinaryCompletion::SuccessfulExit) {
			int status = 0;
			if (int error = serviceStatus(observer.waitExit(budget, resumed, status))) return refuse(error);
			if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return refuse(-ECHILD);
		}
		if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
		if (sessionReaped) {
			// The terminal exchange checked the live writer before server exit.
			// Require its pinned lifetime to end before returning the result.
			if (writerFd() < 0) return refuse(-EBADF);
			if (int error = serviceStatus(SupervisorTransport::waitCapture(
					budget, writerFd(), -1, -1, POLLIN))) return refuse(error);
		} else if (int error = writerStatus()) return refuse(error);
#ifdef DSERVER_OBSERVED_APPARMOR
		if (int error = ObservedAppArmor::policyStatus(_memoryLaunch->policyRevision, _memoryLaunch->scopeChanges)) return refuse(error);
#endif
		replacement = next;
		commandExit = observedExit;
		return 0;
	} catch (const std::bad_alloc&) { return refuse(-ENOMEM); }
}

int ExternalSupervisor::respondStandardsWithObserver(NativeExecGenerationObserver& observer,
	NativeExecGenerationObserver::Generation& lastResumed, Protocol::Binding admit, StandardMode mode,
	const NativeWorkContext& context, IssuedStandards* authority,
	NativeExecGenerationObserver::Generation* heldConfirmation) {
	return respondStandardsOwned(admit, mode, context, authority, &observer, &lastResumed, heldConfirmation);
}

int ExternalSupervisor::respondStandardsOwned(const Protocol::Binding admit, StandardMode mode,
	const NativeWorkContext& context, IssuedStandards* authority,
	NativeExecGenerationObserver* observer, NativeExecGenerationObserver::Generation* lastResumed,
	NativeExecGenerationObserver::Generation* heldConfirmation) {
	const bool owned = observer && lastResumed;
	if (owned && !observer->ownerThread()) return -EPERM;
	if (heldConfirmation && (!owned || heldConfirmation == lastResumed || mode == StandardMode::ObserveOnly))
		return -EINVAL;
	if (owned && (!_memoryLaunch || !_memoryObserverSession || _memoryObserverSession != observer->_session))
		return retire(-ESTALE);
	if (!owned && _memoryLaunch) return retire(-EOPNOTSUPP);
	bool createdIssue = false;
	auto refuse = [&](int error) {
		if (createdIssue) authority->discard();
		if (owned) observer->beginRetirement();
		return retire(error);
	};
	if (_replacement.fd() < 0) return owned ? refuse(-ENOTCONN) : -ENOTCONN;
	const bool issueStreams = mode == StandardMode::IssueStartupStreams;
	if (_detached && (!owned || (mode != StandardMode::PreserveExisting && !issueStreams)))
		return refuse(-EOPNOTSUPP);
	const bool repair = issueStreams || mode == StandardMode::RepairClosed;
	const bool escrow = _memoryLaunch && _memoryLaunch->escrowStandardPlans;
	if (escrow && (!owned || (mode != StandardMode::PreserveExisting && !(repair && heldConfirmation))))
		return refuse(-EOPNOTSUPP);
	if (!repair && mode != StandardMode::ObserveOnly && mode != StandardMode::PreserveExisting)
		return refuse(-EOPNOTSUPP);
	const bool preserveHold = owned && escrow && _memoryLaunch->deliverInitialImage &&
		mode == StandardMode::PreserveExisting;
	if ((repair || preserveHold) != bool(authority)) return refuse(-EINVAL);
	if (preserveHold && (!heldConfirmation || authority->_state != IssuedStandards::State::Empty))
		return refuse(-EINVAL);
	if (issueStreams && (!escrow || authority->_state != IssuedStandards::State::Empty))
		return refuse(-EOPNOTSUPP);
	if (!Protocol::validBinding(admit)) return refuse(-EINVAL);
	if (admit.phase != dserver_exec_startup_admit) return refuse(-EPROTO);
	if (_childScope && (!preserveHold || !heldConfirmation || !owned)) return refuse(-EPERM);
	if (admit.nativeProcess != observedProcess() || admit.imageSequence <= _last.imageSequence ||
		(_initialIdentity && admit.processIdentity != *_initialIdentity) ||
		(_last.imageSequence && admit.processIdentity != _last.processIdentity)) return refuse(-ESTALE);
	if (owned && (!_initialIdentity || admit.imageSequence != _memorySequence ||
		observer->_event != _nativeMemoryEvent)) return refuse(-ESTALE);

	try {
		const auto budget = context.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout);
		if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
		ExecNativeObservers::PairObservation evidence;
		ExecNativeObservers::Detail::LauncherThreads serverThreads;
		auto parentStatus = [&]() -> int {
			if (!owned) return evidence.recheck();
			if (int error = memorySourceStatus()) return error;
			return checkLauncher(serverThreads);
		};
		if (!owned) {
			if (int error = evidence.begin(_parent.fd(), _launcher.pid, _child.fd(), _expected.nativeProcess))
				return refuse(error);
		} else if (int error = parentStatus()) return refuse(error);

		// Only a premature readiness notification leaves the session retryable.
		// After consuming Admit, even a timeout waiting for Confirm retires it.
		const int channel = _replacement.fd();
		const auto* command = restrictedImage() ? &_memoryLaunch->restricted->command : nullptr;
		if (command && (!issueStreams || !hasRestrictedStreams() || !heldConfirmation)) return refuse(-EPERM);
		if (int error = receiveRequest(channel, _launcher, admit, issueStreams, command))
			return wouldRetry(error) ? error : refuse(error);

		NativeStandardSnapshot issued;
		auto respond = [&](const Protocol::Binding& binding, StandardSample& sample,
			const StandardSample* previous) -> int {
			if (int error = serviceStatus(budget.checkpoint())) return error;
			NativeExecGenerationObserver::Generation held;
			if (owned) {
				if (int error = serviceStatus(observer->hold(budget, *lastResumed, _initialLoader.fd(), held))) return error;
			}
			auto inspect = [&](StandardSample& target) {
				return owned ? target.inspectHeld(*observer, held, memoryBinding()) :
					target.inspect(_child.fd(), _expected.nativeProcess);
			};
			if (int error = inspect(sample)) return error;
			if (_childScope)
				if (int error = _childScope->expectedStreams().compare(sample.descriptions)) return error;
#if defined(DSERVER_QUALIFY_UID_OUTPUT) || defined(DSERVER_ORDINARY_FORK_TARGET)
			if (!_launchStreams || issueStreams || !owned) return -EPERM;
			if (int error = _launchStreams->compare(sample.descriptions)) return error;
#endif
#ifdef DSERVER_QUALIFY_HELD_STREAMS
			if (command && !previous) {
				if (int error = _launchStreams->compare(sample.descriptions)) return error;
				if (int error = checkPrivateStreams(_streamPeers, sample.descriptions)) return error;
			}
#endif
			if (_detached && !previous) {
				if (int error = _detached->original.compare(sample.descriptions)) return error;
			}
			if (previous) {
				if (int error = repair ? previous->verifyRepair(issued, sample) : previous->compare(sample)) return error;
				if (escrow) if (int error = issued.compare(sample.descriptions)) return error;
			} else if (repair) {
				for (auto flags : sample.descriptions.descriptorFlags) if (flags) return -EOPNOTSUPP;
			}
			// Only pinned pipes or the exact detached launch table may survive.
			// Create the descriptions once, while the original Admit is held.
			const bool issuing = issueStreams && !previous;
			std::array<int, 3> rights{};
			if (issuing) {
				std::shared_ptr<const NativeNull> device;
				NativeStandardSnapshot fresh;
#ifdef DSERVER_QUALIFY_HELD_STREAMS
				if (command) {
					// Issue fresh descriptions from the paired service pins.
					for (size_t i = 0; i < rights.size(); ++i) {
						FD endpoint;
						const auto& slot = sample.slots[i];
						if (authority->_pipes[i] || !slot.present || !S_ISFIFO(slot.mode)) return -ESTALE;
						if (int error = NativePipe::reopen(_streamPeers[i].fd(), slot.device, slot.inode,
								sample.descriptions.flags[i], endpoint)) return error;
						if (int error = fresh.record(i, std::move(endpoint))) return error;
					}
					if (int error = checkPrivateStreams(_streamPeers, fresh, true)) return error;
				} else
#endif
				if (_detached) {
					for (const auto& pipe : authority->_pipes) if (pipe) return -ESTALE;
					if (int error = _detached->device->issueDetached(_detached->original, fresh)) return error;
				} else if (int error = NativeNull::capture(device)) return error;
				for (size_t i = 0; !command && !_detached && i < rights.size(); ++i) {
					FD endpoint;
					const auto& grant = authority->_pipes[i];
					const auto& slot = sample.slots[i];
					if (!slot.present) {
						if (grant) return -ESTALE;
						if (int error = device->duplicate(endpoint)) return error;
					} else {
						if (!grant || !S_ISFIFO(slot.mode) || !grant->matches(slot.device, slot.inode))
							return -EOPNOTSUPP;
						const int flags = sample.descriptions.flags[i];
						if ((flags & O_ACCMODE) != (i == 0 ? O_RDONLY : O_WRONLY)) return -EPERM;
						// Preserve redirection only for two authorized writers
						// that actually shared an open description at Admit.
						if (i == 2 && grant == authority->_pipes[1]) {
							int alias = dserver_native_standard_verify_alias(sample.descriptions.slots[1].fd(),
								sample.descriptions.slots[2].fd());
							if (!alias) {
								if (int error = copyLaunchDescriptor(fresh.slots[1], endpoint)) return error;
							} else if (alias != -ESTALE) return alias;
						}
						if (!endpoint) {
							if (int error = grant->privateEndpoint(flags, endpoint)) return error;
						}
					}
					if (int error = fresh.record(i, std::move(endpoint))) return error;
					if (slot.present && !NativePipe::sameEndpointFlags(sample.descriptions.flags[i], fresh.flags[i]))
						return -ESTALE;
				}
				for (size_t i = 0; i < rights.size(); ++i) rights[i] = fresh.slots[i].fd();
				if (int error = sample.descriptions.verifyPrivateLayout(fresh.slots)) return error;
				if (int error = authority->retain(admit, std::move(fresh))) return error;
				createdIssue = true;
			}
			Protocol::Response response{};
			if (int error = Protocol::encodeResponse(binding, sample.slots, response, issuing)) return error;
			if (issuing && command) response.echo.format = htole32(17);
			if (int error = sendReply(channel, budget, [&] {
				StandardSample last;
				if (int error = inspect(last)) return error;
				if (int error = sample.compare(last)) return error;
				if (issuing) if (int error = authority->_descriptions.verifyFlags()) return error;
				if (int error = parentStatus()) return error;
				return SupervisorTransport::channelShutdownStatus(channel);
			}, [&] {
				return issuing ? sendSupervisorPacket3(channel, &response, sizeof(response), rights.data(), rights.size()) :
					sendSupervisorPacket(channel, &response, sizeof(response));
			})) return error;
			if (repair && previous) {
				// Confirm reports a sample. It is not an activation decision.
				// A private description can still change through a retained
				// alias during sendmsg, even with the loader stopped.
				if (int error = serviceStatus(budget.checkpoint())) return error;
				if (owned) {
					StandardSample finalSlots;
					if (int error = inspect(finalSlots)) return error;
					if (int error = previous->verifyRepair(issued, finalSlots)) return error;
				} else if (int error = issued.verifyFlags()) return error;
				if (int error = serviceStatus(budget.checkpoint())) return error;
			}
			if (owned) {
				if (heldConfirmation && binding.phase == dserver_exec_startup_confirm) {
					if (int error = observerStatus()) return error;
					if (int error = serviceStatus(budget.checkpoint())) return error;
					// Preserve the exact issue, not a fresh sample of the installed
					// table. take() remains spent even after the caller discards it.
					if (repair) {
						authority->_descriptions = std::move(issued);
						authority->_confirmed = held;
					} else if (preserveHold) {
						// Keep the independent native Admit snapshot, never
						// the returned rights or the later Confirm sample.
						if (!previous) return -ESTALE;
						authority->_expected = admit;
						authority->_state = IssuedStandards::State::Preserved;
						authority->_confirmed = held;
					}
#ifdef DSERVER_OBSERVED_APPARMOR
					// Keep the original worker pins across the loader's registration
					// window. A fresh set at completion cannot establish continuity.
					if ((repair || preserveHold) && _memoryLaunch->deliverInitialImage)
						authority->_launcherThreads = std::move(serverThreads);
#endif
					*heldConfirmation = held;
					return 0;
				}
				if (int error = resumeLoader(*observer, held, budget)) return error;
				*lastResumed = held;
			}
			return 0;
		};

		StandardSample admitted;
		if (int error = respond(admit, admitted, nullptr)) return refuse(error);
		if (escrow) {
			uint32_t mask = 0;
			if (repair) {
				// The one-shot local issue is the only authority. Never adopt
				// incoming rights as the expected set, even on a retry.
				if (int error = authority->take(admit, issued)) return refuse(error);
				mask = 7;
			} else {
				for (size_t i = 0; i < admitted.slots.size(); ++i)
					if (admitted.slots[i].present) mask |= uint32_t(1) << i;
				if (preserveHold) authority->_preservedMask = mask;
			}
			SupervisorIssuedStandards::Frame request{};
			std::array<FD, 3> rights;
			if (int error = awaitInput(channel, budget, [&] {
				return receiveSupervisorPacket3(channel, _launcher, &request, sizeof(request),
					SupervisorIssuedStandards::count(mask), rights);
			})) return refuse(error);
			if (int error = repair ? SupervisorIssuedStandards::validateRepair(request, admit) :
				SupervisorIssuedStandards::validate(request, admit, dserver_exec_standard_plan_preserve, mask))
				return refuse(error);
			StandardSample received;
			auto& incoming = repair ? received.descriptions : issued;
			unsigned index = 0;
			for (size_t slot = 0; slot < rights.size(); ++slot) {
				if (!(mask & (uint32_t(1) << slot))) continue;
				if (int error = incoming.record(slot, std::move(rights[index++]))) return refuse(error);
			}
			NativeExecGenerationObserver::Generation held;
			if (int error = serviceStatus(observer->hold(budget, *lastResumed, _initialLoader.fd(), held)))
				return refuse(error);
			auto validateIssue = [&]() -> int {
				if (int error = serviceStatus(budget.checkpoint())) return error;
				if (int error = parentStatus()) return error;
				StandardSample current;
				if (int error = current.inspectHeld(*observer, held, memoryBinding())) return error;
				if (int error = admitted.compare(current)) return error;
				if (int error = repair ? current.verifyRepair(issued, received) :
					current.descriptions.compare(issued)) return error;
				return SupervisorTransport::channelShutdownStatus(channel);
			};
			if (int error = sendReply(channel, budget, validateIssue, [&] {
				return sendSupervisorPacket(channel, &request, sizeof(request));
			})) return refuse(error);
			if (repair) {
				if (int error = validateIssue()) return refuse(error);
			}
			if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
			if (int error = resumeLoader(*observer, held, budget)) return refuse(error);
			*lastResumed = held;
		}
		if (mode != StandardMode::ObserveOnly) {
			auto confirm = admit;
			confirm.phase = dserver_exec_startup_confirm;
			if (int error = awaitInput(channel, budget, [&] {
				return receiveRequest(channel, _launcher, confirm);
			})) return refuse(error);
			if (int error = parentStatus()) return refuse(error);
			if (repair && !escrow) {
				if (int error = serviceStatus(budget.checkpoint())) return refuse(error);
				if (int error = authority->take(admit, issued)) return refuse(error);
			}
			StandardSample installed;
			if (int error = respond(confirm, installed, &admitted)) return refuse(error);
		}
		if (preserveHold) {
			authority->_descriptions = std::move(admitted.descriptions);
		}
		// The final table check needs the issuer's original null device.
		if (!issueStreams || !_memoryLaunch || !_memoryLaunch->restricted) _detached.reset();
		_last = admit;
		return 0;
	} catch (const std::bad_alloc&) { return refuse(-ENOMEM); }
}
}
