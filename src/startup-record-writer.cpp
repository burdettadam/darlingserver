// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/startup-record-writer.hpp>
#include <darlingserver/process-lifetime.hpp>
#include <darlingserver/native-child-gate.hpp>
#include <darlingserver/startup-birth.hpp>
#include <cerrno>
#include <climits>
#include <fcntl.h>
#include <grp.h>
#include <new>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace DarlingServer::Filesystem::Records {
namespace {
constexpr int startupTimeoutMs = 15000;

int pinLifetime(pid_t pid, FD& output) {
#if defined(SYS_pidfd_open)
	FD fd(syscall(SYS_pidfd_open, pid, 0));
	if (fd.fd() < 0) return -errno;
	output = std::move(fd);
	return 0;
#else
	(void)pid; (void)output;
	return -ENOTSUP;
#endif
}
int identity(WriterIdentity& id) {
	struct stat user{}, mount{};
	if (stat("/proc/self/ns/user", &user) || stat("/proc/self/ns/mnt", &mount)) return -errno;
	id.userNamespaceDevice = user.st_dev; id.userNamespaceInode = user.st_ino;
	id.mountNamespaceDevice = mount.st_dev; id.mountNamespaceInode = mount.st_ino;
	return 0;
}
// A child can inherit a high-numbered privileged descriptor from startup.
// Keep exactly the three private transport references, with collision-safe
// duplicates, even when standard descriptors were already closed.
int isolate(int endpoint, int lifetime, int ready) {
#if defined(SYS_close_range)
	FD e(fcntl(endpoint, F_DUPFD_CLOEXEC, 6));
	if (e.fd() < 0) return -errno;
	FD l(fcntl(lifetime, F_DUPFD_CLOEXEC, 6));
	if (l.fd() < 0) return -errno;
	FD r(fcntl(ready, F_DUPFD_CLOEXEC, 6));
	if (r.fd() < 0) return -errno;
	if (dup3(e.fd(), 3, O_CLOEXEC) < 0 || dup3(l.fd(), 4, O_CLOEXEC) < 0 ||
		dup3(r.fd(), 5, O_CLOEXEC) < 0) return -errno;
	// Ownership of high duplicates is now subsumed by close_range.
	e.extract(); l.extract(); r.extract();
	if (syscall(SYS_close_range, 6u, UINT_MAX, 0u) < 0) return -errno;
	for (int fd = 0; fd < 3; ++fd) close(fd);
	return 0;
#else
	(void)endpoint; (void)lifetime; (void)ready;
	return -ENOTSUP;
#endif
}
int drop(const WriterIdentity& id) {
	if (setgroups(0, nullptr) || setresgid(id.writerGid, id.writerGid, id.writerGid) ||
		setresuid(id.writerUid, id.writerUid, id.writerUid)) return -errno;
	if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) ||
		prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) ||
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL)) return -errno;
	return 0;
}
int waitReady(int fd, const FD& lifetime) {
	pollfd p[] = {{fd, POLLIN, 0}, {lifetime.fd(), POLLIN, 0}};
	int result = poll(p, 2, startupTimeoutMs);
	if (result < 0) return -errno;
	if (!result) return -ETIMEDOUT;
	int32_t code = 0;
	if (!(p[0].revents & POLLIN) || read(fd, &code, sizeof(code)) != sizeof(code) ||
		code > 0 || code < -4095) return -EPROTO;
	if (code) return code;
	return processLifetimeStatus(lifetime.fd());
}
}
int StartupRecordWriter::launch(const char* parent, const std::string& leaf,
	uid_t writerUid, gid_t writerGid, uid_t authorityUid, gid_t authorityGid,
	bool fresh, StartupRecordWriter& output) {
	if (output.pending()) return -EBUSY;
	if (geteuid() != 0) return -EPERM;
	if (!StartupWriterIds{writerUid, writerGid}.separateFrom(authorityUid, authorityGid)) return -EINVAL;
	if (!parent || *parent != '/' || !validName(leaf)) return -EINVAL;
	WriterIdentity id{writerUid, writerGid, authorityUid, authorityGid};
	if (int error = identity(id)) return error;
	const pid_t authorityPid = getpid();
	FD authorityLifetime;
	if (int error = pinLifetime(authorityPid, authorityLifetime)) return error;
	FD client, writer;
	if (int error = WriterChannel::pair(client, writer)) return error;
	int pipes[2];
	if (pipe2(pipes, O_CLOEXEC) < 0) return -errno;
	FD readyRead(pipes[0]), readyWrite(pipes[1]);
	// Keep the original creation pin through writer readiness, native
	// credential drop, handoff and reaping. Never reopen a child by PID.
	int descriptor = -1;
	const pid_t child = NativeChild::create(NativeChild::PidNamespace::Inherit, descriptor);
	if (child < 0) return child;
	if (child == 0) {
		// No inherited server callbacks or destructors may run on this child.
		// If descriptor isolation fails, report failure by closing the pipe.
		if (isolate(writer.fd(), authorityLifetime.fd(), readyWrite.fd())) _exit(1);
		FD endpoint(3), lifetime(4), ready(5);
		int error = drop(id);
		if (!error) error = processLifetimeStatus(lifetime.fd());
		ProtectedWriterStore store;
		try {
			if (!error) error = ProtectedWriterStore::open(parent, leaf, id, fresh, store);
		} catch (const std::bad_alloc&) { error = -ENOMEM; }
		catch (...) { error = -EIO; }
		if (!error) error = WriterChannel::serve(std::move(endpoint), std::move(lifetime),
			{authorityPid, authorityUid, authorityGid}, store, fresh, &ready);
		// A pre-ready failure must report its refusal, not success. Once
		// the serving loop has sent readiness this pipe is already retired.
		if (ready.fd() >= 0) {
			const int32_t receipt = error ? error : -EPROTO;
			if (write(ready.fd(), &receipt, sizeof(receipt)) != sizeof(receipt)) _exit(1);
		}
		_exit(error ? 1 : 0);
	}
	writer = FD(); readyWrite = FD(); authorityLifetime = FD();
	FD writerLifetime(descriptor);
	int error = NativeChild::verifyDirect(child, writerLifetime);
	if (!error) error = waitReady(readyRead.fd(), writerLifetime);
	if (!error) error = NativePidfd::checkDirectIdentity(writerLifetime.fd(), authorityPid, child, writerUid, writerGid);
	if (error) {
		client = FD();
		NativeChild::killAndReap(child, writerLifetime.fd());
		return error;
	}
	output._endpoint = std::move(client);
	output._writerLifetime = std::move(writerLifetime);
	output._writer = {child, writerUid, writerGid};
	output._authority = authorityPid;
	output._authorityUid = authorityUid;
	output._authorityGid = authorityGid;
	return 0;
}
// Local consistency before enrollment, never a substitute for the
// supervisor's own policy and independently authenticated birth handles.
int StartupRecordWriter::verifyStartupChildren(pid_t init, int initPin, pid_t expectedTracer) const {
	if (!pending() || _authority != getpid() || geteuid() != _authorityUid ||
			getegid() != _authorityGid) return -EPERM;
	return StartupWriterPin::check({_authority, _authorityUid, _authorityGid}, init, initPin,
		{_writer.uid, _writer.gid}, _writer.pid, _writerLifetime.fd(), expectedTracer);
}

int StartupRecordWriter::reportStartupChildren(FD channel, pid_t init, int initPin, pid_t expectedTracer) const {
	if (int error = verifyStartupChildren(init, initPin, expectedTracer)) return error;
	const int pins[]{initPin, _writerLifetime.fd()};
	return sendSupervisorPacketN<2>(channel.fd(), &init, sizeof(init), pins, 2);
}

int StartupRecordWriter::retain(Reaper& output) const {
	if (!pending() || _authority != getpid()) return -EPERM;
	if (output._child.fd() >= 0) return -EBUSY;
	if (int error = NativePidfd::checkDirectIdentity(_writerLifetime.fd(), _authority,
			_writer.pid, _writer.uid, _writer.gid)) return error;
	int duplicate = fcntl(_writerLifetime.fd(), F_DUPFD_CLOEXEC, 3);
	if (duplicate < 0) return -errno;
	output._child = FD(duplicate);
	return 0;
}

int StartupRecordWriter::Reaper::waitForClose() {
	if (_child.fd() < 0) return -ENOENT;
	pollfd child{_child.fd(), POLLIN, 0};
	const auto start = NativeChild::milliseconds();
	if (start < 0) return -errno;
	siginfo_t info{};
	for (;;) {
		const auto now = NativeChild::milliseconds();
		if (now < 0) return -errno;
		const auto remaining = startupTimeoutMs - (now - start);
		if (remaining <= 0) return -ETIMEDOUT;
		int ready = poll(&child, 1, static_cast<int>(remaining));
		if (ready < 0) {
			if (errno == EINTR) continue;
			return -errno;
		}
		if (!ready) return -ETIMEDOUT;
		if (!(child.revents & POLLIN)) return -ECHILD;
		if (waitid(P_PIDFD, _child.fd(), &info, WEXITED | WNOHANG) == 0) break;
		if (errno != EINTR) return -errno;
	}
	_child = FD();
	return info.si_pid > 0 && info.si_code == CLD_EXITED && info.si_status == 0 ? 0 : -EIO;
}

int StartupRecordWriter::take(std::unique_ptr<WriterChannel>& output) {
	if (output) return -EBUSY;
	if (!pending()) return -ENOENT;
	int error = 0;
	if (_authority != getpid() || getuid() != _authorityUid || geteuid() != _authorityUid ||
		getgid() != _authorityGid || getegid() != _authorityGid) error = -EPERM;
	try {
		if (!error) {
			auto candidate = std::make_unique<WriterChannel>();
			error = WriterChannel::adopt(std::move(_endpoint), std::move(_writerLifetime), _writer, *candidate);
			if (!error) output = std::move(candidate);
		}
	} catch (const std::bad_alloc&) { error = -ENOMEM; }
	retire();
	return error;
}
int StartupRecordWriter::cancelPending() {
	if (!pending()) return -ENOENT;
	if (_authority != getpid()) return -EPERM;
	// Startup may have failed before the permanent ID drop. Close the
	// private channel and wait on the creation pin without reopening it.
	Reaper reaper;
	reaper._child = std::move(_writerLifetime);
	retire();
	return reaper.waitForClose();
}

void StartupRecordWriter::retire() noexcept {
	_endpoint = FD(); _writerLifetime = FD();
	_authority = -1; _authorityUid = 0; _authorityGid = 0; _writer = {};
}
}
