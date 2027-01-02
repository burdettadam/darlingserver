// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/guest-runtime.hpp>
#include <darlingserver/supervisor-record.hpp>
#include <darlingserver/native-beneath.hpp>
#include "initial_image.h"
#include <linux/close_range.h>
#include <linux/magic.h>
#include <sys/mount.h>
#include <sys/vfs.h>
#ifdef DSERVER_OBSERVED_APPARMOR
#include <darlingserver/observed-apparmor.hpp>
#endif

namespace DarlingServer::SupervisorService {
namespace {
// Called only after making the session mount namespace recursively private.
// Never allocate terminals on the inherited devpts instance. The namespace
// owns the mount and releases it with the last session process.
int mountSessionTerminals() {
	constexpr const char* path = "/run/darling/pts";
	struct stat inherited{}, current{}, multiplexer{};
	if (lstat("/run/darling", &current) || lstat("/dev/pts", &inherited)) return -errno;
	if (!S_ISDIR(current.st_mode) || current.st_uid || (current.st_mode & 0022) ||
			!S_ISDIR(inherited.st_mode)) return -EPERM;
	if (mkdir(path, 0700)) return -errno;
	if (mount("devpts", path, "devpts", MS_NOSUID | MS_NOEXEC,
			"newinstance,ptmxmode=0666,mode=0600")) return -errno;
	struct statfs fs{};
	if (statfs(path, &fs) || lstat(path, &current) || lstat("/run/darling/pts/ptmx", &multiplexer))
		return -errno;
	if (fs.f_type != DEVPTS_SUPER_MAGIC || current.st_dev == inherited.st_dev ||
			multiplexer.st_dev != current.st_dev || !S_ISCHR(multiplexer.st_mode)) return -ESTALE;
	return 0;
}

// The single-user session owns its volatile accounting, never the host's
// login database. Keep the directory under supervisor control so the
// invoking account can update records but cannot replace the file.
int mountSessionAccounting(uid_t uid, gid_t gid) {
	constexpr const char* path = "/run/darling/accounting";
	if (!uid || !gid || uid == (uid_t)-1 || gid == (gid_t)-1) return -EINVAL;
	if (mkdir(path, 0700)) return -errno;
	if (mount("tmpfs", path, "tmpfs", MS_NODEV | MS_NOSUID | MS_NOEXEC,
			"size=4M,nr_inodes=2,mode=0711")) return -errno;
	FD directory(open(path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (!directory) return -errno;
	struct statfs fs{};
	struct stat info{};
	if (fstatfs(directory.fd(), &fs) || fstat(directory.fd(), &info)) return -errno;
	if (fs.f_type != TMPFS_MAGIC || info.st_uid || (info.st_mode & 07777) != 0711) return -EPERM;
	FD file(openat(directory.fd(), "utmpx", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
	if (!file) return -errno;
	if (fchown(file.fd(), uid, gid) || fstat(file.fd(), &info)) return -errno;
	if (!S_ISREG(info.st_mode) || info.st_uid != uid || info.st_gid != gid ||
			(info.st_mode & 07777) != 0600 || info.st_nlink != 1 || info.st_size) return -EPERM;
	return 0;
}

// The manager names the native account independently of the installation.
// Neither the requesting connection nor the guest supplies a state path.
class ObservedStartup final : public RuntimeIntake {
	uid_t uid;
	gid_t gid;
	FD state;

	int openState(FD& output) const {
		FD parent;
		if (int error = SupervisorRecord::openParents({"var", "lib"}, parent)) return error;
		int fd = NativePath::beneath(parent.fd(), "darling-owner", O_PATH | O_DIRECTORY);
		if (fd < 0) return fd;
		FD opened(fd);
		struct stat info{};
		if (fstat(opened.fd(), &info)) return -errno;
		if (info.st_uid != uid || info.st_gid != gid || (info.st_mode & 07777) != 0700) return -EPERM;
		output = std::move(opened);
		return 0;
	}

	int checkState() const {
		// The CLI uses a directory descriptor but the server takes a path.
		// Reopen beneath the same protected hierarchy after the release gate.
		FD current;
		if (int error = openState(current)) return error;
		struct stat original{}, observed{};
		if (fstat(state.fd(), &original) || fstat(current.fd(), &observed)) return -errno;
		return original.st_dev == observed.st_dev && original.st_ino == observed.st_ino ? 0 : -ESTALE;
	}

	// The single-use caller has already passed the policy and creation gates.
	// Its parent retains both process observations. Only the two designated
	// descriptors survive exec in the server, never the caller's image or CLI.
	[[noreturn]] void launch(const char* account, pid_t service, Authority::CallerDelivery delivery) {
#ifdef DSERVER_OBSERVED_APPARMOR
		if (ObservedAppArmor::checkRole(getpid(), ObservedAppArmor::runtimeLabel)) _exit(125);
#endif
		if (initgroups(account, gid) || checkState()) _exit(125);
		Authority::CallerDelivery::ServerStart start;
		pid_t server = delivery.precloneServer(start);
		if (server < 0) _exit(125);
#ifdef DSERVER_OBSERVED_APPARMOR
		if (!server && ObservedAppArmor::checkRole(getpid(), ObservedAppArmor::runtimeLabel)) _exit(125);
#endif
		if (server) std::move(delivery).execWaitingOwner(uid, gid, state.fd(), server, std::move(start));

		if (checkState() || syscall(SYS_close_range, 3U, ~0U, CLOSE_RANGE_CLOEXEC)) _exit(125);
		FD report;
		if (delivery.child.passToExec(service, report) || fcntl(start.readiness.fd(), F_SETFD, 0)) _exit(125);
		auto user = std::to_string(uid), group = std::to_string(gid);
		auto ready = std::to_string(start.readiness.fd()), channel = std::to_string(report.fd());
		char name[] = "/usr/bin/darlingserver", prefix[] = "/var/lib/darling-owner/prefix";
		char noRepair[] = "0", path[] = "PATH=/usr/bin:/bin";
		char* args[]{name, prefix, user.data(), group.data(), ready.data(), noRepair, channel.data(), nullptr};
		char* env[]{path, nullptr};
		execveat(delivery.serverExecutable.fd(), "", args, env, AT_EMPTY_PATH);
		_exit(126);
	}

public:
	int run(const char* account, ExternalSupervisor::OrdinaryCompletion completion) {
		const bool command = completion == ExternalSupervisor::OrdinaryCompletion::CommandExit;
		if (!account || !*account || getuid() || geteuid() || getgid() || getegid() ||
				prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -EPERM;
#ifdef DSERVER_OBSERVED_APPARMOR
		if (int error = ObservedAppArmor::checkRole(getpid(), ObservedAppArmor::supervisorLabel)) return error;
#endif
		if (prctl(PR_SET_DUMPABLE, 0)) return -errno;
		auto* entry = getpwnam(account);
		if (!entry || !entry->pw_name || strcmp(entry->pw_name, account) ||
				!StartupComposefsSelection::validInvokingIds(entry->pw_uid, entry->pw_gid)) return -EINVAL;
		uid = entry->pw_uid;
		gid = entry->pw_gid;
		if (prctl(PR_SET_CHILD_SUBREAPER, 1) ||
				unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return -errno;
		if (int error = mountSessionTerminals()) return error;
		if (int error = mountSessionAccounting(uid, gid)) return error;
		if (int error = openState(state)) return error;
		gid_t group;
		if (int error = start(group, SupervisorPolicy::Interaction::UserRequested, ManagedAccount{uid, gid}, command))
			return error;
		if (auto result = prepare(Clock::now() + SupervisorPolicy::authenticationWindow + SupervisorTransport::timeout)) {
			// An idle service stop ends the listener without sending a command result.
			if (command && result->outcome == Outcome::Stopped) return result->status;
			return result->status ? result->status : -ECANCELED;
		}

		const pid_t service = getpid();
		SupervisorTransport::RequestLifetime request;
		if (command) {
			if (int error = owner->observePrepared(request)) return error;
		}
		Authority::CallerDelivery delivery;
		{
			DirectCaller attempt(*this, DirectCaller::Profile::Observed);
			if (!attempt) return -EBUSY;
			pid_t caller = attempt.create(mldr_initial_image_validate, delivery);
			if (caller < 0) return caller;
			if (caller) {
				pid_t server = -1, child = -1;
				if (int error = attempt.enroll(server, child)) return error;
				SupervisorCaptureBinding binding;
				std::optional<uint8_t> commandExit;
				if (int error = attempt.bootstrapOrdinary(binding, completion, commandExit)) return error;
				if (server <= 1 || child <= 1 || !binding.replacementFor(child, binding.processIdentity))
					return -ESTALE;
				// A startup-only probe still belongs exclusively to the manager.
				if (!command) return 0;
				if (!commandExit) return -ENODATA;
				if (int error = attempt.retireObserved()) return error;
				if (stopping() || !request.acceptedOrdinary(uid, gid)) return -ECANCELED;
				using Request = SupervisorTransport::RequestLifetime;
				const Request::CommandResult result{Request::commandExited, *commandExit};
				if (int error = sendSupervisorPacket(request.channel(), result.data(), result.size())) return error;
				// Remain alive while the launcher validates the original peer.
				const auto finish = NativeWorkContext(stopping).withDeadline(
					Clock::now() + SupervisorTransport::timeout);
				const auto closed = SupervisorTransport::waitCapture(finish, request.channel(), -1, -1, POLLRDHUP);
				if (closed.stop == NativeWorkStop::Cancelled) return -ECANCELED;
				if (closed.stop == NativeWorkStop::TimedOut) return -ETIMEDOUT;
				return closed.error;
			}
		}
		launch(account, service, std::move(delivery));
	}
};
}

int observeStartup(const char* account, ExternalSupervisor::OrdinaryCompletion completion) {
	return ObservedStartup{}.run(account, completion);
}
}
