// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable VM only. No guest commands or privilege activation.
#include <darlingserver/native-child-gate.hpp>
#include <darlingserver/native-exec-generation.hpp>
#include <darlingserver/supervisor-account.hpp>
#include <darlingserver/native-startup-children.hpp>
#include <systemd/sd-daemon.h>
#include <darlingserver/supervisor-channel.hpp>
#include <darlingserver/supervisor-unit-owner.hpp>
#include <sys/prctl.h>
#include <darlingserver/startup-birth-report.hpp>

using namespace DarlingServer;
using Observer = NativeExecGenerationObserver;

static int exercise(int image, const ucred& service, int channel, int peer, bool mismatch, bool birth) {
	StartupComposefsSelection selection{};
	selection.launcherUid = 1000;
	selection.launcherGid = 1000;
	Observer::CaptureIdentity profile{selection.launcherUid, selection.launcherGid, {},
		FD(open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC)),
		FD(open("/proc", O_DIRECTORY | O_PATH | O_CLOEXEC))};
	if (SupervisorService::resolveLauncherGroups(selection, profile.groups)) return 2;
	if (mismatch) ++profile.uid;

	std::array<FD, 2> reports;
	if (!mismatch && birth) {
		const pid_t self = getpid();
		char token;
		pollfd input{channel, POLLIN | POLLRDHUP, 0};
		if (sendSupervisorPacket(channel, &self, sizeof(self)) ||
			poll(&input, 1, 3000) != 1 || input.revents != POLLIN ||
			receiveSupervisorPacketN(channel, service, &token, 1, 2, reports) || token != 'F' ||
			SupervisorTransport::channelPairStatus(reports[0].fd(), reports[1].fd(), service))
			return 21;
	}
	NativeChild::Gate gate;
	FD pin;
	const pid_t parent = getpid();
	const pid_t child = gate.create(pin);
	if (child < 0) return 3;
	if (!child) {
		gate.awaitRelease();
		if (getppid() != parent) _exit(4);
		char name[] = "darling", version[] = "--version", ordinary[] = "DARLING_NONROOT=1";
		char* args[]{name, version, nullptr};
		char home[] = "HOME=/home/ordinary";
		char* env[]{ordinary, home, nullptr};
		if (!mismatch && birth) {
			StartupBirthReport first{std::move(reports[0])}, second{std::move(reports[1])};
			FD a, b;
			if (first.passToExec(service.pid, a) || second.passToExec(service.pid, b)) _exit(6);
			auto x = std::to_string(a.fd()), y = std::to_string(b.fd());
			char mode[] = "--supervised-unit", directory[] = "STATE_DIRECTORY=/var/lib/ordinary-worker";
			char* start[]{name, mode, x.data(), y.data(), nullptr};
			char* environment[]{directory, nullptr};
			execveat(image, "", start, environment, AT_EMPTY_PATH);
		} else execveat(image, "", args, env, AT_EMPTY_PATH);
		_exit(5);
	}

	reports = {};
	std::unique_ptr<Observer> observer;
	if (NativeChild::verifyDirect(child, pin) ||
		Observer::prepare(FD(fcntl(pin.fd(), F_DUPFD_CLOEXEC, 3)), child,
			FD(syscall(SYS_pidfd_open, parent, 0)), parent, observer, std::move(profile)) ||
		gate.release([&] { return NativeChild::verifyDirect(child, pin); })) return 6;
	Observer::Generation generation;
	Observer::HeldObservation held{};
	auto result = observer->waitExec({}, image, generation);
	int status;
	if (mismatch) {
		if (result.error != -EPERM || !observer->heldObservation(held) ||
			!observer->retire().succeeded()) return 7;
	} else {
		if (!result.succeeded() || observer->heldObservation(held) ||
			NativeChild::verifyOrdinaryImage(child, pin, image, selection.launcherUid,
				selection.launcherGid)) return 8;
		auto receive = [&](char expected) {
			pollfd input{channel, POLLIN | POLLRDHUP, 0};
			if (poll(&input, 1, 5000) != 1 || input.revents != POLLIN) return false;
			char marker;
			std::array<FD, 1> none;
			return !SupervisorTransport::supervisorStatus(peer) &&
				!receiveSupervisorPacketN(channel, service, &marker, 1, 0, none) &&
				marker == expected && !SupervisorTransport::channelShutdownStatus(channel);
		};
		const pid_t self = getpid();
		if ((birth ? sendSupervisorPacket(channel, "H", 1) :
				sendSupervisorPacket(channel, &self, sizeof(self))) || !receive('V') ||
			sd_notify(0, "READY=1") <= 0) return 9;
		if (!receive('C')) {
			if (!observer->retire().succeeded() ||
				!SupervisorTransport::channelShutdownStatus(channel)) return 10;
		} else {
			if (NativeChild::verifyOrdinaryImage(child, pin, image, selection.launcherUid,
					selection.launcherGid) || SupervisorTransport::supervisorStatus(peer) ||
				SupervisorTransport::channelShutdownStatus(channel) || observer->resume(generation)) return 17;
			if (birth) {
				// The CLI is blocked on its private report channel. Recheck
				// the exact resumed generation before returning wait ownership.
				Observer::Generation stopped;
				if (!receive('D') || !observer->hold({}, generation, image, stopped).succeeded() ||
					!observer->detach({}, stopped, image, status).succeeded() ||
					NativeChild::verifyOrdinaryImage(child, pin, image, selection.launcherUid, selection.launcherGid) ||
					sendSupervisorPacket(channel, "U", 1)) return 22;
				if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 75)
					return 23;
			} else if (!observer->waitExit({}, generation, status).succeeded() ||
					!WIFEXITED(status) || WEXITSTATUS(status)) return 24;
			if (sendSupervisorPacket(channel, "X", 1)) return 18;
			pollfd end{channel, POLLRDHUP, 0};
			if (poll(&end, 1, 5000) != 1 || !(end.revents & POLLRDHUP)) return 19;
		}
	}
	return waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD ? 0 : 11;
}

// A separate ExecStartPost process reads the manager's MainPID. It never
// receives the worker's descriptors or releases the child. This checks a
// stopped ordinary CLI, not continuous confinement or protected enrollment.
static int inspectOwner(int image, const char* mainPid) {
	pid_t owner;
	const char* end = mainPid + strlen(mainPid);
	auto parsed = std::from_chars(mainPid, end, owner);
	if (parsed.ec != std::errc{} || parsed.ptr != end || owner <= 1 || owner == getpid()) return 12;

	FD parent(syscall(SYS_pidfd_open, owner, 0)), child, directory;
	FD ns(open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC));
	pid_t pid;
	if (!parent || !ns || NativePidfd::checkDirectIdentity(parent.fd(), 1, owner, 1000, 1000) ||
		NativeProc::openChild(owner, pid, child) ||
		NativePidfd::checkDirectIdentity(child.fd(), owner, pid, 1000, 1000) ||
		NativeProc::openTask(pid, AT_FDCWD, directory)) return 13;
	StartupComposefsSelection selection{};
	selection.launcherUid = 1000;
	selection.launcherGid = 1000;
	std::vector<gid_t> groups;
	if (SupervisorService::resolveLauncherGroups(selection, groups)) return 14;
	if (NativeProc::matchExecutable(image, directory.fd()) ||
		NativeProcessIdentity::matchUserNamespace(directory.fd(), ns.fd()) ||
		SupervisorUnitOwner::checkStoppedChild(child.fd(), pid, owner, selection.launcherUid,
			selection.launcherGid, groups)) return 15;
	pid_t again;
	if (NativeProc::readChildren(owner, again) || again != pid ||
		NativePidfd::checkDirectIdentity(child.fd(), owner, pid, 1000, 1000) ||
		NativePidfd::checkDirectIdentity(parent.fd(), 1, owner, 1000, 1000)) return 16;
	return 0;
}

int main(int argc, char** argv) {
	alarm(30);
	FD image(open("/usr/bin/darling", O_PATH | O_NOFOLLOW | O_CLOEXEC));
	if (getppid() != 1 || getuid() != 1000 || getgid() != 1000 || !image ||
		prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 1;
	if (argc == 3 && !strcmp(argv[1], "--check-owner")) return inspectOwner(image.fd(), argv[2]);
	const bool birth = argc == 2 && !strcmp(argv[1], "--birth");
	if ((!birth && argc != 1) || sd_listen_fds(1) != 1) return 1;
	const int channel = SD_LISTEN_FDS_START;
	ucred service{};
	FD peer;
	if (readChannelPeer(channel, service) || service.pid <= 1 || service.uid || service.gid ||
		SupervisorTransport::prepareChannel(channel, service) ||
		SupervisorTransport::pinExpectedChannelPeer(channel, service, peer)) return 20;
	if (int error = exercise(image.fd(), service, channel, peer.fd(), true, birth)) return error;
	return exercise(image.fd(), service, channel, peer.fd(), false, birth);
}
