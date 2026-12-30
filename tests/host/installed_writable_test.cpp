// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable native VM only. The fixture supplies independent inventory
// digests, a private store and an isolated copy of the selected installation.
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/startup-writable-session.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <darlingserver/native-child-gate.hpp>
#include <darlingserver/external-supervisor.hpp>
#include <linux/capability.h>
#include <poll.h>
#include <grp.h>
#include <sys/prctl.h>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

static int waitForExit(pid_t pid) {
	int state;
	if (waitpid(pid, &state, 0) != pid || !WIFEXITED(state)) return 26;
	return WEXITSTATUS(state);
}

static int observeServer(pid_t caller, FD callerPin, FD channel) {
	FD image(open("/proc/self/exe", O_PATH | O_CLOEXEC)), serverPin;
	pid_t server = -1;
	std::optional<StartupWriterPin> unexpected;
	pollfd ready{channel.fd(), POLLIN, 0};
	if (poll(&ready, 1, 5000) != 1 || receiveStartupBirth(channel.fd(), {caller,0,0},
			nullptr, server, serverPin, unexpected)) return 31;
	const StartupWriterIds selected{60000,60000}, wrong{60001,60000};
	for (const StartupWriterIds* expected : std::array<const StartupWriterIds*,3>{nullptr, &wrong, &selected}) {
		pollfd input{channel.fd(), POLLIN, 0};
		if (poll(&input, 1, 5000) != 1) return 22;
		pid_t init = -1;
		FD lifetime;
		std::optional<StartupWriterPin> writer;
		int error = receiveStartupBirth(channel.fd(), {server,1000,1000}, expected, init, lifetime, writer);
		if (expected != &selected) {
			if (!error || init != -1 || lifetime.fd() >= 0 || writer) return 23;
		} else {
			if (error) return -error;
			if (!writer || writer->verify({server,1000,1000}, init, lifetime.fd())) return 24;
			auto verify = [&](const StartupWriterPin* selectedWriter) {
				return SupervisorDescendants::verifyLaunch(caller, callerPin.fd(), image.fd(),
					server, serverPin, init, lifetime, image, selectedWriter);
			};
			// Isolate the hierarchy check from service confinement. The VM
			// fixture initially has inspection authority, the service does not.
			if (verify(nullptr) != -EPROTO) return 32;
			if (int result = verify(&*writer)) return -result;
			__user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
			__user_cap_data_struct empty[2]{};
			if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || syscall(SYS_capset, &header, empty)) return 33;
			if (verify(&*writer) != -EACCES) return 34;
		}
	}
	if (send(channel.fd(), ".", 1, MSG_NOSIGNAL) != 1) return 25;
	return waitForExit(caller);
}

int main(int argc, char** argv) {
	if (argc != 3 || getuid() || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return 1;
	FD report, control;
	const ucred service{getpid(), 0, 0};
	if (std::string_view(argv[2]) == "join") {
		int sockets[2], enable = 1;
		if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) ||
				setsockopt(sockets[0], SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable))) return 27;
		FD observer(sockets[0]);
		report = FD(sockets[1]);
		int link[2];
		if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, link)) return 37;
		FD serviceEnd(link[0]);
		control = FD(link[1]);
		int callerFd;
		pid_t caller = NativeChild::create(NativeChild::PidNamespace::Inherit, callerFd);
		if (caller < 0) return 28;
		if (caller) {
			report = {};
			return observeServer(caller, FD(callerFd), std::move(observer));
		}
		observer = {};
		serviceEnd = {};
		NativeChild::Gate startup;
		FD serverPin;
		pid_t server = startup.create(serverPin);
		if (server < 0) return 35;
		if (server) {
			const int fd = serverPin.fd();
			if (sendSupervisorPacketN<1>(report.fd(), &server, sizeof(server), &fd, 1) ||
					startup.release([] { return 0; })) return 36;
			report = {};
			return waitForExit(server);
		}
		startup.awaitRelease();
		StartupBirthReport inherited;
		FD saved(fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3));
		if (!saved || dup2(report.fd(), STDIN_FILENO) < 0 ||
				inherited.inherit(FD(fcntl(report.fd(), F_DUPFD, 3))) != -EINVAL ||
				dup2(saved.fd(), STDIN_FILENO) < 0) return 38;
		if (fcntl(report.fd(), F_SETFD, 0) || inherited.inherit(std::move(report)) ||
				fcntl(inherited.channel.fd(), F_GETFD) != FD_CLOEXEC) return 39;
		report = std::move(inherited.channel);
	}
	// Clone the waiting namespace init before opening the private store.
	// Its lifetime ends with this fixture even on a failed assertion.
	int ends[2], pin;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ends)) return 15;
	FD parent(ends[0]), peer(ends[1]);
	pid_t init = NativeChild::create(NativeChild::PidNamespace::New, pin);
	if (init < 0) return 16;
	if (!init) {
		report = {};
		control = {};
		parent = {};
		char byte;
		if (getpid() != 1 || setgroups(0, nullptr) || setresgid(1000,1000,1000) ||
				setresuid(1000,1000,1000) || send(peer.fd(), ".", 1, MSG_NOSIGNAL) != 1) _exit(1);
		_exit(read(peer.fd(), &byte, 1) == 0 ? 0 : 1);
	}
	peer = {};
	FD lifetime(pin);
	char byte;
	if (read(parent.fd(), &byte, 1) != 1 || byte != '.') return 17;
	StartupWritableSession::Host host{{}, {501,501,501,501,{},0022},
		"/ownership/private-data", "/ownership", "bootstrap-store", 60000, 60000};
	if (!MetadataParsing::decodeDigest(argv[1], host.inventoryDigest)) return 2;
	StartupComposefsRequest request;
	StartupWritableSession session;
	auto prepare = [&] {
		return session.prepareInstalled("/var/lib/darling/composefs", 1000, 1000, {}, host, request);
	};
	int error = prepare();
	const std::string_view mode(argv[2]);
	if (mode != "join" && mode != "create" && mode != "recover" && mode != "removed" && mode != "incomplete") {
		if (!error || request || session.pending()) return 3;
		if (std::string_view(argv[2]) == "stale") return error == -ESTALE ? 0 : 4;
		if (std::string_view(argv[2]) == "collision") return error == -EBUSY ? 0 : 5;
		if (std::string_view(argv[2]) == "unreported") return error == -ENODATA ? 0 : 6;
		return std::string_view(argv[2]) == "invalid" && error == -EINVAL ? 0 : 7;
	}
	if (error) return -error;
	Records::Domain image{};
	if (!session.pending() || request.installedImageDomain(image) || prepare() != -EBUSY) return 8;
	// Exercise the writer handoff separately from mounting the image.
	request = StartupComposefsRequest();
	if (setgroups(0, nullptr) || setresgid(1000,1000,1000) || setresuid(1000,1000,1000) ||
			prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return 9;
	if (int check = session.verifyStartupChildren(init, lifetime.fd())) return -check;
	if (!session.verifyStartupChildren(init + 1, lifetime.fd())) return 18;
	if (report.fd() >= 0) {
		StartupBirthReport tested{std::move(report)};
		if (tested.matchControl(tested.channel.fd(), service) != -EINVAL ||
				tested.matchControl(control.fd(), {getpid(), 0, 0}) != -EPERM ||
				tested.matchControl(control.fd(), service)) return 40;
		report = std::move(tested.channel);
		for (int i = 0; i < 3; ++i) {
			FD endpoint(fcntl(report.fd(), F_DUPFD_CLOEXEC, 3));
			if (session.reportStartupChildren(std::move(endpoint), init, lifetime.fd())) return 29;
		}
		if (read(report.fd(), &byte, 1) != 1 || byte != '.') return 30;
		report = {};
	}
	NativeChild::Gate gate;
	FD extraPin;
	pid_t extra = gate.create(extraPin);
	if (!extra) { gate.awaitRelease(); _exit(0); }
	if (extra < 0) return 19;
	int unexpected = session.verifyStartupChildren(init, lifetime.fd());
	NativeChild::killAndReap(extra, extraPin.fd());
	if (unexpected != -EPROTO || session.verifyStartupChildren(init, lifetime.fd())) return 20;
	parent = {};
	siginfo_t statusInit{};
	if (waitid(P_PIDFD, lifetime.fd(), &statusInit, WEXITED) || statusInit.si_pid != init ||
			statusInit.si_code != CLD_EXITED || statusInit.si_status ||
			!session.verifyStartupChildren(init, lifetime.fd())) return 21;
	std::unique_ptr<const PathContext::Installation> mount;
	Records::StartupRecordWriter::Reaper writer;
	if (session.retainWriter(writer) || session.retainWriter(writer) != -EBUSY) return 12;
	auto reapWriter = [&] {
		return !writer.waitForClose() && writer.waitForClose() == -ENOENT ? 0 : 12;
	};
	error = session.finish(mount);
	if (mode == "incomplete") return error == -ENODATA && !mount && !session.pending() ? reapWriter() : 14;
	if (error) return -error;
	if (!mount || session.pending() || mount->image.volume != image.volume ||
			mount->image.generation != image.generation || mount->writable.volume == image.volume ||
			mount->components != std::vector<std::string>{"private","var","run","sudo"} ||
			mount->search.realUid != 501) return 10;
	auto data = mount->data;
	RecordedReference root;
	RecordedStatus status{};
	if (data.root(root) || data.status(root,status) || status.metadata.uid || status.metadata.gid ||
			status.metadata.mode != 0711 || status.key.volume != mount->writable.volume ||
			status.key.generation != mount->writable.generation ||
			data.chown(root,mount->search,501,501) != -EPERM) return 11;
	// This is a record-authority component fixture, not an issued process
	// credential. No guest or native identity is changed by these operations.
	const OperationCredentials owner{0,0,0,0,{},0022};
	if (mode == "create" || mode == "recover") {
		// Sixteen directory names and separators, then a 16-byte leaf.
		static_assert(16 * (254 + 1) + 16 == Records::maxRelativePathBytes);
		std::vector<RecordedReference> chain{root};
		for (int i = 0; i <= 16; ++i) {
			RecordedReference next;
			const std::string name(i == 16 ? 16 : 254, 'x');
			if (mode == "create") {
				if (data.create(chain.back(), name, owner, i == 16 ? Records::Kind::Regular :
						Records::Kind::Directory, 0755, {}, DataAccess::Read, next)) return 20;
			} else if (data.lookup(chain.back(), name, mount->search, next)) return 21;
			chain.push_back(next);
		}
		if (mode == "recover") {
			for (int i = 16; i >= 0; --i) {
				chain.pop_back();
				if (data.remove(chain.back(), std::string(i == 16 ? 16 : 254, 'x'), owner, i != 16)) return 22;
			}
		}
	}
	RecordedReference sub, file, alias;
	if (mode == "create") {
		if (data.create(root,"state",owner,Records::Kind::Directory,0755,{},DataAccess::Read,sub) ||
				data.create(sub,"entry",owner,Records::Kind::Regular,0640,{},DataAccess::ReadWrite,file) ||
				data.chown(file,owner,501,501) || data.link(sub,"entry",root,"alias",owner)) return 15;
	} else if (mode == "recover") {
		RecordedStatus other{};
		if (data.lookup(root,"state",mount->search,sub) || data.lookup(sub,"entry",mount->search,file) ||
				data.lookup(root,"alias",mount->search,alias) || data.status(file,status) || data.status(alias,other) ||
				status.key != other.key || status.logicalLinks != 2 || status.metadata.uid != 501 ||
				status.metadata.gid != 501 || status.metadata.mode != 0640) return 16;
		alias.reset();
		file.reset();
		if (data.remove(root,"alias",owner,false) || data.remove(sub,"entry",owner,false)) return 17;
		sub.reset();
		if (data.remove(root,"state",owner,true)) return 18;
	} else if (mode == "removed") {
		if (data.lookup(root,"state",mount->search,sub) != -ENOENT ||
				data.lookup(root,"alias",mount->search,alias) != -ENOENT) return 19;
	}
	file.reset();
	sub.reset();
	root.reset();
	if (data.close() || data.closeStatus() != CloseStatus::Confirmed) return 13;
	return reapWriter();
}
