// SPDX-License-Identifier: GPL-3.0-or-later
// Disposable native VM only. The fixture supplies independent inventory
// digests, a private store and an isolated copy of the selected installation.
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/startup-writable-session.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <darlingserver/native-child-gate.hpp>
#include <grp.h>
#include <sys/prctl.h>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

int main(int argc, char** argv) {
	if (argc != 3 || getuid() || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return 1;
	// Clone the waiting namespace init before opening the private store.
	// Its lifetime ends with this fixture even on a failed assertion.
	int ends[2], pin;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ends)) return 15;
	FD parent(ends[0]), peer(ends[1]);
	pid_t init = NativeChild::create(NativeChild::PidNamespace::New, pin);
	if (init < 0) return 16;
	if (!init) {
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
