// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/filesystem-writer-channel.hpp>
#include <darlingserver/startup-record-writer.hpp>
#include <darlingserver/startup-writable-session.hpp>
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/filesystem-path-resolver.hpp>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

using DarlingServer::FD;
using namespace DarlingServer::Filesystem;
using namespace DarlingServer::Filesystem::Records;
static void require(bool ok, const char* message, int code = 0) {
	if (!ok) { std::fprintf(stderr, "FAIL: %s (%d)\n", message, code); std::exit(1); }
	std::printf("PASS: %s\n", message);
}
static void drop(uid_t u, gid_t g) {
	if (setgroups(0, nullptr) || setresgid(g,g,g) || setresuid(u,u,u) ||
		prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) std::exit(2);
}
static Snapshot initial() {
	Snapshot s; s.volume[0] = 1; s.generation[0] = 2;
	s.root = Key{s.volume, s.generation, 1, {1}}; s.sequence = 1; s.clean = true;
	s.records = {{s.root, {Kind::Directory, 0, 0, 0755, 1}, 2}};
	return s;
}
static FD pin(pid_t pid) {
	FD fd(syscall(SYS_pidfd_open, pid, 0));
	require(fd.fd() >= 0, "native coordinator retains child pidfd");
	return fd;
}
// The root-only bootstrap socketpair is created before the authority starts.
// The client receives one native pidfd from its root coordinator, not the guest.
static void bootstrapSend(int socket, pid_t writer, int pidfd) {
	iovec v{&writer, sizeof(writer)};
	alignas(cmsghdr) char buffer[CMSG_SPACE(sizeof(int))]{};
	msghdr m{}; m.msg_iov = &v; m.msg_iovlen = 1; m.msg_control = buffer; m.msg_controllen = sizeof(buffer);
	auto c = CMSG_FIRSTHDR(&m); c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
	c->cmsg_len = CMSG_LEN(sizeof(int)); memcpy(CMSG_DATA(c), &pidfd, sizeof(pidfd));
	require(sendmsg(socket, &m, MSG_NOSIGNAL) == sizeof(writer), "native coordinator delivers retained writer lifetime");
}
static FD bootstrapReceive(int socket, pid_t& writer) {
	iovec v{&writer, sizeof(writer)};
	alignas(cmsghdr) char buffer[CMSG_SPACE(sizeof(int))]{};
	msghdr m{}; m.msg_iov = &v; m.msg_iovlen = 1; m.msg_control = buffer; m.msg_controllen = sizeof(buffer);
	require(recvmsg(socket, &m, MSG_CMSG_CLOEXEC) == sizeof(writer) && !(m.msg_flags & (MSG_TRUNC|MSG_CTRUNC)), "authority receives retained lifetime");
	auto c = CMSG_FIRSTHDR(&m); require(c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
		c->cmsg_len == CMSG_LEN(sizeof(int)) && !CMSG_NXTHDR(&m,c), "exactly one native pidfd");
	int fd; memcpy(&fd,CMSG_DATA(c),sizeof(fd)); return FD(fd);
}
static void waitChild(pid_t pid, int expected) {
	int status = 0; require(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==expected,
		"child exits with expected status", status);
}
// A real protected writer is mounted on an empty read-only fixture.
// Reopen both stores in the next server, then check the same routes again.
static ComponentVolume writableVolume();
static void checkMountedWriter(const std::string& parent, FilesystemAuthority writer, bool fresh, int disconnect,
		const PathContext::Installation* installed) {
	auto openDirectory = [&](const char* name) {
		return FD(open((parent + name).c_str(), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC));
	};
	auto root = openDirectory("/image"), stage = openDirectory("/image-stage"), store = openDirectory("/image-store");
	ComponentVolume image{};
	image.volume[0] = 0x71; image.generation[0] = 0x72; image.readOnly = true;
	std::vector<ExplicitSeed> seed = {{"", {Kind::Directory, 0, 0, 0755, 1}},
		{"private", {Kind::Directory, 0, 0, 0755, 1}}};
	FilesystemAuthority lower;
	int error = fresh ? FilesystemAuthority::seedDevelopment(root.fd(), stage.fd(), store.fd(), image, seed, {}, lower)
		: FilesystemAuthority::resumeDevelopment(root.fd(), stage.fd(), store.fd(), image, {}, lower);
	require(!error && !lower.bindReadonlyGuestDevice(0x12345679), "read-only base is present", error);
	{
		PathContext context;
		OperationCredentials ordinary{501,501,501,501,{},0022}, admin{0,0,0,0,{},0022};
		RecordedReference point, held;
		{
			RecordedReference data;
			RecordedStatus covered{}, rootStatus{};
			require(!PathContext::create(lower, context) && !lower.lookup(context.root(), "private", ordinary, point)
				&& !lower.status(point, covered) && !writer.root(data) && !writer.status(data, rootStatus),
				"retain both installation identities");
			PathContext::StartupMount mount{{"private"}, ordinary, covered.key, rootStatus.key, writer};
			mount.covered.generation[0] ^= 1;
			require(PathContext::createMounted(lower, mount, context) == -ESTALE && !context.startupStatus(),
				"reject stale image before attaching data");
			mount.covered = covered.key;
			mount.dataRoot.generation[0] ^= 1;
			PathSelection original;
			require(PathContext::createMounted(lower, mount, context) == -ESTALE &&
				!PathResolver(context).resolve("/private", ordinary, {}, original) && original.object.sameObject(point),
				"reject stale data without replacing image context");
			mount.dataRoot = rootStatus.key;
			const auto volume = writableVolume();
			PathContext::Installation selection{{"private"}, ordinary, {image.volume, image.generation},
				{volume.volume, volume.generation}, writer};
			selection.image.generation[0] ^= 1;
			require(PathContext::createInstalled(lower, selection, context) == -ESTALE, "reject wrong image inventory");
			selection.image.generation = image.generation;
			if (disconnect >= 0) {
				require(PathContext::createInstalled(lower, selection, context) == -EPERM,
					"direct writer lacks native startup root proof");
				require(!PathContext::createMounted(lower, mount, context), "mount retained disconnect fixture");
			} else {
				selection.writable.volume[0] ^= 1;
				require(PathContext::createInstalled(lower, selection, context) == -ESTALE, "reject wrong data inventory");
				selection.writable.volume = volume.volume;
				require(installed && !PathContext::createInstalled(lower, *installed, context),
					"mount protected writer at retained image directory");
			}
		}
		require(!context.startupStatus(), "mounted writer ready before child release");
		if (disconnect >= 0) {
			require(!shutdown(disconnect, SHUT_RDWR), "disconnect isolated record writer");
			error = context.startupStatus();
			require((error == -EPIPE || error == -ESRCH) && writer.state() == ComponentState::Poisoned &&
				context.startupStatus() == -EUCLEAN, "lost writer prevents startup with cached ownership", error);
			RecordedStatus base;
			require(!lower.status(context.root(), base) && base.metadata.kind == Kind::Directory,
				"writer loss leaves the separate image authority valid");
			context = {};
			point.reset();
			require(!lower.close(), "independent image closes after writer loss");
			return;
		}
		PathResolver resolver(context);
		constexpr auto follow = PathFinalSymlink::Follow;
		require(!resolver.open("/private/alias", ordinary, DataAccess::Read, follow, held),
			"open mounted alias before ownership change");
		if (fresh) {
			require(resolver.chown("/private/file", ordinary, 501, 501, follow) == -EPERM,
				"ordinary mounted chown refused");
			require(!resolver.chown("/private/file", admin, 501, 501, follow), "mounted chown reaches protected backend");
		}
		RecordedStatus pathStatus{}, heldStatus{};
		require(!resolver.status("/private/file", ordinary, follow, pathStatus)
			&& !context.authorityFor(held).status(held, heldStatus)
			&& pathStatus.key == heldStatus.key && pathStatus.logicalLinks == 2
			&& pathStatus.metadata.uid == 501 && pathStatus.metadata.gid == 501
			&& heldStatus.metadata.uid == 501 && heldStatus.metadata.gid == 501,
			fresh ? "mounted owner agrees on path and held alias" : "mounted owner survives server and writer restart");
	}
	require(!lower.close(), "mounted base closes after context release");
}

static ComponentVolume writableVolume() {
	ComponentVolume volume{};
	volume.volume[0]=0x41; volume.generation[0]=0x42;
	volume.writableFileNumbers=true;
	int32_t device=0x12345678;
	require(!FilesystemAuthority::validateReadonlyGuestDevice(device),"fixture device does not collide with native mounts");
	volume.writableReporting=GuestReportingSelection{device,{GuestStatSource::BackingObservation,0,0}};
	return volume;
}
static StartupWritableSession::Seed writableSeed() {
	return {{"",{Kind::Directory,0,0,0755,1}},
		{"file",{Kind::Regular,0,0,0644,1}},{"alias",{Kind::Regular,0,0,0644,1}}};
}
static void joinAuthority(const std::string& parent, const WriterIdentity& id, bool fresh,
	std::unique_ptr<WriterChannel> channel, StartupWritableSession* startup = nullptr, int disconnect = -1) {
	FD data,stage;
	WritableObjectPins pins;
	if (startup) {
		require(open((parent+"/private-data/data").c_str(),O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)<0 && errno==EACCES,
			"ordinary native identity cannot traverse protected data parent by pathname");
	} else {
		data=FD(open((parent+"/authority-root").c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
		stage=FD(open((parent+"/authority-stage").c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
		require(data.fd()>=0 && stage.fd()>=0,"authority holds actual data and staging roots");
		for (const char* name : {"", "file", "alias"}) {
			FD source(openat(data.fd(),*name?name:".",O_PATH|O_NOFOLLOW|O_CLOEXEC));
			auto object=std::make_shared<Object>();
			require(source.fd()>=0 && !Object::pin(source.fd(),*object),"retain actual tree member");
			pins.emplace(name,std::move(object));
		}
	}
	auto volume=writableVolume();
	auto declarations=writableSeed();
	FilesystemAuthority authority;
	std::unique_ptr<const PathContext::Installation> installed;
	if (startup) require(authority.joinStartupWritable(std::move(*startup)) == -EBUSY && startup->pending(),
		"a selected mount cannot be detached from its destination");
	int err=startup ?
		startup->finish(installed) :
		fresh?FilesystemAuthority::seedProtectedWritable(data.fd(),stage.fd(),std::move(channel),volume,declarations,pins,authority):
		FilesystemAuthority::resumeProtectedWritable(data.fd(),stage.fd(),std::move(channel),volume,pins,authority);
	require(!err,"validated writable authority joins authenticated record backend",err);
	if (startup) {
		require(installed && !startup->pending() && startup->finish(installed) == -EBUSY &&
			installed->search.realUid == 501 && installed->components == std::vector<std::string>{"private"},
			"retain original search identity and destination across drop");
		authority = installed->data;
	}
	OperationCredentials root{0,0,0,0,{},0022}, ordinary{501,501,501,501,{},0022};
	RecordedReference rootRef,file,alias;
	require(!authority.root(rootRef) && !authority.lookup(rootRef,"file",ordinary,file) &&
		!authority.lookup(rootRef,"alias",ordinary,alias),"resolve both physical hard links");
	RecordedStatus first{}, second{};
	require(!authority.status(file,first) && !authority.status(alias,second) &&
		first.key==second.key && first.logicalLinks==2 && first.writableFileNumber==second.writableFileNumber &&
		first.metadata.uid==(fresh?0u:501u),"exact hard-link ownership is shared and resumed");
	if (startup || disconnect >= 0) {
		checkMountedWriter(parent, authority, fresh, disconnect, installed.get());
		if (disconnect >= 0) return;
	} else if (fresh) {
		require(authority.chown(file,ordinary,501,501)==-EPERM,"ordinary guest ownership change refuses before storage publication");
		require(!authority.chown(file,root,501,501),"authorized record chown uses protected backend");
		require(!authority.status(alias,second) && second.metadata.uid==501 && second.metadata.gid==501,
			"all aliases observe the one published guest ownership record");
	}
	struct stat native{};
	if (!startup) require(!fstatat(data.fd(),"alias",&native,AT_SYMLINK_NOFOLLOW) && native.st_uid==id.guestUid,
		"recorded ownership never changes native backing owner");
	rootRef.reset(); file.reset(); alias.reset();
	err=authority.close();
	require(!err && authority.closeStatus()==CloseStatus::Confirmed,"protected backend commits clean orderly authority close",err);
}
static void session(const std::string& parent, const WriterIdentity& id, bool fresh, bool authorityMode=false, bool disconnect=false) {
	FD authority, writer;
	require(WriterChannel::pair(authority,writer)==0, "private credential-enabled socketpair");
	int sockets[2]; require(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets)==0, "private bootstrap socketpair");
	FD bootParent(sockets[0]), bootClient(sockets[1]);
	pid_t client = fork(); require(client>=0,"fork authority");
	if (!client) {
		writer=FD(); bootParent=FD(); drop(id.guestUid,id.guestGid);
		pid_t writerPid=-1; FD writerLife=bootstrapReceive(bootClient.fd(),writerPid); bootClient=FD();
		FD inherited(fcntl(authority.fd(),F_DUPFD_CLOEXEC,3));
		auto channel=std::make_unique<WriterChannel>();
		int err = WriterChannel::adopt(FD(fcntl(authority.fd(),F_DUPFD_CLOEXEC,3)),FD(fcntl(writerLife.fd(),F_DUPFD_CLOEXEC,3)),
			{writerPid+100000,id.writerUid,id.writerGid},*channel);
		require(err!=0,"wrong native PID cannot adopt retained writer pidfd",err);
		err = WriterChannel::adopt(std::move(authority),std::move(writerLife),{writerPid,id.writerUid,id.writerGid},*channel);
		require(!err,"authority adopts exact root-pinned writer",err);
		if (authorityMode) {
			if (!disconnect) inherited=FD();
			else require(inherited.fd() >= 0, "retain local shutdown endpoint");
			joinAuthority(parent,id,fresh,std::move(channel),nullptr,inherited.fd());
			_exit(0);
		}
		Snapshot s;
		err=channel->read(s);
		require(fresh ? err==-ENOENT : !err && s.sequence==1 && s.records.front().metadata.uid==0,
			"native writer reads expected initial or resumed snapshot",err);
		if (fresh) s=initial(); else { ++s.sequence; s.records.front().metadata.uid=501; }
		err=channel->publish(s);
		require(!err && channel->publicationRenamed(),"authenticated writer publishes ownership",err);
		err=channel->publish(s);
		require(err==-ESTALE && !channel->publicationRenamed(),"writer rejects replayed snapshot before rename",err);
		auto foreign=s; ++foreign.sequence; foreign.volume[0]=42; foreign.root.volume=foreign.volume;
		foreign.records.front().key=foreign.root;
		err=channel->publish(foreign);
		require(err==-ESTALE && !channel->publicationRenamed(),"writer rejects changed volume before rename",err);
		Snapshot actual;
		err=channel->read(actual);
		require(!err && actual.sequence==s.sequence && actual.records.front().metadata.uid==s.records.front().metadata.uid,
			"authenticated persisted graph still matches after refusals",err);
		if (!fresh) {
			// An inherited endpoint alone is not a credential. Another native
			// process with the same UID/GID sends a syntactically valid request.
			pid_t attacker=fork(); require(attacker>=0,"fork same-UID endpoint holder");
			if (!attacker) {
				struct Frame { uint32_t version=1, op=1; uint64_t serial=6; int32_t error=0; uint32_t flags=0; uint64_t length=0; } frame;
				static_assert(sizeof(Frame)==32);
				_exit(send(inherited.fd(),&frame,sizeof(frame),MSG_NOSIGNAL)==sizeof(frame)?0:4);
			}
			waitChild(attacker,0);
			pollfd p{inherited.fd(),POLLHUP,0};
			require(poll(&p,1,5000)>0 && (p.revents&POLLHUP),"foreign PID retires writer channel");
		}
		_exit(0);
	}
	bootClient=FD();
	FD clientLife=pin(client);
	pid_t writerPid=fork(); require(writerPid>=0,"fork protected writer");
	if (!writerPid) {
		authority=FD(); bootParent=FD(); drop(id.writerUid,id.writerGid);
		ProtectedWriterStore store; int err=ProtectedWriterStore::open(parent.c_str(),authorityMode?"authority-store":"channel-store",id,fresh,store);
		require(!err,"writer opens independent native store",err);
		err=WriterChannel::serve(std::move(writer),std::move(clientLife),{client,id.guestUid,id.guestGid},store,fresh);
		require((fresh || authorityMode) ? !err : err==-EPROTO,"writer terminates on close or foreign process message",err);
		_exit(0);
	}
	authority=FD(); writer=FD();
	FD writerLife=pin(writerPid);
	bootstrapSend(bootParent.fd(),writerPid,writerLife.fd()); bootParent=FD();
	waitChild(client,0); waitChild(writerPid,0);
}
// Exercise the actual native startup parent after a guest has already
// been forked: it provisions only its own writer, permanently drops, and
// uses the same private channel join as the normal authority component.
static void nativeStartupSession(const std::string& parent, const WriterIdentity& id, bool fresh) {
	pid_t server = fork(); require(server >= 0, "fork single-threaded native startup parent");
	if (!server) {
		// The production caller joins after its waiting guest was cloned.
		// Simulate a previously inherited privileged fd at a high number.
		FD inherited(open("/dev/null", O_RDONLY | O_CLOEXEC));
		FD high(fcntl(inherited.fd(), F_DUPFD_CLOEXEC, 100));
		require(high.fd() >= 100, "startup parent owns unrelated high descriptor");
		StartupWritableSession startup;
		auto prepare = [&] {
			StartupWritableSession::Plan plan{writableVolume(), writableSeed()};
			StartupWritableSession::Destination target{{}, {"private"}, {501,501,501,501,{},0022}};
			target.image.volume[0] = 0x71;
			target.image.generation[0] = 0x72;
			plan.destination = std::move(target);
			if (!fresh) plan.inventory = StartupWritableSession::Resume{"","file","alias"};
			return startup.prepare((parent+"/private-data").c_str(),parent.c_str(),"bootstrap-store",
				id.writerUid,id.writerGid,id.guestUid,id.guestGid,std::move(plan));
		};
		int err = prepare();
		require(!err && startup.pending(), "root captured private siblings and launched isolated writer",err);
		require(prepare() == -EBUSY, "startup cannot replace a pending writer");
		require(fcntl(high.fd(), F_GETFD) >= 0, "writer isolation never closes parent descriptor");
		drop(id.guestUid,id.guestGid);
		joinAuthority(parent,id,fresh,{},&startup);
		FilesystemAuthority repeated;
		require(!startup.pending() && repeated.joinStartupWritable(std::move(startup)) == -ENOENT, "startup join is single-use");
		int status=0;
		require(waitpid(-1,&status,0)>0 && WIFEXITED(status) && WEXITSTATUS(status)==0,
			"startup writer exits with its clean authority",status);
		_exit(0);
	}
	waitChild(server,0);
}
static void nativeStartupRefusals(const std::string& parent, const WriterIdentity& id) {
	StartupRecordWriter startup;
	std::shared_ptr<const StartupWritableRoots> rejected;
	require(StartupWritableRoots::capture(parent.c_str(),id.guestUid,id.guestGid,rejected)==-EPERM && !rejected,
		"publicly searchable native parent cannot prove protected writable roots");
	require(StartupRecordWriter::launch(parent.c_str(),"bootstrap-refusal",
		id.guestUid,id.guestGid,id.guestUid,id.guestGid,true,startup)==-EINVAL && !startup.pending(),
		"native startup rejects shared writer identity");
	require(StartupRecordWriter::launch(parent.c_str(),"missing-store",
		id.writerUid,id.writerGid,id.guestUid,id.guestGid,true,startup)<0 && !startup.pending(),
		"native startup fails closed when writer store cannot be opened");
	StartupWritableSession session;
	require(session.prepare((parent+"/private-data").c_str(),parent.c_str(),"bootstrap-refusal",
		id.writerUid,id.writerGid,id.guestUid,id.guestGid,{writableVolume(),StartupWritableSession::Resume{}})==-EINVAL
		&& !session.pending(), "empty resume inventory cannot start a writer");
	int err=session.prepare((parent+"/private-data").c_str(),parent.c_str(),"bootstrap-refusal",
		id.writerUid,id.writerGid,id.guestUid,id.guestGid,{writableVolume(),writableSeed()});
	require(!err && session.pending(),"native startup prepares a writer before drop",err);
	FilesystemAuthority rejectedAuthority;
	require(rejectedAuthority.joinStartupWritable(std::move(session))==-EPERM && !session.pending() &&
		rejectedAuthority.state()==ComponentState::Closed &&
		rejectedAuthority.joinStartupWritable(std::move(session))==-ENOENT,
		"root parent cannot adopt or retry writer before permanent ordinary drop");
	int status=0;
	require(waitpid(-1,&status,0)>0 && WIFEXITED(status) && WEXITSTATUS(status)==0,
		"refused adoption retires writer without mutation",status);
}
int main(int argc, char** argv) {
	setvbuf(stdout,nullptr,_IONBF,0);
	if (argc!=8 || geteuid()!=0) return 64;
	WriterIdentity id{};
	id.writerUid=std::stoul(argv[2]); id.writerGid=std::stoul(argv[3]);
	id.guestUid=std::stoul(argv[4]); id.guestGid=std::stoul(argv[5]);
	id.userNamespaceDevice=std::stoull(argv[6]); id.userNamespaceInode=std::stoull(argv[7]);
	// Mount pin is captured directly by trusted native root before forking.
	struct stat mount{}; require(stat("/proc/self/ns/mnt",&mount)==0,"root coordinator captures mount namespace");
	id.mountNamespaceDevice=mount.st_dev; id.mountNamespaceInode=mount.st_ino;
	session(argv[1],id,true);
	session(argv[1],id,false);
	session(argv[1],id,true,true);
	session(argv[1],id,false,true);
	nativeStartupRefusals(argv[1],id);
	nativeStartupSession(argv[1],id,true);
	nativeStartupSession(argv[1],id,false);
	// Only after both clean restarts, interrupt the disposable authority store.
	session(argv[1],id,false,true,true);
	// Validate final persistent value through a new independently confined
	// writer, not by reading the private record bytes as native root.
	pid_t child=fork(); require(child>=0,"fork verification writer");
	if (!child) {
		drop(id.writerUid,id.writerGid);
		ProtectedWriterStore store; Snapshot loaded;
		int err=ProtectedWriterStore::open(argv[1],"channel-store",id,false,store);
		if (!err) err=store.read(loaded);
		require(!err && loaded.sequence==2 && loaded.records.front().metadata.uid==501,
			"same-UID foreign endpoint did not change persistent ownership",err);
		_exit(0);
	}
	waitChild(child,0);
}
