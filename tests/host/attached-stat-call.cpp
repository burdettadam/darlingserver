// Compiled only in the matched, disposable VM build. No arguments or FDs
// cross this test endpoint. The fixture is independent of the guest prefix.
#include <darlingserver/call.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/server.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <fcntl.h>
#include <sys/prctl.h>

#ifndef DSERVER_TEST_ATTACHED_STAT
#error Missing matched test RPC definitions
#endif

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

namespace {
int fixture(PathContext& context) {
	constexpr int directory = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
	FD mount(open("/mnt", directory));
	if (mount.fd() < 0) return -errno;
	FD base(openat(mount.fd(), "stat-fixture", directory));
	if (base.fd() < 0) return -errno;
	FD root(openat(base.fd(), "data", directory));
	if (root.fd() < 0) return -errno;
	FD stage(openat(base.fd(), "stage", directory));
	if (stage.fd() < 0) return -errno;
	FD store(openat(base.fd(), "store", directory));
	if (store.fd() < 0) return -errno;

	ComponentVolume volume{};
	volume.volume[0] = 0x71;
	volume.generation[0] = 0x26;
	volume.handleProfile = Records::NativeHandleProfile::IdentityOnly;
	volume.writableFileNumbers = true;
	volume.writableReporting = GuestReportingSelection{INT32_MAX, {GuestStatSource::BackingObservation, 0, 0}};
	const Records::Metadata file{Records::Kind::Regular, 60010, 60020, 0644, 1};
	const std::vector<ExplicitSeed> seeds{
		{"", {Records::Kind::Directory, 60010, 60020, 0755, 1}},
		{"source", file}, {"alias", file}
	};
	WritableObjectPins pins;
	for (const auto& seed : seeds) {
		FD fd(openat(root.fd(), seed.path.empty() ? "." : seed.path.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
		if (fd.fd() < 0) return -errno;
		auto pin = std::make_shared<Object>();
		if (int error = Object::pin(fd.fd(), *pin)) return error;
		pins.emplace(seed.path, std::move(pin));
	}
	FilesystemAuthority authority;
	if (int error = FilesystemAuthority::seedDevelopment(root.fd(), stage.fd(), store.fd(), volume,
		seeds, {}, authority, &pins)) return error;
	if (int error = authority.close()) return error;
	if (int error = FilesystemAuthority::resumeDevelopment(root.fd(), stage.fd(), store.fd(), volume,
		{}, authority, &pins, &seeds)) return error;
	return PathContext::create(authority, context);
}
}

int Process::attachStatFixture(const std::shared_ptr<Thread>& thread, const StartupFilesystem& startup) {
	if (startup.source() != StartupFilesystem::Source::Legacy ||
		getuid() != 1000 || geteuid() != 1000 || getgid() != 1000 || getegid() != 1000 ||
		prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -EPERM;
	FilesystemPeer peer;
	if (int error = _filesystemPeer(thread, startup, peer)) return error;
	if (peer != FilesystemPeer::Native || thread->id() != id() || thread->nsid() != nsid()) return -EPERM;
	dserver_process_info_t ids{};
	if (int error = credentialSnapshot(ids)) return error;
	if (ids.real_uid != 1000 || ids.effective_uid != 1000 || ids.saved_uid != 1000 ||
		ids.real_gid != 1000 || ids.effective_gid != 1000 || ids.saved_gid != 1000) return -EPERM;
	PathContext context;
	if (int error = fixture(context)) return error;
	std::shared_ptr<ProcessState> candidate;
	if (int error = ProcessState::prepare(std::move(context), 0022, 1, 0, candidate)) return error;
	std::unique_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _filesystemAdmissionStatusLocked()) return error;
	if (!_filesystemThreadMatchesLocked(thread, thread->eternalID()) || !_execForkCheckinCompleteLocked() ||
		_architecture != Architecture::x86_64 || _threads.size() != 1 || _developmentFilesystem ||
		_lastFilesystemAttachment || !candidate->writableReporting) return -EBUSY;
	candidate->attachment = ++_lastFilesystemAttachment;
	_developmentFilesystem = std::move(candidate);
	return 0;
}

void Call::TestAttachedStat::processCall() {
	int code = -ESRCH;
	try {
		if (auto thread = _thread.lock())
			if (auto process = thread->process())
				code = process->attachStatFixture(thread, Server::sharedInstance().startupFilesystem());
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code);
}
