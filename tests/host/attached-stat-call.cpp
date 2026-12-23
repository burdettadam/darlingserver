// Compiled only in the matched, disposable VM build. No arguments or FDs
// cross this test endpoint. The fixture is independent of the guest prefix.
#include <darlingserver/call.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/server.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/development-copy.hpp>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#ifdef DSERVER_TEST_WRITABLE_PUBLIC_STAT
#include <linux/magic.h>
#include <sys/vfs.h>
#endif
#include <unistd.h>

#ifndef DSERVER_TEST_ATTACHED_STAT
#error Missing matched test RPC definitions
#endif

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

namespace {
#ifdef DSERVER_TEST_WRITABLE_PUBLIC_STAT
int checkHeldDirectory(FilesystemAuthority& authority, const Records::Metadata& expected,
	int nativeDirectory, int unregisteredDirectory, int foreignDirectory) {
	Object held, unregistered, foreign;
	if (int error = Object::pin(nativeDirectory, held)) return error;
	if (int error = Object::pin(unregisteredDirectory, unregistered)) return error;
	if (int error = Object::pin(foreignDirectory, foreign)) return error;
	RecordedReference registered;
	if (int error = authority.root(registered)) return error;
	RecordedStatus named{}, observed{};
	if (int error = authority.status(registered, named)) return error;
	if (int error = authority.statusHeldDirectory(NativeWorkContext(), held, observed).error) return error;
	if (observed.metadata.kind != Records::Kind::Directory || observed.metadata.uid != expected.uid ||
		observed.metadata.gid != expected.gid || observed.metadata.mode != expected.mode ||
		named.metadata.kind != observed.metadata.kind || named.metadata.uid != observed.metadata.uid ||
		named.metadata.gid != observed.metadata.gid || named.metadata.mode != observed.metadata.mode ||
		observed.logicalLinks < 2 || observed.logicalLinks != named.logicalLinks ||
		!(observed.key == named.key) || !observed.writableFileNumber ||
		observed.writableFileNumber != named.writableFileNumber) return -ESTALE;

	observed.nativeSize = UINT64_MAX;
	if (authority.statusHeldDirectory(NativeWorkContext(), unregistered, observed).error != -ENOENT ||
		observed.nativeSize != UINT64_MAX ||
		authority.statusHeldDirectory(NativeWorkContext(), foreign, observed).error != -EXDEV ||
		observed.nativeSize != UINT64_MAX) return -EIO;
	return 0;
}
#endif

int fixture(PathContext& context, bool resume, [[maybe_unused]] std::optional<Records::Key>& directoryKey) {
	constexpr int directory = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
#ifdef DSERVER_TEST_WRITABLE_PUBLIC_STAT
	// The indexed VM boots with this exact child overlay mounted. Resolve
	// each fixed component without symlinks and independently pin its root.
	FD trialAnchor(open("/trial", directory));
	if (trialAnchor.fd() < 0) return -errno;
	FD home(openat(trialAnchor.fd(), "home", directory));
	if (home.fd() < 0) return -errno;
	FD prefix(openat(home.fd(), "prefix", directory));
	if (prefix.fd() < 0) return -errno;
	FD opt(openat(prefix.fd(), "opt", directory));
	if (opt.fd() < 0) return -errno;
	FD mount(openat(opt.fd(), "darling-ownership-contracts", directory));
	if (mount.fd() < 0) return -errno;
	struct statfs filesystem{};
	if (fstatfs(mount.fd(), &filesystem)) return -errno;
	if (filesystem.f_type != OVERLAYFS_SUPER_MAGIC) return -EXDEV;
	MountDomain domain;
	if (int error = MountDomain::capture(mount.fd(), domain)) return error;
	auto onOverlay = [&](int fd, bool expected) {
		Object object;
		if (int error = Object::pin(fd, object)) return error;
		bool member;
		if (int error = domain.contains(object, member)) return error;
		return member == expected ? 0 : -EXDEV;
	};
	if (int error = onOverlay(opt.fd(), false)) return error;
	Object held;
	if (int error = domain.openAt(domain.root(), "writable-stat-fixture", FinalSymlink::NoFollow, held))
		return error;
	FD base(openat(held.descriptor(), ".", directory));
#else
	FD mount(open("/mnt", directory));
	if (mount.fd() < 0) return -errno;
	FD base(openat(mount.fd(), "stat-fixture", directory));
#endif
	if (base.fd() < 0) return -errno;
	FD stage(openat(base.fd(), "stage", directory));
	if (stage.fd() < 0) return -errno;
	FD store(openat(base.fd(), "store", directory));
	if (store.fd() < 0) return -errno;
#ifdef DSERVER_TEST_WRITABLE_PUBLIC_STAT
	for (int fd : {base.fd(), stage.fd(), store.fd()})
		if (int error = onOverlay(fd, true)) return error;
#endif

	ComponentVolume volume{};
	volume.volume[0] = 0x71;
	volume.generation[0] = 0x26;
	volume.handleProfile = Records::NativeHandleProfile::IdentityOnly;
	volume.writableFileNumbers = true;
	volume.writableReporting = GuestReportingSelection{INT32_MAX, {GuestStatSource::BackingObservation, 0, 0}};
	const Records::Metadata file{Records::Kind::Regular, 60010, 60020, 0644, 1};
	// Keep the build's receipt outside the writable tree. No guest input
	// chooses a declaration, a digest or a native descriptor.
	FD trial(open("/trial", directory));
	if (trial.fd() < 0) return -errno;
	FD catalog(openat(trial.fd(), resume ? "stat-current" : "stat-catalog", directory));
	if (catalog.fd() < 0) return -errno;
	FD receipt(openat(trial.fd(), "stat-digests", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
	if (receipt.fd() < 0) return -errno;
	struct stat metadata{};
	if (fstat(receipt.fd(), &metadata)) return -errno;
	if (!S_ISREG(metadata.st_mode) || metadata.st_uid || metadata.st_gid || (metadata.st_mode & 0222) ||
		metadata.st_nlink != 1 || metadata.st_size != 96) return -EINVAL;
	DevelopmentDeclarations expected{};
	if (pread(receipt.fd(), expected.generation.data(), 32, 0) != 32 ||
		pread(receipt.fd(), expected.payloadGeneration.data(), 32, resume ? 64 : 32) != 32) return -EIO;
	expected.subtree = "data";
	expected.regularAliases = {{"alias", "source"}};
	const Records::Metadata ancestor{Records::Kind::Directory, 0, 0, 0755, 1};
	expected.seeds = {
		{"", {Records::Kind::Directory, 60010, 60020, 0755, 1}},
		{"source", file}, {"alias", file},
		{"ordinary", {Records::Kind::Regular, 1000, 1000, 0640, 1}},
		{"sudoers", {Records::Kind::Regular, 0, 0, 0440, 1}},
		{"private", ancestor},
		{"private/etc", ancestor},
		{"private/var", ancestor},
		{"private/var/db", ancestor},
		{"private/var/run", ancestor},
		{"private/etc/sudoers", {Records::Kind::Regular, 0, 0, 0440, 1}},
		{"private/etc/sudoers.d", {Records::Kind::Directory, 0, 0, 0750, 1}},
		{"private/var/db/sudo", {Records::Kind::Directory, 0, 0, 0711, 1}},
		{"private/var/db/sudo/lectured", {Records::Kind::Directory, 0, 0, 0700, 1}},
		{"private/var/run/sudo", {Records::Kind::Directory, 0, 0, 0711, 1}}
	};
	WritableObjectPins pins;
	if (!resume) {
		FD lower(openat(trial.fd(), "stat-input", directory));
		if (lower.fd() < 0) return -errno;
		FD data(openat(lower.fd(), "data", directory));
		if (data.fd() < 0) return -errno;
		WritableObjectPins source;
		if (int error = pinDevelopmentTree(data.fd(), expected, source, DevelopmentTree::ReadOnlyInput)) return error;
		InstallationDeclarations original;
		if (int error = InstallationDeclarations::snapshotAt(lower.fd(), catalog.fd(), original)) return error;
		if (int error = copyDeclaredDevelopment(base.fd(), "data", volume, expected, original, source, pins)) return error;
	}
	FD root(openat(base.fd(), "data", directory));
	if (root.fd() < 0) return -errno;
#ifdef DSERVER_TEST_WRITABLE_PUBLIC_STAT
	if (int error = onOverlay(root.fd(), true)) return error;
#endif
	FilesystemAuthority authority;
	InstallationDeclarations input;
	if (int error = InstallationDeclarations::snapshotAt(base.fd(), catalog.fd(), input)) return error;
	if (resume) {
		if (int error = pinPrivateDevelopment(root.fd(), expected, pins)) return error;
		// The build supplied the complete expected post-write inventory.
		// Check all bytes and aliases before checking the revised store.
		if (int error = checkDevelopmentDeclarations(volume, expected, input, pins)) return error;
		for (auto& seed : expected.seeds) {
			if (seed.path == "ordinary") ++seed.metadata.contentRevision;
		}
		if (int error = FilesystemAuthority::resumeDevelopment(root.fd(), stage.fd(), store.fd(),
			volume, {}, authority, &pins, &expected.seeds)) return error;
	} else {
		if (int error = seedDeclaredDevelopment(root.fd(), stage.fd(), store.fd(), volume,
			expected, input, pins, authority)) return error;
		if (int error = authority.close()) return error;
		if (int error = resumeDeclaredDevelopment(root.fd(), stage.fd(), store.fd(), volume,
			expected, input, pins, authority)) return error;
	}
#ifdef DSERVER_TEST_WRITABLE_PUBLIC_STAT
	if (int error = checkHeldDirectory(authority, expected.seeds.front().metadata,
		root.fd(), stage.fd(), opt.fd())) return error;
	const auto selectedDirectory = pins.find("private/var/db/sudo/lectured");
	if (selectedDirectory == pins.end()) return -ENOENT;
	RecordedStatus observed{};
	if (int error = authority.statusHeldDirectory(NativeWorkContext(), *selectedDirectory->second, observed).error)
		return error;
	directoryKey = observed.key;
#endif
	return PathContext::create(authority, context);
}
}

int Process::attachStatFixture(const std::shared_ptr<Thread>& thread, const StartupFilesystem& startup, bool resume) {
	if (startup.source() != StartupFilesystem::Source::Legacy ||
		getuid() != 1000 || geteuid() != 1000 || getgid() != 1000 || getegid() != 1000 ||
		prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -EPERM;
	uint64_t initialExec, initialImage;
	{
		std::shared_lock lock(_rwlock);
		initialExec = _lastExecAttempt;
		initialImage = _execImageSequence;
	}
	FilesystemPeer peer;
	if (int error = _filesystemPeer(thread, startup, peer)) return error;
	if (peer != FilesystemPeer::Native || thread->id() != id() || thread->nsid() != nsid()) return -EPERM;
	auto ordinary = [&] {
		dserver_process_info_t ids{};
		if (int error = credentialSnapshot(ids)) return error;
		return ids.real_uid == 1000 && ids.effective_uid == 1000 && ids.saved_uid == 1000 &&
			ids.real_gid == 1000 && ids.effective_gid == 1000 && ids.saved_gid == 1000 ? 0 : -EPERM;
	};
	if (int error = ordinary()) return error;
	PathContext context;
	std::optional<Records::Key> directoryKey;
	if (int error = fixture(context, resume, directoryKey)) return error;
	std::shared_ptr<ProcessState> candidate;
	if (int error = ProcessState::prepare(std::move(context), 0022, 1, 0, candidate)) return error;
	if (int error = ordinary()) return error;
	std::unique_lock lock(_rwlock, std::defer_lock);
	std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
	std::lock(lock, threadLock);
	if (int error = _filesystemAdmissionStatusLocked()) return error;
	if (!_filesystemThreadMatchesLocked(thread, thread->eternalID()) || !_execForkCheckinCompleteLocked() ||
		_architecture != Architecture::x86_64 || _threads.size() != 1 || _developmentFilesystem ||
		_lastFilesystemAttachment || !candidate->writableReporting) return -EBUSY;
	if (_lastExecAttempt != initialExec || _execImageSequence != initialImage) return -ESTALE;
#ifdef DSERVER_TEST_WRITABLE_PUBLIC_STAT
	candidate->publicStatFixture = {eternalID(), thread->eternalID(), initialExec, initialImage, directoryKey};
#endif
	candidate->attachment = ++_lastFilesystemAttachment;
	_developmentFilesystem = std::move(candidate);
	return 0;
}

int Process::finishStatFixture(const std::shared_ptr<Thread>& thread) {
	if (!thread) return -EINVAL;
	std::shared_ptr<ProcessState> retired;
	{
		std::unique_lock lock(_rwlock, std::defer_lock);
		std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
		std::lock(lock, threadLock);
		if (int error = _filesystemAdmissionStatusLocked()) return error;
		if (!_filesystemThreadMatchesLocked(thread, thread->eternalID()) ||
			!_execForkCheckinCompleteLocked() || _threads.size() != 1) return -EBUSY;
		if (!_developmentFilesystem || !_developmentFilesystem->writableReporting) return -ENXIO;
		if (int error = _detachDevelopmentFilesystemLocked(retired)) return error;
	}
	// Release cwd and directory references outside both locks. An outstanding
	// reference or failed publication must leave the store unconfirmed.
	auto authority = std::move(retired->authority);
	retired.reset();
	return authority.close();
}

namespace {
enum class Phase { Seed, Resume, Finish };

// Only the fixture performs this fixed ordinary edit. The guest RPC stays
// stat-only and cannot supply a path, file handle or write data.
int checkOrdinaryEdit(Process& process, const std::shared_ptr<Thread>& thread, Phase phase) {
	const std::vector<uint8_t> before{'b', 'e', 'f', 'o', 'r', 'e'};
	const std::vector<uint8_t> after{'a', 'f', 't', 'e', 'r', '-', 'w', 'r', 'i', 't', 'e'};
	DevelopmentHandle handle;
	const auto access = phase == Phase::Seed ? DataAccess::ReadWrite : DataAccess::Read;
	if (int error = process.developmentFilesystemOpen(thread, "/ordinary", access, true, handle)) return error;
	auto verify = [&](const std::vector<uint8_t>& expected) {
		std::vector<uint8_t> data;
		if (int error = process.developmentFilesystemRead(thread, handle, 0, expected.size() + 1, data)) return error;
		return data == expected ? 0 : -EIO;
	};
	int code = 0;
	if (phase == Phase::Seed) {
		code = verify(before);
		if (!code) code = process.developmentFilesystemWrite(thread, handle, 0, after);
		if (!code) code = process.developmentFilesystemSyncFile(thread, handle);
	}
	if (!code) code = verify(after);
	const int closed = process.developmentFilesystemClose(thread, handle);
	return code ? code : closed;
}

int runStatFixture(const std::weak_ptr<Thread>& caller, Phase phase) {
	int code = -ESRCH;
	try {
		if (auto thread = caller.lock()) {
			if (auto process = thread->process()) {
				if (phase == Phase::Finish) return process->finishStatFixture(thread);
				code = process->attachStatFixture(thread, Server::sharedInstance().startupFilesystem(), phase == Phase::Resume);
				DevelopmentHandle handle;
				if (!code) code = process->developmentFilesystemOpen(thread, "/source", DataAccess::Read, true, handle);
				if (!code) code = process->developmentFilesystemClose(thread, handle);
				for (const char* path : {"/sudoers", "/private/etc/sudoers"}) {
					if (code) break;
					const int denied = process->developmentFilesystemOpen(thread, path, DataAccess::Read, true, handle);
					if (denied != -EACCES) code = denied ? denied : -EIO;
				}
				if (!code) code = checkOrdinaryEdit(*process, thread, phase);
			}
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (...) { code = -EIO; }
	return code > 0 ? -EIO : code;
}
}

void Call::TestAttachedStat::processCall() {
	_sendReply(runStatFixture(_thread, Phase::Seed));
}
void Call::TestResumedStat::processCall() {
	_sendReply(runStatFixture(_thread, Phase::Resume));
}
void Call::TestFinishStat::processCall() {
	_sendReply(runStatFixture(_thread, Phase::Finish));
}
