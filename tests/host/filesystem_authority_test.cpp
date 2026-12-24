// Actual ordinary-user file operations and actual kernel opaque handles.
// No mounts, privilege changes, guest processes or production activation.
#include "filesystem_authority_support.hpp"
#include <darlingserver/recorded-stat-projection.hpp>
#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/guest-device-reservation.hpp>
#include <sys/wait.h>
#include <sys/sysmacros.h>
#include <thread>
using namespace ComponentTest;
static std::string executable;

static void mountInventoryParser() {
    std::string records = "42 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"
        "43 42 0:25 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
        "44 42 8:2 / /with\\040space rw - ext4 /dev/sda2 rw\n";
    const int32_t disk = static_cast<int32_t>(makedev(8, 1));
    const int32_t proc = static_cast<int32_t>(makedev(0, 25));
    const int32_t other = static_cast<int32_t>(makedev(8, 2));
    using GuestDeviceDetail::mountTableDeviceCollision;
    check(mountTableDeviceCollision(records, disk) == -EADDRINUSE &&
        mountTableDeviceCollision(records, proc) == -EADDRINUSE &&
        mountTableDeviceCollision(records, other) == -EADDRINUSE,
        "libmount sees all devices including escaped mount targets");
    check(mountTableDeviceCollision(records, INT32_MAX) == 0, "libmount accepts absent device");
    std::string malformed = records + "not a mountinfo entry\n";
    check(mountTableDeviceCollision(malformed, disk) < 0 &&
        mountTableDeviceCollision(malformed, INT32_MAX) < 0,
        "malformed table cannot silently omit a native mount");
    auto truncated = records.substr(0, records.size() - 1);
    check(mountTableDeviceCollision(truncated, INT32_MAX) == -EINVAL, "truncated mount snapshot rejected");
    std::string empty;
    check(mountTableDeviceCollision(empty, INT32_MAX) == -EINVAL, "empty mount snapshot rejected");
    std::string tooMany(GuestDeviceDetail::maxMountInfoEntries + 1, '\n');
    check(mountTableDeviceCollision(tooMany, INT32_MAX) == -E2BIG, "mount entry bound enforced");
    std::string tooLarge(GuestDeviceDetail::maxMountInfoBytes + 1, 'x');
    tooLarge.back() = '\n';
    check(mountTableDeviceCollision(tooLarge, INT32_MAX) == -E2BIG, "mount snapshot byte bound enforced");
}
static int32_t readonlyGuestDeviceNamespace() {
	int32_t nativeDevice = 0;
	for (const char* path : {"/", "/proc", "/dev", "/sys", "/tmp"}) {
		struct stat value{};
		if (stat(path, &value) < 0) continue;
		uint32_t encoded = static_cast<uint32_t>(value.st_dev);
		if (encoded && encoded <= static_cast<uint32_t>(INT32_MAX)) {
			nativeDevice = static_cast<int32_t>(encoded);
			break;
		}
	}
	require(nativeDevice > 0, "find a positive native mount device for collision control");
	check(FilesystemAuthority::validateReadonlyGuestDevice(nativeDevice) == -EADDRINUSE,
		"explicit guest device cannot collide with a native-visible mount");
	check(FilesystemAuthority::validateReadonlyGuestDevice(0) == -EINVAL &&
		FilesystemAuthority::validateReadonlyGuestDevice(-1) == -EINVAL,
		"guest device selection must be positive and explicitly representable");
	int32_t unused = 0;
	for (int64_t candidate = INT32_MAX; candidate > INT32_MAX - 4096; --candidate) {
		if (FilesystemAuthority::validateReadonlyGuestDevice(static_cast<int32_t>(candidate)) == 0) {
			unused = static_cast<int32_t>(candidate);
			break;
		}
	}
	check(unused > 0, "a noncolliding explicit guest device can be validated without allocation");
	return unused;
}
static int32_t anotherGuestDevice(int32_t first) {
    for (int64_t candidate = int64_t(first) - 1; candidate > int64_t(first) - 4096 && candidate > 0; --candidate)
        if (!FilesystemAuthority::validateReadonlyGuestDevice(static_cast<int32_t>(candidate)))
            return static_cast<int32_t>(candidate);
    require(false, "second native-noncolliding device");
    return 0;
}
static bool independentReservation(int32_t device, bool denied) {
    auto argument = std::to_string(device);
    pid_t child = fork();
    require(child >= 0, "fork device reservation control");
    if (!child) {
        execl(executable.c_str(), executable.c_str(), "--reserve-device", argument.c_str(), denied ? "denied" : "allowed", nullptr);
        _exit(127);
    }
    int status = 0; pid_t result;
    do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
    return result == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
static void sharedDeviceNamespace(int32_t first) {
    auto second = anotherGuestDevice(first);
    std::shared_ptr<GuestDeviceReservation> a, b, duplicate;
    okay(GuestDeviceReservation::acquire(first, a), "first namespace device claim");
    okay(GuestDeviceReservation::acquire(second, b), "second distinct namespace device claim");
    check(GuestDeviceReservation::acquire(first, duplicate) == -EBUSY && !duplicate,
        "duplicate device stays excluded even in same process");
    check(independentReservation(second, true), "independent process cannot allocate a claimed namespace");
    pid_t child = fork();
    require(child >= 0, "fork inherited registry control");
    if (!child) {
        std::shared_ptr<GuestDeviceReservation> inherited;
        _exit(GuestDeviceReservation::acquire(second, inherited) == -EBUSY ? 0 : 1);
    }
    int status = 0; pid_t result;
    do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
    check(result == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "fork child cannot adopt parent registry");
    auto retained = a;
    a.reset();
    check(GuestDeviceReservation::acquire(first, duplicate) == -EBUSY,
        "retained device claim survives first owner's release");
    retained.reset();
    okay(GuestDeviceReservation::acquire(first, duplicate), "released device can be reclaimed");
    duplicate.reset();
    check(independentReservation(first, true), "remaining distinct device keeps namespace exclusively owned");
    b.reset();
    check(independentReservation(first, false), "last claim release returns the namespace lease");
    // Two racing allocations of a single device must admit exactly one.
    int x = -1, y = -1;
    std::thread one([&] { x = GuestDeviceReservation::acquire(first, a); });
    std::thread two([&] { y = GuestDeviceReservation::acquire(first, b); });
    one.join(); two.join();
    check((x == 0 && y == -EBUSY) || (x == -EBUSY && y == 0),
        "concurrent same-device allocation serializes");
}
static void nativeCapability(const std::string& base) {
	Fixture fixture(base, "native-capability"); fixture.file("regular", "bytes"); fixture.symlink("symlink", "regular");
	auto config = volume();
	for (const char* name : {".", "regular", "symlink"}) {
		FD fd(openat(fixture.root.fd(), name, O_PATH | O_NOFOLLOW | O_CLOEXEC)); require(fd.fd() >= 0, "native handle subject");
		Key captured; uint64_t mount = 0; int result = captureKey(fd.fd(), config.volume, config.generation, captured, mount);
		if (result) { std::fprintf(stderr, "BLOCKED: actual opaque handle for %s returned %d; no identity fallback\n", name, result); std::exit(2); }
		std::printf("NATIVE_HANDLE: subject=%s type=%d bytes=%zu live_mount=%llu\n", name, captured.type, captured.bytes.size(), static_cast<unsigned long long>(mount));
		check(validKey(captured) && mount != 0, std::string("actual native handle available: ") + name);
	}
}
static void admission(const std::string& base) {
	check(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP, "production activation remains unavailable");
	{
		Fixture f(base, "missing-seed"); f.file("undeclared", "native"); f.seed.pop_back(); FilesystemAuthority a;
		check(f.admit(a) == -ENODATA && a.state() == ComponentState::Closed, "undeclared native object cannot acquire inferred metadata");
	}
	{
		Fixture f(base, "no-root-seed"); f.file("file", "native"); f.seed.erase(f.seed.begin()); FilesystemAuthority a;
		check(f.admit(a) == -ENODATA, "root metadata is a required explicit declaration");
	}
	{
		Fixture f(base, "alias-conflict"); f.file("file", "native"); f.alias("file", "alias", metadata(Kind::Regular, 0, 0)); FilesystemAuthority a;
		check(f.admit(a) == -EINVAL, "conflicting explicit metadata for native hard aliases refuses");
	}
	{
		Fixture f(base, "duplicate-seed"); f.file("file", "native"); f.seed[1].path = ""; FilesystemAuthority a;
		check(f.admit(a) == -EINVAL, "duplicate declaration cannot substitute for another object");
	}
	{
		Fixture f(base, "wrong-kind"); f.file("file", "native", metadata(Kind::Directory)); FilesystemAuthority a;
		check(f.admit(a) == -EINVAL, "declaration kind must agree with retained native object");
	}
	{
		Fixture f(base, "sentinel-id"); f.file("file", "native", metadata(Kind::Regular, UINT32_MAX)); FilesystemAuthority a;
		check(f.admit(a) == -EINVAL, "seed owner sentinel cannot become persistent metadata");
	}
	{
		Fixture f(base, "stage-contained"); f.dir("inside");
		FD inner(openat(f.root.fd(), "inside", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); FilesystemAuthority a;
		check(FilesystemAuthority::seedDevelopment(f.root.fd(), inner.fd(), f.store.fd(), volume(), f.seed, {}, a) == -EINVAL,
			"staging directory cannot be inside managed data");
	}
	{
		Fixture f(base, "store-contained"); f.dir("inside");
		FD inner(openat(f.root.fd(), "inside", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); FilesystemAuthority a;
		check(FilesystemAuthority::seedDevelopment(f.root.fd(), f.stage.fd(), inner.fd(), volume(), f.seed, {}, a) == -EINVAL,
			"record store cannot be inside managed data");
	}
	{
		Fixture f(base, "nonprivate-store"); require(fchmod(f.store.fd(), 0755) == 0, "nonprivate negative"); FilesystemAuthority a;
		check(f.admit(a) == -EPERM, "ordinary store protection is required even for development");
	}
	{
		Fixture f(base, "preexisting-stage"); require(mkdirat(f.stage.fd(), "residue", 0700) == 0, "stage residue"); FilesystemAuthority a;
		check(f.admit(a) == -EUCLEAN, "staging residue blocks admission without cleanup guesses");
	}
	{
		Fixture f(base, "explicit-root"); f.file("file", "native", metadata(Kind::Regular, 0, 0, 04755)); FilesystemAuthority a;
		okay(f.admit(a), "explicit root record"); RecordedReference root, file; okay(a.root(root), "root reference");
		okay(a.lookup(root, "file", credentials(), file), "explicit root lookup"); auto value = status(a, file); auto native = nativeStat(f.root.fd(), "file");
		check(value.metadata.uid == 0 && value.metadata.gid == 0 && value.metadata.mode == 04755 && native.st_uid == geteuid() && native.st_uid != 0 && (native.st_mode & 07777) == 0600,
			"declared guest root/set-ID metadata stays separate from ordinary native owner and mode");
		FilesystemAuthority second; int result = f.resume(second);
		check(result == -EWOULDBLOCK || result == -EAGAIN, "active component retains exclusive store ownership");
		check(f.admit(a) == -EBUSY && a.state() == ComponentState::ActiveDevelopment, "factory cannot replace an active component output");
		check(a.close() == -EBUSY && a.closeStatus() == CloseStatus::ReferencesOutstanding, "orderly close requires every issued reference retired");
		root.reset(); file.reset(); okay(a.close(), "explicit root orderly close");
		check(a.state() == ComponentState::Closed && a.closeStatus() == CloseStatus::Confirmed, "confirmed close reports its disposition");
	}
}
static void permissions(const std::string& base) {
	Fixture f(base, "permissions");
	f.file("owner-precedence", "readable", metadata(Kind::Regular, 101, 201, 0040));
	f.file("root-x", "executable", metadata(Kind::Regular, 101, 201, 0000), 0700);
	f.file("native-denial", "protected", metadata(Kind::Regular, 101, 201, 0666), 0400);
	f.dir("directory", metadata(Kind::Directory, 101, 201, 0755)); f.file("directory/child", "child");
	f.symlink("literal", "directory/child"); FilesystemAuthority a; okay(f.admit(a), "permission component");
	RecordedReference root, value; okay(a.root(root), "permission root"); auto owner = credentials(); auto group = credentials(102, 201);
	check(a.open(root, "owner-precedence", owner, DataAccess::Read, value) == -EACCES,
		"owner class takes precedence over a more permissive matching group");
	check(a.open(root, "owner-precedence", group, DataAccess::Read, value) == 0 && read(a, value) == "readable", "effective group permission opens actual bytes");
	auto supplementary = credentials(103, 999); supplementary.supplementaryGroups = {201};
	check(a.access(root, "owner-precedence", supplementary, R_OK) == 0, "supplementary group participates in real-ID access");
	auto setuid = credentials(999, 999); setuid.effectiveUid = 0; setuid.effectiveGid = 0;
	check(a.access(root, "owner-precedence", setuid, R_OK) == -EACCES && a.open(root, "owner-precedence", setuid, DataAccess::Read, value) == 0,
		"access uses real IDs while regular open uses effective IDs");
	auto realRoot = credentials(0, 0); realRoot.effectiveUid = 999; realRoot.effectiveGid = 999;
	check(a.access(root, "root-x", realRoot, X_OK) == 0, "public Darwin privileged X_OK policy does not require a recorded execute bit");
	check(a.open(root, "native-denial", owner, DataAccess::Write, value) == -EACCES && a.state() == ComponentState::ActiveDevelopment,
		"recorded permission cannot bypass native access denial");
	check(a.access(root, "literal", owner, R_OK) == -EOPNOTSUPP && a.open(root, "literal", owner, DataAccess::Read, value) == -EOPNOTSUPP,
		"symlink target interpretation is explicitly unavailable");
	check(a.lookup(root, "../escape", owner, value) == -EINVAL && a.lookup(root, "/absolute", owner, value) == -EINVAL,
		"component API rejects path expressions");
	RecordedReference directory; okay(a.lookup(root, "directory", owner, directory), "retained directory");
	okay(a.chmod(root, credentials(0, 0), 0700), "change root recorded search");
	check(a.lookup(directory, "child", owner, value) == -EACCES,
		"development ancestor recheck is conservative and not public dirfd compatibility");
	okay(a.chmod(root, credentials(0, 0), 0777), "restore recorded root search");
	check(a.chown(directory, owner, 102, std::nullopt) == -EPERM && a.chown(directory, owner, std::nullopt, 777) == -EPERM,
		"ordinary record owner cannot assign another UID or an unheld group");
	check(a.chown(directory, credentials(0, 0), UINT32_MAX, std::nullopt) == -EINVAL &&
		a.chown(directory, credentials(0, 0), std::nullopt, UINT32_MAX) == -EINVAL,
		"optional unchanged is distinct from invalid all-ones IDs");
	auto malformed = owner; malformed.effectiveUid = UINT32_MAX;
	check(a.lookup(root, "directory", malformed, value) == -EINVAL, "malformed credential snapshot refuses");
	RecordedReference created;
	check(a.create(root, "sgid", owner, Kind::Regular, 02755, "", DataAccess::ReadWrite, created) == -EOPNOTSUPP &&
		a.create(root, "sgid-dir", owner, Kind::Directory, 02755, "", DataAccess::Read, created) == -EOPNOTSUPP,
		"QUIRK: special creation bits refuse, including a nonmember parent group");
	okay(a.chown(directory, credentials(0, 0), std::nullopt, 777), "nonmember SGID fixture");
	check(a.chmod(directory, owner, 02755) == -EOPNOTSUPP, "QUIRK: nonmember set-GID chmod refuses instead of granting group authority");
	okay(a.lookup(root, "literal", owner, value), "literal symlink reference");
	check(a.chmod(value, owner, 0700) == -EOPNOTSUPP, "unqualified symlink chmod remains unavailable");
	std::string literal; check(a.readlink(value, literal) == 0 && literal == "directory/child", "readlink returns actual retained literal bytes");
	root.reset(); value.reset(); directory.reset(); created.reset(); okay(a.close(), "permission close");
}
static bool backingMatches(const RecordedStatus& recorded, const struct stat& native) {
	if (!recorded.backing || native.st_size < 0) return false;
	const auto& backing = *recorded.backing;
	return recorded.nativeSize == static_cast<uint64_t>(native.st_size) &&
		backing.accessTime.seconds == native.st_atim.tv_sec &&
		backing.accessTime.nanoseconds == native.st_atim.tv_nsec &&
		backing.modificationTime.seconds == native.st_mtim.tv_sec &&
		backing.modificationTime.nanoseconds == native.st_mtim.tv_nsec &&
		backing.changeTime.seconds == native.st_ctim.tv_sec &&
		backing.changeTime.nanoseconds == native.st_ctim.tv_nsec &&
		backing.allocatedBlocks512 == native.st_blocks &&
		backing.preferredBlockSize == native.st_blksize;
}
static void restartOwners(const std::string& base, int32_t device) {
	Fixture f(base, "restart-owners", metadata(Kind::Directory, 0, 0, 0755));
	f.file("config", "data", metadata(Kind::Regular, 0, 0, 0644));
	f.dir("home", metadata(Kind::Directory, 60010, 60020, 0700));
	auto config = volume();
	config.writableFileNumbers = true;
	config.writableReporting = GuestReportingSelection{device, {GuestStatSource::BackingObservation, 0, 0}};
	WritableObjectPins pins;
	for (const auto& item : f.seed)
		pins[item.path] = retainObject(f.root.fd(), item.path.empty() ? "." : item.path.c_str());
	FilesystemAuthority a;
	okay(FilesystemAuthority::seedDevelopment(f.root.fd(), f.stage.fd(), f.store.fd(), config, f.seed, {}, a, &pins), "seed private tree");
	okay(a.close(), "checkpoint private tree");
	auto expected = f.seed;
	auto resume = [&](const WritableObjectPins* retained) {
		return FilesystemAuthority::resumeDevelopment(f.root.fd(), f.stage.fd(), f.store.fd(), config, {}, a, retained, &expected);
	};
	check(resume(nullptr) == -EINVAL, "expectations cannot replace object pins");
	expected[1].metadata.uid = getuid();
	check(resume(&pins) == -ESTALE, "native file owner cannot replace persisted guest owner");
	expected = f.seed;
	expected[2].metadata.gid++;
	check(resume(&pins) == -ESTALE, "wrong home group rejects restart");
	expected = f.seed;
	expected[1].metadata.contentRevision++;
	check(resume(&pins) == -ESTALE, "wrong file revision rejects restart");
	expected = f.seed;
	expected[2].metadata.mode = 0755;
	check(resume(&pins) == -ESTALE, "wrong home mode rejects restart");
	expected = f.seed;
	expected.pop_back();
	check(resume(&pins) == -ENODATA, "partial inventory rejects restart");
	expected = f.seed;
	std::swap(expected.front(), expected.back());
	okay(resume(&pins), "retry exact inventory in different order");
	RecordedReference root, home;
	okay(a.root(root), "resumed private tree");
	okay(a.lookup(root, "home", credentials(), home), "resumed home");
	auto owner = status(a, home).metadata;
	struct stat native{};
	require(fstatat(f.root.fd(), "home", &native, AT_SYMLINK_NOFOLLOW) == 0, "native home");
	check(owner.uid == 60010 && owner.gid == 60020 && owner.mode == 0700 &&
		native.st_uid == getuid() && native.st_gid == getgid(), "guest owner survives without native ownership changes");
	home.reset(); root.reset(); okay(a.close(), "close checked restart");
}
static void writableFileNumbers(const std::string& base, int32_t device) {
	Fixture f(base, "numbered"); auto owner = credentials(); auto config = volume();
	// Same declared lower owner and ordinary write as the guest copy-up gate.
	// The backing file remains owned by the unprivileged test process.
	auto seed = metadata(Kind::Regular, 0, 0, 0666);
	f.file("file", "original", seed); f.alias("file", "alias", seed);
	config.writableFileNumbers = true;
	FilesystemAuthority a, resumed, denied;
	auto invalid = config; invalid.readOnly = true;
	check(f.admit(denied, {}, invalid) == -EINVAL, "read-only volumes reject writable numbering");
	config.writableReporting = GuestReportingSelection{device, {GuestStatSource::BackingObservation, 0, 7}};
	invalid = config; invalid.writableFileNumbers = false;
	check(f.admit(denied, {}, invalid) == -EINVAL, "reporting requires stable writable numbers");
	check(f.admit(denied, {}, config) == -ENODATA, "path declarations alone cannot select reporting");
	WritableObjectPins pins{{"file", retainObject(f.root.fd(), "file")}, {"alias", retainObject(f.root.fd(), "alias")}};
	auto admit = [&] {
		return FilesystemAuthority::seedDevelopment(f.root.fd(), f.stage.fd(), f.store.fd(), config, f.seed, {}, a, &pins);
	};
	auto resume = [&](FilesystemAuthority& target) {
		return FilesystemAuthority::resumeDevelopment(f.root.fd(), f.stage.fd(), f.store.fd(), config, {}, target, &pins);
	};
	check(admit() == -ENODATA, "every mounted declaration requires a pin including root");
	pins[""] = retainObject(f.hidden.fd(), ".");
	check(admit() == -ESTALE, "different retained directory cannot stand in for root");
	pins[""] = retainObject(f.root.fd(), ".");
	require(unlinkat(f.root.fd(), "alias", 0) == 0, "split retained alias");
	f.file("alias", "original", seed); f.seed.pop_back();
	check(admit() == -ESTALE, "same bytes and mode cannot substitute for retained alias");
	require(unlinkat(f.root.fd(), "alias", 0) == 0 &&
		linkat(f.root.fd(), "file", f.root.fd(), "alias", 0) == 0, "restore exact alias");
	okay(admit(), "seed numbered volume");
	check(resume(denied) == -EBUSY, "reporting reservation excludes a duplicate device selection");
    Fixture otherVolume(base, "second-numbered");
    auto otherConfig = config;
    otherConfig.volume[0] ^= 1;
    otherConfig.writableReporting->device = anotherGuestDevice(device);
    WritableObjectPins otherPins{{"", retainObject(otherVolume.root.fd(), ".")}};
    FilesystemAuthority secondAuthority;
    okay(FilesystemAuthority::seedDevelopment(otherVolume.root.fd(), otherVolume.stage.fd(), otherVolume.store.fd(),
        otherConfig, otherVolume.seed, {}, secondAuthority, &otherPins), "second independent authority in same namespace");
    RecordedReference secondRoot;
    okay(secondAuthority.root(secondRoot), "second authority root");
    check(status(secondAuthority, secondRoot).writableReporting->device == otherConfig.writableReporting->device,
        "second authority reports its own distinct device");
    secondRoot.reset();
	auto project = [](const RecordedStatus& record) {
		darling_recorded_path_stat value{};
		check(recordedPathStat(record, value) == -ENODATA, "writable records stay outside read-only reporting");
		okay(developmentWritablePathStat(record, value), "project writable observation");
		check(darling_recorded_path_stat_valid_transport(&value), "valid writable transport");
		return value;
	};
	RecordedReference root, file, alias, fresh;
	okay(a.root(root), "numbered root");
	okay(a.open(root, "file", owner, DataAccess::ReadWrite, file), "open numbered object");
	okay(a.lookup(root, "alias", owner, alias), "numbered alias");
	auto first = status(a, file);
	check(first.writableFileNumber && first.writableFileNumber == status(a, alias).writableFileNumber &&
		first.writableFileNumber != status(a, root).writableFileNumber && !first.readOnlyGuestIdentity &&
		!first.readOnlyObjectOrdinal, "aliases share one number without a read-only identity");
	auto before = project(first);
	check(before.kind == DARLING_RECORDED_KIND_REGULAR && before.fields.device == device &&
		before.fields.inode == *first.writableFileNumber && before.fields.links == 2 &&
		before.fields.uid == 0 && before.fields.gid == 0 && before.fields.permissions == 0666 &&
		before.fields.generation == 7 && project(status(a, root)).kind == DARLING_RECORDED_KIND_DIRECTORY,
		"report declared owner and mode with selected device and recorded identity");
	okay(a.write(file, owner, 0, bytes("updated!")), "update numbered file");
	okay(a.rename(root, "alias", root, "moved", owner), "rename numbered alias");
	okay(a.create(root, "kept", owner, Kind::Regular, 0600, "", DataAccess::Read, fresh), "create surviving file");
	auto kept = status(a, fresh).writableFileNumber;
	fresh.reset();
	okay(a.create(root, "extra", owner, Kind::Regular, 0600, "", DataAccess::Read, fresh), "create numbered file");
	auto extra = status(a, fresh).writableFileNumber;
	auto moved = project(status(a, alias)).fields;
	check(moved.inode == before.fields.inode && moved.uid == before.fields.uid && moved.gid == before.fields.gid &&
		moved.links == 2 && moved.size == 8, "renamed alias retains recorded owner and file number");
	okay(a.remove(root, "extra", owner, false), "remove numbered file");
	check(project(status(a, fresh)).fields.links == 0, "held unlinked file reports zero links");
	check(extra && *extra > maxObjects && status(a, fresh).writableFileNumber == extra &&
		status(a, alias).writableFileNumber == first.writableFileNumber, "write, rename and unlink retain file numbers");
	root.reset(); file.reset(); alias.reset(); fresh.reset();
	okay(a.close(), "close numbered volume");
    okay(secondAuthority.close(), "close simultaneous second authority");
	check(f.resume(denied) == -ESTALE, "ordinary resume cannot discard file numbers");
	check(f.resume(denied, {}, config) == -ENODATA, "reporting resume requires mounted pins");
	check(resume(denied) == -ENODATA, "stale declaration set cannot cover a newly created object");
	pins["moved"] = pins.at("alias"); pins.erase("alias");
	pins["kept"] = pins.at("file");
	check(resume(denied) == -ESTALE, "resume rejects an unrelated retained regular file");
	pins["kept"] = retainObject(f.root.fd(), "kept");
	okay(resume(resumed), "resume numbered volume");
	okay(resumed.root(root), "resumed root");
	okay(resumed.open(root, "moved", owner, DataAccess::Read, file), "resumed alias");
	okay(resumed.lookup(root, "file", owner, alias), "resumed original");
	okay(resumed.lookup(root, "kept", owner, fresh), "find surviving file");
	auto restarted = project(status(resumed, file)).fields;
	auto other = project(status(resumed, alias)).fields;
	check(restarted.inode == before.fields.inode && other.inode == restarted.inode &&
		restarted.uid == 0 && restarted.gid == 0 && other.uid == 0 && other.gid == 0 &&
		restarted.permissions == 0666 && other.permissions == 0666 && restarted.links == 2 && other.links == 2 &&
		nativeStat(f.root.fd(), "moved").st_uid == getuid(),
		"both aliases retain declared ownership after restart without changing native ownership");
	check(kept && *kept > maxObjects && kept == status(resumed, fresh).writableFileNumber && extra && *kept < *extra,
		"created file retains its allocation across pruning and restart");
	fresh.reset();
	okay(resumed.create(root, "extra", owner, Kind::Regular, 0600, "", DataAccess::Read, fresh), "reuse old name");
	auto replacement = status(resumed, fresh).writableFileNumber;
	check(status(resumed, file).writableFileNumber == first.writableFileNumber &&
		status(resumed, alias).writableFileNumber == first.writableFileNumber && read(resumed, file) == "updated!" &&
		replacement && extra && *replacement > *extra, "restart preserves aliases and never recycles a pruned number");
	root.reset(); file.reset(); alias.reset(); fresh.reset();
	okay(resumed.close(), "finish numbered volume");
	config.writableReporting.reset();
	okay(f.resume(denied, {}, config), "resume without reporting selection");
	okay(denied.root(root), "unselected root");
	check(developmentWritablePathStat(status(denied, root), before) == -ENODATA &&
		before.kind == DARLING_RECORDED_KIND_REGULAR, "stored numbers alone cannot publish reporting fields");
	root.reset();
	okay(denied.close(), "close unselected volume");
}

static void splitWritableAlias(const std::string& base) {
	Fixture f(base, "split-writable-alias");
	const auto intended = metadata(Kind::Regular, 0, 0, 0666);
	f.dir("other");
	f.file("source", "original", intended);
	f.alias("source", "other/alias", intended);
	FilesystemAuthority a;
	okay(f.admit(a), "admit writable aliases");
	RecordedReference root, data;
	okay(a.root(root), "get writable alias root");
	okay(a.open(root, "source", credentials(), DataAccess::ReadWrite, data), "intact cross-directory aliases open");
	data.reset();
	// Model the measured divergent backing names with real native objects.
	// The selected source keeps its full key and a second, untracked link.
	require(renameat(f.root.fd(), "other/alias", f.hidden.fd(), "old") == 0, "retain displaced native link");
	f.file("other/alias", "original", intended);
	check(a.open(root, "source", credentials(), DataAccess::Write, data) == -ESTALE &&
		!data && a.state() == ComponentState::Poisoned,
		"writable open refuses a split sibling despite identical bytes and unchanged source link count");
	check(nativeRead(f.root.fd(), "source") == "original" && nativeRead(f.root.fd(), "other/alias") == "original",
		"split alias refusal precedes content mutation");
}

static void dataAndLinks(const std::string& base) {
	Fixture f(base, "data-links"); auto owner = credentials(); auto super = credentials(0, 0);
	auto seed = metadata(Kind::Regular, 101, 201, 06766); f.file("file", "original-data", seed); f.alias("file", "alias", seed);
	f.symlink("symbol", "file"); require(linkat(f.root.fd(), "symbol", f.hidden.fd(), "outside-managed-name", 0) == 0, "pre-seed hidden symlink alias");
	const struct timespec times[] = {{1600000000, 123456789}, {1600000100, 987654321}};
	require(utimensat(f.root.fd(), "file", times, 0) == 0, "set backing fixture timestamps");
	FD nativeHeld(openat(f.root.fd(), "file", O_PATH | O_NOFOLLOW | O_CLOEXEC));
	require(nativeHeld.fd() >= 0, "retain native observation subject independently");
	FilesystemAuthority a; okay(f.admit(a), "data component"); RecordedReference root, data, alias, symlink;
	okay(a.root(root), "data root"); okay(a.open(root, "file", owner, DataAccess::ReadWrite, data), "open original actual bytes");
	okay(a.lookup(root, "alias", owner, alias), "lookup real alias"); okay(a.lookup(root, "symbol", owner, symlink), "lookup symbol");
	auto initial = status(a, data); auto sym = status(a, symlink);
	check(initial.key == status(a, alias).key && initial.logicalLinks == 2, "actual aliases share complete native key and one explicit record");
	check(!initial.writableFileNumber && !initial.readOnlyObjectOrdinal && !status(a, alias).readOnlyObjectOrdinal &&
		!initial.readOnlyGuestIdentity && a.bindReadonlyGuestDevice(87) == -EOPNOTSUPP,
		"mutable records cannot bind a device or expose shifting rank as identity");
	struct stat observed{};
	require(fstat(nativeHeld.fd(), &observed) == 0, "observe admitted file");
	check(backingMatches(initial, observed) && backingMatches(status(a, alias), observed) &&
		initial.metadata == seed && (observed.st_mode & 07777) == 0600,
		"backing times and blocks come from the same real object across aliases without replacing declared mode");
	check(backingMatches(sym, nativeStat(f.root.fd(), "symbol")) &&
		backingMatches(status(a, root), nativeStat(f.root.fd(), ".")),
		"backing observations describe the literal symlink and directory, not a followed target");
	check(nativeStat(f.root.fd(), "symbol").st_nlink == 2 && sym.logicalLinks == 1,
		"logical symlink count uses only managed edges despite actual native nlink divergence");
	okay(a.write(data, owner, 0, bytes("changed")), "nonroot write"); auto written = status(a, alias);
	check(written.metadata.contentRevision == 2 && written.metadata.mode == 0766 && read(a, data) == "changedl-data" &&
		nativeRead(f.root.fd(), "alias") == "changedl-data", "ordinary write changes actual aliases, revision and both recorded set-ID bits");
	okay(a.chmod(data, super, 06766), "root restore recorded set-ID"); okay(a.write(data, super, 0, bytes("ROOT")), "root write policy");
	check(status(a, data).metadata.mode == 06766 && status(a, data).metadata.contentRevision == 3,
		"public Darwin root write exception preserves recorded set-ID bits");
	okay(a.truncate(data, owner, 4), "truncate actual bytes");
	check(read(a, data) == "ROOT" && nativeRead(f.root.fd(), "alias") == "ROOT" && status(a, data).metadata.contentRevision == 4 &&
		status(a, data).metadata.mode == 0766, "truncate participates in content and privilege revision accounting");
	okay(a.chmod(data, super, 06766), "restore before ordinary chown");
	okay(a.chown(data, owner, std::nullopt, 201), "owner same group change");
	check(status(a, alias).metadata.mode == 0766 && status(a, alias).metadata.contentRevision == 4,
		"ordinary ownership call clears set-ID without fabricating a data change");
	okay(a.chmod(data, super, 06766), "restore before root chown"); okay(a.chown(data, super, 202, 303), "root recorded chown");
	check(status(a, alias).metadata.uid == 202 && status(a, alias).metadata.gid == 303 && status(a, alias).metadata.mode == 06766 &&
		nativeStat(f.root.fd(), "file").st_uid == geteuid(), "root ownership policy changes shared record without native-owner remap");
	check(a.chmod(data, credentials(202, 303), 01755) == -EPERM, "nonroot regular-file sticky chmod refuses");
	okay(a.link(root, "symbol", root, "symbol-alias", owner), "link symlink itself");
	RecordedReference symbolAlias; okay(a.lookup(root, "symbol-alias", owner, symbolAlias), "new symlink alias");
	check(status(a, symbolAlias).key == sym.key && status(a, symlink).logicalLinks == 2 && nativeStat(f.root.fd(), "symbol").st_nlink == 3,
		"hardlinking a symlink adjusts managed accounting independently of hidden native alias");
	okay(a.rename(root, "file", root, "renamed", owner), "rename file");
	check(status(a, data).key == initial.key && read(a, data) == "ROOT", "rename preserves retained object and data reference");
	okay(a.rename(root, "renamed", root, "alias", owner), "same-object rename no-op");
	check(status(a, data).logicalLinks == 2 && nativeRead(f.root.fd(), "renamed") == "ROOT", "rename between hard aliases is a successful no-op");
	okay(a.remove(root, "renamed", owner, false), "unlink first alias"); okay(a.remove(root, "alias", owner, false), "unlink final managed alias");
	check(status(a, data).key == initial.key && status(a, data).logicalLinks == 0 && read(a, data) == "ROOT",
		"open-unlinked lifetime uses admitted retained object without handle re-encoding");
	okay(a.write(data, owner, 4, bytes("-held")), "write open-unlinked file");
	check(read(a, data) == "ROOT-held" && status(a, data).metadata.contentRevision == 5, "unlinked retained writes stay within revision accounting");
	RecordedReference replacement; okay(a.create(root, "alias", owner, Kind::Regular, 0600, "", DataAccess::ReadWrite, replacement), "reuse old name");
	check(status(a, replacement).key != initial.key && status(a, replacement).logicalLinks == 1 && read(a, data) == "ROOT-held",
		"name reuse creates a distinct native object while the retired object remains readable");
	require(fstat(nativeHeld.fd(), &observed) == 0, "observe retained unlinked file");
	auto retiredStatus = status(a, data);
	auto replacementStatus = status(a, replacement);
	check(backingMatches(retiredStatus, observed) && backingMatches(replacementStatus, nativeStat(f.root.fd(), "alias")) &&
		retiredStatus.key != replacementStatus.key && retiredStatus.nativeSize != replacementStatus.nativeSize &&
		retiredStatus.logicalLinks == 0 && replacementStatus.logicalLinks == 1,
		"backing observations follow retained identity across rename, unlink and name reuse");
	RecordedReference kept = data; data.reset();
	check(a.close() == -EBUSY && read(a, kept) == "ROOT-held", "copied internal reference retains the same open object");
	root.reset(); alias.reset(); symlink.reset(); symbolAlias.reset(); replacement.reset(); kept.reset();
	okay(a.close(), "data orderly close"); FilesystemAuthority resumed; okay(f.resume(resumed), "resume links");
	okay(resumed.root(root), "resumed root"); okay(resumed.lookup(root, "symbol", owner, symlink), "resumed symlink");
	check(status(resumed, symlink).logicalLinks == 2 && status(resumed, symlink).key == sym.key,
		"orderly restart preserves complete symlink identity and logical accounting");
	root.reset(); symlink.reset(); okay(resumed.close(), "resumed links close");
}
static void creationAndNamespace(const std::string& base) {
	Fixture f(base, "namespace"); FilesystemAuthority a; okay(f.admit(a), "namespace component");
	auto owner = credentials(); auto other = credentials(303, 404); auto super = credentials(0, 0);
	RecordedReference root, directory, child, file, symbol, target, empty;
	okay(a.root(root), "namespace root");
	okay(a.create(root, "dir", owner, Kind::Directory, 0777, "", DataAccess::Read, directory), "create directory");
	okay(a.create(directory, "child", owner, Kind::Directory, 0755, "", DataAccess::Read, child), "create nested directory");
	check(status(a, directory).metadata.uid == 101 && status(a, directory).metadata.gid == 42 && status(a, directory).metadata.mode == 0755 &&
		status(a, root).logicalLinks == 3 && status(a, directory).logicalLinks == 3 && status(a, child).logicalLinks == 2,
		"actual directory creation uses explicit parent GID, umask and logical subdirectory counts");
	okay(a.create(directory, "file", owner, Kind::Regular, 0000, "", DataAccess::ReadWrite, file), "create mode-zero regular");
	okay(a.write(file, owner, 0, bytes("created")), "write creation-granted object");
	check(status(a, file).metadata.gid == 42 && status(a, file).metadata.mode == 0 && nativeRead(f.root.fd(), "dir/file") == "created" &&
		(nativeStat(f.root.fd(), "dir/file").st_mode & 07777) == 0600, "creation grant remains usable while recorded mode zero does not change native backing");
	RecordedReference reopened;
	check(a.open(directory, "file", owner, DataAccess::Read, reopened) == -EACCES, "subsequent opens enforce recorded creation mode");
	okay(a.create(root, "symlink", owner, Kind::Symlink, 0777, "../literal-target", DataAccess::Read, symbol), "create literal symlink");
	std::string literal; check(a.readlink(symbol, literal) == 0 && literal == "../literal-target" && status(a, symbol).metadata.mode == 0777,
		"QUIRK: literal symlink creation has explicit fixed mode and never follows target");
	check(a.create(root, "symlink-bad-mode", owner, Kind::Symlink, 0700, "target", DataAccess::Read, target) == -EOPNOTSUPP,
		"unsupported symlink creation mode refuses explicitly");
	okay(a.create(root, "target", owner, Kind::Regular, 0600, "", DataAccess::ReadWrite, target), "replacement target");
	okay(a.write(target, owner, 0, bytes("old-target")), "populate retained target"); auto oldTarget = status(a, target).key;
	okay(a.rename(directory, "file", root, "target", owner), "replace existing regular");
	check(nativeRead(f.root.fd(), "target") == "created" && status(a, file).logicalLinks == 1 && status(a, target).logicalLinks == 0 &&
		read(a, target) == "old-target" && status(a, target).key == oldTarget, "atomic native replacement preserves separately retained old target");
	check(a.rename(root, "dir", child, "cycle", owner) == -EINVAL, "directory cannot be renamed beneath itself");
	check(a.remove(root, "dir", owner, true) == -ENOTEMPTY && a.link(root, "dir", root, "dir-hard", owner) == -EPERM,
		"nonempty rmdir and directory hard links refuse before mutation");
	okay(a.create(root, "empty", owner, Kind::Directory, 0755, "", DataAccess::Read, empty), "empty replacement directory");
	okay(a.rename(directory, "child", root, "empty", owner), "replace empty directory");
	check(status(a, empty).logicalLinks == 0 && status(a, directory).logicalLinks == 2 && status(a, root).logicalLinks == 4,
		"directory replacement changes both parents and retires old directory record");
	okay(a.remove(root, "empty", owner, true), "remove moved child");
	okay(a.chmod(directory, owner, 01777), "sticky directory");
	RecordedReference owned; okay(a.create(directory, "owned", owner, Kind::Regular, 0666, "", DataAccess::ReadWrite, owned), "sticky owned file");
	// Make the directory owned by a distinct identity so the unrelated actor
	// is neither directory owner nor target owner.
	okay(a.chown(directory, super, 202, std::nullopt), "sticky directory owner");
	check(a.remove(directory, "owned", other, false) == -EPERM && a.rename(directory, "owned", root, "stolen", other) == -EPERM,
		"sticky protection checks recorded directory and target owners");
	okay(a.remove(directory, "owned", owner, false), "sticky target owner unlink");
	check(status(a, owned).logicalLinks == 0, "sticky target owner can retire its own link");
	root.reset(); directory.reset(); child.reset(); file.reset(); symbol.reset(); target.reset(); empty.reset(); owned.reset(); reopened.reset();
	okay(a.close(), "namespace close");
}
static void readonlyOrdinals(const std::string& base) {
	Fixture f(base, "readonly-ordinals");
	f.file("first", "one"); f.alias("first", "alias"); f.file("second", "two");
	f.dir("directory"); f.symlink("literal", "first");
	FilesystemAuthority a; okay(f.admit(a, {}, volume(true)), "readonly ordinal authority");
	auto shared = a;
	check(a.bindReadonlyGuestDevice(0) == -EINVAL && FilesystemAuthority().bindReadonlyGuestDevice(87) == -EBADF,
		"invalid assignment and empty authority are refused");
	const ReadonlyGuestStatPolicy policy{ReadonlyGuestStatSource::BackingObservation, 0, 73};
	const ReadonlyGuestStatPolicy invalid{static_cast<ReadonlyGuestStatSource>(0), 0, 73};
	check(shared.bindReadonlyGuestDevice(-87, invalid) == -EINVAL,
		"invalid reporting policy does not assign the device");
	okay(shared.bindReadonlyGuestDevice(-87, policy), "explicit device and policy shared by authority copies");
	RecordedReference root; okay(a.root(root), "ordinal root");
	std::vector<RecordedStatus> distinct{status(a, root)};
	for (const char* name : {"first", "second", "directory", "literal"}) {
		RecordedReference object; okay(a.lookup(root, name, credentials(), object), "ordinal member");
		distinct.push_back(status(a, object));
	}
	RecordedReference alias; okay(a.lookup(root, "alias", credentials(), alias), "ordinal hard alias");
	auto aliasStatus = status(a, alias);
	check(aliasStatus.key == distinct[1].key && aliasStatus.readOnlyObjectOrdinal &&
		aliasStatus.readOnlyObjectOrdinal == distinct[1].readOnlyObjectOrdinal,
		"hard aliases share one ordinal and complete key");
	std::sort(distinct.begin(), distinct.end(), [](const auto& left, const auto& right) {
		return left.key < right.key;
	});
	bool ordered = true;
	for (size_t i = 0; i < distinct.size(); ++i)
		ordered = ordered && distinct[i].readOnlyObjectOrdinal == std::optional<uint64_t>(i + 1);
	check(ordered, "read-only ordinal is the nonzero rank in the complete canonical key set");
	bool sharedDevice = true;
	for (const auto& observed : distinct)
		sharedDevice = sharedDevice && observed.readOnlyGuestIdentity &&
			observed.readOnlyGuestIdentity->device == -87 &&
			observed.readOnlyGuestIdentity->fileId == *observed.readOnlyObjectOrdinal;
	check(sharedDevice && aliasStatus.readOnlyGuestIdentity &&
		aliasStatus.readOnlyGuestIdentity->device == -87 &&
		aliasStatus.readOnlyGuestIdentity->fileId == *aliasStatus.readOnlyObjectOrdinal,
		"one explicitly bound device covers every object; alias file ID comes from the canonical ordinal");
	check(a.bindReadonlyGuestDevice(-87) == 0 && a.bindReadonlyGuestDevice(-87, policy) == 0 &&
		shared.bindReadonlyGuestDevice(88) == -EBUSY &&
		shared.bindReadonlyGuestDevice(-87, {ReadonlyGuestStatPolicy{ReadonlyGuestStatSource::BackingObservation, 0, 74}}) == -EBUSY &&
		status(a, root).readOnlyGuestIdentity->device == -87,
		"shared authority assignment is idempotent and cannot be replaced");
	check(a.remove(root, "first", credentials(), false) == -EROFS &&
		status(a, alias).readOnlyObjectOrdinal == aliasStatus.readOnlyObjectOrdinal,
		"refused mutation leaves read-only identity unchanged");
	check(aliasStatus.readOnlyGuestStatPolicy && *aliasStatus.readOnlyGuestStatPolicy == policy &&
		aliasStatus.backing && aliasStatus.backing->birthStatus &&
		((*aliasStatus.backing->birthStatus == 0) == aliasStatus.backing->birthTime.has_value()),
		"policy-bound status preserves actual birth availability without a ctime fallback");
	root.reset(); alias.reset(); okay(a.close(), "ordinal close");
	check(shared.bindReadonlyGuestDevice(-87) == -EBADF, "closed authority cannot assign a device");
	FilesystemAuthority resumed; okay(f.resume(resumed, {}, volume(true)), "resume exact ordinal set");
	okay(resumed.root(root), "unassigned resumed root");
	check(!status(resumed, root).readOnlyGuestIdentity &&
		resumed.bindReadonlyGuestDevice(-87) == -EBUSY,
		"resume does not persist the device or allow assignment with a live reference");
	root.reset();
	check(resumed.bindReadonlyGuestDevice(-87) == -EBUSY,
		"retiring references does not reopen the initial device-assignment boundary");
	okay(resumed.close(), "close observed unassigned authority");
	okay(f.resume(resumed, {}, volume(true)), "new exact authority for explicit device assignment");
	okay(resumed.bindReadonlyGuestDevice(-87), "explicit resumed assignment");
	okay(resumed.root(root), "resumed ordinal root");
	okay(resumed.lookup(root, "alias", credentials(), alias), "resumed alias");
	auto again = status(resumed, alias);
	check(again.key == aliasStatus.key && again.readOnlyObjectOrdinal == aliasStatus.readOnlyObjectOrdinal &&
		again.readOnlyGuestIdentity && again.readOnlyGuestIdentity->device == -87 &&
		again.readOnlyGuestIdentity->fileId == aliasStatus.readOnlyGuestIdentity->fileId,
		"exact resumed set with explicitly reassigned device preserves the alias reporting identity");
	check(!again.readOnlyGuestStatPolicy && again.backing && !again.backing->birthStatus &&
		resumed.bindReadonlyGuestDevice(-87, policy) == -EBUSY,
		"policy is neither persisted nor added after first reference issuance");
	root.reset(); alias.reset(); okay(resumed.close(), "resumed ordinal close");
}
static void readonlyAndForeign(const std::string& base) {
	Fixture f(base, "readonly"); f.file("file", "native"); FilesystemAuthority a; okay(f.admit(a, {}, volume(true)), "read-only component");
	okay(a.bindReadonlyGuestDevice(91), "foreign refusal fixture device");
	RecordedReference root, file, output; okay(a.root(root), "read-only root"); okay(a.lookup(root, "file", credentials(), file), "read-only file");
	check(a.open(root, "file", credentials(), DataAccess::Write, output) == -EROFS && a.access(root, "file", credentials(), W_OK) == -EROFS,
		"immutable read-only configuration bounds access and data opening");
	check(a.chmod(file, credentials(), 0600) == -EROFS && a.chown(file, credentials(), std::nullopt, 201) == -EROFS &&
		a.create(root, "new", credentials(), Kind::Regular, 0600, "", DataAccess::ReadWrite, output) == -EROFS &&
		a.link(root, "file", root, "alias", credentials()) == -EROFS && a.rename(root, "file", root, "renamed", credentials()) == -EROFS &&
		a.remove(root, "file", credentials(), false) == -EROFS, "read-only component refuses every record/namespace mutation class");
	Fixture other(base, "foreign"); FilesystemAuthority b; okay(other.admit(b), "foreign component"); RecordedReference foreign; okay(b.root(foreign), "foreign root");
	RecordedStatus unchanged = status(a, file); unchanged.logicalLinks = 777;
	const auto prior = unchanged;
	const auto native = nativeStat(f.root.fd(), "file");
	check(a.status(foreign, unchanged) == -EBADF && unchanged.logicalLinks == 777 &&
		unchanged.key == prior.key && unchanged.metadata == prior.metadata &&
		unchanged.readOnlyObjectOrdinal == prior.readOnlyObjectOrdinal &&
		unchanged.readOnlyGuestIdentity && prior.readOnlyGuestIdentity &&
		unchanged.readOnlyGuestIdentity->device == prior.readOnlyGuestIdentity->device &&
		unchanged.readOnlyGuestIdentity->fileId == prior.readOnlyGuestIdentity->fileId &&
		backingMatches(unchanged, native) &&
		a.lookup(foreign, "file", credentials(), output) == -EBADF,
		"references cannot cross component authority despite equal configured volume IDs");
	root.reset(); file.reset(); okay(a.close(), "read-only close");
	FilesystemAuthority wrong; check(f.resume(wrong, {}, volume(false)) == -ESTALE, "restart cannot change immutable read-only mount-generation policy");
	foreign.reset(); okay(b.close(), "foreign close");
}
static void mutationFailures(const std::string& base) {
	{
		Fixture f(base, "explicit-sync"); f.file("file", "original");
		struct SyncFault : OneFault {
			bool interrupted = false;
			int at(FaultPoint point) noexcept override {
				if (interrupted && point == FaultPoint::NativeSync) {
					interrupted = false;
					return -EINTR;
				}
				return OneFault::at(point);
			}
		};
		auto fault = std::make_shared<SyncFault>(); FilesystemAuthority a;
		okay(f.admit(a, fault), "file sync component");
		RecordedReference root, name, file;
		okay(a.root(root), "sync root");
		okay(a.lookup(root, "file", credentials(), name), "sync lookup");
		check(a.syncFile(root) == -EBADF && a.syncFile(name) == -EBADF, "sync requires a regular data handle");
		okay(a.open(root, "file", credentials(), DataAccess::ReadWrite, file), "sync data handle");
		okay(a.write(file, credentials(), 0, bytes("changed!")), "write before explicit sync");
		fault->interrupted = true;
		check(a.syncFile(file) == -EINTR && a.syncFile(file) == 0, "interrupted explicit sync allows caller retry");
		fault->arm(FaultPoint::NativeSync);
		check(a.syncFile(file) == -EIO && fault->hits == 1 && a.syncFile(file) == -EUCLEAN &&
			a.close() == -EUCLEAN, "delayed sync failure prevents clean shutdown");
	}
	const std::pair<FaultPoint, const char*> points[] = {{FaultPoint::BeforeNativeMutation, "before-native"}, {FaultPoint::NativeSync, "native-sync"},
		{FaultPoint::AfterNativeMutation, "after-native"}, {FaultPoint::RecordWrite, "record-write"}, {FaultPoint::RecordWritten, "record-written"},
		{FaultPoint::RecordSync, "record-sync"}, {FaultPoint::RecordRename, "record-rename"}, {FaultPoint::RecordRenamed, "record-renamed"}, {FaultPoint::StoreSync, "store-sync"}};
	for (auto point : points) {
		Fixture f(base, std::string("mutation-") + point.second); f.file("file", "original");
		auto fault = std::make_shared<OneFault>(); FilesystemAuthority a; okay(f.admit(a, fault), "mutation failure component");
		RecordedReference root, file, absent; okay(a.root(root), "failure root"); okay(a.open(root, "file", credentials(), DataAccess::ReadWrite, file), "failure retained file");
		fault->arm(point.first); int error = a.write(file, credentials(), 0, bytes("changed!"));
		check(error == -EIO && fault->hits == 1 && a.state() == ComponentState::Poisoned, std::string("actual write failure withdraws authority: ") + point.second);
		RecordedStatus old{}; old.logicalLinks = 777; std::vector<uint8_t> oldBytes{99}; std::string oldLink = "unchanged";
		check(a.status(file, old) == -EUCLEAN && old.logicalLinks == 777 && !old.backing && a.read(file, 0, 10, oldBytes) == -EUCLEAN && oldBytes == std::vector<uint8_t>({99}) &&
			a.lookup(root, "file", credentials(), absent) == -EUCLEAN && a.readlink(file, oldLink) == -EUCLEAN && oldLink == "unchanged" &&
			a.access(root, "file", credentials(), R_OK) == -EUCLEAN && a.write(file, credentials(), 0, bytes("more")) == -EUCLEAN && a.close() == -EUCLEAN,
			std::string("poisoned instance refuses reads, mutations and clean close: ") + point.second);
		check(nativeRead(f.root.fd(), "file") == (point.first == FaultPoint::BeforeNativeMutation ? "original" : "changed!"),
			std::string("native side effect receipt is preserved without rollback claims: ") + point.second);
		root.reset(); file.reset(); a = FilesystemAuthority(); FilesystemAuthority resumed;
		check(f.resume(resumed) == -EUCLEAN, std::string("active or partial checkpoint cannot resume after write failure: ") + point.second);
	}
	Fixture f(base, "create-failure"); auto fault = std::make_shared<OneFault>(); FilesystemAuthority a; okay(f.admit(a, fault), "create failure component");
	RecordedReference root, output; okay(a.root(root), "create failure root"); output = root; fault->arm(FaultPoint::NativeSync);
	check(a.create(root, "new", credentials(), Kind::Regular, 0600, "", DataAccess::ReadWrite, output) == -EIO && a.state() == ComponentState::Poisoned,
		"failed creation withdraws component and preserves publication residue");
	struct stat pending{}; check(fstatat(f.stage.fd(), "pending", &pending, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(pending.st_mode) &&
		fstatat(f.root.fd(), "new", &pending, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT,
		"staged object remains owned and unpublished on early failure");
	Fixture independent(base, "instance-isolation"); FilesystemAuthority other; okay(independent.admit(other), "independent component");
	RecordedReference otherRoot; check(other.root(otherRoot) == 0 && other.state() == ComponentState::ActiveDevelopment,
		"per-instance failure injection does not affect another component");
	otherRoot.reset(); okay(other.close(), "independent close");
}
static void closeFailures(const std::string& base) {
	for (auto point : {FaultPoint::RecordRename, FaultPoint::RecordRenamed, FaultPoint::StoreSync}) {
		Fixture f(base, "close-disposition"); f.file("file", "original"); auto fault = std::make_shared<OneFault>(); FilesystemAuthority a;
		okay(f.admit(a, fault), "close failure component"); RecordedReference root, file;
		okay(a.root(root), "close failure root"); okay(a.open(root, "file", credentials(), DataAccess::ReadWrite, file), "close failure file");
		okay(a.write(file, credentials(), 0, bytes("committed")), "successful data commit preceding close failure");
		root.reset(); file.reset(); fault->arm(point); int result = a.close(); bool renamed = point != FaultPoint::RecordRename;
		check(result == -EIO && a.state() == ComponentState::Poisoned && a.closeStatus() == (renamed ? CloseStatus::IndeterminateAfterRename : CloseStatus::FailedBeforeRename),
			renamed ? "after-clean-rename failure reports indeterminate acknowledgement, never confirmed close" : "before-clean-rename failure reports unavailable checkpoint");
		check(a.root(root) == -EUCLEAN && a.close() == -EUCLEAN, "failed close withdraws all live authoritative operations");
		a = FilesystemAuthority(); FilesystemAuthority resumed; int resume = f.resume(resumed);
		if (renamed) {
			check(resume == 0, "explicit development resume may revalidate observed coherent clean checkpoint after lost acknowledgement");
			okay(resumed.root(root), "acknowledgement resumed root"); okay(resumed.open(root, "file", credentials(), DataAccess::Read, file), "acknowledgement resumed file");
			check(read(resumed, file) == "committed" && status(resumed, file).metadata.contentRevision == 2,
				"previous successful data synchronization matches observed clean record");
			root.reset(); file.reset(); okay(resumed.close(), "revalidated close");
		} else check(resume == -EUCLEAN, "failed pre-rename close cannot be reinterpreted as an orderly checkpoint");
	}
}
static int resumeChild(const char* path) {
	FD directory(open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); require(directory.fd() >= 0, "child fixture");
	FD data(openat(directory.fd(), "data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	FD stage(openat(directory.fd(), "stage", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	FD store(openat(directory.fd(), "store", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	FilesystemAuthority a; okay(FilesystemAuthority::resumeDevelopment(data.fd(), stage.fd(), store.fd(), volume(), {}, a), "new-process explicit resume");
	RecordedReference root, file; okay(a.root(root), "child root"); okay(a.open(root, "persisted", credentials(), DataAccess::Read, file), "child file");
	auto value = status(a, file);
	check(read(a, file) == "persistent-bytes" && value.metadata.uid == 101 && value.metadata.gid == 42 && value.metadata.contentRevision == 2 && value.logicalLinks == 2,
		"fresh executable revalidates native keys and persistent data/metadata/edges");
	root.reset(); file.reset(); okay(a.close(), "new-process confirmed close"); return finish("filesystem independent resume");
}
static void restartAndExternalMismatch(const std::string& base) {
	Fixture f(base, "process-restart"); FilesystemAuthority a; okay(f.admit(a), "restart component"); RecordedReference root, file;
	okay(a.root(root), "restart root"); okay(a.create(root, "persisted", credentials(), Kind::Regular, 0644, "", DataAccess::ReadWrite, file), "restart create");
	okay(a.write(file, credentials(), 0, bytes("persistent-bytes")), "restart write"); okay(a.link(root, "persisted", root, "alias", credentials()), "restart alias");
	root.reset(); file.reset(); okay(a.close(), "restart confirmed close");
	pid_t child = fork(); require(child >= 0, "bounded exec child");
	if (!child) { alarm(10); execl(executable.c_str(), executable.c_str(), "--resume", f.path.c_str(), nullptr); _exit(127); }
	int status = 0; pid_t result; do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
	check(result == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, "orderly restart works without prior process memory or descriptors");
	{
		auto changed = volume(); changed.generation[1] = 1; FilesystemAuthority denied;
		check(f.resume(denied, {}, changed) == -ESTALE, "different generation cannot reuse persisted authority");
	}
	{
		Fixture dirty(base, "unclean-destruction"); { FilesystemAuthority active; okay(dirty.admit(active), "dirty active fixture"); }
		FilesystemAuthority denied; check(dirty.resume(denied) == -EUCLEAN, "ordinary destruction never fabricates a clean shutdown");
	}
	{
		Fixture replaced(base, "name-replacement"); replaced.file("file", "before"); FilesystemAuthority active; okay(replaced.admit(active), "mismatch component");
		RecordedReference baseRef, original, output; okay(active.root(baseRef), "mismatch root"); okay(active.lookup(baseRef, "file", credentials(), original), "mismatch original");
		require(renameat(replaced.root.fd(), "file", replaced.hidden.fd(), "old") == 0, "deliberate unsupported native replacement");
		FD replacement(openat(replaced.root.fd(), "file", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600)); require(replacement.fd() >= 0, "replacement native file");
		check(active.lookup(baseRef, "file", credentials(), output) == -ESTALE && active.state() == ComponentState::Poisoned,
			"observed out-of-band name replacement withdraws authority rather than relabeling new object");
		RecordedStatus ignored{}; check(active.status(original, ignored) == -EUCLEAN, "mismatch also withdraws retained-record reads");
	}
	{
		Fixture extra(base, "restart-extra"); FilesystemAuthority active; okay(extra.admit(active), "extra graph component"); okay(active.close(), "extra graph close");
		extra.file("unknown", "outside-record"); FilesystemAuthority denied;
		check(extra.resume(denied) == -ESTALE, "restart scans every native name instead of validating only recorded names");
	}
	{
		Fixture replaced(base, "restart-root"); FilesystemAuthority active; okay(replaced.admit(active), "root change component"); okay(active.close(), "root change close");
		require(renameat(replaced.directory.fd(), "data", replaced.directory.fd(), "old-data") == 0 && mkdirat(replaced.directory.fd(), "data", 0700) == 0, "replace root after clean close");
		FD replacement(openat(replaced.directory.fd(), "data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); FilesystemAuthority denied;
		check(FilesystemAuthority::resumeDevelopment(replacement.fd(), replaced.stage.fd(), replaced.store.fd(), volume(), {}, denied) == -ESTALE,
			"same path and empty graph cannot substitute for persisted full root identity");
	}
}
static void serialWrites(const std::string& base) {
	Fixture f(base, "serialized-writes"); f.file("file", "........"); FilesystemAuthority a; okay(f.admit(a), "serialized component");
	RecordedReference root, file; okay(a.root(root), "serialized root"); okay(a.open(root, "file", credentials(), DataAccess::ReadWrite, file), "serialized file");
	int one = -1, two = -1;
	std::thread first([&] { one = a.write(file, credentials(), 0, bytes("AAAA")); });
	std::thread second([&] { two = a.write(file, credentials(), 4, bytes("BBBB")); });
	first.join(); second.join();
	check(one == 0 && two == 0 && read(a, file) == "AAAABBBB" && status(a, file).metadata.contentRevision == 3,
		"volume lock serializes actual writes with record revisions");
	root.reset(); file.reset(); okay(a.close(), "serialized close");
}
int main(int argc, char** argv) {
	if (argc == 4 && !strcmp(argv[1], "--reserve-device")) {
        std::shared_ptr<GuestDeviceReservation> claim;
        int expected = !strcmp(argv[3], "denied") ? -EBUSY : 0;
        return GuestDeviceReservation::acquire(static_cast<int32_t>(strtol(argv[2], nullptr, 10)), claim) == expected ? 0 : 1;
    }
    require((argc == 2 || (argc == 3 && !strcmp(argv[1], "--resume"))) && geteuid() != 0,
		"ordinary private-directory invocation"); alarm(60); executable = argv[0];
	try {
		if (argc == 3) return resumeChild(argv[2]);
		mountInventoryParser(); auto device = readonlyGuestDeviceNamespace(); sharedDeviceNamespace(device); nativeCapability(argv[1]); admission(argv[1]); permissions(argv[1]); dataAndLinks(argv[1]);
		restartOwners(argv[1], device); writableFileNumbers(argv[1], device); splitWritableAlias(argv[1]); creationAndNamespace(argv[1]);
		readonlyOrdinals(argv[1]); readonlyAndForeign(argv[1]); mutationFailures(argv[1]); closeFailures(argv[1]); restartAndExternalMismatch(argv[1]); serialWrites(argv[1]);
	} catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
	return finish("filesystem authority actual-native component");
}
