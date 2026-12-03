#include <darlingserver/image-generation.hpp>
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/filesystem-path-resolver.hpp>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <new>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/resource.h>
#include <unistd.h>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;
static thread_local bool failNextAllocation, allocationFailureObserved;
__attribute__((noinline)) void* operator new(std::size_t size) {
	if (failNextAllocation) {
		failNextAllocation = false; allocationFailureObserved = true;
		throw std::bad_alloc();
	}
	if (void* memory = std::malloc(size ? size : 1)) return memory;
	throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* memory) noexcept { std::free(memory); }
__attribute__((noinline)) void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }
static unsigned passed, failed;
static void check(bool value, const char* label) {
	std::printf("%s: %s\n", value ? "PASS" : "FAIL", label);
	value ? ++passed : ++failed;
}
static void require(bool value, const char* label) { if (!value) throw std::runtime_error(label); }
static FD directory(const std::string& path) {
	FD value(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
	require(value.fd() >= 0, "open test directory"); return value;
}
static FD createDirectory(int parent, const char* name) {
	require(mkdirat(parent, name, 0700) == 0, "create private test directory");
	FD value(openat(parent, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
	require(value.fd() >= 0, "open private test directory"); return value;
}
static ComponentVolume configuration(const std::string& id, Records::NativeHandleProfile profile) {
	ComponentVolume config{{}, {}, true, profile}; config.volume[0] = 17;
	std::copy(id.begin(), id.end(), config.generation.begin()); return config;
}
static OperationCredentials credentials(uint32_t uid = 124, uint32_t gid = 457) {
	return {uid, uid, gid, gid, {}, 0022};
}
static void rewrite(int generation, const char* path, const char* data) {
	FD fd(openat(generation, path, O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW));
	require(fd.fd() >= 0, "ordinary caller opens its own development input for negative control");
	size_t length = std::char_traits<char>::length(data);
	require(write(fd.fd(), data, length) == static_cast<ssize_t>(length), "rewrite development input");
}
class Fault : public Records::Faults {
	int _generation;
	Records::FaultPoint _point;
	bool _change, _called = false, _enabled = true;
public:
	Fault(int generation, Records::FaultPoint point, bool change): _generation(generation), _point(point), _change(change) {}
	int at(Records::FaultPoint point) noexcept override {
		if (point != _point || _called || !_enabled) return 0;
		_called = true;
		if (!_change) return -EIO;
		FD fd(openat(_generation, "tree/bin/tool", O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW));
		if (fd.fd() < 0 || write(fd.fd(), "changed after record publication", 32) != 32) return -EIO;
		return 0;
	}
	bool called() const { return _called; }
	void enable(bool value) { _enabled = value; }
};
static Records::Snapshot snapshot(int store) {
	Records::Store opened; require(Records::Store::openAt(store, false, {}, opened) == 0, "read resulting private record store");
	Records::Snapshot value; require(opened.read(value) == 0, "decode resulting actual snapshot"); return value;
}
class CloseAllocationFault : public Records::Faults {
	bool _enabled = false, _called = false;
public:
	int at(Records::FaultPoint point) noexcept override {
		if (_enabled && !_called && point == Records::FaultPoint::RecordRenamed) {
			_called = true; failNextAllocation = true;
		}
		return 0;
	}
	void enable() { _enabled = true; }
	bool called() const { return _called; }
};
static void closeAllocation(int gen, const std::string& id, int base) {
	PublishedGeneration image;
	require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "load allocation-boundary input");
	FD stage = createDirectory(base, "stage"), store = createDirectory(base, "records");
	auto config = configuration(id, Records::NativeHandleProfile::IdentityOnly);
	auto fault = std::make_shared<CloseAllocationFault>(); FilesystemAuthority authority;
	require(FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume,
		config.handleProfile, fault, authority) == 0, "construct before close allocation failure");
	// Store::publish performs no C++ allocation after RecordRenamed; its next
	// allocating operation is the retained generation's post-publication verify.
	fault->enable(); allocationFailureObserved = false;
	int result = authority.close();
	bool consumed = allocationFailureObserved && !failNextAllocation;
	failNextAllocation = false;
	check(fault->called() && consumed, "actual clean record replacement precedes the injected verification allocation failure");
	check(result == -ENOMEM, "post-publication allocation failure reports ENOMEM");
	check(authority.state() == ComponentState::Poisoned, "post-publication allocation failure poisons the authority");
	check(authority.closeStatus() == CloseStatus::IndeterminateAfterRename,
		"post-publication allocation failure preserves the observed close boundary");
	authority = {};
	auto persisted = snapshot(store.fd());
	check(persisted.clean && persisted.readOnly && persisted.generation == config.generation && persisted.volume == config.volume,
		"allocation failure and destruction retain the already replaced clean snapshot");
	check(image.revalidate() == 0, "allocation injection leaves the published generation unchanged");
}
static void run(int gen, const std::string& id, int base, Records::NativeHandleProfile profile) {
	PublishedGeneration image;
	require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "load actual publisher result");
	check(image && image.identifier() == id && image.entryCount() == 7 && image.revalidate() == 0,
		"complete input retains exact publisher ID, declarations and actual objects");
	auto originalHash = image.manifestDigest();
	check(PublishedGeneration::readDevelopmentAt(gen, std::string(32, 'z'), image) == -EINVAL && image.manifestDigest() == originalHash,
		"invalid expected ID preserves a prior retained output");
	auto different = id; different[0] = different[0] == 'a' ? 'b' : 'a';
	check(PublishedGeneration::readDevelopmentAt(gen, different, image) == -ESTALE && image.identifier() == id,
		"other explicit generation ID cannot select a lookalike input");
	FD stage = createDirectory(base, "stage"), store = createDirectory(base, "records");
	auto config = configuration(id, profile); FilesystemAuthority authority;
	check(FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume,
		static_cast<Records::NativeHandleProfile>(0), {}, authority) == -EINVAL,
		"invalid profile refuses before record creation");
	check(FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(), {}, profile, {}, authority) == -EINVAL,
		"volume identity is independent, explicit and nonzero");
	int status = FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, profile, {}, authority);
	if (status) { std::fprintf(stderr, "BLOCKED: actual generation authority returned %d; no native handle stand-in\n", status); std::exit(2); }
	check(authority.state() == ComponentState::ActiveDevelopment && FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP,
		"actual typed construction remains development-only");
	image = {};
	{
		PathContext context; require(PathContext::create(authority, context) == 0, "create joined path context");
		PathResolver resolver(context); RecordedReference file, alias, output;
		auto owner = credentials(), root = credentials(0, 0);
		require(resolver.open("/bin/tool", owner, DataAccess::Read, PathFinalSymlink::Follow, file) == 0, "open published payload through authority");
		PathSelection selected;
		require(resolver.resolve("/bin/tool-alias", owner, {PathFinalSymlink::Retain}, selected) == 0, "resolve published alias");
		alias = selected.object;
		RecordedStatus value{}, aliasValue{};
		require(authority.status(file, value) == 0 && authority.status(alias, aliasValue) == 0, "read published records");
		check(value.key == aliasValue.key && value.logicalLinks == 2 && value.metadata.uid == 124 && value.metadata.gid == 457 &&
			value.metadata.mode == 06755 && value.metadata.contentRevision == 1,
			"explicit aliased guest metadata binds one actual opaque object");
		check(value.key.generation == config.generation && value.key.volume == config.volume && value.key.handleProfile == profile,
			"key uses canonical 32 ASCII generation bytes and separate requested volume/profile");
		std::vector<uint8_t> bytes;
		check(authority.read(file, 0, 4096, bytes) == 0 && std::string(bytes.begin(), bytes.end()) == "fixed installed executable bytes\n",
			"retained input survives wrapper release and supplies actual published payload bytes");
		struct stat native{}; require(fstatat(gen, "tree/bin/tool", &native, AT_SYMLINK_NOFOLLOW) == 0, "observe native backing");
		check(native.st_uid == geteuid() && (native.st_mode & 07777) == 0600,
			"native private projection remains separate from guest owner and set-ID mode");
		check(resolver.open("/private/config", owner, DataAccess::Read, PathFinalSymlink::Follow, output) == -EACCES &&
			resolver.open("/private/config", root, DataAccess::Read, PathFinalSymlink::Follow, output) == 0,
			"recorded mode-zero data denies ordinary guest access and supports the internal guest-root read policy");
		std::string target;
		check(resolver.readlink("/link", owner, target) == 0 && target == "../literal-host-export/../target",
			"published symlink text is literal and grants no host export");
		check(resolver.open("/bin/tool", root, DataAccess::Write, PathFinalSymlink::Follow, output) == -EROFS,
			"read-only generation never opens a writable data route");
		check(authority.write(file, root, 0, {'x'}) == -EBADF && authority.truncate(file, root, 0) == -EBADF &&
			resolver.truncate("/bin/tool", root, 0, PathFinalSymlink::Follow) == -EROFS,
			"recorded write and truncate refuse on the published tree");
		check(authority.chmod(file, root, 0600) == -EROFS && authority.chown(file, root, 0, 0) == -EROFS,
			"recorded ownership and mode mutation refuse on the published tree");
		check(resolver.create("/new", root, Records::Kind::Regular, 0600, "", DataAccess::ReadWrite, output) == -EROFS,
			"pathname create cannot mutate the generation");
		check(resolver.link("/bin/tool", nullptr, "/new", nullptr, root, PathFinalSymlink::Retain) == -EROFS &&
			resolver.rename("/bin/tool", nullptr, "/new", nullptr, root) == -EROFS && resolver.remove("/bin/tool", root, false) == -EROFS,
			"retained link, rename and remove cannot mutate the generation");
		check(authority.close() == -EBUSY, "live pathname and open-object references prevent premature close");
	}
	check(authority.close() == 0 && authority.closeStatus() == CloseStatus::Confirmed, "orderly close revalidates the retained generation and publishes its checkpoint");
	auto persisted = snapshot(store.fd());
	check(persisted.readOnly && persisted.clean && persisted.generation == config.generation && persisted.handleProfile == profile,
		"actual persisted snapshot retains read-only policy and exact requested identity domains");
	require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "reload unchanged publisher result");
	FilesystemAuthority second;
	check(FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, profile, {}, second) == -EUCLEAN,
		"fresh-only generation constructor cannot silently resume an existing record store");
}
static void boundary(int gen, const std::string& id, int base, const std::string& scenario) {
	PublishedGeneration image; require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "load negative input before alteration");
	FD stage = createDirectory(base, "stage"), store = createDirectory(base, "records");
	auto config = configuration(id, Records::NativeHandleProfile::IdentityOnly); FilesystemAuthority authority;
	std::shared_ptr<Fault> fault;
	if (scenario == "before") rewrite(gen, "tree/bin/tool", "changed before authority construction");
	else if (scenario == "tree-substitution") {
		require(renameat(gen, "tree", gen, "old-tree") == 0 && mkdirat(gen, "tree", 0700) == 0, "substitute named tree after reader capture");
	} else if (scenario == "close-after-publication") {
		fault = std::make_shared<Fault>(gen, Records::FaultPoint::RecordRenamed, true);
		fault->enable(false);
	} else if (scenario != "close-change") {
		bool after = scenario == "after-publication" || scenario == "record-renamed-error";
		fault = std::make_shared<Fault>(gen, after ? Records::FaultPoint::RecordRenamed : Records::FaultPoint::RecordWrite,
			scenario == "after-publication");
	}
	int result = FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, config.handleProfile, fault, authority);
	if (scenario == "close-change" || scenario == "close-after-publication") {
		require(result == 0, "construct before close boundary alteration");
		bool after = scenario == "close-after-publication";
		if (after) fault->enable(true); else rewrite(gen, "tree/bin/tool", "changed before close");
		check(authority.close() == -ESTALE && authority.state() == ComponentState::Poisoned &&
			authority.closeStatus() == (after ? CloseStatus::IndeterminateAfterRename : CloseStatus::FailedBeforeRename),
			"changed development input poisons close and preserves the observed record-publication boundary");
	} else {
		check(result < 0 && authority.state() == ComponentState::Closed, "failed binding never exposes a fresh authority");
		if (fault) check(fault->called(), "the actual selected record-publication boundary executed");
	}
	struct stat record{}; bool exists = fstatat(store.fd(), "records", &record, AT_SYMLINK_NOFOLLOW) == 0;
	bool published = scenario == "after-publication" || scenario == "record-renamed-error" || scenario == "close-change" || scenario == "close-after-publication";
	check(exists == published, "failure retains exactly the observed publication state without guessed cleanup");
	if (scenario == "close-after-publication") {
		check(fault->called(), "source change executed after the actual clean record replacement");
		authority = {};
		check(snapshot(store.fd()).clean, "uncertain close retains the already replaced clean snapshot without claiming typed resume");
	} else if (published && scenario != "close-change") {
		check(!snapshot(store.fd()).clean, "post-publication failure retains an active checkpoint");
		FD tree(openat(gen, "tree", O_RDONLY | O_DIRECTORY | O_CLOEXEC)); FilesystemAuthority retry;
		check(FilesystemAuthority::resumeDevelopment(tree.fd(), stage.fd(), store.fd(), config, {}, retry) == -EUCLEAN,
			"generic development resume also refuses the unfinished initial publication");
	}
}
static void exhausted(int gen, const std::string& id) {
	PublishedGeneration original;
	require(PublishedGeneration::readDevelopmentAt(gen, id, original) == 0, "retain earlier successful output");
	auto hash = original.manifestDigest();
	int highest = 0, before = 0;
	for (int fd = 0; fd < 256; ++fd) if (fcntl(fd, F_GETFD) >= 0) { highest = fd; ++before; }
	struct rlimit saved{}; require(getrlimit(RLIMIT_NOFILE, &saved) == 0, "read descriptor bound");
	auto limited = saved; limited.rlim_cur = std::min<rlim_t>(saved.rlim_cur, highest + 6);
	require(setrlimit(RLIMIT_NOFILE, &limited) == 0, "limit actual descriptor allocation");
	int result = PublishedGeneration::readDevelopmentAt(gen, id, original);
	require(setrlimit(RLIMIT_NOFILE, &saved) == 0, "restore descriptor bound");
	int after = 0;
	for (int fd = 0; fd < 256; ++fd) if (fcntl(fd, F_GETFD) >= 0) ++after;
	check((result == -EMFILE || result == -ENFILE) && original.identifier() == id && original.manifestDigest() == hash && original.revalidate() == 0,
		"actual mid-capture descriptor exhaustion preserves prior output without incomplete fallback");
	PublishedGeneration retry;
	check(before == after && PublishedGeneration::readDevelopmentAt(gen, id, retry) == 0,
		"failed partial capture releases its temporary descriptors");
}
int main(int argc, char** argv) {
	try {
		require(argc >= 4, "usage: test read|run|boundary GENERATION ID [WORK PROFILE|SCENARIO]");
		FD generation = directory(argv[2]); std::string command = argv[1], id = argv[3];
		if (command == "read") {
			PublishedGeneration input; int result = PublishedGeneration::readDevelopmentAt(generation.fd(), id, input);
			std::printf("RESULT: %d\n", result); return 0;
		}
		require(argc == 6, "work and profile/scenario required"); FD base = directory(argv[4]);
		if (command == "run") run(generation.fd(), id, base.fd(), static_cast<Records::NativeHandleProfile>(std::atoi(argv[5])));
		else if (command == "boundary") boundary(generation.fd(), id, base.fd(), argv[5]);
		else if (command == "close-allocation") closeAllocation(generation.fd(), id, base.fd());
		else if (command == "exhaust") exhausted(generation.fd(), id);
		else throw std::runtime_error("unknown test command");
		std::printf("RESULT: %u passed, %u failed\n", passed, failed); return failed ? 1 : 0;
	} catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
}
