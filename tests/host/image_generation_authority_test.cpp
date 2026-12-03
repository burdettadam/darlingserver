#include <darlingserver/image-generation.hpp>
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/filesystem-path-resolver.hpp>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits>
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
// Observe requests while forwarding every call to the actual native API.
// No successful native key or generation admission is synthesized.
static unsigned nativeCaptures, successfulNativeCaptures;
static void (*successfulCaptureHook)(int) noexcept = nullptr;
extern "C" int __real_name_to_handle_at(int, const char*, struct file_handle*, int*, int);
extern "C" int __wrap_name_to_handle_at(int directory, const char* path, struct file_handle* handle, int* mount, int flags) {
	++nativeCaptures;
	int result = __real_name_to_handle_at(directory, path, handle, mount, flags);
	int nativeError = errno;
	if (result == 0) {
		++successfulNativeCaptures;
		if (successfulCaptureHook) successfulCaptureHook(directory);
	}
	errno = nativeError;
	return result;
}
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
static void replaceSnapshot(int store, const Records::Snapshot& value) {
	Records::Store opened; require(Records::Store::openAt(store, false, {}, opened) == 0, "open private fixture snapshot for a negative control");
	Records::Snapshot before; require(opened.read(before) == 0 && opened.publish(value) == 0, "replace fixture snapshot through actual record publisher");
}
static std::vector<uint8_t> recordBytes(int store) {
	FD file(openat(store, "records", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
	struct stat native{}; require(file.fd() >= 0 && fstat(file.fd(), &native) == 0 && native.st_size >= 0 &&
		static_cast<uint64_t>(native.st_size) <= Records::maxBytes, "observe bounded record bytes");
	std::vector<uint8_t> bytes(native.st_size); size_t done = 0;
	while (done != bytes.size()) {
		ssize_t count = pread(file.fd(), bytes.data() + done, bytes.size() - done, done);
		if (count < 0 && errno == EINTR) continue;
		require(count > 0, "read complete record bytes"); done += count;
	}
	return bytes;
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
static void checkpoint(int gen, const std::string& id, int base, Records::NativeHandleProfile profile) {
	PublishedGeneration image; require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "load checkpoint input");
	FD stage = createDirectory(base, "stage"), store = createDirectory(base, "records");
	auto config = configuration(id, profile); FilesystemAuthority authority;
	require(FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, profile, {}, authority) == 0,
		"construct actual generation checkpoint");
	require(authority.close() == 0, "close actual generation checkpoint");
	auto saved = snapshot(store.fd()); auto bytes = recordBytes(store.fd());
	check(saved.clean && saved.readOnly && saved.developmentGeneration && *saved.developmentGeneration == image.manifestDigest() &&
		!memcmp(bytes.data(), "DLMREC03", 8), "actual fresh publication and close persist the exact V3 image binding");
}
static void restart(int gen, const std::string& id, int base, Records::NativeHandleProfile profile, bool refuse) {
	PublishedGeneration image; require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "new process captures current complete published input");
	FD stage(openat(base, "stage", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	FD store(openat(base, "records", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	require(stage.fd() >= 0 && store.fd() >= 0, "open prior process checkpoint directories");
	auto before = recordBytes(store.fd()); auto saved = snapshot(store.fd());
	auto config = configuration(id, profile); FilesystemAuthority authority; nativeCaptures = 0;
	int result = FilesystemAuthority::resumeDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, profile, {}, authority);
	if (refuse) {
		check(result == -ESTALE && nativeCaptures == 0 && authority.state() == ComponentState::Closed,
			"same publisher ID with different valid manifest bytes refuses before native handle capture");
		check(recordBytes(store.fd()) == before, "manifest-binding refusal preserves the previous clean checkpoint byte-for-byte");
		return;
	}
	check(result == 0 && nativeCaptures > 0 && authority.state() == ComponentState::ActiveDevelopment,
		"a new process resumes the actual clean bound checkpoint using native handles");
	require(result == 0, "successful typed restart");
	image = {};
	{
		PathContext context; require(PathContext::create(authority, context) == 0, "retained restarted pathname context");
		PathResolver resolver(context); RecordedReference file;
		require(resolver.open("/bin/tool", credentials(), DataAccess::Read, PathFinalSymlink::Follow, file) == 0, "open resumed payload");
		std::vector<uint8_t> bytes; RecordedStatus metadata{}, aliasMetadata{}; PathSelection alias;
		require(resolver.resolve("/bin/tool-alias", credentials(), {PathFinalSymlink::Retain}, alias) == 0 &&
			authority.status(alias.object, aliasMetadata) == 0, "resolve resumed declared alias");
		check(authority.read(file, 0, 4096, bytes) == 0 && std::string(bytes.begin(), bytes.end()) == "fixed installed executable bytes\n" &&
			authority.status(file, metadata) == 0 && metadata.metadata.mode == 06755 && metadata.metadata.contentRevision == 1 &&
			metadata.key == aliasMetadata.key && metadata.logicalLinks == 2,
			"typed restart retains exact payload, aliases and guest metadata after wrapper release");
		check(resolver.open("/bin/tool", credentials(0, 0), DataAccess::Write, PathFinalSymlink::Follow, file) == -EROFS,
			"typed restart keeps the generation read-only");
	}
	check(authority.close() == 0 && authority.closeStatus() == CloseStatus::Confirmed,
		"resumed session closes through the same retained image revalidation");
	auto after = snapshot(store.fd());
	check(after.sequence == saved.sequence + 2 && after.developmentGeneration == saved.developmentGeneration && after.clean,
		"resume and orderly close each advance sequence while retaining the exact manifest binding");
}
static void resumeNegative(int gen, const std::string& id, int base, const std::string& scenario) {
	using Profile = Records::NativeHandleProfile;
	checkpoint(gen, id, base, Profile::IdentityOnly);
	PublishedGeneration image; require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "capture resume negative input");
	FD stage(openat(base, "stage", O_RDONLY | O_DIRECTORY | O_CLOEXEC)), store(openat(base, "records", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	require(stage.fd() >= 0 && store.fd() >= 0, "resume negative directories");
	auto config = configuration(id, Profile::IdentityOnly); auto changed = snapshot(store.fd());
	int expected = -ESTALE; bool capturesExpected = false;
	if (scenario == "binding") changed.developmentGeneration->back() ^= 1;
	else if (scenario == "unbound") changed.developmentGeneration.reset();
	else if (scenario == "profile") config.handleProfile = Profile::Export;
	else if (scenario == "volume") config.volume[15] ^= 1;
	else if (scenario == "generation") {
		changed.generation[31] = changed.generation[31] == 'a' ? 'b' : 'a';
		changed.root.generation = changed.generation;
		for (auto& row : changed.records) row.key.generation = changed.generation;
		for (auto& row : changed.edges) { row.parent.generation = changed.generation; row.target.generation = changed.generation; }
	} else if (scenario == "active") { changed.clean = false; expected = -EUCLEAN; }
	else if (scenario == "overflow") { changed.sequence = std::numeric_limits<uint64_t>::max(); expected = -EOVERFLOW; }
	else if (scenario == "metadata-owner") { changed.records[0].metadata.uid ^= 1; capturesExpected = true; }
	else if (scenario == "metadata-mode") { changed.records[0].metadata.mode ^= 1; capturesExpected = true; }
	else if (scenario == "graph") {
		changed.edges[0].name = "different-name"; std::sort(changed.edges.begin(), changed.edges.end()); capturesExpected = true;
	} else if (scenario == "generic") expected = -EOPNOTSUPP;
	else if (scenario == "changed-input") rewrite(gen, "tree/bin/tool", "changed before typed resume");
	else throw std::runtime_error("unknown resume negative scenario");
	replaceSnapshot(store.fd(), changed);
	auto before = recordBytes(store.fd()); FilesystemAuthority authority; nativeCaptures = 0; int result;
	if (scenario == "generic") {
		FD tree(openat(gen, "tree", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
		result = FilesystemAuthority::resumeDevelopment(tree.fd(), stage.fd(), store.fd(), config, {}, authority);
	} else result = FilesystemAuthority::resumeDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume,
		config.handleProfile, {}, authority);
	check(result == expected && authority.state() == ComponentState::Closed,
		"resume refuses the selected binding, identity, metadata or lifecycle mismatch without exposing authority");
	check((nativeCaptures > 0) == capturesExpected,
		"header and retained-input mismatches refuse before native captures; graph comparisons use actual native identities");
	check(recordBytes(store.fd()) == before, "every prepublication resume refusal preserves exact persisted record bytes");
}
static void resumeBoundary(int gen, const std::string& id, int base, const std::string& scenario) {
	using Profile = Records::NativeHandleProfile;
	checkpoint(gen, id, base, Profile::IdentityOnly);
	PublishedGeneration image; require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "capture resume publication-boundary input");
	FD stage(openat(base, "stage", O_RDONLY | O_DIRECTORY | O_CLOEXEC)), store(openat(base, "records", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	auto config = configuration(id, Profile::IdentityOnly); auto previous = snapshot(store.fd()); auto before = recordBytes(store.fd());
	bool renamed = scenario != "record-write-error";
	auto fault = std::make_shared<Fault>(gen, renamed ? Records::FaultPoint::RecordRenamed : Records::FaultPoint::RecordWrite,
		scenario == "changed-after-publication");
	FilesystemAuthority authority;
	int result = FilesystemAuthority::resumeDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, config.handleProfile, fault, authority);
	check(fault->called() && result == (scenario == "changed-after-publication" ? -ESTALE : -EIO) &&
		authority.state() == ComponentState::Closed, "failed resume publication exposes no authority and reports its actual failure");
	if (renamed) {
		auto active = snapshot(store.fd());
		check(!active.clean && active.sequence == previous.sequence + 1 && active.developmentGeneration == previous.developmentGeneration,
			"after-replacement resume failure retains the new active bound checkpoint");
		if (scenario != "changed-after-publication")
			check(FilesystemAuthority::resumeDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, config.handleProfile, {}, authority) == -EUCLEAN,
				"unchanged input cannot implicitly replay an interrupted typed resume");
	} else {
		Records::Store held;
		check(recordBytes(store.fd()) == before && Records::Store::openAt(store.fd(), false, {}, held) == -EUCLEAN,
			"before-replacement resume failure retains the old clean record plus refusing pending-publication residue");
	}
}
static void resumeBusyOutput(int gen, const std::string& id, int base) {
	PublishedGeneration image; require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "capture output-preservation input");
	FD stage = createDirectory(base, "stage"), store = createDirectory(base, "records");
	auto config = configuration(id, Records::NativeHandleProfile::IdentityOnly); FilesystemAuthority authority;
	require(FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, config.handleProfile, {}, authority) == 0,
		"construct prior live output");
	auto before = recordBytes(store.fd()); nativeCaptures = 0;
	check(FilesystemAuthority::resumeDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, config.handleProfile, {}, authority) == -EBUSY &&
		nativeCaptures == 0 && authority.state() == ComponentState::ActiveDevelopment && recordBytes(store.fd()) == before,
		"typed resume preserves a live output and record bytes before any native key capture");
	check(authority.close() == 0, "busy output refusal leaves the original session usable and closable");
}
static void resumeAllocation(int gen, const std::string& id, int base) {
	using Profile = Records::NativeHandleProfile;
	checkpoint(gen, id, base, Profile::IdentityOnly);
	PublishedGeneration image; require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "capture resume allocation-boundary input");
	FD stage(openat(base, "stage", O_RDONLY | O_DIRECTORY | O_CLOEXEC)), store(openat(base, "records", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	auto config = configuration(id, Profile::IdentityOnly); auto previous = snapshot(store.fd());
	auto fault = std::make_shared<CloseAllocationFault>(); fault->enable(); allocationFailureObserved = false;
	FilesystemAuthority authority;
	int result = FilesystemAuthority::resumeDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, config.handleProfile, fault, authority);
	bool consumed = allocationFailureObserved && !failNextAllocation; failNextAllocation = false;
	check(fault->called() && consumed && result == -ENOMEM && authority.state() == ComponentState::Closed,
		"allocation failure after actual resume replacement exposes no authority");
	auto saved = snapshot(store.fd());
	check(!saved.clean && saved.sequence == previous.sequence + 1 && saved.developmentGeneration == previous.developmentGeneration,
		"post-publication resume allocation failure retains the active bound checkpoint");
	nativeCaptures = 0;
	check(FilesystemAuthority::resumeDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume, config.handleProfile, {}, authority) == -EUCLEAN &&
		nativeCaptures == 0, "interrupted resume cannot be replayed after allocation failure");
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
static std::pair<unsigned, int> descriptors() {
	struct rlimit limit{}; require(getrlimit(RLIMIT_NOFILE, &limit) == 0, "read actual descriptor limit");
	unsigned count = 0; int highest = -1;
	for (rlim_t fd = 0; fd < limit.rlim_cur; ++fd) {
		if (fcntl(static_cast<int>(fd), F_GETFD) >= 0) { ++count; highest = static_cast<int>(fd); }
	}
	return {count, highest};
}
struct PinSubstitution {
	int generation = -1, work = -1;
	unsigned triggerAt = 0, substitutedAt = 0, replacementObservedAt = 0, replacementObservations = 0;
	bool attempted = false, replaced = false;
	int error = 0;
	struct stat replacement{};
};
static PinSubstitution* pinSubstitution;
static int substitutePinnedPayload(PinSubstitution& state) noexcept {
	if (renameat(state.generation, "tree/aaa-substitution", state.work, "displaced-payload") < 0) return -errno;
	FD original(openat(state.work, "displaced-payload", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
	if (original.fd() < 0) return -errno;
	FD replacement(openat(state.generation, "tree/aaa-substitution", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
	if (replacement.fd() < 0) return -errno;
	char buffer[4096];
	for (;;) {
		ssize_t count = read(original.fd(), buffer, sizeof(buffer));
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) break;
		ssize_t done = 0;
		while (done < count) {
			ssize_t written = write(replacement.fd(), buffer + done, count - done);
			if (written < 0) { if (errno == EINTR) continue; return -errno; }
			if (!written) return -EIO;
			done += written;
		}
	}
	if (fstat(replacement.fd(), &state.replacement) < 0) return -errno;
	state.replaced = true;
	return 0;
}
static void observePinSubstitution(int descriptor) noexcept {
	auto& state = *pinSubstitution;
	if (!state.attempted && successfulNativeCaptures == state.triggerAt) {
		state.attempted = true; state.substitutedAt = successfulNativeCaptures;
		state.error = substitutePinnedPayload(state);
	}
	if (state.replaced) {
		struct stat actual{};
		if (fstat(descriptor, &actual) < 0) { state.error = -errno; return; }
		if (actual.st_dev == state.replacement.st_dev && actual.st_ino == state.replacement.st_ino) {
			state.replacementObservedAt = successfulNativeCaptures;
			++state.replacementObservations;
		}
	}
}
static void substitutedPin(int gen, const std::string& id, int base) {
	PublishedGeneration image;
	require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "capture actual publisher input before native key substitution");
	FD stage = createDirectory(base, "stage"), store = createDirectory(base, "records");
	struct stat original{};
	require(fstatat(gen, "tree/aaa-substitution", &original, AT_SYMLINK_NOFOLLOW) == 0 &&
		S_ISREG(original.st_mode) && original.st_nlink == 1, "substitution target is an actual nonaliased published regular file");
	const auto before = descriptors(); const auto digest = image.manifestDigest();
	auto config = configuration(id, Records::NativeHandleProfile::IdentityOnly);
	FilesystemAuthority authority;
	PinSubstitution replacement; replacement.generation = gen; replacement.work = base;
	replacement.triggerAt = static_cast<unsigned>(image.entryCount() + 1);
	// All expected root/entry keys have actually been captured before replacing
	// the first lexical entry. Later entries would expose any continued scan.
	nativeCaptures = successfulNativeCaptures = 0;
	pinSubstitution = &replacement; successfulCaptureHook = observePinSubstitution;
	int result = FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(),
		config.volume, config.handleProfile, {}, authority);
	successfulCaptureHook = nullptr; pinSubstitution = nullptr;
	check(replacement.attempted && replacement.replaced && replacement.error == 0 &&
		replacement.substitutedAt == replacement.triggerAt,
		"real payload substitution occurs only after all expected successful native key captures");
	check(replacement.replacement.st_dev == original.st_dev && replacement.replacement.st_ino != original.st_ino,
		"same-path copied payload has a distinct actual native identity while the original remains pinned");
	check(replacement.replacementObservations == 1 &&
		replacement.replacementObservedAt > replacement.substitutedAt &&
		successfulNativeCaptures == replacement.replacementObservedAt,
		"construction stops at the substituted native key before scanning later entries");
	check(result == -ESTALE && authority.state() == ComponentState::Closed &&
		authority.closeStatus() == CloseStatus::NotAttempted,
		"missing retained pin key refuses without exposing or changing the Closed authority output");
	struct stat checkpoint{};
	check(fstatat(store.fd(), "records", &checkpoint, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT,
		"key selection refusal precedes record checkpoint publication");
	check(descriptors() == before && image.identifier() == id && image.manifestDigest() == digest,
		"refused construction releases temporary descriptors and preserves the original retained input wrapper");
	std::printf("OBSERVATION: expected_key_captures=%u substituted_at=%u replacement_key_at=%u successful_captures=%u native_attempts=%u\n",
		replacement.triggerAt, replacement.substitutedAt, replacement.replacementObservedAt, successfulNativeCaptures, nativeCaptures);
}
class DescriptorLimit {
	struct rlimit _original{};
public:
	explicit DescriptorLimit(rlim_t maximum) {
		require(getrlimit(RLIMIT_NOFILE, &_original) == 0, "retain actual descriptor limit");
		auto limit = _original; limit.rlim_cur = std::min(limit.rlim_cur, maximum);
		require(setrlimit(RLIMIT_NOFILE, &limit) == 0, "apply private child descriptor budget");
	}
	~DescriptorLimit() { (void)setrlimit(RLIMIT_NOFILE, &_original); }
};
static void sharedPins(int gen, const std::string& id, int base) {
	const auto initial = descriptors();
	FD stage = createDirectory(base, "stage"), store = createDirectory(base, "records");
	PublishedGeneration image;
	require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "capture real many-object publisher output");
	const auto loaded = descriptors();
	check(image.entryCount() >= 600 && loaded.first >= initial.first + image.entryCount(),
		"many-object image retains actual live native descriptors");
	auto config = configuration(id, Records::NativeHandleProfile::IdentityOnly);
	FilesystemAuthority authority;
	{
		// No authority/store has been published yet. Exhaustion must leave both
		// the previous image wrapper and the empty authority output intact.
		DescriptorLimit exhausted(static_cast<rlim_t>(loaded.second) + 1);
		int result = FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(),
			config.volume, config.handleProfile, {}, authority);
		check((result == -EMFILE || result == -ENFILE) && authority.state() == ComponentState::Closed && image.identifier() == id,
			"real exhausted join refuses without exposing an authority or replacing the input");
	}
	struct stat records{};
	check(fstatat(store.fd(), "records", &records, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT && descriptors() == loaded,
		"prepublication descriptor exhaustion leaves no checkpoint and releases temporary descriptors");
	{
		// Retain fewer than 48 extra FDs. A second descriptor for each of the
		// 600+ objects cannot fit; this is a real OS limit, not an FD mock.
		DescriptorLimit limited(static_cast<rlim_t>(loaded.second) + 48);
		int result = FilesystemAuthority::seedDevelopmentGeneration(image, stage.fd(), store.fd(),
			config.volume, config.handleProfile, {}, authority);
		check(result == 0 && authority.state() == ComponentState::ActiveDevelopment,
			"typed construction shares retained image pins within a fixed 47-descriptor headroom");
		if (result) return;
		check(descriptors().first <= loaded.first + 8,
			"successful authority retains a constant number of additional native descriptors");
		image = {};
		{
			PathContext context; require(PathContext::create(authority, context) == 0, "create retained shared-pin context");
			PathResolver resolver(context); RecordedReference file; std::vector<uint8_t> bytes;
			check(resolver.open("/bin/tool", credentials(), DataAccess::Read, PathFinalSymlink::Follow, file) == 0 &&
				authority.read(file, 0, 4096, bytes) == 0 && std::string(bytes.begin(), bytes.end()) == "fixed installed executable bytes\n",
				"shared pin ownership survives image-wrapper release and returns actual payload bytes");
		}
		check(authority.close() == 0 && authority.closeStatus() == CloseStatus::Confirmed,
			"limited shared-pin authority publishes an actual clean checkpoint");
		check(descriptors().first == initial.first + 2,
			"confirmed close immediately releases image pins while the closed authority wrapper remains alive");
	}
	authority = {};
	check(descriptors().first == initial.first + 2,
		"retiring authority and image releases every retained object descriptor");
	require(PublishedGeneration::readDevelopmentAt(gen, id, image) == 0, "reload many-object input after clean close");
	const auto reloaded = descriptors();
	{
		DescriptorLimit limited(static_cast<rlim_t>(reloaded.second) + 48);
		check(FilesystemAuthority::resumeDevelopmentGeneration(image, stage.fd(), store.fd(), config.volume,
			config.handleProfile, {}, authority) == 0 && descriptors().first <= reloaded.first + 8,
			"typed resume shares exact live input pins under the same fixed headroom");
		check(authority.close() == 0, "resumed shared-pin authority closes successfully");
		image = {};
		check(descriptors().first == initial.first + 2,
			"confirmed resumed close retains no image pins after the caller releases its image wrapper");
	}
	authority = {}; image = {};
	check(descriptors().first == initial.first + 2, "typed resume retirement also releases every object descriptor");
	std::printf("OBSERVATION: image_entries=%zu loaded_fds=%u initial_fds=%u headroom=47\n",
		snapshot(store.fd()).edges.size(), loaded.first, initial.first);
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
		else if (command == "checkpoint") checkpoint(generation.fd(), id, base.fd(), static_cast<Records::NativeHandleProfile>(std::atoi(argv[5])));
		else if (command == "restart" || command == "restart-refusal") restart(generation.fd(), id, base.fd(),
			static_cast<Records::NativeHandleProfile>(std::atoi(argv[5])), command == "restart-refusal");
		else if (command == "resume-negative") resumeNegative(generation.fd(), id, base.fd(), argv[5]);
		else if (command == "resume-boundary") resumeBoundary(generation.fd(), id, base.fd(), argv[5]);
		else if (command == "resume-busy") resumeBusyOutput(generation.fd(), id, base.fd());
		else if (command == "resume-allocation") resumeAllocation(generation.fd(), id, base.fd());
		else if (command == "boundary") boundary(generation.fd(), id, base.fd(), argv[5]);
		else if (command == "close-allocation") closeAllocation(generation.fd(), id, base.fd());
		else if (command == "exhaust") exhausted(generation.fd(), id);
		else if (command == "shared-pins") sharedPins(generation.fd(), id, base.fd());
		else if (command == "substituted-pin") substitutedPin(generation.fd(), id, base.fd());
		else throw std::runtime_error("unknown test command");
		std::printf("RESULT: %u passed, %u failed\n", passed, failed); return failed ? 1 : 0;
	} catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
}
