// Exercise the private shared reader directly on actual ordinary publication.
// This translation unit cannot populate ProtectedGeneration or manufacture a
// successful native-root capture. Including the implementation gives the model
// access to held-object helpers without adding a test hook to the product API.
// GCC diagnoses internal helper types only when the implementation is
// included. This fixture links exactly one copy of the reader.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsubobject-linkage"
#endif
#include "../../src/image-generation.cpp"
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
#include <darlingserver/startup-protected-generation.hpp>

#include <cstdarg>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <stdexcept>
#include <sys/wait.h>
#include <thread>
#include <type_traits>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

static bool denyNamedOpens;
static unsigned namedOpens, absoluteOpens, failures;
extern "C" int __real_open(const char*, int, ...);
extern "C" int __wrap_open(const char* path, int flags, ...) {
	++absoluteOpens;
	mode_t mode = 0;
	if (flags & O_CREAT) {
		va_list arguments; va_start(arguments, flags);
		mode = static_cast<mode_t>(va_arg(arguments, int)); va_end(arguments);
	}
	return __real_open(path, flags, mode);
}
extern "C" int __real_openat(int, const char*, int, ...);
extern "C" int __wrap_openat(int directory, const char* path, int flags, ...) {
	++namedOpens;
	if (denyNamedOpens) { errno = EACCES; return -1; }
	mode_t mode = 0;
	if (flags & O_CREAT) {
		va_list arguments; va_start(arguments, flags);
		mode = static_cast<mode_t>(va_arg(arguments, int)); va_end(arguments);
	}
	return __real_openat(directory, path, flags, mode);
}
static void check(bool value, const char* label) {
	std::printf("%s: %s\n", value ? "PASS" : "FAIL", label);
	if (!value) ++failures;
}
static void require(bool value, const char* label) {
	if (!value) throw std::runtime_error(label);
}

static_assert(!std::is_copy_constructible_v<ProtectedGeneration>);
static_assert(!std::is_copy_assignable_v<ProtectedGeneration>);
static_assert(std::is_nothrow_move_constructible_v<ProtectedGeneration>);
static_assert(!std::is_constructible_v<ProtectedGeneration, PublishedGeneration>);
static_assert(!std::is_constructible_v<PublishedGeneration, ProtectedGeneration>);
static_assert(!std::is_invocable_v<decltype(&FilesystemAuthority::seedDevelopmentGeneration),
	const ProtectedGeneration&, int, int, const Records::VolumeId&, Records::NativeHandleProfile,
	std::shared_ptr<Records::Faults>, FilesystemAuthority&>);

static void publicContracts(int generation, const PublishedGeneration& development) {
	ProtectedGeneration protectedInput;
	std::vector<uint8_t> bytes{0xaa};
	check(!protectedInput && protectedInput.identifier().empty() && protectedInput.entryCount() == 0 &&
		protectedInput.manifestDigest() == DeclarationGeneration{}, "empty protected capsule has no selected input");
	check(protectedInput.confinementStatus() == -EBADF && protectedInput.observeRetained() == -EBADF &&
		protectedInput.readRegular("bin/tool", 0, 1, bytes) == -EBADF && bytes == std::vector<uint8_t>{0xaa},
		"empty capsule refuses observation and preserves read output");
	ProtectedGenerationSelection selected{development.identifier(), development.manifestDigest()};
	auto invalid = selected; invalid.identifier[0] = 'z';
	check(ProtectedGeneration::captureAt(generation, invalid, protectedInput) == -EINVAL && !protectedInput,
		"noncanonical selected identifier cannot begin capture");
	invalid = selected; invalid.manifestDigest = {};
	check(ProtectedGeneration::captureAt(generation, invalid, protectedInput) == -EINVAL && !protectedInput,
		"an unspecified selected manifest digest cannot begin capture");
	unsigned before = namedOpens;
	check(ProtectedGeneration::captureAt(-1, selected, protectedInput) == -EPERM && namedOpens == before && !protectedInput,
		"real ordinary identity refuses before accessing even an invalid selected directory");
	check(ProtectedGeneration::captureAt(generation, selected, protectedInput) == -EPERM && !protectedInput,
		"actual complete development publication cannot create a protected capsule");
	int dumpable = prctl(PR_GET_DUMPABLE);
	StartupProtectedGeneration startup;
	check(StartupProtectedGeneration::prepare(std::move(protectedInput), 0, 0, startup) == 0 && !startup,
		"empty production handoff preserves the inactive startup state");
	Object lower;
	require(Object::pin(generation, lower) == 0, "retain installation directory for lower handoff");
	check(startup.verifyLower(lower) == -ENODATA,
		"legacy lower cannot be admitted from a missing protected generation");
	const ProtectedGeneration* exposed = reinterpret_cast<const ProtectedGeneration*>(1);
	check(startup.get(exposed) == 0 && exposed == nullptr && prctl(PR_GET_DUMPABLE) == dumpable,
		"empty production handoff exposes no capsule and does not change dumpability");
	check(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP,
		"protected input plumbing leaves production filesystem activation unavailable");
	uid_t real{}, effective{}, saved{}; gid_t realGroup{}, effectiveGroup{}, savedGroup{};
	require(getresuid(&real, &effective, &saved) == 0 && getresgid(&realGroup, &effectiveGroup, &savedGroup) == 0,
		"snapshot actual ordinary native identities");
	sigset_t signals, afterSignals;
	require(sigprocmask(SIG_SETMASK, nullptr, &signals) == 0, "snapshot actual signal mask");
	unsigned opens = absoluteOpens;
	check(StartupProtectedGeneration::captureAndDrop("/nonexistent-protected-generation", selected,
		real, realGroup, {}, startup) == -EPERM && !startup && absoluteOpens == opens && namedOpens == before,
		"ordinary native bootstrap refuses before observing any selected source or proc path");
	uid_t afterReal{}, afterEffective{}, afterSaved{}; gid_t afterGroup{}, afterEffectiveGroup{}, afterSavedGroup{};
	require(getresuid(&afterReal, &afterEffective, &afterSaved) == 0 &&
		getresgid(&afterGroup, &afterEffectiveGroup, &afterSavedGroup) == 0 &&
		sigprocmask(SIG_SETMASK, nullptr, &afterSignals) == 0, "observe refused bootstrap identities and signal mask");
	bool sameSignals = true;
	for (int number = 1; number < NSIG; ++number)
		if (sigismember(&signals, number) != sigismember(&afterSignals, number)) sameSignals = false;
	check(real == afterReal && effective == afterEffective && saved == afterSaved && realGroup == afterGroup &&
		effectiveGroup == afterEffectiveGroup && savedGroup == afterSavedGroup && sameSignals &&
		prctl(PR_GET_DUMPABLE) == dumpable && protectedCaptures.load() == 0,
		"ordinary bootstrap preflight leaves IDs, dumpability, signals and protected ownership unchanged");
	check(StartupProtectedGeneration::captureAndDrop("relative", selected, real, realGroup, {}, startup) == -EINVAL &&
		StartupProtectedGeneration::captureAndDrop("/a/../b", selected, real, realGroup, {}, startup) == -EINVAL &&
		StartupProtectedGeneration::captureAndDrop("/a//b", selected, real, realGroup, {}, startup) == -EINVAL &&
		StartupProtectedGeneration::captureAndDrop("/a/", selected, real, realGroup, {}, startup) == -EINVAL &&
		absoluteOpens == opens && !startup,
		"bootstrap rejects noncanonical native paths without opening them");
	check(StartupProtectedGeneration::captureAndDrop("/a", selected, 0, realGroup, {}, startup) == -EINVAL &&
		StartupProtectedGeneration::captureAndDrop("/a", selected, real, 0, {}, startup) == -EINVAL &&
		StartupProtectedGeneration::captureAndDrop("/a", selected, real, realGroup, {2, 1}, startup) == -EINVAL &&
		StartupProtectedGeneration::captureAndDrop("/a", selected, real, realGroup, {1, 1}, startup) == -EINVAL &&
		StartupProtectedGeneration::captureAndDrop("/a", selected, real, realGroup, {static_cast<gid_t>(-1)}, startup) == -EINVAL,
		"bootstrap rejects root final IDs and invalid supplementary-group plans");
}

static void actualConfinementPredicates() {
	pid_t child = fork(); require(child >= 0, "fork isolated native confinement control");
	if (!child) {
		if (prctl(PR_SET_DUMPABLE, 0) < 0 || nativeIdentity(false) != 0) _exit(1);
		NamespaceObservation first, second;
		if (observeNamespaces(false, first) != 0 || observeNamespaces(false, second) != 0 ||
			!sameNamespaces(first, second)) _exit(2);
		if (nativeIdentity(true) != -EPERM) _exit(3);
		if (prctl(PR_SET_DUMPABLE, 1) < 0 || nativeIdentity(false) != -EPERM) _exit(4);
		_exit(0);
	}
	int status = 0; require(waitpid(child, &status, 0) == child, "wait for native confinement control");
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"actual ordinary identities, zero capabilities, namespaces and nondumpability are observed without root impersonation");
	child = fork(); require(child >= 0, "fork unchanged-effective-ID control");
	if (!child) {
		if (prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) < 0 ||
			setresgid(getgid(), getgid(), getgid()) < 0 || setresuid(getuid(), getuid(), getuid()) < 0 ||
			setNativeCapabilities(0) != 0 || nativeIdentity(false) != 0) _exit(1);
		_exit(0);
	}
	require(waitpid(child, &status, 0) == child, "wait for unchanged-effective-ID control");
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"real ordinary same-ID syscalls and empty capability set preserve nondumpability without a root-transition claim");
	check(singleNativeThread() == 0, "actual procfs observes one native startup thread");
	std::promise<void> ready, release;
	auto readySignal = ready.get_future(); auto releaseSignal = release.get_future();
	std::thread peer([&] { ready.set_value(); releaseSignal.wait(); });
	readySignal.wait();
	int threadError = singleNativeThread();
	release.set_value(); peer.join();
	check(threadError == -EPERM, "actual live additional native thread refuses startup without retry");
	// pthread_join completes userspace thread termination, not a documented
	// synchronization point for procfs directory retirement. Keep the live
	// rejection above immediate; wait only for the exited fixture's cleanup.
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
	int joinedError = singleNativeThread();
	while (joinedError == -EPERM && std::chrono::steady_clock::now() < deadline) {
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
		joinedError = singleNativeThread();
	}
	if (joinedError) std::fprintf(stderr, "native thread control after join: %d\n", joinedError);
	check(joinedError == 0, "actual startup thread is admitted after the exited fixture retires from procfs");
}

// Real pinned publication objects, synthetic kernel identifiers. This tests
// index semantics only and does not qualify a native overlay mount.
static void overlayReporting(const GenerationContents& model) {
	const auto& tool = model.pins.at("tree/bin/tool").object;
	const auto& alias = model.pins.at("tree/bin/tool-alias").object;
	const auto& directory = model.pins.at("tree/bin").object;
	NativeMetadata observed{};
	require(tool->metadata(observed) == 0, "observe fixture file");
	OverlayOwnerIndex index(observed.mountId);
	Records::Key key{{1}, model.manifestHash, 17, {1, 2, 3}, Records::NativeHandleProfile::IdentityOnly};
	check(!index.add(key, tool) && !index.add(key, alias),
		"two retained hard links can share one overlay origin");
	check(index.add(key, directory) == -ESTALE, "a conflicting pin cannot replace an origin");
	const Object* result = nullptr;
	auto copy = observed;
	copy.inode++;
	copy.owner++;
	check(!index.find(key, observed.mountId, copy, result) && result == tool.get(),
		"indexed copy-up retaining its origin selects the original reporting object");
	result = nullptr;
	auto unrelated = key;
	unrelated.bytes.back() ^= 1;
	check(index.add(unrelated, alias) == -ESTALE, "one lower object cannot acquire two origin keys");
	check(index.find(unrelated, observed.mountId, observed, result) == -ENODATA && !result,
		"independent copy with the same native observation cannot claim the lower owner");
	unrelated = key;
	unrelated.generation[0] ^= 1;
	check(index.find(unrelated, observed.mountId, observed, result) == -ENODATA && !result,
		"a different generation cannot reuse a handle");
	unrelated = key;
	unrelated.handleProfile = Records::NativeHandleProfile::Export;
	check(index.add(unrelated, tool) == -EINVAL &&
		index.find(unrelated, observed.mountId, observed, result) == -ENODATA && !result,
		"export handles never substitute for identity-only handles");
	copy.mountId++;
	check(index.find(key, copy.mountId, observed, result) == -EXDEV &&
		index.find(key, observed.mountId, copy, result) == -EXDEV && !result,
		"both handle and descriptor must match the registered live mount");
	copy = observed;
	copy.mode = S_IFDIR | 0755;
	check(index.find(key, observed.mountId, copy, result) == -ESTALE && !result,
		"an object of another kind cannot inherit a file owner");
}

static void nativeOriginControls(const GenerationContents& model) {
	const auto& tool = model.pins.at("tree/bin/tool").object;
	const auto& alias = model.pins.at("tree/bin/tool-alias").object;
	Records::Key key;
	uint64_t mount = 0;
	int error = overlayIdentity(*tool, model.manifestHash, key, mount);
	if (error == -EOPNOTSUPP || error == -ENOSYS || error == -EINVAL || error == -EPERM) {
		std::printf("SKIP: native identity-only handles unavailable (%d)\n", error);
		return;
	}
	require(!error, "native identity-only handle");
	OverlayOwnerIndex index(mount);
	require(!index.add(key, tool), "bind real handle");
	NativeMetadata observed{};
	const Object* result = nullptr;
	check(!overlayIdentity(*alias, model.manifestHash, key, mount) && !alias->metadata(observed) &&
		!index.find(key, mount, observed, result) && result == tool.get(),
		"actual hard-link descriptors select the same retained object");
	char name[] = "/tmp/darling-origin-copy-XXXXXX";
	FD fd(mkstemp(name));
	require(fd.fd() >= 0 && !unlink(name), "independent temporary file");
	std::vector<uint8_t> bytes;
	require(!readHeldRegular(model, "bin/tool", 0, ProtectedGeneration::maxReadBytes, bytes) &&
		write(fd.fd(), bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()), "copy actual bytes");
	Object copy;
	require(!Object::pin(fd.fd(), copy) && !copy.metadata(observed), "retain independent file");
	result = nullptr;
	check(!overlayIdentity(copy, model.manifestHash, key, mount) &&
		index.find(key, mount, observed, result) == -ENODATA && !result,
		"actual independent copy of identical bytes cannot inherit the origin");
}

static void heldModel(int generation, const PublishedGeneration& development) {
	GenerationContents model; model.uid = getuid(); model.gid = getgid();
	auto selectedDigest = development.manifestDigest();
	require(readGenerationAt(generation, development.identifier(), &model, &selectedDigest) == 0 && model.verify() == 0,
		"shared reader consumes actual complete ordinary publisher output");
	overlayReporting(model);
	nativeOriginControls(model);
	GuestOwner owner{11, 12};
	check(model.owners.lookup(*model.pins.at("tree").object, owner) == -ENODATA &&
		owner.uid == 11 && owner.gid == 12,
		"ordinary publication cannot seed protected legacy ownership");
	GenerationContents wrong; wrong.uid = getuid(); wrong.gid = getgid();
	auto otherDigest = selectedDigest; otherDigest[0] ^= 1;
	check(readGenerationAt(generation, development.identifier(), &wrong, &otherDigest) == -ESTALE,
		"shared reader binds exact selected manifest bytes independently of a matching ID");
	GenerationContents wrongId; wrongId.uid = getuid(); wrongId.gid = getgid();
	auto otherId = development.identifier(); otherId[0] = otherId[0] == 'a' ? 'b' : 'a';
	check(readGenerationAt(generation, otherId, &wrongId, &selectedDigest) == -ESTALE,
		"shared reader binds the selected generation ID independently of its digest");
	std::vector<uint8_t> bytes;
	const std::string expected = "fixed installed executable bytes\n";
	check(readHeldRegular(model, "bin/tool", 0, ProtectedGeneration::maxReadBytes, bytes) == 0 &&
		std::string(bytes.begin(), bytes.end()) == expected,
		"bounded held-object read returns the actual captured payload and EOF");
	check(readHeldRegular(model, "bin/tool-alias", 6, 9, bytes) == 0 && std::string(bytes.begin(), bytes.end()) == expected.substr(6, 9),
		"declared regular aliases and partial offsets retain actual shared payload bytes");
	check(readHeldRegular(model, "bin/tool", expected.size(), 1, bytes) == 0 && bytes.empty() &&
		readHeldRegular(model, "bin/tool", INT64_MAX, 0, bytes) == 0 && bytes.empty(),
		"bounded reads at and beyond EOF publish an empty result without offset overflow");
	bytes = {0xaa};
	check(readHeldRegular(model, "bin/tool", 0, ProtectedGeneration::maxReadBytes + 1, bytes) == -E2BIG &&
		readHeldRegular(model, "bin/tool", UINT64_MAX, 1, bytes) == -EOVERFLOW && bytes == std::vector<uint8_t>{0xaa},
		"oversized count and unrepresentable native offset preserve output");
	check(readHeldRegular(model, "../bin/tool", 0, 1, bytes) == -EINVAL &&
		readHeldRegular(model, "/bin/tool", 0, 1, bytes) == -EINVAL &&
		readHeldRegular(model, "bin/missing", 0, 1, bytes) == -ENOENT &&
		readHeldRegular(model, "bin", 0, 1, bytes) == -EINVAL &&
		readHeldRegular(model, "link", 0, 1, bytes) == -EINVAL && bytes == std::vector<uint8_t>{0xaa},
		"exact retained read rejects traversal, missing objects, directories and literal symlinks");
	// This is a named-open failure injection, not native-root or privilege-drop
	// evidence. Every successful data read and object observation remains real.
	denyNamedOpens = true; unsigned before = namedOpens;
	int heldStatus = model.verify(false);
	int readStatus = readHeldRegular(model, "bin/tool", 0, 5, bytes);
	unsigned afterHeld = namedOpens;
	int namedStatus = model.verify();
	denyNamedOpens = false;
	check(heldStatus == 0 && readStatus == 0 && afterHeld == before && std::string(bytes.begin(), bytes.end()) == "fixed",
		"held observation and reads need no native pathname reopen when named access is denied");
	check(namedStatus == -EACCES && namedOpens > afterHeld,
		"full development revalidation remains a separate pathname operation and reports denial");
	FD changed(openat(generation, "tree/bin/tool", O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW));
	require(changed.fd() >= 0 && write(changed.fd(), "changed", 7) == 7, "change caller-owned development fixture");
	bytes = {0xaa};
	check(model.verify(false) == -ESTALE && readHeldRegular(model, "bin/tool", 0, 5, bytes) == -ESTALE &&
		bytes == std::vector<uint8_t>{0xaa}, "held observation and reads detect actual payload mutation without publishing bytes");
}

int main(int argc, char** argv) {
	try {
		require(argc == 3 && getuid() != 0 && getgid() != 0, "ordinary fixture directory and explicit generation ID required");
		FD generation(open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
		require(generation.fd() >= 0, "open actual ordinary publication");
		PublishedGeneration development;
		require(PublishedGeneration::readDevelopmentAt(generation.fd(), argv[2], development) == 0, "load actual ordinary publication");
		publicContracts(generation.fd(), development);
		actualConfinementPredicates();
		heldModel(generation.fd(), development);
		return failures ? 1 : 0;
	} catch (const std::exception& error) {
		std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1;
	}
}
