// Exercise the private shared reader directly on actual ordinary publication.
// This translation unit cannot populate ProtectedGeneration or manufacture a
// successful native-root capture. Including the implementation gives the model
// access to held-object helpers without adding a test hook to the product API.
#include "../../src/image-generation.cpp"
#include <darlingserver/startup-protected-generation.hpp>

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <sys/wait.h>
#include <type_traits>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

static bool denyNamedOpens;
static unsigned namedOpens, failures;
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
	const ProtectedGeneration* exposed = reinterpret_cast<const ProtectedGeneration*>(1);
	check(startup.get(exposed) == 0 && exposed == nullptr && prctl(PR_GET_DUMPABLE) == dumpable,
		"empty production handoff exposes no capsule and does not change dumpability");
	check(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP,
		"protected input plumbing leaves production filesystem activation unavailable");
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
}

static void heldModel(int generation, const PublishedGeneration& development) {
	GenerationContents model; model.uid = getuid(); model.gid = getgid();
	auto selectedDigest = development.manifestDigest();
	require(readGenerationAt(generation, development.identifier(), &model, &selectedDigest) == 0 && model.verify() == 0,
		"shared reader consumes actual complete ordinary publisher output");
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
