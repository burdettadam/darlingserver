// Actual native parser, startup reader and object bindings. No guest authority.
#include <darlingserver/guest-metadata.hpp>
#include <darlingserver/protected-installation.hpp>
#include <openssl/evp.h>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <linux/magic.h>
#include <string>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;
static unsigned checks, failures;
static bool tamperPayloadCopy;
extern "C" ssize_t __real_pwrite(int, const void*, size_t, off_t);
extern "C" ssize_t __wrap_pwrite(int fd, const void* buffer, size_t count, off_t offset) {
	ssize_t result = __real_pwrite(fd, buffer, count, offset);
	if (tamperPayloadCopy && result > 0) {
		tamperPayloadCopy = false;
		unsigned char changed = static_cast<const unsigned char*>(buffer)[0] ^ 0xff;
		if (__real_pwrite(fd, &changed, 1, offset) != 1) std::abort();
	}
	return result;
}
#define CHECK(value, label) do { ++checks; if (!(value)) { ++failures; \
	std::printf("FAIL: %s (errno=%d)\n", label, errno); } else std::printf("PASS: %s\n", label); } while (0)

static void require(bool value, const char* label) {
	if (!value) { std::fprintf(stderr, "BLOCKED: %s: %s\n", label, std::strerror(errno)); std::exit(2); }
}
static std::string entry(const std::string& path = "file", const std::string& kind = "file", const std::string& extra = "") {
	return "{\"path\":\"" + path + "\",\"type\":\"" + kind +
		"\",\"uid\":123,\"gid\":456,\"mode\":\"0600\"" + extra + "}";
}
static std::string catalog(const std::string& entries, const std::string& component = "core") {
	return "{\"format\":1,\"kind\":\"darling-guest-metadata-declarations\",\"component\":\"" +
		component + "\",\"coverage\":\"partial\",\"runtime_admitted\":false,\"entries\":[" + entries + "]}";
}
static std::string replace(std::string text, const std::string& from, const std::string& to) {
	auto at = text.find(from);
	require(at != std::string::npos, "test input mutation target");
	text.replace(at, from.size(), to);
	return text;
}
static void writeFile(const std::string& path, const std::string& bytes) {
	std::ofstream file(path, std::ios::binary | std::ios::trunc);
	file.write(bytes.data(), bytes.size());
	require(file.good(), "write private fixture");
}
static std::string readFile(const std::string& path) {
	std::ifstream file(path, std::ios::binary);
	require(file.good(), "read fixture");
	return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}
static std::string hexDigest(const std::string& bytes) {
	unsigned char hash[32];
	unsigned length = 0;
	require(EVP_Digest(bytes.data(), bytes.size(), hash, &length, EVP_sha256(), nullptr) == 1 && length == sizeof(hash), "fixture digest");
	const char digits[] = "0123456789abcdef";
	std::string result;
	for (unsigned char value : hash) { result += digits[value >> 4]; result += digits[value & 15]; }
	return result;
}
static std::string manifest(const std::vector<std::pair<std::string, std::string>>& catalogs) {
	std::string result = "darling-guest-metadata-generation 1\n";
	for (const auto& item : catalogs) result += hexDigest(item.second) + " " + item.first + "\n";
	return result;
}
static void installCatalog(const std::string& directory, const std::string& bytes) {
	writeFile(directory + "/core.json", bytes);
	writeFile(directory + "/generation.manifest", manifest({{"core.json", bytes}}));
}
static std::string payloadEntry(const std::string& path, const std::string& bytes) {
	return "{\"path\":\"" + path + "\",\"size\":\"" + std::to_string(bytes.size()) +
		"\",\"sha256\":\"" + hexDigest(bytes) + "\"}";
}
static std::string payloadManifest(const std::string& declarations, const std::string& entries) {
	return "{\"format\":1,\"kind\":\"darling-guest-payloads\",\"declarations\":\"" + hexDigest(declarations) +
		"\",\"files\":[" + entries + "]}";
}
static std::string capturedBytes(const CapturedPayload& payload) {
	std::string bytes(payload.size(), '\0');
	size_t count = 0;
	require(payload.bytes().readAt(bytes.data(), bytes.size(), 0, count) == 0 && count == bytes.size(), "read captured payload");
	return bytes;
}
static size_t descriptorCount() {
	DIR* directory = opendir("/proc/self/fd");
	require(directory != nullptr, "descriptor accounting directory");
	size_t count = 0;
	for (;;) {
		errno = 0;
		dirent* item = readdir(directory);
		if (!item) { require(errno == 0, "descriptor accounting read"); break; }
		if (std::strcmp(item->d_name, ".") && std::strcmp(item->d_name, "..")) ++count;
	}
	require(closedir(directory) == 0, "descriptor accounting close");
	return count;
}
static void parseRejected(const std::string& text, const char* label, int wanted = -EINVAL) {
	std::string component = "unchanged";
	std::vector<GuestMetadataDeclaration> entries(1);
	entries[0].path = "sentinel";
	int result = InstallationDeclarations::parse(text, component, entries);
	CHECK(result == wanted && component == "unchanged" && entries.size() == 1 && entries[0].path == "sentinel", label);
}

static void parserControls() {
	std::string component;
	std::vector<GuestMetadataDeclaration> entries;
	const auto good = catalog(entry());
	CHECK(InstallationDeclarations::parse(good, component, entries) == 0 && component == "core" &&
		entries.size() == 1 && entries[0].uid == 123 && entries[0].gid == 456 && entries[0].mode == 0600,
		"explicit intended values parsed without native metadata");
	CHECK(InstallationDeclarations::parse(catalog(""), component, entries) == 0 && entries.empty(), "empty partial catalog accepted");
	CHECK(InstallationDeclarations::parse(catalog(entry("dir", "directory") + "," + entry("dir/file")), component, entries) == 0,
		"declared directory ancestor accepted");
	CHECK(InstallationDeclarations::parse(catalog(entry("unknown-parent/file")), component, entries) == 0,
		"partial catalog creates no implicit ancestor record");
	CHECK(InstallationDeclarations::parse(catalog(entry("link", "symlink", ",\"target\":\"../../native\"")), component, entries) == 0 &&
		entries[0].target == "../../native", "link target is literal data, never normalized");
	CHECK(InstallationDeclarations::parse(catalog(entry("q\\\";\\\\/space\\u0020name")), component, entries) == 0 &&
		entries[0].path == "q\";\\/space name", "printable JSON escapes preserve literal pathname bytes");
	CHECK(InstallationDeclarations::parse(replace(replace(good, "123", "4294967294"), "0600", "7777"), component, entries) == 0 &&
		entries[0].uid == 4294967294u && entries[0].mode == 07777, "guest ID and mode upper boundaries accepted explicitly");
	CHECK(InstallationDeclarations::parse(" \r\n\t" + good + " \n", component, entries) == 0, "JSON whitespace accepted");
	CHECK(InstallationDeclarations::parse(catalog(entry(), "Package-1.2+core_native"), component, entries) == 0, "component grammar accepts package names");
	for (const char* name : {"abc-notfound", "abc-NotFound"})
		CHECK(InstallationDeclarations::parse(catalog(entry(), name), component, entries) == 0,
			"CMake NOTFOUND suffix check is case-sensitive");
	parseRejected("", "empty JSON rejected atomically");
	parseRejected(good + "{}", "trailing JSON rejected");
	parseRejected(good + std::string(1, '\0'), "trailing NUL rejected");
	parseRejected(replace(good, "\"format\":1", "\"format\":1,\"format\":1"), "duplicate root field rejected");
	parseRejected(replace(good, "\"uid\":123", "\"uid\":123,\"uid\":123"), "duplicate entry field rejected");
	parseRejected(replace(good, "\"format\":1,", ""), "missing root field rejected");
	parseRejected(replace(good, "\"uid\":123,", ""), "missing explicit UID rejected");
	parseRejected(replace(good, "\"gid\":456,", ""), "missing explicit GID rejected");
	parseRejected(replace(good, ",\"mode\":\"0600\"", ""), "missing explicit mode rejected");
	parseRejected(replace(good, "\"format\":1", "\"extra\":1,\"format\":1"), "unknown root field rejected");
	parseRejected(catalog(entry("file", "file", ",\"extra\":1")), "unknown entry field rejected");
	parseRejected(replace(good, "\"format\":1", "\"format\":2"), "unknown format rejected");
	parseRejected(replace(good, "\"format\":1", "\"format\":1.0"), "noninteger format rejected");
	parseRejected(replace(good, "false", "true"), "catalog cannot declare itself admitted");
	parseRejected(replace(good, "false", "falsex"), "literal suffix rejected");
	parseRejected(replace(good, "partial", "complete"), "unsupported complete coverage rejected");
	parseRejected(replace(good, "darling-guest-metadata-declarations", "guest-owners"), "unknown kind rejected");
	for (const char* value : {"-1", "4294967295", "4294967296", "999999999999999999999999999999", "01", "1.5", "1e2", "true", "null", "\"123\""})
		parseRejected(replace(good, "123", value), "invalid explicit UID rejected");
	for (const char* value : {"600", "00600", "0780", "-600", "u+rw"})
		parseRejected(replace(good, "0600", value), "invalid explicit mode rejected");
	for (const char* path : {"", "/file", "file/", "a//b", ".", "..", "a/./b", "a/../b", "a\\nname", "a\\u0000name", "a\\u0080name", "a\\ud800name", "a\\x20name"})
		parseRejected(catalog(entry(path)), "invalid physical name rejected");
	parseRejected(catalog(entry(std::string(4096, 'a'))), "oversize physical name rejected");
	std::string deep = "a";
	for (unsigned i = 1; i < 64; ++i) deep += "/a";
	CHECK(InstallationDeclarations::parse(catalog(entry(deep)), component, entries) == 0, "64 physical components accepted");
	parseRejected(catalog(entry(deep + "/a")), "65 physical components rejected");
	for (const char* name : {"", "OFF", "off", "N", "False", "0", "NO", "IGNORE", "NOTFOUND", "bad-NOTFOUND", "../core", ".core", "a;b", "a b"})
		parseRejected(catalog(entry(), name), "invalid or CMake-false component rejected");
	parseRejected(catalog(entry(), std::string(65, 'a')), "oversize component rejected");
	parseRejected(catalog(entry("file", "socket")), "unknown object type rejected");
	parseRejected(catalog(entry("link", "symlink")), "symlink requires explicit target");
	parseRejected(catalog(entry("link", "symlink", ",\"target\":\"\"")), "empty link target rejected");
	parseRejected(catalog(entry("file", "file", ",\"target\":\"elsewhere\"")), "regular file cannot carry link target");
	parseRejected(catalog(entry() + "," + entry()), "duplicate physical names rejected");
	parseRejected(catalog(entry("parent") + "," + entry("parent/child")), "non-directory ancestor rejected");
	parseRejected(catalog(entry("parent/child") + "," + entry("parent")), "reverse-order non-directory ancestor rejected");
	parseRejected(replace(good, "[", "[["), "nested entries rejected without recursive parser");
	parseRejected(replace(good, "]}", ",]}"), "trailing array comma rejected");
	parseRejected(replace(good, "\"format\":1", "\"format\":1,"), "empty object member rejected");
	std::string many;
	for (size_t i = 0; i < InstallationDeclarations::maxEntries; ++i) {
		if (i) many += ',';
		many += entry("f" + std::to_string(i));
	}
	CHECK(InstallationDeclarations::parse(catalog(many), component, entries) == 0 && entries.size() == InstallationDeclarations::maxEntries,
		"entry-count boundary accepted");
	parseRejected(catalog(many + "," + entry("overflow")), "entry-count overflow rejected", -E2BIG);
}

static void bindingControls(const std::string& base) {
	const std::string lower = base + "/lower", catalogs = base + "/catalogs";
	require(mkdir(lower.c_str(), 0700) == 0 && mkdir(catalogs.c_str(), 0700) == 0, "private directories");
	require(mkdir((lower + "/dir").c_str(), 0700) == 0, "physical lower directory");
	writeFile(lower + "/file", "original");
	writeFile(lower + "/dir/child", "child");
	require(link((lower + "/file").c_str(), (lower + "/alias").c_str()) == 0, "native hardlink");
	require(symlink("file", (lower + "/link").c_str()) == 0, "native final link");
	require(symlink("dir", (lower + "/via").c_str()) == 0, "native intermediate link");
	require(symlink("/etc/passwd", (lower + "/outside").c_str()) == 0, "external literal link");
	require(mkfifo((lower + "/fifo").c_str(), 0600) == 0, "native fifo");
	const std::string declared = entry() + "," + entry("alias") + "," + entry("dir", "directory") + "," +
		entry("dir/child") + "," + entry("link", "symlink", ",\"target\":\"file\"") + "," +
		entry("outside", "symlink", ",\"target\":\"/etc/passwd\"") + "," + entry("via/child") + "," +
		entry("missing") + "," + entry("fifo") + "," + entry("wrong-directory", "directory");
	writeFile(lower + "/wrong-directory", "regular");
	writeFile(catalogs + "/core.json", catalog(declared));
	FD lowerFd(open(lower.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	FD catalogFd(open(catalogs.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	require(lowerFd.fd() >= 0 && catalogFd.fd() >= 0, "open fixture roots");
	InstallationDeclarations data;
	int loaded = InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data);
	if (loaded < 0) { errno = -loaded; require(false, "native catalog loading capability"); }
	CHECK(data.state() == InstallationDeclarations::State::Loaded && data.nativeError() == 0 && data.size() == 10 && data.catalogCount() == 1,
		"complete validated catalog snapshot published");
	DeclaredObject bound;
	CHECK(data.bind("file", bound) == 0 && bound.declaration().uid == 123 && bound.declaration().gid == 456 &&
		bound.declaration().mode == 0600 && bound.declaration().component == "core", "bind carries explicit values without native owner inference");
	CHECK((fcntl(bound.object().descriptor(), F_GETFD) & FD_CLOEXEC) != 0 &&
		(fcntl(bound.object().descriptor(), F_GETFL) & O_PATH) != 0, "bound reference is path-only and close-on-exec");
	FD alias(open((lower + "/alias").c_str(), O_PATH | O_CLOEXEC));
	bool same = false;
	CHECK(bound.matches(alias.fd(), same) == 0 && same, "held hard-link alias compares equal");
	int held = bound.object().descriptor();
	CHECK(data.bind("unlisted", bound) == -ENOENT && bound.object().descriptor() == held, "unlisted object has no metadata default");
	CHECK(data.bind("missing", bound) == -ENOENT && bound.object().descriptor() == held, "missing declared object preserves output");
	CHECK(data.bind("via/child", bound) == -ELOOP && bound.object().descriptor() == held, "intermediate symlink cannot name physical lower object");
	CHECK(data.bind("fifo", bound) == -ESTALE && bound.object().descriptor() == held, "declared regular file cannot bind a FIFO");
	CHECK(data.bind("wrong-directory", bound) == -ESTALE && bound.object().descriptor() == held, "declared directory cannot bind regular file");
	CHECK(data.bind("../file", bound) == -ENOENT, "undeclared traversal string rejected before native resolution");
	DeclaredObject directory, linkObject, external;
	CHECK(data.bind("dir", directory) == 0, "declared physical directory binds");
	CHECK(data.bind("link", linkObject) == 0, "final symlink itself binds");
	CHECK(data.bind("outside", external) == 0 && external.declaration().target == "/etc/passwd", "external link target stays literal and unopened");
	require(unlink((lower + "/link").c_str()) == 0 && symlink("alias", (lower + "/link").c_str()) == 0, "replace symlink name");
	CHECK(data.bind("link", directory) == -ESTALE, "changed literal link target rejected despite equivalent referent");
	char oldTarget[32];
	ssize_t oldLength = readlinkat(linkObject.object().descriptor(), "", oldTarget, sizeof(oldTarget));
	CHECK(oldLength == 4 && std::memcmp(oldTarget, "file", 4) == 0, "held symlink remains original object after replacement");
	require(rename((lower + "/file").c_str(), (lower + "/old").c_str()) == 0, "rename old file");
	writeFile(lower + "/file", "replacement");
	FD replacement(open((lower + "/file").c_str(), O_PATH | O_CLOEXEC));
	same = true;
	CHECK(bound.matches(replacement.fd(), same) == 0 && !same, "replaced pathname does not replace held identity");
	CHECK(bound.matches(alias.fd(), same) == 0 && same, "held alias remains equal after rename");
	require(unlink((lower + "/old").c_str()) == 0 && unlink((lower + "/alias").c_str()) == 0, "unlink original names");
	CHECK(bound.matches(alias.fd(), same) == 0 && same, "open-unlinked held object stays comparable");
	same = true;
	CHECK(bound.matches(-1, same) == -EBADF && same, "comparison failure preserves output");
	DeclaredObject rebound;
	CHECK(data.bind("file", rebound) == 0 && rebound.matches(replacement.fd(), same) == 0 && same,
		"fresh binding observes current object without claiming generation continuity");
	writeFile(catalogs + "/core.json", "invalid replacement");
	CHECK(data.bind("file", rebound) == 0 && rebound.declaration().uid == 123, "loaded declaration bytes stay immutable after catalog replacement");
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data) == -EINVAL && data.size() == 10,
		"malformed reload preserves complete previous snapshot");
	writeFile(catalogs + "/core.json", catalog(entry()));
	writeFile(catalogs + "/extra.json", catalog(entry(), "extra"));
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data) == -EINVAL && data.size() == 10,
		"cross-component duplicate name rejects entire snapshot");
	writeFile(catalogs + "/extra.json", catalog(entry("file/child"), "extra"));
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data) == -EINVAL, "cross-component non-directory ancestor rejected");
	writeFile(catalogs + "/extra.json", catalog(entry("dir"), "wrong-name"));
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data) == -EINVAL, "filename must match declared component");
	require(unlink((catalogs + "/extra.json").c_str()) == 0, "remove test catalog");
	require(symlink("core.json", (catalogs + "/extra.json").c_str()) == 0, "catalog symlink fixture");
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data) == -ELOOP, "catalog symlink rejected");
	require(unlink((catalogs + "/extra.json").c_str()) == 0 && mkfifo((catalogs + "/extra.json").c_str(), 0600) == 0, "catalog fifo fixture");
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data) == -EINVAL, "catalog FIFO rejected without blocking");
	require(unlink((catalogs + "/extra.json").c_str()) == 0, "remove fifo");
	writeFile(catalogs + "/unexpected", "");
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data) == -EINVAL, "unexpected catalog-directory entry rejected");
	require(unlink((catalogs + "/unexpected").c_str()) == 0, "remove unexpected entry");
	writeFile(catalogs + "/extra.json", catalog(entry("dir", "directory"), "extra"));
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data) == 0 && data.catalogCount() == 2 && data.size() == 2,
		"independent components publish together after validation");
	CHECK(InstallationDeclarations::loadAt(-1, catalogFd.fd(), data) == -EBADF && data.size() == 2, "bad lower leaves previous snapshot intact");
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), -1, data) == -EBADF && data.size() == 2, "bad catalog root leaves previous snapshot intact");
	CHECK(fcntl(lowerFd.fd(), F_GETFD) >= 0 && fcntl(catalogFd.fd(), F_GETFD) >= 0, "all caller descriptors remain borrowed");
	auto startup = StartupDirectories::captureRootKernelOverlay(lowerFd.fd(), lowerFd.fd());
	require(startup.available(), "ordinary startup references");
	auto rejectedProduction = InstallationDeclarations::load(startup, catalogs.c_str());
	CHECK(rejectedProduction.state() == InstallationDeclarations::State::Unavailable && rejectedProduction.nativeError() < 0 &&
		rejectedProduction.size() == 0 && !rejectedProduction.generation(), "production entry refuses user-controlled installation without fallback");
	InstallationDeclarations production;
	CHECK(InstallationDeclarations::loadAt(startup.installedLower()->descriptor(), catalogFd.fd(), production) == 0 && production.size() == 2,
		"untrusted descriptor reader still consumes retained startup lower");
	auto missing = InstallationDeclarations::load(startup, (base + "/absent").c_str());
	CHECK(missing.state() == InstallationDeclarations::State::Unavailable && missing.nativeError() < 0,
		"unavailable protection or absent catalog retains explicit failure");
	auto invalid = InstallationDeclarations::load(startup, "relative");
	CHECK(invalid.state() == InstallationDeclarations::State::Unavailable && invalid.nativeError() == -EINVAL, "relative catalog path rejected");
	auto noStartup = StartupDirectories::unregistered(RunMode::Mode::Rootless);
	auto unavailable = InstallationDeclarations::load(noStartup, catalogs.c_str());
	CHECK(unavailable.state() == InstallationDeclarations::State::StartupUnavailable && unavailable.size() == 0, "uncaptured startup supplies no catalogs");
	CHECK(unavailable.bind("file", rebound) == -ENODATA, "unavailable reader supplies no binding");
	require(rename(lower.c_str(), (base + "/moved-lower").c_str()) == 0 && mkdir(lower.c_str(), 0700) == 0, "replace lower directory name");
	writeFile(lower + "/file", "different tree");
	CHECK(production.bind("file", rebound) == 0 && rebound.matches(replacement.fd(), same) == 0 && same, "captured lower survives pathname replacement");
	InstallationDeclarations moved(std::move(production));
	CHECK(moved.size() == 2 && production.state() == InstallationDeclarations::State::Empty && production.size() == 0, "move transfers snapshot");
	production = std::move(moved);
	CHECK(production.size() == 2 && moved.state() == InstallationDeclarations::State::Empty, "move assignment transfers snapshot");
	auto* self = &production;
	production = std::move(*self);
	CHECK(production.size() == 2, "self move preserves snapshot");
	require(unlink((catalogs + "/core.json").c_str()) == 0 && unlink((catalogs + "/extra.json").c_str()) == 0, "empty catalog directory");
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogFd.fd(), data) == -ENOENT && data.size() == 2, "empty directory supplies no defaults");
	// Use an existing real mount boundary; no privileged mount is created.
	writeFile(catalogs + "/core.json", catalog(entry("proc/version")));
	FD rootFd(open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
	FD procFd(open("/proc", O_PATH | O_DIRECTORY | O_CLOEXEC));
	Object rootObject, procObject;
	NativeMetadata rootMetadata{}, procMetadata{};
	require(Object::pin(rootFd.fd(), rootObject) == 0 && Object::pin(procFd.fd(), procObject) == 0 &&
		rootObject.metadata(rootMetadata) == 0 && procObject.metadata(procMetadata) == 0 &&
		rootMetadata.mountId != procMetadata.mountId, "existing proc mount boundary");
	InstallationDeclarations crossing;
	CHECK(InstallationDeclarations::loadAt(rootFd.fd(), catalogFd.fd(), crossing) == 0 &&
		crossing.bind("proc/version", rebound) == -EXDEV, "binding refuses actual native mount crossing");
}

static void manifestControls() {
	std::vector<InstallationDeclarations::CatalogDigest> parsed;
	const auto good = manifest({{"core.json", "abc"}});
	CHECK(InstallationDeclarations::parseManifest(good, parsed) == 0 && parsed.size() == 1 && parsed[0].filename == "core.json" &&
		parsed[0].digest[0] == 0xba && parsed[0].digest[31] == 0xad, "manifest parses exact SHA-256 record");
	auto reject = [&](const std::string& bytes, const char* label, int wanted = -EINVAL) {
		const auto old = parsed;
		int error = InstallationDeclarations::parseManifest(bytes, parsed);
		CHECK(error == wanted && parsed.size() == old.size() && parsed[0].filename == old[0].filename && parsed[0].digest == old[0].digest, label);
	};
	reject("", "missing manifest header rejected atomically");
	reject("darling-guest-metadata-generation 1\n", "empty generation rejected");
	reject(replace(good, "generation 1", "generation 2"), "unknown generation format rejected");
	reject(good.substr(0, good.size() - 1), "manifest requires final newline");
	reject(good + "\n", "manifest rejects blank record");
	reject(good + "garbage\n", "manifest rejects trailing bytes");
	reject(replace(good, " core.json", "  core.json"), "manifest requires exactly one digest separator");
	reject(replace(good, "ba7816", "BA7816"), "manifest rejects uppercase digest");
	reject(replace(good, "ba7816", "za7816"), "manifest rejects nonhex digest");
	reject(replace(good, "ba7816", "a7816"), "manifest rejects short digest");
	reject(replace(good, "core.json", "../core.json"), "manifest rejects path components");
	reject(replace(good, "core.json", "OFF.json"), "manifest preserves component grammar");
	reject(replace(good, "core.json", "core.json\r"), "manifest rejects CR record suffix");
	reject(manifest({{"core.json", "a"}, {"core.json", "b"}}), "manifest rejects repeated catalog");
	reject(manifest({{"z.json", "a"}, {"a.json", "b"}}), "manifest rejects unsorted catalog names");
	reject(std::string(InstallationDeclarations::maxManifestBytes + 1, 'a'), "manifest size bound enforced", -E2BIG);
	std::vector<std::pair<std::string, std::string>> maximum;
	for (size_t i = 0; i < InstallationDeclarations::maxCatalogs; ++i) {
		char name[32];
		std::snprintf(name, sizeof(name), "c%03zu.json", i);
		maximum.emplace_back(name, "");
	}
	CHECK(InstallationDeclarations::parseManifest(manifest(maximum), parsed) == 0 && parsed.size() == maximum.size(), "manifest catalog-count boundary accepted");
	maximum.emplace_back("overflow.json", "");
	reject(manifest(maximum), "manifest catalog-count overflow rejected", -E2BIG);
}

static void snapshotControls(const std::string& base, const std::string& producerCatalog) {
	const std::string lower = base + "/snapshot-lower", catalogs = base + "/snapshot-catalogs";
	require(mkdir(lower.c_str(), 0700) == 0 && mkdir(catalogs.c_str(), 0700) == 0 &&
		mkdir((lower + "/private").c_str(), 0700) == 0, "snapshot fixture directories");
	writeFile(lower + "/private/file", "original native payload");
	require(symlink("private/file", (lower + "/link").c_str()) == 0, "snapshot literal symlink");
	const auto bytes = readFile(producerCatalog);
	const auto producerManifest = readFile(producerCatalog.substr(0, producerCatalog.find_last_of('/')) + "/generation.manifest");
	writeFile(catalogs + "/core.json", bytes);
	writeFile(catalogs + "/generation.manifest", producerManifest);
	FD lowerFd(open(lower.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	FD catalogsFd(open(catalogs.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	require(lowerFd.fd() >= 0 && catalogsFd.fd() >= 0, "snapshot fixture descriptors");
	InstallationDeclarations data, legacy;
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogsFd.fd(), legacy) == 0 && legacy.state() == InstallationDeclarations::State::Loaded &&
		!legacy.generation(), "legacy load ignores reserved manifest without claiming validation");
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == 0 &&
		data.state() == InstallationDeclarations::State::Snapshot && data.size() == 3 && data.generation(),
		"actual CMake manifest and catalogs publish eager untrusted snapshot");
	require(data.generation() != nullptr, "initial snapshot generation");
	const auto generation = *data.generation();
	DeclaredObject held;
	CHECK(data.bind("private/file", held) == 0 && held.generation() && *held.generation() == generation && !held.protectedInput() &&
		held.declaration().uid == 123 && held.declaration().gid == 456 && held.declaration().mode == 0600,
		"held object carries explicit metadata and declaration generation without protection claim");
	CHECK((fcntl(held.object().descriptor(), F_GETFL) & O_PATH) && (fcntl(held.object().descriptor(), F_GETFD) & FD_CLOEXEC),
		"eager members remain path-only and close-on-exec");
	writeFile(catalogs + "/core.json", replace(bytes, "123", "124"));
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == -ESTALE && *data.generation() == generation && data.size() == 3,
		"changed catalog digest rejects entire generation and preserves previous snapshot");
	writeFile(catalogs + "/core.json", bytes);
	writeFile(catalogs + "/extra.json", catalog("", "extra"));
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == -ESTALE, "unlisted catalog rejects generation");
	require(unlink((catalogs + "/extra.json").c_str()) == 0, "remove extra snapshot catalog");
	writeFile(catalogs + "/generation.manifest", manifest({{"core.json", bytes}, {"extra.json", catalog("", "extra")}}));
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == -ESTALE, "missing catalog rejects generation");
	writeFile(catalogs + "/generation.manifest", "malformed");
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogsFd.fd(), legacy) == 0 && !legacy.generation(),
		"legacy loading never upgrades malformed manifest to authority");
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == -EINVAL, "malformed manifest rejects snapshot");
	require(unlink((catalogs + "/generation.manifest").c_str()) == 0, "remove snapshot manifest");
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == -ENOENT, "missing manifest has no snapshot fallback");
	require(symlink("core.json", (catalogs + "/generation.manifest").c_str()) == 0, "manifest symlink fixture");
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == -ELOOP, "manifest symlink rejected");
	require(unlink((catalogs + "/generation.manifest").c_str()) == 0 && mkfifo((catalogs + "/generation.manifest").c_str(), 0600) == 0,
		"manifest FIFO fixture");
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == -EINVAL, "manifest FIFO rejected without blocking");
	require(unlink((catalogs + "/generation.manifest").c_str()) == 0, "remove manifest FIFO");
	writeFile(catalogs + "/generation.manifest", producerManifest);
	require(rename((lower + "/private/file").c_str(), (lower + "/private/old").c_str()) == 0, "replace eagerly held object name");
	writeFile(lower + "/private/file", "new payload");
	FD replacement(open((lower + "/private/file").c_str(), O_PATH | O_CLOEXEC));
	DeclaredObject after;
	bool same = false;
	CHECK(data.bind("private/file", after) == 0 && after.matches(held.object().descriptor(), same) == 0 && same &&
		after.matches(replacement.fd(), same) == 0 && !same, "snapshot bind cannot attach old declaration to replaced pathname");
	InstallationDeclarations next;
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), next) == 0 && *next.generation() == generation &&
		next.bind("private/file", after) == 0 && after.matches(replacement.fd(), same) == 0 && same,
		"equal declaration generation can bind different payload objects on new capture");
	require(unlink((lower + "/private/old").c_str()) == 0, "unlink original snapshot member");
	CHECK(data.bind("private/file", after) == 0 && after.matches(held.object().descriptor(), same) == 0 && same,
		"snapshot retains open-unlinked members");
	require(unlink((lower + "/link").c_str()) == 0 && symlink("different", (lower + "/link").c_str()) == 0, "replace literal snapshot link");
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), next) == -ESTALE && next.size() == 3,
		"literal symlink disagreement rejects new snapshot atomically");
	CHECK(data.bind("link", after) == 0 && after.declaration().target == "private/file", "snapshot retains original symlink member");
	require(unlink((lower + "/link").c_str()) == 0 && symlink("private/file", (lower + "/link").c_str()) == 0, "restore literal snapshot link");
	require(link((lower + "/private/file").c_str(), (lower + "/alias").c_str()) == 0, "snapshot hardlink fixture");
	const auto aliases = catalog(entry("private/file") + "," + entry("alias"));
	installCatalog(catalogs, aliases);
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), next) == 0 && next.size() == 2,
		"identical explicit hardlink metadata admits one consistent untrusted view");
	for (const auto& changed : {replace(entry("alias"), "123", "124"), replace(entry("alias"), "456", "457"), replace(entry("alias"), "0600", "0644")}) {
		installCatalog(catalogs, catalog(entry("private/file") + "," + changed));
		CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), next) == -EINVAL && next.size() == 2,
			"conflicting explicit hardlink metadata rejects complete snapshot");
	}
	installCatalog(catalogs, catalog(entry("missing")));
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), next) == -ENOENT && next.size() == 2,
		"eager capture rejects a missing declared member");
	installCatalog(catalogs, catalog(entry("private", "file")));
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), next) == -ESTALE,
		"eager capture rejects native type disagreement");
	require(symlink("private", (lower + "/via").c_str()) == 0, "snapshot intermediate symlink");
	installCatalog(catalogs, catalog(entry("via/file")));
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), next) == -ELOOP,
		"eager capture refuses undeclared intermediate symlink");
	installCatalog(catalogs, catalog(entry("proc/version")));
	FD root(open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
	CHECK(InstallationDeclarations::snapshotAt(root.fd(), catalogsFd.fd(), next) == -EXDEV,
		"eager capture refuses existing native mount crossing");
	CHECK(InstallationDeclarations::snapshotAt(-1, catalogsFd.fd(), next) == -EBADF && next.size() == 2,
		"invalid lower preserves previous eager snapshot");
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), -1, next) == -EBADF && next.size() == 2,
		"invalid catalog descriptor preserves previous eager snapshot");
	std::string many;
	for (unsigned i = 0; i < 64; ++i) {
		std::string name = "fd" + std::to_string(i);
		require(link((lower + "/private/file").c_str(), (lower + "/" + name).c_str()) == 0, "descriptor-budget alias fixture");
		if (i) many += ',';
		many += entry(name);
	}
	installCatalog(catalogs, catalog(many));
	std::fflush(nullptr);
	pid_t child = fork();
	require(child >= 0, "descriptor-budget child");
	if (!child) {
		struct rlimit limit{};
		if (getrlimit(RLIMIT_NOFILE, &limit) < 0 || limit.rlim_max < 32) _exit(2);
		limit.rlim_cur = 32;
		if (setrlimit(RLIMIT_NOFILE, &limit) < 0) _exit(2);
		int error = InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), next);
		_exit(error == -EMFILE && next.size() == 2 ? 0 : 1);
	}
	int status;
	require(waitpid(child, &status, 0) == child, "wait descriptor-budget child");
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "descriptor exhaustion rejects entire snapshot without raising limits or replacing prior data");
	CHECK(fcntl(lowerFd.fd(), F_GETFD) >= 0 && fcntl(catalogsFd.fd(), F_GETFD) >= 0, "snapshot inputs remain borrowed");
	InstallationDeclarations moved(std::move(data));
	CHECK(moved.generation() && *moved.generation() == generation && !data.generation() && data.state() == InstallationDeclarations::State::Empty,
		"move transfers declaration generation and all held members");
}

static void membershipControls(const std::string& base) {
	const std::string lower = base + "/membership-lower", catalogs = base + "/membership-catalogs";
	require(mkdir(lower.c_str(), 0700) == 0 && mkdir(catalogs.c_str(), 0700) == 0, "membership fixture directories");
	writeFile(lower + "/member", "same bytes");
	writeFile(lower + "/other", "same bytes");
	require(link((lower + "/member").c_str(), (lower + "/unlisted-alias").c_str()) == 0, "unlisted native member alias");
	installCatalog(catalogs, catalog(entry("member")));
	FD lowerFd(open(lower.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	FD catalogsFd(open(catalogs.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	FD borrowed(open((lower + "/member").c_str(), O_RDWR | O_CLOEXEC));
	FD alias(open((lower + "/unlisted-alias").c_str(), O_PATH | O_CLOEXEC));
	FD other(open((lower + "/other").c_str(), O_PATH | O_CLOEXEC));
	FD foreignMount(open("/proc/version", O_PATH | O_CLOEXEC));
	require(lowerFd.fd() >= 0 && catalogsFd.fd() >= 0 && borrowed.fd() >= 0 && alias.fd() >= 0 &&
		other.fd() >= 0 && foreignMount.fd() >= 0, "membership fixture descriptors");
	InstallationDeclarations first, second, legacy, empty;
	require(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), first) == 0 &&
		InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), second) == 0 &&
		InstallationDeclarations::loadAt(lowerFd.fd(), catalogsFd.fd(), legacy) == 0, "membership fixture snapshots");
	const auto token = first.snapshot();
	const auto generation = *first.generation();
	CHECK(token && second.snapshot() && token != second.snapshot() && generation == *second.generation(),
		"equal declaration bytes create distinct retained snapshot instances");
	CHECK(!legacy.snapshot() && !empty.snapshot(), "lazy and empty declarations have no membership identity");
	DeclaredObject member;
	CHECK(first.lookup(borrowed.fd(), token, member) == 0 && member.snapshot() == token && member.generation() &&
		*member.generation() == generation && member.declaration().uid == 123 && member.declaration().gid == 456 &&
		member.declaration().mode == 0600 && !member.protectedInput(),
		"descriptor lookup returns explicit declaration and the exact untrusted snapshot identity");
	require(member.object().descriptor() >= 0, "initial descriptor membership binding");
	CHECK((fcntl(member.object().descriptor(), F_GETFL) & O_PATH) &&
		(fcntl(member.object().descriptor(), F_GETFD) & FD_CLOEXEC) &&
		(fcntl(borrowed.fd(), F_GETFL) & O_ACCMODE) == O_RDWR,
		"membership duplicates the stored path-only member and leaves borrowed read-write FD unchanged");
	bool same = false;
	CHECK(first.lookup(alias.fd(), token, member) == 0 && member.matches(borrowed.fd(), same) == 0 && same &&
		member.declaration().path == "member", "unlisted hard-link route matches retained object without inventing a path declaration");
	const int originalFd = member.object().descriptor();
	const auto originalDeclaration = member.declaration();
	auto unchanged = [&] {
		const auto& current = member.declaration();
		return member.object().descriptor() == originalFd && member.snapshot() == token && member.generation() &&
			*member.generation() == generation && !member.protectedInput() && current.path == originalDeclaration.path &&
			current.component == originalDeclaration.component && current.kind == originalDeclaration.kind &&
			current.uid == originalDeclaration.uid && current.gid == originalDeclaration.gid &&
			current.mode == originalDeclaration.mode && current.target == originalDeclaration.target;
	};
	CHECK(first.bind("unlisted-alias", member) == -ENOENT && unchanged(), "object membership does not add undeclared path bindings");
	CHECK(first.lookup(borrowed.fd(), {}, member) == -EINVAL && unchanged(), "missing snapshot identity preserves the entire output");
	CHECK(first.lookup(borrowed.fd(), second.snapshot(), member) == -ESTALE && unchanged(),
		"same declaration generation cannot substitute a different snapshot instance");
	InstallationSnapshot rawAddress(token.get(), [](const InstallationSnapshotIdentity*) {});
	CHECK(first.lookup(borrowed.fd(), rawAddress, member) == -ESTALE && unchanged(),
		"same raw identity address without shared lifetime ownership is refused");
	CHECK(first.lookup(-1, token, member) == -EBADF && unchanged(), "invalid borrowed member descriptor preserves the entire output");
	CHECK(first.lookup(other.fd(), token, member) == -ENOENT && unchanged(),
		"same bytes and native owner do not establish installation membership");
	CHECK(first.lookup(foreignMount.fd(), token, member) == -ENOENT && unchanged(), "foreign native mount supplies no installation member");
	CHECK(legacy.lookup(borrowed.fd(), token, member) == -ENODATA && unchanged(), "lazy parsed declarations cannot answer membership");
	CHECK(empty.lookup(borrowed.fd(), token, member) == -ENODATA && unchanged(), "empty declarations cannot answer membership");
	InstallationDeclarations moved(std::move(first));
	CHECK(moved.snapshot() == token && !first.snapshot() && first.state() == InstallationDeclarations::State::Empty &&
		moved.lookup(alias.fd(), token, member) == 0 && member.snapshot() == token,
		"moving an eager snapshot preserves instance identity and its reverse membership index");
	const int heldFd = member.object().descriptor();
	CHECK(first.lookup(alias.fd(), token, member) == -ENODATA && member.object().descriptor() == heldFd,
		"moved-from snapshot no longer resolves membership");
	const int borrowedNumber = borrowed.extract();
	require(close(borrowedNumber) == 0, "close borrowed membership descriptor");
	FD reused(dup2(other.fd(), borrowedNumber));
	require(reused.fd() == borrowedNumber, "reuse borrowed membership descriptor number");
	CHECK(member.matches(alias.fd(), same) == 0 && same && member.matches(reused.fd(), same) == 0 && !same,
		"returned member remains bound when borrowed FD number is closed and reused");
	CHECK(moved.lookup(reused.fd(), token, member) == -ENOENT && member.object().descriptor() == heldFd && member.snapshot() == token,
		"reused descriptor is checked as its new object and cannot redeem old membership");
	require(rename((lower + "/member").c_str(), (lower + "/old").c_str()) == 0, "rename membership object");
	writeFile(lower + "/member", "same bytes");
	FD replacement(open((lower + "/member").c_str(), O_PATH | O_CLOEXEC));
	require(replacement.fd() >= 0, "replacement membership descriptor");
	CHECK(moved.lookup(replacement.fd(), token, member) == -ENOENT && member.object().descriptor() == heldFd,
		"replacement at a declared name cannot redeem the old held membership");
	require(unlink((lower + "/old").c_str()) == 0 && unlink((lower + "/unlisted-alias").c_str()) == 0,
		"unlink original membership names");
	CHECK(moved.lookup(member.object().descriptor(), token, member) == 0 && member.matches(alias.fd(), same) == 0 && same,
		"open-unlinked member remains queryable even when input and output refer to the same binding");
	second = InstallationDeclarations();
	moved = InstallationDeclarations();
	CHECK(member.snapshot() == token && member.generation() && *member.generation() == generation &&
		member.matches(alias.fd(), same) == 0 && same, "returned member and identity survive destruction of every owning snapshot");
	InstallationDeclarations fresh;
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), fresh) == 0 && *fresh.generation() == generation &&
		fresh.snapshot() != token, "reinstalling equal declarations cannot reuse a retained instance token");
	const int survivorFd = member.object().descriptor();
	CHECK(fresh.lookup(replacement.fd(), token, member) == -ESTALE && member.object().descriptor() == survivorFd && member.snapshot() == token,
		"retained old token cannot select a new snapshot after the old snapshot is destroyed");
}

static void payloadControls(const std::string& base) {
	const std::string lower = base + "/payload-lower", catalogs = base + "/payload-catalogs";
	require(mkdir(lower.c_str(), 0700) == 0 && mkdir(catalogs.c_str(), 0700) == 0, "payload fixture directories");
	std::string bytes(40001, 'a');
	bytes[16384] = '\0'; bytes.back() = 'z';
	writeFile(lower + "/file", bytes);
	writeFile(lower + "/empty", "");
	writeFile(lower + "/other", bytes);
	require(link((lower + "/file").c_str(), (lower + "/alias").c_str()) == 0, "payload alias");
	const auto catalogBytes = catalog(entry() + "," + entry("alias") + "," + entry("empty"));
	installCatalog(catalogs, catalogBytes);
	const auto declarations = readFile(catalogs + "/generation.manifest");
	const auto records = payloadEntry("file", bytes) + "," + payloadEntry("empty", "") + "," + payloadEntry("alias", bytes);
	const auto manifestBytes = payloadManifest(declarations, records);
	DeclarationGeneration declaredDigest{};
	std::vector<InstallationDeclarations::PayloadDigest> parsed;
	CHECK(InstallationDeclarations::parsePayloadManifest(manifestBytes, declaredDigest, parsed) == 0 && parsed.size() == 3 &&
		parsed[0].size == bytes.size() && parsed[1].size == 0, "payload parser accepts explicit byte sizes and unsorted unique paths");
	const auto maximum = replace(payloadManifest(declarations, payloadEntry("file", "")), "\"size\":\"0\"", "\"size\":\"18446744073709551615\"");
	CHECK(InstallationDeclarations::parsePayloadManifest(maximum, declaredDigest, parsed) == 0 && parsed[0].size == UINT64_MAX,
		"payload size syntax spans uint64 independently of capture resource bounds");
	auto reject = [&](const std::string& input, const char* label) {
		DeclarationGeneration before{}; before.fill(0xa5); declaredDigest = before;
		parsed.resize(1); parsed[0].path = "sentinel";
		CHECK(InstallationDeclarations::parsePayloadManifest(input, declaredDigest, parsed) == -EINVAL &&
			declaredDigest == before && parsed.size() == 1 && parsed[0].path == "sentinel", label);
	};
	reject(replace(manifestBytes, "\"format\":1", "\"format\":2"), "unknown payload format rejected atomically");
	reject(replace(manifestBytes, "\"format\":1", "\"format\":1,\"format\":1"), "duplicate payload root key rejected");
	reject(replace(manifestBytes, "darling-guest-payloads", "other"), "unknown payload kind rejected");
	reject(replace(manifestBytes, "\"files\":", "\"unknown\":"), "missing or unknown payload field rejected");
	reject(replace(manifestBytes, "\"size\":\"40001\"", "\"size\":40001"), "numeric payload size is not coerced to its string contract");
	for (const char* invalid : {"", "00", "040001", "-1", "+1", "1e4", "1.0", "18446744073709551616"})
		reject(replace(manifestBytes, "\"size\":\"40001\"", std::string("\"size\":\"") + invalid + "\""), "noncanonical or overflowing payload size rejected");
	reject(replace(manifestBytes, "\"sha256\":\"", "\"sha256\":\"F"), "malformed payload digest rejected");
	reject(payloadManifest(declarations, payloadEntry("../file", bytes)), "escaping payload physical name rejected");
	reject(payloadManifest(declarations, payloadEntry("file", bytes) + "," + payloadEntry("file", bytes)), "duplicate payload physical name rejected");
	reject(manifestBytes + "{}", "trailing payload bytes rejected");
	CHECK(InstallationDeclarations::parsePayloadManifest(payloadManifest(declarations, ""), declaredDigest, parsed) == 0 && parsed.empty(),
		"empty regular-file payload set is representable");
	std::string many;
	for (size_t i = 0; i < InstallationDeclarations::maxEntries; ++i) {
		if (i) many += ',';
		many += payloadEntry("f" + std::to_string(i), "");
	}
	CHECK(InstallationDeclarations::parsePayloadManifest(payloadManifest(declarations, many), declaredDigest, parsed) == 0 &&
		parsed.size() == InstallationDeclarations::maxEntries, "payload record-count boundary accepted");
	CHECK(InstallationDeclarations::parsePayloadManifest(payloadManifest(declarations, many + "," + payloadEntry("extra", "")),
		declaredDigest, parsed) == -E2BIG && parsed.size() == InstallationDeclarations::maxEntries,
		"payload record-count overflow rejects without changing parsed output");

	FD lowerFd(open(lower.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	FD catalogsFd(open(catalogs.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	FD source(open((lower + "/file").c_str(), O_RDONLY | O_CLOEXEC));
	FD alias(open((lower + "/alias").c_str(), O_RDONLY | O_CLOEXEC));
	FD empty(open((lower + "/empty").c_str(), O_RDONLY | O_CLOEXEC));
	FD writable(open((lower + "/file").c_str(), O_RDWR | O_CLOEXEC));
	FD other(open((lower + "/other").c_str(), O_RDONLY | O_CLOEXEC));
	require(lowerFd.fd() >= 0 && catalogsFd.fd() >= 0 && source.fd() >= 0 && alias.fd() >= 0 &&
		empty.fd() >= 0 && writable.fd() >= 0 && other.fd() >= 0, "payload fixture descriptors");
	InstallationDeclarations data, withoutPayload, legacy;
	CapturedPayload held;
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), withoutPayload) == 0 && !withoutPayload.payloadGeneration() &&
		withoutPayload.capturePayload(source.fd(), withoutPayload.snapshot(), held) == -ENODATA && held.bytes().descriptor() < 0,
		"old declaration-only snapshots remain available without inventing payload evidence");
	writeFile(catalogs + "/payloads.manifest", manifestBytes);
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == 0 && data.payloadGeneration() &&
		data.state() == InstallationDeclarations::State::Snapshot, "payload manifest binds the exact declared regular-file set without promotion to protection");
	const auto token = data.snapshot();
	require(token && data.payloadGeneration(), "payload snapshot publication");
	const auto payloadGeneration = *data.payloadGeneration();
	require(lseek(source.fd(), 7, SEEK_SET) == 7, "source offset before payload capture");
	CHECK(data.capturePayload(source.fd(), token, held) == 0 && held.source().snapshot() == token && !held.source().protectedInput() &&
		held.source().declaration().uid == 123 && held.source().declaration().gid == 456 && *held.payloadGeneration() == payloadGeneration &&
		held.size() == bytes.size() && capturedBytes(held) == bytes && lseek(source.fd(), 0, SEEK_CUR) == 7,
		"capture binds sealed binary bytes and explicit provenance without changing the source offset");
	require(held.bytes().descriptor() >= 0, "sealed payload capture capability");
	constexpr int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
	CHECK((fcntl(held.bytes().descriptor(), F_GET_SEALS) & seals) == seals &&
		(fcntl(held.bytes().descriptor(), F_GETFL) & O_ACCMODE) == O_RDONLY &&
		(fcntl(held.bytes().descriptor(), F_GETFD) & FD_CLOEXEC), "captured bytes require all immutable seals and a read-only close-on-exec view");
	bool same = true;
	CHECK(held.bytes().matches(source.fd(), same) == 0 && !same && held.source().matches(source.fd(), same) == 0 && same,
		"immutable copy and retained mutable installation source have distinct native identities");
	char sealedPath[64]; std::snprintf(sealedPath, sizeof(sealedPath), "/proc/self/fd/%d", held.bytes().descriptor());
	FD writableCopy(open(sealedPath, O_RDWR | O_CLOEXEC));
	require(writableCopy.fd() >= 0, "open separate sealed descriptor for kernel denial controls");
	CHECK(pwrite(writableCopy.fd(), "x", 1, 0) < 0 && errno == EPERM && ftruncate(writableCopy.fd(), 0) < 0 && errno == EPERM &&
		ftruncate(writableCopy.fd(), bytes.size() + 1) < 0 && errno == EPERM,
		"kernel seals reject byte writes and both length changes through another writable description");
	void* mapping = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, writableCopy.fd(), 0);
	CHECK(mapping == MAP_FAILED && errno == EPERM, "sealed payload refuses a shared writable mapping");
	if (mapping != MAP_FAILED) munmap(mapping, 4096);
	const int outputFd = held.bytes().descriptor();
	auto unchanged = [&] { return held.bytes().descriptor() == outputFd && held.source().snapshot() == token &&
		held.payloadGeneration() && *held.payloadGeneration() == payloadGeneration && capturedBytes(held) == bytes; };
	const auto beforeFailures = descriptorCount();
	CHECK(data.capturePayload(source.fd(), withoutPayload.snapshot(), held) == -ESTALE && unchanged(), "wrong snapshot cannot capture another generation's member");
	CHECK(data.capturePayload(source.fd(), {}, held) == -EINVAL && unchanged(), "missing snapshot identity preserves payload output");
	CHECK(data.capturePayload(writable.fd(), token, held) == -EINVAL && unchanged(), "capture does not accept a writable source description");
	CHECK(data.capturePayload(held.source().object().descriptor(), token, held) == -EINVAL && unchanged(), "capture does not upgrade a retained O_PATH source");
	CHECK(data.capturePayload(other.fd(), token, held) == -ENOENT && unchanged(), "matching unregistered bytes do not establish source membership");
	CHECK(data.capturePayload(-1, token, held) == -EBADF && unchanged(), "invalid capture descriptor preserves the entire output");
	tamperPayloadCopy = true;
	CHECK(data.capturePayload(source.fd(), token, held) == -ESTALE && !tamperPayloadCopy && unchanged(),
		"verification hashes the sealed copy and detects a write between copying and sealing");
	CHECK(descriptorCount() == beforeFailures, "failed capture paths release input pins, bindings and temporary copies");
	CapturedPayload aliasCopy, emptyCopy;
	CHECK(data.capturePayload(alias.fd(), token, aliasCopy) == 0 && aliasCopy.source().snapshot() == token && capturedBytes(aliasCopy) == bytes,
		"held hard-link membership carries the same expected payload bytes");
	CHECK(data.capturePayload(empty.fd(), token, emptyCopy) == 0 && emptyCopy.size() == 0 && capturedBytes(emptyCopy).empty(),
		"empty files have a verified sealed zero-length payload");
	writeFile(lower + "/file", std::string(bytes.size(), 'b'));
	CHECK(data.capturePayload(source.fd(), token, held) == -ESTALE && unchanged(), "same-size native payload mutation cannot inherit the declared content digest");
	writeFile(lower + "/file", "short");
	CHECK(data.capturePayload(source.fd(), token, held) == -ESTALE && unchanged(), "native source length disagreement preserves old immutable capture");
	writeFile(lower + "/file", bytes);

	auto rejectedLoad = [&](const std::string& payload, int error, const char* label) {
		writeFile(catalogs + "/payloads.manifest", payload);
		CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == error && data.snapshot() == token &&
			*data.payloadGeneration() == payloadGeneration, label);
	};
	rejectedLoad(payloadManifest("other declarations", records), -ESTALE, "payload declaration-generation disagreement rejects atomically");
	rejectedLoad(payloadManifest(declarations, payloadEntry("file", bytes)), -ESTALE, "missing declared file rejects payload set");
	rejectedLoad(payloadManifest(declarations, records + "," + payloadEntry("other", bytes)), -ESTALE, "undeclared file rejects payload set");
	rejectedLoad(payloadManifest(declarations, payloadEntry("file", bytes) + "," + payloadEntry("empty", "") + "," + payloadEntry("alias", "different")),
		-EINVAL, "held aliases cannot carry conflicting expected payload bytes");
	rejectedLoad("bad payload", -EINVAL, "malformed optional payload manifest cannot be silently ignored by snapshots");
	CHECK(InstallationDeclarations::loadAt(lowerFd.fd(), catalogsFd.fd(), legacy) == 0 && !legacy.payloadGeneration(),
		"legacy parser ignores reserved payload filename without validating its contents");
	require(unlink((catalogs + "/payloads.manifest").c_str()) == 0 && symlink("core.json", (catalogs + "/payloads.manifest").c_str()) == 0,
		"payload symlink fixture");
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == -ELOOP && data.snapshot() == token,
		"payload manifest symlink cannot replace protected regular input");
	require(unlink((catalogs + "/payloads.manifest").c_str()) == 0, "remove payload symlink");
	writeFile(catalogs + "/payloads.manifest", replace(replace(manifestBytes, "\"size\":\"40001\"", "\"size\":\"1073741825\""),
		"\"size\":\"40001\"", "\"size\":\"1073741825\""));
	InstallationDeclarations oversized;
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), oversized) == 0 &&
		oversized.capturePayload(source.fd(), oversized.snapshot(), held) == -EFBIG && unchanged(),
		"capture resource ceiling rejects oversized declared bytes before allocation or reading");
	data = InstallationDeclarations();
	require(unlink((lower + "/file").c_str()) == 0 && unlink((lower + "/alias").c_str()) == 0, "unlink mutable payload source");
	CHECK(held.source().snapshot() == token && capturedBytes(held) == bytes, "sealed payload and provenance survive snapshot destruction and source unlink");
}

static void producerPayloadControls(const std::string& prefix) {
	const auto lower = prefix + "/libexec/darling";
	const auto catalogs = prefix + "/share/darling/guest-metadata";
	FD lowerFd(open(lower.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	FD catalogsFd(open(catalogs.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	FD source(open((lower + "/private/file").c_str(), O_RDONLY | O_CLOEXEC));
	require(lowerFd.fd() >= 0 && catalogsFd.fd() >= 0 && source.fd() >= 0, "actual installed producer payload");
	InstallationDeclarations data;
	CHECK(InstallationDeclarations::snapshotAt(lowerFd.fd(), catalogsFd.fd(), data) == 0 && data.payloadGeneration() &&
		data.size() == 3 && data.state() == InstallationDeclarations::State::Snapshot,
		"actual full CMake payload publication binds to the server's exact declaration snapshot");
	CapturedPayload held;
	CHECK(data.capturePayload(source.fd(), data.snapshot(), held) == 0 && capturedBytes(held) == "producer payload" &&
		held.source().declaration().uid == 123 && held.source().declaration().gid == 456 && held.source().declaration().mode == 0600 &&
		!held.source().protectedInput(), "actual installer-observed content becomes a sealed copy without inventing guest authority");
}

static void protectionControls(const std::string& base) {
	CHECK(ProtectedInstallation::identityMap("         0          0 4294967295\n"), "complete native identity map accepted");
	for (const char* bytes : {"", "0 1000 1\n", "1000 0 1\n", "0 0 1\n", "0 0 4294967295\n0 0 1\n", "0 0 4294967296\n", "0 0 4294967295junk", "00 0 4294967295", "0\n0 4294967295\n", "0 0 4294967295\n\n"})
		CHECK(!ProtectedInstallation::identityMap(bytes), "mapped or malformed native identity input rejected");
	CHECK(ProtectedInstallation::object(-1) == -EBADF && ProtectedInstallation::directoryHierarchy(-1) == -EBADF,
		"invalid protected descriptor has no provenance");
	Object unchanged;
	CHECK(ProtectedInstallation::openDirectory("relative", unchanged) == -EINVAL && unchanged.descriptor() < 0,
		"configured native directory must be absolute");
	const auto uidMap = readFile("/proc/self/uid_map"), gidMap = readFile("/proc/self/gid_map");
	int environment = ProtectedInstallation::environment();
	if (!ProtectedInstallation::identityMap(uidMap) || !ProtectedInstallation::identityMap(gidMap)) {
		CHECK(environment < 0, "actual mapped native namespace cannot authenticate host-root installation");
	} else if (geteuid() == 0) {
		CHECK(environment == -EPERM, "native-root consumer is not an ordinary protected-input reader");
	} else {
		std::printf("NOTE: actual protected-input environment result=%d; full fixture admission is separate\n", environment);
	}
	FD root(open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
	require(root.fd() >= 0, "native root observation");
	struct statfs filesystem{};
	require(fstatfs(root.fd(), &filesystem) == 0, "native filesystem observation");
	if (filesystem.f_type != EXT4_SUPER_MAGIC) {
		CHECK(ProtectedInstallation::object(root.fd()) == -ENOTSUP, "unknown native filesystem cannot authenticate visible root-owned fields");
	}
	int mount = ProtectedInstallation::unmappedMount(root.fd());
	if (mount == 0) {
		CHECK(ProtectedInstallation::unmappedMount(-1) == -EBADF, "held unique mount query works and refuses invalid descriptor");
	} else {
		std::printf("NOTE: held unique mount proof unavailable: %d; protection must remain unavailable\n", mount);
	}
	FD own(open(base.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	CHECK(own.fd() >= 0 && ProtectedInstallation::directoryHierarchy(own.fd()) < 0,
		"ordinary writable fixture ancestry cannot protect installation inputs");
	const char* protectedLower = std::getenv("GUEST_METADATA_PROTECTED_LOWER");
	const char* protectedCatalogs = std::getenv("GUEST_METADATA_PROTECTED_CATALOGS");
	const char* protectedPrefix = std::getenv("GUEST_METADATA_PROTECTED_PREFIX");
	if (protectedLower || protectedCatalogs || protectedPrefix) {
		require(protectedLower && protectedCatalogs && protectedPrefix, "all external protected fixture paths required");
		FD lower(open(protectedLower, O_PATH | O_DIRECTORY | O_CLOEXEC));
		FD prefix(open(protectedPrefix, O_PATH | O_DIRECTORY | O_CLOEXEC));
		struct statfs prefixFilesystem{};
		require(lower.fd() >= 0 && prefix.fd() >= 0 && fstatfs(prefix.fd(), &prefixFilesystem) == 0 &&
			prefixFilesystem.f_type == OVERLAYFS_SUPER_MAGIC, "externally supplied prefix is an actual kernel overlay");
		// The external fixture must have mounted this exact lower into this prefix.
		// A descriptor-only host fixture cannot manufacture that setup evidence.
		auto startup = StartupDirectories::captureRootKernelOverlay(lower.fd(), prefix.fd());
		auto data = InstallationDeclarations::load(startup, protectedCatalogs);
		CHECK(data.state() == InstallationDeclarations::State::ProtectedSnapshot && data.nativeError() == 0 && data.size() == 3 && data.generation(),
			"externally prepared host-root fixture reaches protected declaration snapshot");
		DeclaredObject bound;
		CHECK(data.bind("private/file", bound) == 0 && bound.protectedInput() && bound.generation() && bound.declaration().uid == 123 &&
			bound.declaration().gid == 456 && bound.declaration().mode == 0600,
			"protected production member preserves explicit guest values distinct from native root");
		Object temporary;
		CHECK(ProtectedInstallation::openObject(lower.fd(), "private/tmp", temporary) == 0 &&
			ProtectedInstallation::declaredNode(temporary.descriptor()) == 0,
			"root-owned final writable directory node can be retained without protecting its contents");
		CHECK(ProtectedInstallation::object(temporary.descriptor()) == -EPERM &&
			ProtectedInstallation::directoryHierarchy(temporary.descriptor()) == -EPERM,
			"writable final directory cannot qualify as protected root or ancestor");
		Object child;
		CHECK(ProtectedInstallation::openObject(lower.fd(), "private/tmp/file", child) == -EPERM,
			"resolution through undeclared writable directory cannot authenticate child");
		auto writableCatalogs = InstallationDeclarations::load(startup, (std::string(protectedLower) + "/private/tmp").c_str());
		CHECK(writableCatalogs.state() == InstallationDeclarations::State::Unavailable && writableCatalogs.nativeError() == -EPERM,
			"writable catalog directory is refused by production loading");
		if (const char* refused = std::getenv("GUEST_METADATA_REFUSED_LOWER")) {
			const char* refusedPrefix = std::getenv("GUEST_METADATA_REFUSED_PREFIX");
			require(refusedPrefix != nullptr, "refused external lower requires its actual overlay prefix");
			FD input(open(refused, O_PATH | O_DIRECTORY | O_CLOEXEC));
			FD merged(open(refusedPrefix, O_PATH | O_DIRECTORY | O_CLOEXEC));
			require(input.fd() >= 0 && merged.fd() >= 0 && fstatfs(merged.fd(), &prefixFilesystem) == 0 &&
				prefixFilesystem.f_type == OVERLAYFS_SUPER_MAGIC, "externally prepared refused lower/overlay pair");
			auto untrusted = StartupDirectories::captureRootKernelOverlay(input.fd(), merged.fd());
			auto rejected = InstallationDeclarations::load(untrusted, protectedCatalogs);
			CHECK(rejected.state() == InstallationDeclarations::State::Unavailable && rejected.nativeError() < 0 && !rejected.generation(),
				"externally prepared unsupported or idmapped lower is refused by production path");
		}
	} else {
		std::printf("NOTE: full protected root-installed fixture NOT RUN; no such ordinary-reader fixture supplied\n");
	}
}

int main(int argc, char** argv) {
	require(argc == 2 || argc == 3 || argc == 4, "private fixture argument");
	alarm(20);
	if (argc == 3 && std::string(argv[2]) == "--schema-only") {
		parserControls();
		manifestControls();
		std::printf("guest metadata schema: %u checks, %u failures\n", checks, failures);
		return failures ? 1 : 0;
	}
	if (argc == 3 && std::string(argv[2]) == "--binding-only") {
		bindingControls(argv[1]);
		membershipControls(argv[1]);
		payloadControls(argv[1]);
		protectionControls(argv[1]);
		std::printf("guest metadata binding: %u checks, %u failures\n", checks, failures);
		return failures ? 1 : 0;
	}
	parserControls();
	bindingControls(argv[1]);
	manifestControls();
	membershipControls(argv[1]);
	payloadControls(argv[1]);
	protectionControls(argv[1]);
	if (argc >= 3) {
		std::ifstream input(argv[2], std::ios::binary);
		require(input.good(), "actual producer catalog");
		std::string bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
		std::string component;
		std::vector<GuestMetadataDeclaration> entries;
		CHECK(InstallationDeclarations::parse(bytes, component, entries) == 0 && component == "core" && entries.size() == 3,
			"actual CMake producer catalog consumed by actual server parser");
		snapshotControls(argv[1], argv[2]);
	}
	if (argc == 4) producerPayloadControls(argv[3]);
	std::printf("guest metadata: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
