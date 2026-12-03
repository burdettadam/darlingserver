// Actual native parser, startup reader and object bindings. No guest authority.
#include <darlingserver/guest-metadata.hpp>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;
static unsigned checks, failures;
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
	auto production = InstallationDeclarations::load(startup, catalogs.c_str());
	CHECK(production.state() == InstallationDeclarations::State::Loaded && production.size() == 2, "production entry consumes retained startup lower");
	auto missing = InstallationDeclarations::load(startup, (base + "/absent").c_str());
	CHECK(missing.state() == InstallationDeclarations::State::Unavailable && missing.nativeError() == -ENOENT, "absent catalog retains explicit error");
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

int main(int argc, char** argv) {
	require(argc == 2 || argc == 3, "private fixture argument");
	alarm(20);
	parserControls();
	bindingControls(argv[1]);
	if (argc == 3) {
		std::ifstream input(argv[2], std::ios::binary);
		require(input.good(), "actual producer catalog");
		std::string bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
		std::string component;
		std::vector<GuestMetadataDeclaration> entries;
		CHECK(InstallationDeclarations::parse(bytes, component, entries) == 0 && component == "core" && entries.size() == 3,
			"actual CMake producer catalog consumed by actual server parser");
	}
	std::printf("guest metadata: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
