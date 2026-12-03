// Actual component operations against native files/handles. The representation
// controls alone use explicitly synthetic opaque bytes. This same file builds
// against the archived, exact pre-correction source without a behavioral shim.
#include "filesystem_authority_support.hpp"
#include <dirent.h>
#include <openssl/evp.h>
using namespace ComponentTest;
constexpr size_t requiredPathLimit = 4096;

struct Chain {
	std::vector<std::string> names;
	std::vector<RecordedReference> references;
	size_t length = 0;
};
static Chain chain(FilesystemAuthority& authority, const RecordedReference& root, size_t count, size_t finalLength = 255) {
	Chain result; RecordedReference parent = root;
	for (size_t index = 0; index < count; ++index) {
		std::string name(index + 1 == count ? finalLength : 255, static_cast<char>('a' + index % 20));
		RecordedReference next;
		okay(authority.create(parent, name, credentials(), Kind::Directory, 0777, "", DataAccess::Read, next), "native deep directory");
		result.length += name.size() + (index ? 1 : 0);
		result.names.push_back(std::move(name)); result.references.push_back(next); parent = std::move(next);
	}
	return result;
}
static FD nativeDirectory(const Fixture& fixture, const Chain& chain) {
	FD result(openat(fixture.root.fd(), ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	require(result.fd() >= 0, "native path observation root");
	for (const auto& name : chain.names) {
		FD next(openat(result.fd(), name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		require(next.fd() >= 0, "native path observation component"); result = std::move(next);
	}
	return result;
}
static bool absent(int directory, const char* name) {
	struct stat value{}; return fstatat(directory, name, &value, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}
static bool emptyDirectory(int directory) {
	int copy = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); require(copy >= 0, "inspect stage");
	DIR* listing = fdopendir(copy); require(listing != nullptr, "inspect stage listing"); bool empty = true;
	while (auto* item = readdir(listing)) if (strcmp(item->d_name, ".") && strcmp(item->d_name, "..")) empty = false;
	closedir(listing); return empty;
}
static std::vector<uint8_t> recordBytes(int directory) {
	FD file(openat(directory, "records", O_RDONLY | O_NOFOLLOW | O_CLOEXEC)); require(file.fd() >= 0, "observe persisted record");
	struct stat info{}; require(fstat(file.fd(), &info) == 0 && info.st_size > 0 && info.st_size < 4 * 1024 * 1024, "bounded record observation");
	std::vector<uint8_t> value(info.st_size); size_t used = 0;
	while (used < value.size()) {
		ssize_t count = pread(file.fd(), value.data() + used, value.size() - used, used);
		require(count > 0, "read complete record observation"); used += count;
	}
	return value;
}
static void closeAndResume(Fixture& fixture, FilesystemAuthority& authority, const char* label) {
	int closed = authority.close();
	check(closed == 0 && authority.closeStatus() == CloseStatus::Confirmed, std::string(label) + ": refusal permits confirmed orderly close");
	authority = FilesystemAuthority(); FilesystemAuthority resumed; int result = fixture.resume(resumed);
	check(result == 0, std::string(label) + ": complete graph resumes after valid refusal");
	if (!result) okay(resumed.close(), "resumed path-bound close");
}
static void creation(const std::string& base) {
	Fixture fixture(base, "path-create"); FilesystemAuthority authority; okay(fixture.admit(authority), "path create component");
	RecordedReference root; okay(authority.root(root), "path create root"); auto deep = chain(authority, root, 16);
	require(deep.length == requiredPathLimit - 1, "4095-byte actual parent path"); FD native = nativeDirectory(fixture, deep);
	auto before = recordBytes(fixture.store.fd()); RecordedReference output = root;
	int result = authority.create(deep.references.back(), "x", credentials(), Kind::Regular, 0600, "", DataAccess::ReadWrite, output);
	check(result == -ENAMETOOLONG, "create rejects 4097-byte relative path before native staging");
	check(absent(native.fd(), "x") && emptyDirectory(fixture.stage.fd()) && recordBytes(fixture.store.fd()) == before,
		"overlong create leaves namespace, staging and persistent records unchanged");
	RecordedStatus value{};
	check(authority.state() == ComponentState::ActiveDevelopment && authority.status(output, value) == 0 && value.metadata.kind == Kind::Directory,
		"overlong create keeps component usable and preserves caller output");
	output.reset(); deep.references.clear(); root.reset(); closeAndResume(fixture, authority, "create");
}
static void links(const std::string& base) {
	Fixture fixture(base, "path-link"); fixture.file("source", "retained-source"); FilesystemAuthority authority;
	okay(fixture.admit(authority), "path link component"); RecordedReference root, source; okay(authority.root(root), "path link root");
	okay(authority.open(root, "source", credentials(), DataAccess::ReadWrite, source), "path link source"); auto sourceKey = status(authority, source).key;
	auto deep = chain(authority, root, 16); FD native = nativeDirectory(fixture, deep); auto before = recordBytes(fixture.store.fd());
	int result = authority.link(root, "source", deep.references.back(), "x", credentials());
	check(result == -ENAMETOOLONG, "hardlink rejects 4097-byte relative alias before native linkat");
	check(absent(native.fd(), "x") && emptyDirectory(fixture.stage.fd()) && recordBytes(fixture.store.fd()) == before,
		"overlong hardlink leaves namespace, staging and records unchanged");
	auto value = status(authority, source);
	check(authority.state() == ComponentState::ActiveDevelopment && value.key == sourceKey && value.logicalLinks == 1 &&
		read(authority, source) == "retained-source", "overlong hardlink preserves actual source identity, bytes and managed count");
	okay(authority.write(source, credentials(), 0, bytes("usable")), "write after refused link");
	check(read(authority, source) == "usableed-source", "existing data reference remains writable after path refusal");
	source.reset(); deep.references.clear(); root.reset(); closeAndResume(fixture, authority, "link");
}
static void subtreeRename(const std::string& base) {
	Fixture fixture(base, "path-subtree-rename"); FilesystemAuthority authority; okay(fixture.admit(authority), "path rename component");
	RecordedReference root, moving, nested, leaf; okay(authority.root(root), "path rename root"); auto deep = chain(authority, root, 16, 253);
	require(deep.length == requiredPathLimit - 3, "4093-byte rename parent path");
	okay(authority.create(root, "moving", credentials(), Kind::Directory, 0755, "", DataAccess::Read, moving), "moving subtree root");
	okay(authority.create(moving, "q", credentials(), Kind::Directory, 0755, "", DataAccess::Read, nested), "moving subtree child");
	okay(authority.create(nested, "r", credentials(), Kind::Regular, 0600, "", DataAccess::ReadWrite, leaf), "moving subtree leaf");
	okay(authority.write(leaf, credentials(), 0, bytes("subtree-data")), "moving subtree contents");
	auto movingKey = status(authority, moving).key; auto leafKey = status(authority, leaf).key;
	auto before = recordBytes(fixture.store.fd()); FD native = nativeDirectory(fixture, deep);
	int result = authority.rename(root, "moving", deep.references.back(), "m", credentials());
	check(result == -ENAMETOOLONG, "rename rejects overlong descendants even when moved directory's own 4095-byte path fits");
	check(!absent(fixture.root.fd(), "moving") && absent(native.fd(), "m") && emptyDirectory(fixture.stage.fd()) && recordBytes(fixture.store.fd()) == before,
		"refused subtree rename leaves both parents, staging and records unchanged");
	check(authority.state() == ComponentState::ActiveDevelopment && status(authority, moving).key == movingKey &&
		status(authority, leaf).key == leafKey && read(authority, leaf) == "subtree-data", "subtree refusal retains usable original objects");
	leaf.reset(); nested.reset(); moving.reset(); deep.references.clear(); root.reset(); closeAndResume(fixture, authority, "subtree rename");
}
static void exactLimit(const std::string& base) {
	Fixture fixture(base, "path-exact-limit"); fixture.file("source", "link-data"); FilesystemAuthority authority;
	okay(fixture.admit(authority), "exact-limit component"); RecordedReference root, created, linked, renamed;
	okay(authority.root(root), "exact-limit root"); auto deep = chain(authority, root, 16, 253);
	require(deep.length + 1 + 2 == requiredPathLimit, "exact 4096-byte candidate");
	check(authority.create(deep.references.back(), "cc", credentials(), Kind::Regular, 0600, "", DataAccess::ReadWrite, created) == 0,
		"create accepts exactly 4096 relative-path bytes using component-native calls");
	okay(authority.write(created, credentials(), 0, bytes("limit-data")), "exact-limit native data"); auto key = status(authority, created).key;
	check(authority.link(root, "source", deep.references.back(), "ll", credentials()) == 0, "hardlink accepts exactly 4096 relative-path bytes");
	check(authority.rename(deep.references.back(), "cc", deep.references.back(), "rr", credentials()) == 0,
		"rename accepts exactly 4096 relative-path bytes");
	okay(authority.lookup(deep.references.back(), "rr", credentials(), renamed), "renamed exact-limit lookup");
	okay(authority.open(deep.references.back(), "ll", credentials(), DataAccess::Read, linked), "linked exact-limit open");
	check(status(authority, renamed).key == key && read(authority, created) == "limit-data" && read(authority, linked) == "link-data",
		"exact-limit aliases and retained data use real native identities");
	created.reset(); linked.reset(); renamed.reset(); deep.references.clear(); root.reset(); closeAndResume(fixture, authority, "exact limit");
}
static void depth(const std::string& base) {
	Fixture fixture(base, "directory-depth"); FilesystemAuthority authority; okay(fixture.admit(authority), "depth component");
	RecordedReference root, parent; okay(authority.root(root), "depth root"); parent = root;
	for (unsigned index = 0; index < 64; ++index) {
		RecordedReference child; okay(authority.create(parent, "d", credentials(), Kind::Directory, 0755, "", DataAccess::Read, child), "valid bounded directory depth");
		parent = std::move(child);
	}
	auto before = recordBytes(fixture.store.fd()); RecordedReference output = root;
	int result = authority.create(parent, "too-deep", credentials(), Kind::Directory, 0755, "", DataAccess::Read, output);
	check(result == -ELOOP && authority.state() == ComponentState::ActiveDevelopment,
		"directory depth65 refuses before staging and keeps component active");
	check(emptyDirectory(fixture.stage.fd()) && recordBytes(fixture.store.fd()) == before, "over-depth refusal has no staging or record side effects");
	output.reset(); parent.reset(); root.reset(); closeAndResume(fixture, authority, "directory depth");
}
static Key syntheticKey(uint8_t value) { auto config = volume(); return Key{config.volume, config.generation, 1, {0, value}}; }
static Snapshot representation() {
	auto config = volume(); Snapshot value; value.volume = config.volume; value.generation = config.generation;
	value.root = syntheticKey(1); value.sequence = 1; value.clean = true;
	for (uint8_t index = 0; index < 17; ++index) {
		value.records.push_back({syntheticKey(index + 1), metadata(Kind::Directory), index == 16 ? 2u : 3u});
		if (index) value.edges.push_back({syntheticKey(index), std::string(index == 16 ? 253 : 255, 'a' + index), syntheticKey(index + 1)});
	}
	value.records.push_back({syntheticKey(18), metadata(Kind::Regular), 1});
	value.edges.push_back({syntheticKey(17), "zz", syntheticKey(18)}); return value;
}
static size_t wireKeySize(const Key& key) { return 16 + 32 + 4 + 2 + key.bytes.size(); }
static void codecBoundary() {
	auto valid = representation(); std::vector<uint8_t> bytes;
	check(validate(valid) == 0 && encode(valid, bytes) == 0, "record codec accepts exact 4096-byte graph paths");
	auto overlong = valid; overlong.edges.back().name += 'z';
	check(validate(overlong) == -ENAMETOOLONG, "independent record validation rejects a 4097-byte graph path");
	std::vector<uint8_t> preserved{7, 9};
	check(encode(overlong, preserved) == -ENAMETOOLONG && preserved == std::vector<uint8_t>({7, 9}),
		"encoding overlong graph refuses without replacing caller bytes");
	// Mutate a valid serialized record into the overlong graph, then recompute
	// the integrity digest. This checks decode validation beyond hash success.
	size_t offset = 8 + 8 + 1 + 1 + 16 + 32 + wireKeySize(valid.root) + 4 + 4;
	for (const auto& record : valid.records) offset += wireKeySize(record.key) + 1 + 4 + 4 + 2 + 8 + 8;
	for (size_t index = 0; index + 1 < valid.edges.size(); ++index) {
		const auto& edge = valid.edges[index]; offset += wireKeySize(edge.parent) + 2 + edge.name.size() + wireKeySize(edge.target);
	}
	offset += wireKeySize(valid.edges.back().parent);
	require(bytes.at(offset) == 2 && bytes.at(offset + 1) == 0 && bytes.at(offset + 2) == 'z', "canonical edge fixture offset");
	bytes[offset] = 3; bytes.insert(bytes.begin() + offset + 2, 'z'); unsigned digestSize = 0;
	require(EVP_Digest(bytes.data(), bytes.size() - 32, bytes.data() + bytes.size() - 32, &digestSize, EVP_sha256(), nullptr) == 1 && digestSize == 32,
		"valid digest for invalid graph");
	Snapshot output; output.sequence = 777;
	check(decode(bytes, output) == -ENAMETOOLONG && output.sequence == 777, "decoding valid-digest overlong graph refuses without output mutation");
}
int main(int argc, char** argv) {
	require(argc == 2 && geteuid() != 0, "ordinary private path-control fixture"); alarm(60);
	try { codecBoundary(); creation(argv[1]); links(argv[1]); subtreeRename(argv[1]); exactLimit(argv[1]); depth(argv[1]); }
	catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
	return finish("filesystem accumulated path-bound control");
}
