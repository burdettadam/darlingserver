// Explicit native request domains. Successful captures always call the host
// implementation; only named negative controls inject an error. Codec keys are
// synthetic and make no claim about the native bytes returned by this host.
#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/filesystem-path-resolver.hpp>
#include "filesystem_authority_support.hpp"
#include <map>
#include <openssl/evp.h>
#include <sys/wait.h>
#include <type_traits>

using namespace ComponentTest;
using Profile = NativeHandleProfile;
static_assert(!std::is_same<FinalSymlink, PathFinalSymlink>::value);
static_assert(!std::is_same<Profile, PathFinalSymlink>::value);
static_assert(FinalSymlink::Follow != FinalSymlink::NoFollow);
static_assert(static_cast<unsigned>(Profile::Export) == 1 && static_cast<unsigned>(Profile::IdentityOnly) == 2);

namespace {
struct Observation {
	unsigned calls = 0, forwarded = 0, successes = 0, failures = 0, injected = 0;
	unsigned wrongFlags = 0, wrongCapacity = 0, nonemptyPath = 0;
	unsigned lastBytes = 0;
	int lastType = 0, lastMount = 0, lastError = 0;
	int expectedFlags = AT_EMPTY_PATH, nextError = 0;
} observed;
constexpr size_t captureCapacity = MAX_HANDLE_SZ < maxHandleBytes ? MAX_HANDLE_SZ : maxHandleBytes;
int flags(Profile profile) { return AT_EMPTY_PATH | (profile == Profile::IdentityOnly ? 0x200 : 0); }
void watch(Profile profile) { observed = {}; observed.expectedFlags = flags(profile); }
const char* name(Profile profile) { return profile == Profile::Export ? "Export" : "IdentityOnly"; }
Profile other(Profile profile) { return profile == Profile::Export ? Profile::IdentityOnly : Profile::Export; }
std::string label(Profile profile, const char* text) { return std::string(name(profile)) + ": " + text; }
bool nativeOnly() {
	return observed.calls && observed.forwarded == observed.calls && observed.successes == observed.calls &&
		!observed.failures && !observed.injected && !observed.wrongFlags && !observed.wrongCapacity && !observed.nonemptyPath;
}
bool noCapture() { return !observed.calls && !observed.forwarded && !observed.successes && !observed.injected; }
void report(Profile profile, const char* phase, unsigned accepted) {
	std::printf("OBSERVE profile=%s phase=%s flags=%d calls=%u forwarded=%u native_success=%u native_failure=%u "
		"injected_failure=%u component_success=%u last_type=%d last_bytes=%u last_errno=%d\n", name(profile), phase,
		observed.expectedFlags, observed.calls, observed.forwarded, observed.successes, observed.failures,
		observed.injected, accepted, observed.lastType, observed.lastBytes, observed.lastError);
}
ComponentVolume config(Profile profile) { auto value = volume(); value.handleProfile = profile; return value; }
Snapshot sample(Profile profile = Profile::Export) {
	auto domain = volume();
	Key root{domain.volume, domain.generation, 7, {0x11, 0x00, 0x22}, profile};
	Key file{domain.volume, domain.generation, 8, {0x33, 0xff}, profile};
	Snapshot value; value.volume = domain.volume; value.generation = domain.generation; value.root = root;
	value.sequence = 42; value.clean = true; value.handleProfile = profile;
	value.records = {{root, {Kind::Directory, 101, 201, 0755, 1}, 2}, {file, {Kind::Regular, 101, 201, 0644, 5}, 1}};
	value.edges = {{root, "file", file}}; return value;
}
bool allProfiles(const Snapshot& value, Profile profile) {
	if (value.handleProfile != profile || value.root.handleProfile != profile) return false;
	for (const auto& record : value.records) if (record.key.handleProfile != profile) return false;
	for (const auto& edge : value.edges) if (edge.parent.handleProfile != profile || edge.target.handleProfile != profile) return false;
	return true;
}
std::vector<uint8_t> encodeValue(const Snapshot& value) {
	std::vector<uint8_t> result; okay(encode(value, result), "fixture snapshot encode"); return result;
}
void digest(std::vector<uint8_t>& value) {
	unsigned size = 0;
	require(value.size() >= 32 && EVP_Digest(value.data(), value.size() - 32, value.data() + value.size() - 32,
		&size, EVP_sha256(), nullptr) == 1 && size == 32, "fixture digest");
}
std::vector<uint8_t> unhex(const char* text) {
	std::vector<uint8_t> value;
	while (*text) {
		unsigned byte = 0; require(std::sscanf(text, "%2x", &byte) == 1, "baseline hex");
		value.push_back(byte); text += 2;
	}
	return value;
}
// Exact published d1862bba016dc796f13343f98f78fb45390ae612 encode output,
// independently compiled with the small legacy-codec-fixture.cpp in the receipt.
// 449 bytes, SHA256 54cd490dc76cf64458070776710cf40d5f74d758b1f603ba306cab2141ae9a1b.
const char* legacyHex =
	"444c4d52454330312a000000000000000100a100000000000000000000000000000072000000000000000000000000000000"
	"00000000000000000000000000000039a1000000000000000000000000000000720000000000000000000000000000000000"
	"00000000000000000000000000390700000003001100220200000001000000a1000000000000000000000000000000720000"
	"00000000000000000000000000000000000000000000000000000000390700000003001100220265000000c9000000ed0101"
	"000000000000000200000000000000a100000000000000000000000000000072000000000000000000000000000000000000"
	"0000000000000000000000003908000000020033ff0165000000c9000000a40105000000000000000100000000000000a100"
	"0000000000000000000000000000720000000000000000000000000000000000000000000000000000000000003907000000"
	"0300110022040066696c65a10000000000000000000000000000007200000000000000000000000000000000000000000000"
	"00000000000000003908000000020033ff45502d83874d30b3069ce49129229ab34f63fa3933ca262189af68daeb92395a";
void rejectedDecode(const std::vector<uint8_t>& value, int expected, const std::string& text) {
	auto untouched = sample(); untouched.sequence = 999;
	auto before = encodeValue(untouched); int result = decode(value, untouched);
	check(result == expected && encodeValue(untouched) == before, text);
}
void codec() {
	auto historical = unhex(legacyHex), current = encodeValue(sample());
	check(current == historical && current.size() == 449, "default Export reproduces exact published DLMREC01 bytes");
	Snapshot decoded; okay(decode(historical, decoded), "historical decode");
	check(allProfiles(decoded, Profile::Export) && encodeValue(decoded) == historical,
		"legacy bytes decode into Export for every key and re-encode unchanged");
	check(Key{}.handleProfile == Profile::Export && Snapshot{}.handleProfile == Profile::Export &&
		ComponentVolume{}.handleProfile == Profile::Export, "omitted profile fields preserve Export source defaults");
	check(validNativeHandleProfile(Profile::Export) && validNativeHandleProfile(Profile::IdentityOnly), "closed enum accepts its two named domains");
	auto exportKey = sample().root, identityKey = exportKey; identityKey.handleProfile = Profile::IdentityOnly;
	check(exportKey != identityKey && exportKey < identityKey && !(identityKey < exportKey),
		"identical synthetic handle bytes in different profiles remain distinct ordered identities");
	std::map<Key, int> keys{{exportKey, 1}, {identityKey, 2}};
	check(keys.size() == 2 && keys.at(exportKey) == 1 && keys.at(identityKey) == 2, "profile participates in map identity");
	auto identity = sample(Profile::IdentityOnly); auto encoded = encodeValue(identity);
	// Exact 72313679a4577ad48d40ca9fcd19a45e1035b99c encoder output,
	// independently compiled by the generation-resume legacy codec receipt.
	std::array<uint8_t, 32> identityDigest{}; unsigned identityDigestSize = 0;
	require(EVP_Digest(encoded.data(), encoded.size(), identityDigest.data(), &identityDigestSize, EVP_sha256(), nullptr) == 1 &&
		identityDigestSize == identityDigest.size(), "complete V2 fixture digest");
	check(std::vector<uint8_t>(identityDigest.begin(), identityDigest.end()) ==
		unhex("f7b0d56021404db3b7bb4dc167a141c87109533496422b9a69403b2de167e70a"),
		"unbound IdentityOnly reproduces exact published DLMREC02 bytes");
	check(encoded.size() == historical.size() + 1 && !memcmp(encoded.data(), "DLMREC02", 8) && encoded[18] == 2,
		"IdentityOnly uses explicit canonical V2 profile byte");
	okay(decode(encoded, decoded), "identity-only decode");
	check(allProfiles(decoded, Profile::IdentityOnly) && decoded.edges == identity.edges && encodeValue(decoded) == encoded,
		"V2 binds root, records and edges to the declared identity-only profile");
	for (unsigned invalid : {0u, 1u, 3u, 255u}) {
		auto damaged = encoded; damaged[18] = invalid; digest(damaged);
		rejectedDecode(damaged, -EINVAL, "V2 refuses noncanonical profile " + std::to_string(invalid) + " without output publication");
	}
	for (unsigned invalid : {0u, 3u, 255u}) {
		auto bad = static_cast<Profile>(invalid); auto key = exportKey;
		key.handleProfile = bad;
		check(!validNativeHandleProfile(bad) && !validKey(key), "unknown enum cannot become a valid key: " + std::to_string(invalid));
		auto value = sample(); value.handleProfile = bad; std::vector<uint8_t> unchanged{1, 2, 3};
		check(encode(value, unchanged) == -EINVAL && unchanged == std::vector<uint8_t>({1, 2, 3}),
			"unknown snapshot enum refuses without overwriting bytes: " + std::to_string(invalid));
	}
	for (Profile profile : {Profile::Export, Profile::IdentityOnly}) {
		for (unsigned location = 0; location < 4; ++location) {
			auto mixed = sample(profile);
			if (location == 0) mixed.root.handleProfile = other(profile);
			if (location == 1) mixed.records[1].key.handleProfile = other(profile);
			if (location == 2) mixed.edges[0].parent.handleProfile = other(profile);
			if (location == 3) mixed.edges[0].target.handleProfile = other(profile);
			std::vector<uint8_t> unchanged{4, 5, 6};
			check(validate(mixed) == -EINVAL && encode(mixed, unchanged) == -EINVAL && unchanged == std::vector<uint8_t>({4, 5, 6}),
				label(profile, "mixed-profile graph refuses at location ") + std::to_string(location));
		}
	}
	auto damaged = encoded; damaged[7] = '4'; digest(damaged);
	rejectedDecode(damaged, -EINVAL, "unknown record version does not infer a capture domain");
	damaged = encoded; damaged[18] ^= 1;
	rejectedDecode(damaged, -EBADMSG, "profile byte participates in existing integrity digest");
	damaged = encoded; damaged.insert(damaged.end() - 32, 0); digest(damaged);
	rejectedDecode(damaged, -EINVAL, "V2 trailing bytes refuse");
	damaged.resize(127); rejectedDecode(damaged, -EINVAL, "V2 truncation refuses");
}
std::vector<uint8_t> storedBytes(int directory) {
	FD file(openat(directory, "records", O_RDONLY | O_NOFOLLOW | O_CLOEXEC)); require(file.fd() >= 0, "read full store");
	struct stat stat{}; require(fstat(file.fd(), &stat) == 0 && stat.st_size >= 0 && static_cast<uint64_t>(stat.st_size) <= maxBytes, "bounded full store");
	std::vector<uint8_t> value(static_cast<size_t>(stat.st_size)); size_t done = 0;
	while (done < value.size()) {
		ssize_t count = pread(file.fd(), value.data() + done, value.size() - done, done);
		if (count < 0 && errno == EINTR) continue;
		require(count > 0, "complete store bytes"); done += count;
	}
	return value;
}
bool absent(int directory, const char* leaf) {
	struct stat value{}; return fstatat(directory, leaf, &value, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}
void captures(const std::string& base) {
	Fixture f(base, "capture"); f.file("file", "native"); f.symlink("link", "file");
	FD file(openat(f.root.fd(), "file", O_PATH | O_NOFOLLOW | O_CLOEXEC));
	FD link(openat(f.root.fd(), "link", O_PATH | O_NOFOLLOW | O_CLOEXEC));
	require(file.fd() >= 0 && link.fd() >= 0, "retained native capture inputs");
	auto domain = volume();
	for (Profile profile : {Profile::Export, Profile::IdentityOnly}) {
		Key fileKey;
		for (auto item : {std::pair<int, const char*>{f.root.fd(), "directory"}, {file.fd(), "regular"}, {link.fd(), "literal-symlink"}}) {
			watch(profile); Key actual; uint64_t mount = 0;
			int result = captureKey(item.first, domain.volume, domain.generation, profile, actual, mount);
			report(profile, item.second, result == 0 ? 1 : 0);
			if (result) { std::fprintf(stderr, "BLOCKED: native %s/%s capture returned %d\n", name(profile), item.second, result); std::exit(2); }
			check(nativeOnly() && observed.calls == 1 && actual.handleProfile == profile && actual.type == observed.lastType &&
				actual.bytes.size() == observed.lastBytes && mount == static_cast<uint64_t>(observed.lastMount), label(profile, item.second));
			if (!strcmp(item.second, "regular")) fileKey = actual;
			if (!strcmp(item.second, "literal-symlink")) check(actual != fileKey, label(profile, "retained symlink has its own native identity"));
		}
		watch(profile); Key unchanged = fileKey; uint64_t unchangedMount = 654321;
		int nativeFailure = captureKey(-1, domain.volume, domain.generation, profile, unchanged, unchangedMount);
		report(profile, "native-bad-descriptor", 0);
		check(nativeFailure == -EBADF && observed.calls == 1 && observed.forwarded == 1 && observed.failures == 1 &&
			!observed.successes && !observed.injected && !observed.wrongFlags && unchanged == fileKey && unchangedMount == 654321,
			label(profile, "actual native failure remains distinct from successful capture and injected failure"));
		for (int failure : {EINVAL, EOPNOTSUPP, EOVERFLOW}) {
			watch(profile); observed.nextError = failure; Key unchanged = fileKey; uint64_t mount = 876543;
			int result = captureKey(file.fd(), domain.volume, domain.generation, profile, unchanged, mount);
			report(profile, "injected-single-failure", 0);
			check(result == -failure && observed.calls == 1 && !observed.forwarded && observed.injected == 1 &&
				!observed.successes && !observed.wrongFlags && !observed.wrongCapacity && unchanged == fileKey && mount == 876543,
				label(profile, "one failed request never retries, changes profile or publishes output: ") + std::to_string(failure));
			watch(profile); Key restored; mount = 0;
			check(captureKey(file.fd(), domain.volume, domain.generation, profile, restored, mount) == 0 && nativeOnly() && restored == fileKey,
				label(profile, "negative wrapper restores actual implementation: ") + std::to_string(failure));
		}
	}
	watch(Profile::Export); Key implicit, explicitValue; uint64_t firstMount = 0, secondMount = 0;
	okay(captureKey(file.fd(), domain.volume, domain.generation, implicit, firstMount), "legacy capture overload");
	okay(captureKey(file.fd(), domain.volume, domain.generation, Profile::Export, explicitValue, secondMount), "explicit Export overload");
	check(nativeOnly() && observed.calls == 2 && implicit == explicitValue && firstMount == secondMount,
		"legacy capture overload remains the exact Export request");
	for (unsigned invalid : {0u, 3u, 255u}) {
		watch(Profile::Export); Key unchanged = implicit; uint64_t mount = 321;
		check(captureKey(file.fd(), domain.volume, domain.generation, static_cast<Profile>(invalid), unchanged, mount) == -EINVAL &&
			noCapture() && unchanged == implicit && mount == 321, "invalid requested profile refuses before native call: " + std::to_string(invalid));
	}
}
std::string executable;
int childResume(const char* path, Profile profile) {
	FD directory(open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); require(directory.fd() >= 0, "child fixture");
	FD root(openat(directory.fd(), "data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	FD stage(openat(directory.fd(), "stage", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	FD store(openat(directory.fd(), "store", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	watch(profile); FilesystemAuthority a;
	okay(FilesystemAuthority::resumeDevelopment(root.fd(), stage.fd(), store.fd(), config(profile), {}, a), "fresh-exec profile resume");
	RecordedReference rootRef, data; okay(a.root(rootRef), "fresh-exec root");
	okay(a.open(rootRef, "created-moved", credentials(), DataAccess::Read, data), "fresh-exec data");
	bool success = read(a, data) == "created-data" && status(a, data).key.handleProfile == profile;
	rootRef.reset(); data.reset(); okay(a.close(), "fresh-exec close");
	report(profile, "fresh-exec-resume-open-close", success ? 1 : 0);
	return success && nativeOnly() ? 0 : 1;
}
void lifecycle(const std::string& base, Profile profile) {
	Fixture f(base, std::string("lifecycle-") + name(profile));
	f.file("seed", "seed-data"); f.alias("seed", "alias"); f.dir("parent"); f.dir("parent/child");
	f.file("parent/child/value", "nested-data"); f.symlink("link", "seed");
	auto configuration = config(profile); FilesystemAuthority a; watch(profile);
	okay(f.admit(a, {}, configuration), "explicit profile seed");
	check(a.state() == ComponentState::ActiveDevelopment && nativeOnly(), label(profile, "admission uses one configured native request domain"));
	report(profile, "seed", 1);
	auto activeBytes = storedBytes(f.store.fd()); Snapshot active; okay(decode(activeBytes, active), "active profile store");
	check(!active.clean && allProfiles(active, profile) && !memcmp(activeBytes.data(), profile == Profile::Export ? "DLMREC01" : "DLMREC02", 8),
		label(profile, "active store binds all actual captured objects to the selected wire domain"));
	watch(other(profile));
	check(f.resume(a, {}, config(other(profile))) == -EBUSY && noCapture() && a.state() == ComponentState::ActiveDevelopment &&
		storedBytes(f.store.fd()) == activeBytes, label(profile, "occupied output refusal preserves its active authority and bytes"));
	watch(profile);
	{
		RecordedReference root, data, alias, created, link;
		okay(a.root(root), "profile root"); okay(a.open(root, "seed", credentials(), DataAccess::ReadWrite, data), "profile data open");
		okay(a.lookup(root, "alias", credentials(), alias), "profile alias lookup");
		check(status(a, data).key == status(a, alias).key && status(a, data).key.handleProfile == profile,
			label(profile, "actual hardlinks share the complete profile-bound key"));
		okay(a.write(data, credentials(), 0, bytes("profile-data")), "profile write");
		okay(a.truncate(data, credentials(), 7), "profile truncate");
		check(read(a, data) == "profile" && nativeRead(f.root.fd(), "alias") == "profile" && status(a, alias).metadata.contentRevision == 3,
			label(profile, "actual writes and truncate retain shared identity and revision accounting"));
		PathContext context; okay(PathContext::create(a, context), "profile path context"); PathResolver resolver(context);
		RecordedReference nested; okay(resolver.open("parent/child/../child/value", credentials(), DataAccess::Read, PathFinalSymlink::Follow, nested), "profile parent traversal");
		check(read(a, nested) == "nested-data" && status(a, nested).key.handleProfile == profile,
			label(profile, "retained parent and pathname data opening use the configured capture domain"));
		okay(a.create(root, "created", credentials(), Kind::Regular, 0600, "", DataAccess::ReadWrite, created), "profile staged create");
		okay(a.write(created, credentials(), 0, bytes("created-data")), "profile staged write");
		okay(a.create(root, "created-link", credentials(), Kind::Symlink, 0777, "created", DataAccess::Read, link), "profile symlink create");
		std::string target; okay(a.readlink(link, target), "profile literal target"); RecordedReference followed;
		okay(resolver.open("created-link", credentials(), DataAccess::Read, PathFinalSymlink::Follow, followed), "profile symlink follow");
		check(target == "created" && read(a, followed) == "created-data" && status(a, followed).key == status(a, created).key &&
			status(a, link).key != status(a, created).key, label(profile, "staged regular and symlink captures survive named verification and actual follow"));
		auto key = status(a, created).key;
		okay(a.link(root, "created", root, "created-alias", credentials()), "profile new hardlink");
		okay(a.rename(root, "created", root, "created-moved", credentials()), "profile rename");
		RecordedReference renamed; okay(a.open(root, "created-moved", credentials(), DataAccess::Read, renamed), "profile renamed open");
		check(status(a, renamed).key == key && read(a, renamed) == "created-data" && nativeRead(f.root.fd(), "created-alias") == "created-data",
			label(profile, "native rename and hardlink preserve profile-bound data identity"));
		check(a.close() == -EBUSY && a.closeStatus() == CloseStatus::ReferencesOutstanding,
			label(profile, "profile addition preserves retained-reference close refusal"));
	}
	check(nativeOnly(), label(profile, "every lookup, parent, open and creation capture retains fixed flags"));
	report(profile, "operations", 1); watch(profile);
	okay(a.close(), "profile clean close");
	check(a.state() == ComponentState::Closed && a.closeStatus() == CloseStatus::Confirmed && nativeOnly(), label(profile, "clean close revalidates through the selected domain"));
	auto cleanBytes = storedBytes(f.store.fd()); Snapshot clean; okay(decode(cleanBytes, clean), "clean profile store");
	check(clean.clean && allProfiles(clean, profile), label(profile, "clean persisted checkpoint retains explicit profile"));
	watch(other(profile)); int mismatch = f.resume(a, {}, config(other(profile)));
	report(other(profile), "stored-profile-mismatch", 0);
	check(mismatch == -ESTALE && noCapture() && a.state() == ComponentState::Closed && a.closeStatus() == CloseStatus::Confirmed,
		label(profile, "opposite requested profile refuses before any handle call and preserves closed output"));
	check(storedBytes(f.store.fd()) == cleanBytes && absent(f.store.fd(), "records.pending"),
		label(profile, "opposite-profile resume leaves exact store bytes and publication state unchanged"));
	watch(profile); okay(f.resume(a, {}, configuration), "correct explicit resume after mismatch");
	check(a.state() == ComponentState::ActiveDevelopment && nativeOnly(), label(profile, "correct profile resumes after the rejected mismatch"));
	{
		RecordedReference root, data; okay(a.root(root), "resumed profile root");
		okay(a.open(root, "created-moved", credentials(), DataAccess::Read, data), "resumed profile open");
		check(read(a, data) == "created-data" && status(a, data).key.handleProfile == profile && status(a, data).logicalLinks == 2,
			label(profile, "correct resume retains actual bytes, aliases and declared domain"));
	}
	okay(a.close(), "resumed profile close"); report(profile, "resume-open-close", 1);
	pid_t child = fork(); require(child >= 0, "fresh executable fork");
	if (!child) { alarm(20); execl(executable.c_str(), executable.c_str(), "--resume", name(profile), f.path.c_str(), nullptr); _exit(127); }
	int exitStatus = 0; pid_t result; do { result = waitpid(child, &exitStatus, 0); } while (result < 0 && errno == EINTR);
	check(result == child && WIFEXITED(exitStatus) && WEXITSTATUS(exitStatus) == 0,
		label(profile, "fresh executable reopens explicit profile with no inherited authority state"));
	check(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP, label(profile, "profile declaration does not activate production authority"));
}
void refusals(const std::string& base, Profile profile) {
	Fixture failed(base, std::string("failure-") + name(profile)); failed.file("file", "actual");
	FilesystemAuthority a; watch(profile); observed.nextError = EOPNOTSUPP;
	int result = failed.admit(a, {}, config(profile)); report(profile, "admission-negative", 0);
	check(result == -EOPNOTSUPP && observed.calls == 1 && observed.injected == 1 && !observed.forwarded && !observed.wrongFlags &&
		a.state() == ComponentState::Closed && absent(failed.store.fd(), "records"), label(profile, "failed native admission does not try another profile or publish authority"));
	watch(profile); okay(failed.admit(a, {}, config(profile)), "negative capture restoration admission");
	check(nativeOnly(), label(profile, "actual native admission succeeds after negative seam is disarmed"));
	okay(a.close(), "restored native close");
	Fixture dirty(base, std::string("dirty-") + name(profile));
	{ FilesystemAuthority abandoned; okay(dirty.admit(abandoned, {}, config(profile)), "unclean profile fixture"); }
	auto before = storedBytes(dirty.store.fd()); watch(profile); FilesystemAuthority denied;
	check(dirty.resume(denied, {}, config(profile)) == -EUCLEAN && noCapture() && denied.state() == ComponentState::Closed &&
		storedBytes(dirty.store.fd()) == before, label(profile, "unclean persisted profile refuses before any capture without implicit repair"));
}
void invalidAdmission(const std::string& base) {
	Fixture fresh(base, "unknown-profile");
	for (unsigned invalid : {0u, 3u, 255u}) {
		auto bad = volume(); bad.handleProfile = static_cast<Profile>(invalid); watch(Profile::Export); FilesystemAuthority denied;
		check(fresh.admit(denied, {}, bad) == -EINVAL && noCapture() && denied.state() == ComponentState::Closed && absent(fresh.store.fd(), "records"),
			"unknown admission profile fails before native calls or publication: " + std::to_string(invalid));
		check(fresh.resume(denied, {}, bad) == -EINVAL && noCapture() && denied.state() == ComponentState::Closed,
			"unknown resume profile fails before native calls: " + std::to_string(invalid));
	}
}
}

extern "C" int __real_name_to_handle_at(int, const char*, struct file_handle*, int*, int);
extern "C" int __wrap_name_to_handle_at(int directory, const char* path, struct file_handle* handle, int* mount, int requestFlags) {
	++observed.calls;
	if (requestFlags != observed.expectedFlags) ++observed.wrongFlags;
	if (handle->handle_bytes != captureCapacity) ++observed.wrongCapacity;
	if (!path || *path) ++observed.nonemptyPath;
	if (observed.nextError) {
		int error = observed.nextError; observed.nextError = 0; ++observed.injected;
		observed.lastError = error; errno = error; return -1;
	}
	++observed.forwarded; int result = __real_name_to_handle_at(directory, path, handle, mount, requestFlags); int error = errno;
	if (result == 0) {
		++observed.successes; observed.lastBytes = handle->handle_bytes; observed.lastType = handle->handle_type;
		observed.lastMount = *mount; observed.lastError = 0;
	} else { ++observed.failures; observed.lastError = error; }
	errno = error; return result;
}

int main(int argc, char** argv) {
	require((argc == 2 || (argc == 4 && !strcmp(argv[1], "--resume"))) && getuid() != 0 && getuid() == geteuid() &&
		getgid() != 0 && getgid() == getegid(), "ordinary caller-owned private-directory invocation");
	alarm(60); executable = argv[0];
	try {
		if (argc == 4) {
			require(!strcmp(argv[2], "Export") || !strcmp(argv[2], "IdentityOnly"), "explicit child profile");
			return childResume(argv[3], !strcmp(argv[2], "Export") ? Profile::Export : Profile::IdentityOnly);
		}
		codec(); captures(argv[1]); invalidAdmission(argv[1]);
		for (Profile profile : {Profile::Export, Profile::IdentityOnly}) { lifecycle(argv[1], profile); refusals(argv[1], profile); }
	} catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
	return finish("filesystem explicit native identity profiles");
}
