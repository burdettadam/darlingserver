// Real record publication controls. Opaque keys in codec-only controls are
// explicitly synthetic byte strings, not claims about a mounted filesystem.
#include "filesystem_authority_support.hpp"
#include <openssl/evp.h>
#include <sys/file.h>
using namespace ComponentTest;

static Key key(uint8_t value) {
	auto config = volume(); return Key{config.volume, config.generation, 77, {0x00, value, 0xff}};
}
static Snapshot snapshot() {
	auto config = volume(); Snapshot value;
	value.volume = config.volume; value.generation = config.generation; value.root = key(3); value.sequence = 1; value.clean = true;
	value.records = {{key(1), metadata(Kind::Directory), 3}, {key(2), metadata(Kind::Directory), 2},
		{key(3), metadata(Kind::Directory), 3}, {key(4), metadata(Kind::Regular), 2}, {key(5), metadata(Kind::Symlink), 1}};
	value.edges = {{key(1), "sub", key(2)}, {key(2), "file", key(4)}, {key(3), "alias", key(4)},
		{key(3), "dir", key(1)}, {key(3), "symlink", key(5)}};
	return value;
}
static void digest(std::vector<uint8_t>& bytes) {
	unsigned size = 0; require(bytes.size() >= 32 && EVP_Digest(bytes.data(), bytes.size() - 32,
		bytes.data() + bytes.size() - 32, &size, EVP_sha256(), nullptr) == 1 && size == 32, "fixture digest");
}
static void codec() {
	auto original = snapshot(); std::vector<uint8_t> encoded;
	check(validate(original) == 0 && encode(original, encoded) == 0, "bounded canonical record graph encodes");
	Snapshot decoded; check(decode(encoded, decoded) == 0 && decoded.edges == original.edges && decoded.root == original.root &&
		decoded.records[3].metadata == original.records[3].metadata && decoded.records[3].logicalLinks == 2,
		"full opaque bytes and explicit metadata round-trip");
	auto different = key(4); different.bytes.push_back(0); check(different != key(4), "opaque key length is part of identity");
	different = key(4); different.type++; check(different != key(4), "opaque handle type is part of identity");
	different = key(4); different.generation[31] ^= 1; check(different != key(4), "immutable generation is part of identity");
	different = key(4); different.volume[15] ^= 1; check(different != key(4), "volume domain is part of identity");
	different = key(4); different.bytes.back() ^= 1; check(different != key(4), "all opaque handle bytes are compared");
	auto damaged = encoded; damaged[30] ^= 1;
	decoded.sequence = 999; check(decode(damaged, decoded) == -EBADMSG && decoded.sequence == 999,
		"digest failure preserves output snapshot");
	damaged = encoded; damaged[16] = 2; digest(damaged);
	check(decode(damaged, decoded) == -EINVAL, "noncanonical clean flag refuses even with valid digest");
	damaged = encoded; damaged[17] = 2; digest(damaged);
	check(decode(damaged, decoded) == -EINVAL, "noncanonical immutable read-only flag refuses");
	damaged = encoded; damaged.insert(damaged.end() - 32, 0); digest(damaged);
	check(decode(damaged, decoded) == -EINVAL, "trailing record bytes refuse");
	damaged.assign(encoded.begin(), encoded.begin() + 127);
	check(decode(damaged, decoded) == -EINVAL, "truncated record refuses");
	auto value = original; value.records[3].metadata.uid = UINT32_MAX;
	check(validate(value) == -EINVAL, "all-ones owner is not a persistent credential");
	value = original; value.records[3].metadata.gid = UINT32_MAX;
	check(validate(value) == -EINVAL, "all-ones group is not a persistent credential");
	value = original; value.records[3].metadata.contentRevision = 0;
	check(validate(value) == -EINVAL, "content revision zero refuses");
	value = original; value.records[3].metadata.mode = 010000;
	check(validate(value) == -EINVAL, "record mode outside public permission bits refuses");
	value = original; value.records[3].logicalLinks = 88;
	check(validate(value) == -EINVAL, "logical count must match managed namespace edges");
	value = original; value.edges.push_back(value.edges.back());
	check(validate(value) == -EINVAL, "duplicate parent/name edge refuses");
	value = original; value.edges[0].name = "../escape";
	check(validate(value) == -EINVAL, "edge is one component, not a guest path");
	value = original; value.records[0].key.bytes.resize(maxHandleBytes + 1);
	check(validate(value) == -EINVAL, "oversized key refuses");
	value = original; value.records[0].key.generation[0] ^= 1;
	check(validate(value) == -EINVAL, "mixed-generation records refuse");
	value = original; value.edges[0].target = value.root;
	check(validate(value) == -EINVAL, "root cannot acquire an incoming alias");
	value = original; value.edges.erase(value.edges.begin() + 3); value.records[0].logicalLinks = 0; value.records[2].logicalLinks = 2; value.clean = false;
	check(validate(value) != 0, "orphan directory cannot own live descendants");
	value = original; value.records.push_back({key(6), metadata(Kind::Regular), 0});
	check(validate(value) == -EINVAL, "clean checkpoint cannot retain an unreachable object");
	value.clean = false; check(validate(value) == 0, "active checkpoint may retain open-unlinked objects");
	std::vector<uint8_t> unchanged{1, 2, 3}; value.records[0].metadata.uid = UINT32_MAX;
	check(encode(value, unchanged) == -EINVAL && unchanged == std::vector<uint8_t>({1, 2, 3}), "encode refusal preserves caller bytes");
}
static void capacityCodec(const std::string& base) {
	// Synthetic maximum-width opaque keys test only the bounded record codec
	// and its private store. No native identity or authority is fabricated.
	constexpr size_t entries = 16384;
	Snapshot value; value.volume[0] = 1; value.generation.fill('b'); value.sequence = 1;
	value.clean = true; value.readOnly = true; value.handleProfile = NativeHandleProfile::IdentityOnly;
	value.developmentGeneration.emplace(); value.developmentGeneration->fill(0x42);
	auto maximumKey = [&](uint32_t index) {
		Key result{value.volume, value.generation, 77, std::vector<uint8_t>(256, 0xa5), value.handleProfile};
		for (unsigned byte = 0; byte < 4; ++byte) result.bytes[byte] = static_cast<uint8_t>(index >> (24 - byte * 8));
		return result;
	};
	value.root = maximumKey(0);
	value.records.push_back({value.root, metadata(Kind::Directory, 0, 0, 0755), 2});
	for (size_t index = 1; index <= entries; ++index) {
		auto current = maximumKey(index); char prefix[16];
		std::snprintf(prefix, sizeof(prefix), "entry%05u", static_cast<unsigned>(index));
		std::string name(prefix); name.append(255 - name.size(), 'x');
		value.records.push_back({current, metadata(Kind::Regular, 123, 456, 0644), 1});
		value.edges.push_back({value.root, std::move(name), std::move(current)});
	}
	constexpr size_t encodedMaximum = 449 + (entries + 1) * 337 + entries * 877;
	check(maxObjects == entries + 1 && maxEdges == entries && encodedMaximum < maxBytes,
		"finite capacity includes the root and every maximum-width record and edge");
	std::vector<uint8_t> encoded;
	int result = encode(value, encoded);
	check(result == 0 && encoded.size() == encodedMaximum && encoded.size() > 4u * 1024u * 1024u,
		"maximum complete graph encodes beyond the historical byte bound with exact measured size");
	if (result) return;
	Snapshot decoded;
	check(decode(encoded, decoded) == 0 && decoded.records.size() == entries + 1 && decoded.edges == value.edges &&
		decoded.developmentGeneration == value.developmentGeneration,
		"maximum-width complete graph decodes with all edges and its original manifest binding");
	std::vector<uint8_t> canonical;
	check(encode(decoded, canonical) == 0 && canonical == encoded, "maximum graph encoding remains canonical");
	std::vector<uint8_t> unchanged{1, 2, 3};
	value.records.push_back({maximumKey(entries + 1), metadata(Kind::Regular), 0});
	check(encode(value, unchanged) == -EINVAL && unchanged == std::vector<uint8_t>({1, 2, 3}),
		"one record beyond the finite object limit refuses without replacing output");
	value.records.pop_back(); value.edges.push_back({value.root, "too-many", maximumKey(1)});
	check(encode(value, unchanged) == -EINVAL && unchanged == std::vector<uint8_t>({1, 2, 3}),
		"one edge beyond the finite namespace limit refuses without replacing output");
	value.edges.pop_back();
	std::vector<uint8_t> oversized(maxBytes + 1, 0); decoded.sequence = 777;
	check(decode(oversized, decoded) == -EINVAL && decoded.sequence == 777,
		"oversized record bytes refuse before decode and preserve the previous output");
	Fixture fixture(base, "maximum-record-store"); Store store;
	okay(Store::openAt(fixture.store.fd(), true, {}, store), "open maximum codec fixture store");
	Snapshot persisted;
	check(store.publish(value) == 0 && store.read(persisted) == 0 && persisted.edges == value.edges &&
		nativeStat(fixture.store.fd(), "records").st_size == static_cast<off_t>(encodedMaximum),
		"actual private store publishes and reads the complete maximum-width record bytes");
	std::printf("OBSERVATION: maximum_records=%zu maximum_edges=%zu encoded_bytes=%zu byte_limit=%zu\n",
		value.records.size(), value.edges.size(), encoded.size(), maxBytes);
}
static void publications(const std::string& base) {
	Fixture fixture(base, "record-store"); Store store;
	okay(Store::openAt(fixture.store.fd(), true, {}, store), "open fresh record store");
	Store collision; int error = Store::openAt(fixture.store.fd(), false, {}, collision);
	check(error == -EWOULDBLOCK || error == -EAGAIN, "second independent owner cannot lock the active record store");
	auto value = snapshot(); okay(store.publish(value), "publish actual record file");
	struct stat native = nativeStat(fixture.store.fd(), "records");
	check(S_ISREG(native.st_mode) && (native.st_mode & 07777) == 0600 && native.st_uid == geteuid() && native.st_nlink == 1,
		"record publication has bounded private regular-file backing");
	Snapshot loaded; check(store.read(loaded) == 0 && loaded.sequence == 1, "actual record file reads complete snapshot");
	value.sequence = 2; value.clean = false; okay(store.publish(value), "replace record file");
	check(store.read(loaded) == 0 && loaded.sequence == 2 && !loaded.clean && store.publicationRenamed(),
		"atomic replacement exposes the new complete active snapshot");
	store = Store(); okay(Store::openAt(fixture.store.fd(), false, {}, store), "reopen actual store");
	check(store.read(loaded) == 0 && loaded.sequence == 2, "record snapshot survives descriptor retirement");
	store = Store();
	require(linkat(fixture.store.fd(), "records", fixture.hidden.fd(), "record-alias", 0) == 0, "record hardlink negative");
	okay(Store::openAt(fixture.store.fd(), false, {}, store), "open hardlinked store");
	check(store.read(loaded) == -EPERM, "record file with another native name refuses");
	store = Store();

	Fixture residue(base, "record-pending");
	FD pending(openat(residue.store.fd(), "records.pending", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
	require(pending.fd() >= 0, "pending residue negative");
	check(Store::openAt(residue.store.fd(), false, {}, store) == -EUCLEAN, "pending publication residue is not repaired implicitly");
	Fixture symlink(base, "record-symlink");
	require(symlinkat("../hidden/target", symlink.store.fd(), "records") == 0, "record symlink negative");
	okay(Store::openAt(symlink.store.fd(), false, {}, store), "open symlink store");
	check(store.read(loaded) == -ELOOP, "record file name is never followed through a symlink");
	store = Store();
	Fixture corrupt(base, "record-corrupt");
	okay(Store::openAt(corrupt.store.fd(), true, {}, store), "open corrupt-negative store");
	okay(store.publish(value), "publish corruption negative"); store = Store();
	FD fd(openat(corrupt.store.fd(), "records", O_WRONLY | O_NOFOLLOW | O_CLOEXEC)); require(fd.fd() >= 0, "open corruption negative");
	uint8_t invalid = 0x7f; require(pwrite(fd.fd(), &invalid, 1, 30) == 1, "corrupt fixture byte");
	okay(Store::openAt(corrupt.store.fd(), false, {}, store), "open damaged snapshot");
	check(store.read(loaded) == -EBADMSG, "corrupt persisted bytes refuse instead of becoming defaults");
}
// Every private backing file must retain the store's existing metadata
// contract across a publication, not just when first opened.
static void publicationMetadataDrift(const std::string& base) {
	for (bool mode : {true, false}) {
		Fixture fixture(base, mode ? "record-mode-drift" : "record-link-drift");
		Store store;
		okay(Store::openAt(fixture.store.fd(), true, {}, store), "open metadata continuity store");
		auto original = snapshot();
		okay(store.publish(original), "publish metadata continuity snapshot");
		Snapshot loaded;
		okay(store.read(loaded), "read metadata continuity snapshot");
		const auto bytes = nativeRead(fixture.store.fd(), "records");
		const auto before = nativeStat(fixture.store.fd(), "records");
		if (mode) {
			require(fchmodat(fixture.store.fd(), "records", 0640, 0) == 0, "controlled mode drift");
		} else {
			require(linkat(fixture.store.fd(), "records", fixture.hidden.fd(), "record-alias", 0) == 0,
				"controlled extra link");
		}
		auto next = original;
		++next.sequence;
		check(store.publish(next) == -ESTALE && !store.publicationRenamed(),
			mode ? "publication rejects a changed private mode" : "publication rejects an unexpected extra link");
		struct stat pending{};
		const bool noPending = fstatat(fixture.store.fd(), "records.pending", &pending, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
		const auto after = nativeStat(fixture.store.fd(), "records");
		check(noPending && before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
			nativeRead(fixture.store.fd(), "records") == bytes,
			"refused publication preserves original file, bytes and clean staging");
	}
}

// The store must detect drift both between operations and during its
// publication, before it exchanges the authoritative record name.
struct DirectoryDrift final : Faults {
	int fd;
	bool armed = false;
	bool changed = false;
	FaultPoint boundary = FaultPoint::RecordRename;
	explicit DirectoryDrift(int fd): fd(fd) {}
	int at(FaultPoint point) noexcept override {
		if (armed && point == boundary) {
			changed = fchmod(fd, 0755) == 0;
			return changed ? 0 : -errno;
		}
		return 0;
	}
};
static void directoryContinuity(const std::string& base) {
	Fixture fixture(base, "record-directory-continuity");
	Store store;
	okay(Store::openAt(fixture.store.fd(), true, {}, store), "open directory continuity store");
	auto original = snapshot();
	okay(store.publish(original), "publish directory continuity snapshot");
	const auto originalBytes = nativeRead(fixture.store.fd(), "records");
	auto next = original; ++next.sequence;
	auto unchanged = next; unchanged.sequence = 123;
	require(fchmod(fixture.store.fd(), 0755) == 0, "directory mode drift");
	check(store.read(unchanged) == -ESTALE && unchanged.sequence == 123,
		"read rejects private directory mode drift without replacing output");
	check(store.publish(next) == -ESTALE && !store.publicationRenamed() &&
		nativeRead(fixture.store.fd(), "records") == originalBytes,
		"publication refuses changed private directory before staging");
	require(fchmod(fixture.store.fd(), 0700) == 0, "restore directory mode");
	FD extra(openat(fixture.store.fd(), "unknown", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
	require(extra.fd() >= 0, "unknown native record entry");
	check(store.publish(next) == -EUCLEAN && !store.publicationRenamed() &&
		nativeRead(fixture.store.fd(), "records") == originalBytes,
		"publication refuses unrecognized directory membership without overwriting records");
	check(store.read(unchanged) == -EUCLEAN && unchanged.sequence == 123,
		"read refuses unrecognized membership without replacing output");
	require(unlinkat(fixture.store.fd(), "unknown", 0) == 0, "remove controlled unknown entry");
	okay(store.publish(next), "valid directory resumes ordinary publication");

	// Object identity is part of an open session even if the substitute is
	// byte-for-byte canonical and owned by the ordinary native account.
	const auto published = nativeRead(fixture.store.fd(), "records");
	require(renameat(fixture.store.fd(), "records", fixture.hidden.fd(), "old-records") == 0,
		"move active record out of store");
	FD substitute(openat(fixture.store.fd(), "records", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
	require(substitute.fd() >= 0 && write(substitute.fd(), published.data(), published.size()) ==
		static_cast<ssize_t>(published.size()), "stage byte-identical replacement");
	check(store.read(unchanged) == -ESTALE && unchanged.sequence == 123,
		"open session refuses a byte-identical replacement record identity");
	check(store.publish(original) == -ESTALE && !store.publicationRenamed() &&
		nativeRead(fixture.store.fd(), "records") == published,
		"publication cannot overwrite the substituted active record");

	Fixture during(base, "record-directory-rename-drift");
	auto drift = std::make_shared<DirectoryDrift>(during.store.fd());
	Store guarded;
	okay(Store::openAt(during.store.fd(), true, drift, guarded), "open rename boundary store");
	okay(guarded.publish(original), "publish original rename boundary record");
	const auto before = nativeRead(during.store.fd(), "records");
	drift->armed = true;
	check(guarded.publish(next) == -ESTALE && drift->changed && !guarded.publicationRenamed() &&
		nativeRead(during.store.fd(), "records") == before,
		"directory drift at rename boundary refuses publication and preserves previous record");
	require(fchmod(during.store.fd(), 0700) == 0, "restore controlled changed directory");
	guarded = Store();
	check(Store::openAt(during.store.fd(), false, {}, guarded) == -EUCLEAN,
		"interrupted pre-rename residue remains explicit on reopen");

	Fixture after(base, "record-directory-post-rename-drift");
	auto late = std::make_shared<DirectoryDrift>(after.store.fd());
	late->boundary = FaultPoint::RecordRenamed;
	Store committed;
	okay(Store::openAt(after.store.fd(), true, late, committed), "open post-rename store");
	okay(committed.publish(original), "publish original post-rename record");
	late->armed = true;
	check(committed.publish(next) == -ESTALE && late->changed && committed.publicationRenamed(),
		"directory drift after rename is reported as indeterminate, never success");
	require(fchmod(after.store.fd(), 0700) == 0, "restore controlled post-rename directory");
	committed = Store();
	okay(Store::openAt(after.store.fd(), false, {}, committed), "reopen post-rename store");
	Snapshot reloaded;
	check(committed.read(reloaded) == 0 && reloaded.sequence == next.sequence,
		"post-rename error preserves complete new bytes for explicit recovery");
}

// A cooperating test actor rewrites canonical, checksummed bytes in the same
// inode. This is not a claim that the ordinary-UID directory is trustworthy.
class RecordRewrite final : public Faults {
	int _directory;
	std::vector<uint8_t> _replacement;
public:
	FaultPoint boundary = FaultPoint::RecordWritten;
	bool armed = false, changed = false;
	RecordRewrite(int directory, std::vector<uint8_t> replacement):
		_directory(directory), _replacement(std::move(replacement)) {}
	int at(FaultPoint point) noexcept override {
		if (!armed || point != boundary) return 0;
		FD file(openat(_directory, point == FaultPoint::RecordRenamed ? "records" : "records.pending",
			O_WRONLY | O_NOFOLLOW | O_CLOEXEC));
		if (file.fd() < 0) return -errno;
		size_t written = 0;
		while (written < _replacement.size()) {
			auto count = pwrite(file.fd(), _replacement.data() + written, _replacement.size() - written, written);
			if (count < 0 && errno == EINTR) continue;
			if (count <= 0) return count < 0 ? -errno : -EIO;
			written += count;
		}
		changed = true; return 0;
	}
};

static void recordByteContinuity(const std::string& base) {
	auto original = snapshot();
	auto forged = original; forged.records[3].metadata.uid = 321;
	std::vector<uint8_t> alternate; okay(encode(forged, alternate), "encode controlled same-inode record rewrite");
	Fixture held(base, "record-byte-continuity"); Store store;
	okay(Store::openAt(held.store.fd(), true, {}, store), "open byte continuity store");
	okay(store.publish(original), "publish original canonical bytes");
	auto native = nativeStat(held.store.fd(), "records");
	FD writable(openat(held.store.fd(), "records", O_WRONLY | O_NOFOLLOW | O_CLOEXEC));
	require(writable.fd() >= 0 && pwrite(writable.fd(), alternate.data(), alternate.size(), 0) ==
		static_cast<ssize_t>(alternate.size()), "rewrite valid canonical bytes in retained inode");
	auto after = nativeStat(held.store.fd(), "records");
	require(native.st_ino == after.st_ino && native.st_size == after.st_size, "same inode and width");
	Snapshot untouched; untouched.sequence = 999;
	check(store.read(untouched) == -ESTALE && untouched.sequence == 999,
		"retained record observation refuses a valid same-inode rewrite");
	auto next = original; next.sequence++;
	check(store.publish(next) == -ESTALE && !store.publicationRenamed() &&
		nativeRead(held.store.fd(), "records") == std::string(alternate.begin(), alternate.end()),
		"publisher refuses to overwrite the rewritten active bytes");

	auto forgedNext = next; forgedNext.records[3].metadata.uid = 654;
	okay(encode(forgedNext, alternate), "encode controlled replacement candidate");
	for (auto boundary : {FaultPoint::RecordWritten, FaultPoint::RecordRenamed}) {
		bool afterRename = boundary == FaultPoint::RecordRenamed;
		Fixture fixture(base, afterRename ? "record-rewrite-after-rename" : "record-rewrite-before-rename");
		auto rewrite = std::make_shared<RecordRewrite>(fixture.store.fd(), alternate);
		rewrite->boundary = boundary;
		Store guarded;
		okay(Store::openAt(fixture.store.fd(), true, rewrite, guarded), "open rewrite-boundary store");
		okay(guarded.publish(original), "publish initial rewrite-boundary snapshot");
		const auto previous = nativeRead(fixture.store.fd(), "records");
		rewrite->armed = true;
		check(guarded.publish(next) == -ESTALE && rewrite->changed &&
			guarded.publicationRenamed() == afterRename,
			afterRename ? "post-rename canonical rewrite remains indeterminate" :
				"pre-rename canonical rewrite fails exact pending-byte verification");
		if (afterRename) {
			check(guarded.read(untouched) == -ESTALE && untouched.sequence == 999,
				"an indeterminate open session cannot read an unconfirmed record");
		} else {
			check(nativeRead(fixture.store.fd(), "records") == previous &&
				nativeRead(fixture.store.fd(), "records.pending") == std::string(alternate.begin(), alternate.end()),
				"wrong pending bytes remain explicit while the original active record is preserved");
		}
	}
}

static void ownershipRoundtrip(const std::string& base) {
	Fixture fixture(base, "record-ownership-roundtrip");
	auto value = snapshot();
	Store store;
	okay(Store::openAt(fixture.store.fd(), true, {}, store), "open ownership persistence store");
	okay(store.publish(value), "publish original ownership records");
	value.sequence++;
	value.records[3].metadata = metadata(Kind::Regular, 321, 654, 0640);
	value.records[4].metadata = metadata(Kind::Symlink, 543, 987, 0777);
	okay(store.publish(value), "publish synthetic updated ownership records");
	store = Store();
	okay(Store::openAt(fixture.store.fd(), false, {}, store), "reopen ownership persistence store");
	Snapshot loaded;
	okay(store.read(loaded), "reload ownership persistence records");
	bool identical = loaded.sequence == value.sequence && loaded.edges == value.edges &&
		loaded.records.size() == value.records.size();
	for (size_t i = 0; identical && i < value.records.size(); ++i) {
		const auto& a = loaded.records[i]; const auto& b = value.records[i];
		identical = a.key == b.key && a.metadata == b.metadata &&
			a.logicalLinks == b.logicalLinks && a.fileNumber == b.fileNumber;
	}
	check(identical, "all explicit ownership values and alias relationships survive close and reopen");
}

static void numberedCodec() {
	auto original = snapshot();
	original.writableFileNumbers = true;
	uint64_t next = 0;
	for (auto& record : original.records) record.fileNumber = ++next;
	std::vector<uint8_t> bytes, again; Snapshot restored;
	check(!encode(original, bytes) && !memcmp(bytes.data(), "DLMREC04", 8) &&
		!decode(bytes, restored) && restored.writableFileNumbers && restored.records.back().fileNumber == next &&
		!encode(restored, again) && again == bytes, "numbered writable snapshot round trip");
	for (uint64_t number : {uint64_t(0), uint64_t(1), uint64_t(maxObjects + 1)}) {
		auto invalid = original; invalid.records.back().fileNumber = number;
		check(validate(invalid) == -EINVAL, "missing, duplicate and future numbers are refused");
	}
	original.writableFileNumbers = false;
	check(validate(original) == -EINVAL, "an unnumbered snapshot cannot silently discard file numbers");
}

static void generationCodec() {
	for (auto profile : {NativeHandleProfile::Export, NativeHandleProfile::IdentityOnly}) {
		auto original = snapshot(); original.readOnly = true; original.handleProfile = profile;
		original.generation.fill('a'); original.developmentGeneration.emplace();
		original.developmentGeneration->fill(0x41); original.developmentGeneration->back() = 0xfe;
		auto bind = [&](Key& key) { key.generation = original.generation; key.handleProfile = profile; };
		bind(original.root);
		for (auto& row : original.records) bind(row.key);
		for (auto& row : original.edges) { bind(row.parent); bind(row.target); }
		std::vector<uint8_t> bytes; Snapshot decoded;
		check(encode(original, bytes) == 0 && !memcmp(bytes.data(), "DLMREC03", 8) && bytes[18] == static_cast<uint8_t>(profile) &&
			std::equal(original.developmentGeneration->begin(), original.developmentGeneration->end(), bytes.begin() + 19),
			"bound development record uses V3 with explicit profile and every manifest digest byte");
		check(decode(bytes, decoded) == 0 && decoded.developmentGeneration == original.developmentGeneration &&
			decoded.handleProfile == profile && decoded.readOnly && decoded.edges == original.edges,
			"bound record round-trip preserves the whole graph and manifest binding");
		std::vector<uint8_t> repeated;
		check(encode(decoded, repeated) == 0 && repeated == bytes, "V3 encoding is canonical after decode");
		auto damaged = bytes; damaged[50] ^= 1;
		decoded.sequence = 999;
		check(decode(damaged, decoded) == -EBADMSG && decoded.sequence == 999,
			"digest binding is covered by record integrity and failed decode preserves output");
		damaged = bytes; std::fill(damaged.begin() + 19, damaged.begin() + 51, 0); digest(damaged);
		check(decode(damaged, decoded) == -EINVAL, "V3 zero manifest binding refuses even with matching record checksum");
		damaged = bytes; damaged[17] = 0; digest(damaged);
		check(decode(damaged, decoded) == -EINVAL, "V3 cannot declare a writable published generation");
		for (uint8_t invalid : {0, 3, 255}) {
			damaged = bytes; damaged[18] = invalid; digest(damaged);
			check(decode(damaged, decoded) == -EINVAL, "V3 unknown native capture profile refuses");
		}
		auto invalid = original; invalid.records.back().metadata.contentRevision = 2;
		check(validate(invalid) == -EINVAL, "bound immutable generation records retain their original content revision");
		invalid = original; invalid.generation[0] = 'A';
		check(validate(invalid) == -EINVAL, "bound publisher identifier is canonical lowercase hexadecimal ASCII");
		damaged = bytes; damaged.erase(damaged.begin() + 19, damaged.begin() + 51); digest(damaged);
		check(decode(damaged, decoded) == -EINVAL, "V3 cannot omit its persisted binding");
		damaged = bytes; damaged.insert(damaged.end() - 32, 0); digest(damaged);
		check(decode(damaged, decoded) == -EINVAL, "V3 trailing bytes refuse");
		invalid = original; invalid.developmentGeneration.reset();
		check(encode(invalid, repeated) == 0 && !memcmp(repeated.data(), profile == NativeHandleProfile::Export ? "DLMREC01" : "DLMREC02", 8) &&
			decode(repeated, decoded) == 0 && !decoded.developmentGeneration,
			"unbound snapshots still use only their original V1 or V2 record format");
	}
}
static void failedPublications(const std::string& base) {
	const std::pair<FaultPoint, const char*> points[] = {{FaultPoint::RecordWrite, "write"}, {FaultPoint::RecordWritten, "written"},
		{FaultPoint::RecordSync, "file-sync"}, {FaultPoint::RecordRename, "rename"}, {FaultPoint::RecordRenamed, "renamed"}, {FaultPoint::StoreSync, "directory-sync"}};
	for (auto point : points) {
		Fixture fixture(base, std::string("record-fault-") + point.second); auto fault = std::make_shared<OneFault>(); Store store;
		okay(Store::openAt(fixture.store.fd(), true, fault, store), "fault record store");
		auto old = snapshot(); okay(store.publish(old), "fault initial snapshot");
		auto next = old; next.sequence++; next.clean = false; fault->arm(point.first);
		int error = store.publish(next); bool renamed = store.publicationRenamed();
		check(error == -EIO && fault->hits == 1, std::string("publication boundary reports failure: ") + point.second);
		store = Store(); Store reopened;
		int reopen = Store::openAt(fixture.store.fd(), false, {}, reopened); Snapshot visible;
		if (renamed) check(reopen == 0 && reopened.read(visible) == 0 && visible.sequence == next.sequence,
			std::string("after-rename failure retains complete new bytes: ") + point.second);
		else check(reopen == -EUCLEAN, std::string("before-rename residue refuses implicit replay: ") + point.second);
	}
}
int main(int argc, char** argv) {
	require((argc == 2 || argc == 3) && geteuid() != 0, "ordinary private-directory invocation"); alarm(30);
	const std::string selection = argc == 3 ? argv[2] : "all";
	require(selection == "all" || selection == "codec" || selection == "store", "record test selection");
	try {
		if (selection == "all" || selection == "codec") {
			codec(); numberedCodec(); generationCodec(); capacityCodec(argv[1]);
		}
		if (selection == "all" || selection == "store") {
			publications(argv[1]); publicationMetadataDrift(argv[1]); directoryContinuity(argv[1]); recordByteContinuity(argv[1]); ownershipRoundtrip(argv[1]); failedPublications(argv[1]);
		}
	}
	catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
	return finish("filesystem records");
}
