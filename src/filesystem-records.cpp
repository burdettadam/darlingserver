#include <darlingserver/filesystem-records.hpp>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <map>
#include <set>
#include <new>
#include <openssl/evp.h>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace DarlingServer::Filesystem::Records {
namespace {
template<class T> bool nonzero(const T& bytes) {
	return std::any_of(bytes.begin(), bytes.end(), [](uint8_t value) { return value != 0; });
}
bool sameFile(const struct stat& a, const struct stat& b) {
	return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
bool stable(const struct stat& a, const struct stat& b) {
	return sameFile(a, b) && a.st_mode == b.st_mode && a.st_uid == b.st_uid && a.st_gid == b.st_gid &&
		a.st_nlink == b.st_nlink && a.st_size == b.st_size &&
		a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
		a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}
// The same private backing contract must hold at read and publication.
bool privateRecord(const struct stat& value) {
	return S_ISREG(value.st_mode) && value.st_uid == geteuid() &&
		(value.st_mode & 07777) == 0600 && value.st_nlink == 1 &&
		value.st_size >= 0 && uint64_t(value.st_size) <= maxBytes;
}
int directoryContents(int fd, bool fresh) {
	FD copy(openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (copy.fd() < 0) return -errno;
	int raw = copy.extract();
	DIR* directory = fdopendir(raw);
	if (!directory) { int error = -errno; close(raw); return error; }
	int result = 0;
	errno = 0;
	while (auto* item = readdir(directory)) {
		if (!strcmp(item->d_name, ".") || !strcmp(item->d_name, "..")) continue;
		if (fresh || strcmp(item->d_name, "records")) { result = -EUCLEAN; break; }
		errno = 0;
	}
	if (!result && errno) result = -errno;
	closedir(directory);
	return result;
}
int hash(const uint8_t* data, size_t size, std::array<uint8_t, 32>& output) {
	unsigned length = 0;
	return EVP_Digest(data, size, output.data(), &length, EVP_sha256(), nullptr) == 1 &&
		length == output.size() ? 0 : -EIO;
}
struct Writer {
	std::vector<uint8_t> bytes;
	void put(const void* data, size_t size) {
		if (size > maxBytes - 32 || bytes.size() > maxBytes - 32 - size) throw std::length_error("record bound");
		const auto* start = static_cast<const uint8_t*>(data);
		bytes.insert(bytes.end(), start, start + size);
	}
	void number(uint64_t value, unsigned size) {
		for (unsigned i = 0; i < size; ++i) { uint8_t byte = value >> (i * 8); put(&byte, 1); }
	}
	void key(const Key& value) {
		put(value.volume.data(), value.volume.size()); put(value.generation.data(), value.generation.size());
		number(static_cast<uint32_t>(value.type), 4); number(value.bytes.size(), 2);
		put(value.bytes.data(), value.bytes.size());
	}
};
struct Reader {
	const std::vector<uint8_t>& bytes;
	size_t offset = 0, end;
	bool okay = true;
	NativeHandleProfile handleProfile = NativeHandleProfile::Export;
	explicit Reader(const std::vector<uint8_t>& input): bytes(input), end(input.size() - 32) {}
	void get(void* output, size_t size) {
		if (!okay || size > end - offset) { okay = false; return; }
		memcpy(output, bytes.data() + offset, size); offset += size;
	}
	uint64_t number(unsigned size) {
		uint64_t value = 0;
		for (unsigned i = 0; i < size; ++i) { uint8_t byte = 0; get(&byte, 1); value |= uint64_t(byte) << (i * 8); }
		return value;
	}
	Key key() {
		Key value;
		value.handleProfile = handleProfile;
		get(value.volume.data(), value.volume.size()); get(value.generation.data(), value.generation.size());
		uint32_t type = number(4); memcpy(&value.type, &type, sizeof(type));
		size_t size = number(2);
		if (!okay || !size || size > maxHandleBytes || size > end - offset) { okay = false; return value; }
		value.bytes.resize(size); get(value.bytes.data(), size); return value;
	}
};
template<class ParentLookup> int boundedChildPath(const Key& root, const Key& parent,
	const std::string& name, bool directory, ParentLookup lookup) {
	if (!validName(name)) return -EINVAL;
	size_t length = name.size(); unsigned depth = directory ? 1 : 0;
	const Key* cursor = &parent;
	while (*cursor != root) {
		if (++depth > maxDepth) return -ELOOP;
		const Edge* ancestor = lookup(*cursor);
		if (!ancestor || !validName(ancestor->name)) return -EINVAL;
		// Each ancestor contributes its name and one separator. Check before
		// addition, and use the same bound for encoded graphs and preflight.
		if (length > maxRelativePathBytes - ancestor->name.size() - 1) return -ENAMETOOLONG;
		length += ancestor->name.size() + 1;
		cursor = &ancestor->parent;
	}
	return 0;
}
}

bool Key::operator==(const Key& other) const {
	return volume == other.volume && generation == other.generation && handleProfile == other.handleProfile &&
		type == other.type && bytes == other.bytes;
}
bool Key::operator<(const Key& other) const {
	if (volume != other.volume) return volume < other.volume;
	if (generation != other.generation) return generation < other.generation;
	if (handleProfile != other.handleProfile) return handleProfile < other.handleProfile;
	if (type != other.type) return type < other.type;
	return bytes < other.bytes;
}
bool Metadata::operator==(const Metadata& other) const {
	return kind == other.kind && uid == other.uid && gid == other.gid && mode == other.mode &&
		contentRevision == other.contentRevision;
}
bool Edge::operator==(const Edge& other) const {
	return parent == other.parent && name == other.name && target == other.target;
}
bool Edge::operator<(const Edge& other) const {
	if (parent != other.parent) return parent < other.parent;
	return name < other.name;
}
bool validName(const std::string& name) {
	return !name.empty() && name.size() <= 255 && name != "." && name != ".." &&
		name.find('/') == std::string::npos && name.find('\0') == std::string::npos;
}
bool validNativeHandleProfile(NativeHandleProfile profile) noexcept {
	return profile == NativeHandleProfile::Export || profile == NativeHandleProfile::IdentityOnly;
}
bool validKey(const Key& key) {
	return validNativeHandleProfile(key.handleProfile) && nonzero(key.volume) && nonzero(key.generation) &&
		!key.bytes.empty() && key.bytes.size() <= maxHandleBytes;
}
int captureKey(int fd, const VolumeId& volume, const GenerationId& generation, Key& output, uint64_t& liveMountId) {
	return captureKey(fd, volume, generation, NativeHandleProfile::Export, output, liveMountId);
}
int captureKey(int fd, const VolumeId& volume, const GenerationId& generation,
	NativeHandleProfile profile, Key& output, uint64_t& liveMountId) {
	try {
		if (!validNativeHandleProfile(profile) || !nonzero(volume) || !nonzero(generation)) return -EINVAL;
		int flags = AT_EMPTY_PATH;
		if (profile == NativeHandleProfile::IdentityOnly) {
#ifdef AT_HANDLE_FID
			static_assert(AT_HANDLE_FID == 0x200, "public Linux identity-only request bit");
			flags |= AT_HANDLE_FID;
#else
			return -EOPNOTSUPP;
#endif
		}
		constexpr size_t capacity = MAX_HANDLE_SZ < maxHandleBytes ? MAX_HANDLE_SZ : maxHandleBytes;
		static_assert(capacity > 0, "positive native opaque-handle capacity");
		alignas(struct file_handle) uint8_t storage[sizeof(struct file_handle) + capacity]{};
		auto* handle = reinterpret_cast<struct file_handle*>(storage);
		handle->handle_bytes = capacity;
		int mount = 0;
		if (name_to_handle_at(fd, "", handle, &mount, flags) < 0) return -errno;
		if (!handle->handle_bytes || handle->handle_bytes > capacity || mount <= 0) return -EOVERFLOW;
		Key candidate{volume, generation, handle->handle_type,
			std::vector<uint8_t>(handle->f_handle, handle->f_handle + handle->handle_bytes), profile};
		output = std::move(candidate); liveMountId = mount; return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int validateChildPath(const Snapshot& snapshot, const Key& parent, const std::string& name, bool directory) {
	auto record = std::find_if(snapshot.records.begin(), snapshot.records.end(), [&](const Record& value) { return value.key == parent; });
	if (record == snapshot.records.end()) return -EINVAL;
	if (record->metadata.kind != Kind::Directory) return -ENOTDIR;
	return boundedChildPath(snapshot.root, parent, name, directory, [&](const Key& key) -> const Edge* {
		auto found = std::find_if(snapshot.edges.begin(), snapshot.edges.end(), [&](const Edge& edge) { return edge.target == key; });
		return found == snapshot.edges.end() ? nullptr : &*found;
	});
}

int validate(const Snapshot& snapshot) {
	try {
		if (!validNativeHandleProfile(snapshot.handleProfile) || !validKey(snapshot.root) ||
			snapshot.root.handleProfile != snapshot.handleProfile ||
			!nonzero(snapshot.volume) || !nonzero(snapshot.generation) || !snapshot.sequence ||
			snapshot.records.empty() || snapshot.records.size() > maxObjects || snapshot.edges.size() > maxEdges) return -EINVAL;
		if (snapshot.developmentGeneration && (!snapshot.readOnly || !nonzero(*snapshot.developmentGeneration) ||
			!std::all_of(snapshot.generation.begin(), snapshot.generation.end(), [](uint8_t value) {
				return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
			}))) return -EINVAL;
		if (snapshot.writableFileNumbers && snapshot.readOnly) return -EINVAL;
		std::set<uint64_t> numbers;
		std::map<Key, const Record*> records;
		std::map<Key, uint64_t> incoming, children, outgoing;
		std::map<Key, const Edge*> parents;
		const Key* previous = nullptr;
		for (const auto& record : snapshot.records) {
			if (snapshot.writableFileNumbers) {
				if (!record.fileNumber || (record.fileNumber > maxObjects &&
					record.fileNumber - fileNumberBase > snapshot.sequence) ||
					!numbers.insert(record.fileNumber).second) return -EINVAL;
			} else if (record.fileNumber) return -EINVAL;
			if (!validKey(record.key) || record.key.handleProfile != snapshot.handleProfile ||
				record.key.volume != snapshot.volume || record.key.generation != snapshot.generation ||
				(previous && !(*previous < record.key)) || record.metadata.mode > 07777 || !record.metadata.contentRevision ||
				(snapshot.developmentGeneration && record.metadata.contentRevision != 1) ||
				record.metadata.uid == UINT32_MAX || record.metadata.gid == UINT32_MAX ||
				(record.metadata.kind != Kind::Regular && record.metadata.kind != Kind::Directory && record.metadata.kind != Kind::Symlink)) return -EINVAL;
			records.emplace(record.key, &record); incoming.emplace(record.key, 0); children.emplace(record.key, 0); outgoing.emplace(record.key, 0);
			previous = &record.key;
		}
		auto root = records.find(snapshot.root);
		if (root == records.end() || root->second->metadata.kind != Kind::Directory) return -EINVAL;
		const Edge* last = nullptr;
		for (const auto& edge : snapshot.edges) {
			if (!validName(edge.name) || (last && !(*last < edge)) || edge.target == snapshot.root) return -EINVAL;
			auto parent = records.find(edge.parent), target = records.find(edge.target);
			if (parent == records.end() || target == records.end() || parent->second->metadata.kind != Kind::Directory) return -EINVAL;
			++incoming.at(edge.target); ++outgoing.at(edge.parent);
			if (target->second->metadata.kind == Kind::Directory) {
				if (!parents.emplace(edge.target, &edge).second) return -EINVAL;
				++children.at(edge.parent);
			}
			last = &edge;
		}
		for (const auto& record : snapshot.records) {
			uint64_t links = incoming.at(record.key);
			if (record.metadata.kind == Kind::Directory) {
				if (record.key == snapshot.root || links) links = 2 + children.at(record.key);
				else if (outgoing.at(record.key)) return -EINVAL;
				Key cursor = record.key;
				unsigned depth = 0;
				while (cursor != snapshot.root && parents.count(cursor)) {
					if (++depth > maxDepth) return -ELOOP;
					cursor = parents.at(cursor)->parent;
				}
				if (incoming.at(record.key) && cursor != snapshot.root) return -EINVAL;
			}
			if (record.logicalLinks != links || ((snapshot.clean || snapshot.developmentGeneration) && !links)) return -EINVAL;
		}
		// All aliases and every descendant of a moved directory participate in
		// the same accumulated-path invariant used by native admission scans.
		for (const auto& edge : snapshot.edges) {
			int error = boundedChildPath(snapshot.root, edge.parent, edge.name,
				records.at(edge.target)->metadata.kind == Kind::Directory, [&](const Key& key) -> const Edge* {
					auto found = parents.find(key); return found == parents.end() ? nullptr : found->second;
				});
			if (error) return error;
		}
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int encode(const Snapshot& snapshot, std::vector<uint8_t>& output) {
	try {
		int error = validate(snapshot); if (error) return error;
		Writer writer;
		bool identityOnly = snapshot.handleProfile == NativeHandleProfile::IdentityOnly;
		writer.put(snapshot.writableFileNumbers ? "DLMREC04" : snapshot.developmentGeneration ? "DLMREC03" : identityOnly ? "DLMREC02" : "DLMREC01", 8);
		writer.number(snapshot.sequence, 8); writer.number(snapshot.clean ? 1 : 0, 1);
		writer.number(snapshot.readOnly ? 1 : 0, 1);
		// Unbound V1/V2 bytes are unchanged. V3 is exclusively a read-only
		// development generation, with an explicit profile and exact manifest.
		if (identityOnly || snapshot.developmentGeneration || snapshot.writableFileNumbers)
			writer.number(static_cast<uint8_t>(snapshot.handleProfile), 1);
		if (snapshot.developmentGeneration)
			writer.put(snapshot.developmentGeneration->data(), snapshot.developmentGeneration->size());
		writer.put(snapshot.volume.data(), snapshot.volume.size()); writer.put(snapshot.generation.data(), snapshot.generation.size());
		writer.key(snapshot.root); writer.number(snapshot.records.size(), 4); writer.number(snapshot.edges.size(), 4);
		for (const auto& record : snapshot.records) {
			writer.key(record.key); writer.number(static_cast<uint8_t>(record.metadata.kind), 1);
			writer.number(record.metadata.uid, 4); writer.number(record.metadata.gid, 4); writer.number(record.metadata.mode, 2);
			writer.number(record.metadata.contentRevision, 8); writer.number(record.logicalLinks, 8);
			if (snapshot.writableFileNumbers) writer.number(record.fileNumber, 8);
		}
		for (const auto& edge : snapshot.edges) {
			writer.key(edge.parent); writer.number(edge.name.size(), 2); writer.put(edge.name.data(), edge.name.size()); writer.key(edge.target);
		}
		std::array<uint8_t, 32> digest{};
		error = hash(writer.bytes.data(), writer.bytes.size(), digest); if (error) return error;
		writer.bytes.insert(writer.bytes.end(), digest.begin(), digest.end()); output = std::move(writer.bytes); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
	catch (const std::length_error&) { return -E2BIG; }
}
int decode(const std::vector<uint8_t>& bytes, Snapshot& output) {
	try {
		if (bytes.size() < 128 || bytes.size() > maxBytes) return -EINVAL;
		std::array<uint8_t, 32> digest{};
		int error = hash(bytes.data(), bytes.size() - 32, digest); if (error) return error;
		if (!std::equal(digest.begin(), digest.end(), bytes.end() - 32)) return -EBADMSG;
		Reader reader(bytes); char magic[8]{}; reader.get(magic, sizeof(magic));
		bool identityOnly = memcmp(magic, "DLMREC02", 8) == 0;
		bool generationBound = memcmp(magic, "DLMREC03", 8) == 0;
		bool numbered = memcmp(magic, "DLMREC04", 8) == 0;
		if (!identityOnly && !generationBound && !numbered && memcmp(magic, "DLMREC01", 8)) return -EINVAL;
		Snapshot candidate; candidate.sequence = reader.number(8); unsigned clean = reader.number(1);
		if (clean > 1) return -EINVAL;
		candidate.clean = clean;
		unsigned readOnly = reader.number(1); if (readOnly > 1) return -EINVAL; candidate.readOnly = readOnly;
		candidate.writableFileNumbers = numbered;
		if (identityOnly || generationBound || numbered) {
			candidate.handleProfile = static_cast<NativeHandleProfile>(reader.number(1));
			if (!validNativeHandleProfile(candidate.handleProfile) ||
				(identityOnly && candidate.handleProfile != NativeHandleProfile::IdentityOnly)) return -EINVAL;
		}
		if (generationBound) {
			candidate.developmentGeneration.emplace();
			reader.get(candidate.developmentGeneration->data(), candidate.developmentGeneration->size());
		}
		reader.handleProfile = candidate.handleProfile;
		reader.get(candidate.volume.data(), candidate.volume.size()); reader.get(candidate.generation.data(), candidate.generation.size());
		candidate.root = reader.key(); size_t records = reader.number(4), edges = reader.number(4);
		if (!reader.okay || !records || records > maxObjects || edges > maxEdges) return -EINVAL;
		candidate.records.reserve(records); candidate.edges.reserve(edges);
		for (size_t i = 0; i < records && reader.okay; ++i) {
			Record record; record.key = reader.key(); record.metadata.kind = static_cast<Kind>(reader.number(1));
			record.metadata.uid = reader.number(4); record.metadata.gid = reader.number(4); record.metadata.mode = reader.number(2);
			record.metadata.contentRevision = reader.number(8); record.logicalLinks = reader.number(8);
			if (numbered) record.fileNumber = reader.number(8);
			candidate.records.push_back(std::move(record));
		}
		for (size_t i = 0; i < edges && reader.okay; ++i) {
			Edge edge; edge.parent = reader.key(); size_t size = reader.number(2);
			if (!size || size > 255 || !reader.okay || size > reader.end - reader.offset) return -EINVAL;
			edge.name.resize(size); reader.get(edge.name.data(), size); edge.target = reader.key(); candidate.edges.push_back(std::move(edge));
		}
		if (!reader.okay || reader.offset != reader.end) return -EINVAL;
		error = validate(candidate); if (error) return error;
		output = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int Store::openAt(int borrowedDirectory, bool fresh, std::shared_ptr<Faults> faults, Store& output) {
	if (geteuid() == 0) return -EPERM;
	struct stat before{}, after{};
	if (fstat(borrowedDirectory, &before) < 0) return -errno;
	Store candidate;
	candidate._directory = FD(openat(borrowedDirectory, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (candidate._directory.fd() < 0 || fstat(candidate._directory.fd(), &after) < 0) return -errno;
	if (!sameFile(before, after) || !S_ISDIR(after.st_mode) || after.st_uid != geteuid() || (after.st_mode & 07777) != 0700) return -EPERM;
	if (flock(candidate._directory.fd(), LOCK_EX | LOCK_NB) < 0) return -errno;
	int error = directoryContents(candidate._directory.fd(), fresh); if (error) return error;
	candidate._faults = std::move(faults); output = std::move(candidate); return 0;
}
int Store::fault(FaultPoint point) const noexcept { return _faults ? _faults->at(point) : 0; }
int Store::read(Snapshot& output) {
	try {
		int error = directoryContents(_directory.fd(), false); if (error) return error;
		FD file(openat(_directory.fd(), "records", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
		if (file.fd() < 0) return -errno;
		struct stat before{}, after{}, named{};
		if (fstat(file.fd(), &before) < 0) return -errno;
		if (!privateRecord(before)) return -EPERM;
		std::vector<uint8_t> bytes(before.st_size); size_t used = 0;
		while (used < bytes.size()) {
			ssize_t count = ::read(file.fd(), bytes.data() + used, bytes.size() - used);
			if (count < 0 && errno == EINTR) continue;
			if (count <= 0) return count < 0 ? -errno : -EIO;
			used += count;
		}
		uint8_t extra;
		if (::read(file.fd(), &extra, 1) != 0 || fstat(file.fd(), &after) < 0 || !stable(before, after) ||
			fstatat(_directory.fd(), "records", &named, AT_SYMLINK_NOFOLLOW) < 0 ||
			!privateRecord(named) || !stable(after, named)) return -ESTALE;
		Snapshot candidate; error = decode(bytes, candidate); if (error) return error;
		_current = std::move(file); output = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
int Store::publish(const Snapshot& snapshot) {
	_publicationRenamed = false;
	std::vector<uint8_t> bytes; int error = encode(snapshot, bytes); if (error) return error;
	struct stat name{}, held{};
	if (_current.fd() >= 0) {
		if (fstat(_current.fd(), &held) < 0 || fstatat(_directory.fd(), "records", &name, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
		if (!privateRecord(held) || !privateRecord(name) || !stable(held, name)) return -ESTALE;
	} else {
		if (fstatat(_directory.fd(), "records", &name, AT_SYMLINK_NOFOLLOW) == 0) return -EEXIST;
		if (errno != ENOENT) return -errno;
	}
	FD pending(openat(_directory.fd(), "records.pending", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
	if (pending.fd() < 0) return -errno;
	if (fchmod(pending.fd(), 0600) < 0) return -errno;
	size_t used = 0;
	while (used < bytes.size()) {
		error = fault(FaultPoint::RecordWrite); if (error) return error;
		ssize_t count = write(pending.fd(), bytes.data() + used, std::min<size_t>(4096, bytes.size() - used));
		if (count < 0 && errno == EINTR) continue;
		if (count <= 0) return count < 0 ? -errno : -EIO;
		used += count;
	}
	if ((error = fault(FaultPoint::RecordWritten)) || (error = fault(FaultPoint::RecordSync))) return error;
	if (fsync(pending.fd()) < 0) return -errno;
	if (fstat(pending.fd(), &held) < 0 || fstatat(_directory.fd(), "records.pending", &name, AT_SYMLINK_NOFOLLOW) < 0) return -errno;
	if (!privateRecord(held) || !privateRecord(name) || !stable(held, name) ||
		static_cast<uint64_t>(held.st_size) != bytes.size()) return -ESTALE;
	if ((error = fault(FaultPoint::RecordRename))) return error;
	if (renameat(_directory.fd(), "records.pending", _directory.fd(), "records") < 0) return -errno;
	_publicationRenamed = true;
	_current = std::move(pending);
	if ((error = fault(FaultPoint::RecordRenamed)) || (error = fault(FaultPoint::StoreSync))) return error;
	return fsync(_directory.fd()) < 0 ? -errno : 0;
}
}
