#include <darlingserver/guest-metadata.hpp>
#include <darlingserver/protected-installation.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#endif
#if __has_include(<linux/memfd.h>)
#include <linux/memfd.h>
#endif
#endif
#include <limits>
#include <map>
#include <new>
#include <set>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <tuple>
#include <unistd.h>
#include <utility>

namespace DarlingServer::Filesystem {
namespace {

using Declaration = GuestMetadataDeclaration;
using ObjectIdentity = std::tuple<uint64_t, uint32_t, uint32_t, uint64_t>;

ObjectIdentity objectIdentity(const NativeMetadata& native) {
	return {native.mountId, native.deviceMajor, native.deviceMinor, native.inode};
}

bool decodeDigest(std::string_view text, DeclarationGeneration& output) {
	if (text.size() != output.size() * 2) return false;
	for (size_t index = 0; index < output.size(); ++index) {
		unsigned value = 0;
		for (unsigned half = 0; half < 2; ++half) {
			char c = text[index * 2 + half];
			if (c >= '0' && c <= '9') value = value * 16 + (c - '0');
			else if (c >= 'a' && c <= 'f') value = value * 16 + (c - 'a') + 10;
			else return false;
		}
		output[index] = value;
	}
	return true;
}

bool componentValid(const std::string& value) {
	if (value.empty() || value.size() > 64) return false;
	auto alnum = [](unsigned char c) {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
	};
	if (!alnum(value[0])) return false;
	std::string upper;
	for (unsigned char c : value) {
		if (!alnum(c) && c != '_' && c != '.' && c != '+' && c != '-') return false;
		upper += (c >= 'a' && c <= 'z') ? c - 'a' + 'A' : c;
	}
	return upper != "0" && upper != "OFF" && upper != "NO" && upper != "FALSE" &&
		upper != "N" && upper != "IGNORE" && upper != "NOTFOUND" &&
		!(value.size() >= 9 && value.compare(value.size() - 9, 9, "-NOTFOUND") == 0);
}

bool pathValid(const std::string& path) {
	if (path.empty() || path.size() > 4095 || path.front() == '/' || path.back() == '/') return false;
	size_t start = 0, depth = 0;
	while (start < path.size()) {
		size_t end = path.find('/', start);
		if (end == std::string::npos) end = path.size();
		std::string_view part(path.data() + start, end - start);
		if (part.empty() || part == "." || part == ".." || ++depth > 64) return false;
		start = end + 1;
	}
	return true;
}

int validateSet(const std::vector<Declaration>& entries) {
	std::map<std::string, Declaration::Kind> paths;
	for (const auto& entry : entries) {
		if (!paths.emplace(entry.path, entry.kind).second) return -EINVAL;
	}
	for (const auto& entry : entries) {
		size_t slash = entry.path.find('/');
		while (slash != std::string::npos) {
			auto ancestor = paths.find(entry.path.substr(0, slash));
			if (ancestor != paths.end() && ancestor->second != Declaration::Kind::Directory) return -EINVAL;
			slash = entry.path.find('/', slash + 1);
		}
	}
	return 0;
}

// Schema-directed JSON reader: no generic recursion, numeric coercion, Unicode
// normalization or ignored fields. This small input language matches the CMake
// producer's documented ASCII schema, including ordinary JSON string escapes.
class Parser {
	std::string_view _bytes;
	size_t _at = 0;
	void whitespace() {
		while (_at < _bytes.size() && (_bytes[_at] == ' ' || _bytes[_at] == '\n' ||
			_bytes[_at] == '\r' || _bytes[_at] == '\t')) ++_at;
	}
	bool take(char c) {
		whitespace();
		if (_at == _bytes.size() || _bytes[_at] != c) return false;
		++_at;
		return true;
	}
	bool word(std::string_view value) {
		whitespace();
		if (_bytes.substr(_at, value.size()) != value) return false;
		_at += value.size();
		return true;
	}
	bool number(uint32_t& result) {
		whitespace();
		size_t start = _at;
		uint64_t value = 0;
		while (_at < _bytes.size() && _bytes[_at] >= '0' && _bytes[_at] <= '9') {
			value = value * 10 + (_bytes[_at++] - '0');
			if (value > UINT32_MAX) return false;
		}
		if (start == _at || (_at - start > 1 && _bytes[start] == '0')) return false;
		result = static_cast<uint32_t>(value);
		return true;
	}
	bool string(std::string& result, size_t limit = 4095) {
		if (!take('"')) return false;
		std::string value;
		while (_at < _bytes.size()) {
			unsigned char c = _bytes[_at++];
			if (c == '"') { result = std::move(value); return true; }
			if (c == '\\') {
				if (_at == _bytes.size()) return false;
				c = _bytes[_at++];
				if (c == 'u') {
					unsigned decoded = 0;
					for (unsigned i = 0; i < 4; ++i) {
						if (_at == _bytes.size()) return false;
						unsigned char h = _bytes[_at++];
						unsigned digit;
						if (h >= '0' && h <= '9') digit = h - '0';
						else if (h >= 'a' && h <= 'f') digit = h - 'a' + 10;
						else if (h >= 'A' && h <= 'F') digit = h - 'A' + 10;
						else return false;
						decoded = decoded * 16 + digit;
					}
					if (decoded < 0x20 || decoded > 0x7e) return false;
					c = decoded;
				} else if (c != '"' && c != '\\' && c != '/') return false;
			}
			if (c < 0x20 || c > 0x7e || value.size() == limit) return false;
			value += c;
		}
		return false;
	}
	template<class Visitor> bool object(Visitor visitor, std::set<std::string>& keys) {
		if (!take('{')) return false;
		if (take('}')) return true;
		do {
			std::string key;
			if (!string(key, 32) || !keys.insert(key).second || !take(':') || !visitor(key)) return false;
			if (take('}')) return true;
		} while (take(','));
		return false;
	}
	bool entry(Declaration& entry) {
		std::set<std::string> keys;
		if (!object([&](const std::string& key) {
			if (key == "path") return string(entry.path) && pathValid(entry.path);
			if (key == "uid") return number(entry.uid) && entry.uid != UINT32_MAX;
			if (key == "gid") return number(entry.gid) && entry.gid != UINT32_MAX;
			if (key == "target") return string(entry.target) && !entry.target.empty();
			std::string value;
			if (key == "type") {
				if (!string(value, 9)) return false;
				if (value == "file") entry.kind = Declaration::Kind::File;
				else if (value == "directory") entry.kind = Declaration::Kind::Directory;
				else if (value == "symlink") entry.kind = Declaration::Kind::Symlink;
				else return false;
				return true;
			}
			if (key == "mode") {
				if (!string(value, 4) || value.size() != 4) return false;
				for (char digit : value) {
					if (digit < '0' || digit > '7') return false;
					entry.mode = (entry.mode << 3) | (digit - '0');
				}
				return true;
			}
			return false;
		}, keys)) return false;
		std::set<std::string> required{"path", "type", "uid", "gid", "mode"};
		if (entry.kind == Declaration::Kind::Symlink) required.insert("target");
		return keys == required;
	}
	bool payload(InstallationDeclarations::PayloadDigest& entry) {
		std::set<std::string> keys;
		if (!object([&](const std::string& key) {
			if (key == "path") return string(entry.path) && pathValid(entry.path);
			std::string value;
			if (key == "sha256") return string(value, 64) && decodeDigest(value, entry.digest);
			if (key != "size" || !string(value, 20) || value.empty() ||
				(value.size() > 1 && value[0] == '0')) return false;
			for (char digit : value) {
				if (digit < '0' || digit > '9' || entry.size > (UINT64_MAX - (digit - '0')) / 10) return false;
				entry.size = entry.size * 10 + (digit - '0');
			}
			return true;
		}, keys)) return false;
		return keys == std::set<std::string>{"path", "size", "sha256"};
	}

public:
	explicit Parser(std::string_view bytes): _bytes(bytes) {}
	int parse(std::string& component, std::vector<Declaration>& entries) {
		std::set<std::string> keys;
		int error = -EINVAL;
		if (!object([&](const std::string& key) {
			if (key == "format") { uint32_t version; return number(version) && version == 1; }
			if (key == "runtime_admitted") return word("false");
			if (key == "component") return string(component, 64) && componentValid(component);
			if (key == "kind" || key == "coverage") {
				std::string value;
				return string(value, 64) && value == (key == "kind" ? "darling-guest-metadata-declarations" : "partial");
			}
			if (key != "entries" || !take('[')) return false;
			if (take(']')) return true;
			do {
				if (entries.size() == InstallationDeclarations::maxEntries) { error = -E2BIG; return false; }
				Declaration next;
				if (!entry(next)) return false;
				entries.push_back(std::move(next));
				if (take(']')) return true;
			} while (take(','));
			return false;
		}, keys)) return error;
		whitespace();
		if (_at != _bytes.size() || keys != std::set<std::string>{"format", "kind", "component", "coverage", "runtime_admitted", "entries"}) return -EINVAL;
		for (auto& entry : entries) entry.component = component;
		return validateSet(entries);
	}
	int parsePayload(DeclarationGeneration& declarations, std::vector<InstallationDeclarations::PayloadDigest>& entries) {
		std::set<std::string> keys, paths;
		int error = -EINVAL;
		if (!object([&](const std::string& key) {
			if (key == "format") { uint32_t version; return number(version) && version == 1; }
			if (key == "kind" || key == "declarations") {
				std::string value;
				if (!string(value, 64)) return false;
				return key == "kind" ? value == "darling-guest-payloads" : decodeDigest(value, declarations);
			}
			if (key != "files" || !take('[')) return false;
			if (take(']')) return true;
			do {
				if (entries.size() == InstallationDeclarations::maxEntries) { error = -E2BIG; return false; }
				InstallationDeclarations::PayloadDigest next;
				if (!payload(next) || !paths.insert(next.path).second) return false;
				entries.push_back(std::move(next));
				if (take(']')) return true;
			} while (take(','));
			return false;
		}, keys)) return error;
		whitespace();
		return _at == _bytes.size() && keys == std::set<std::string>{"format", "kind", "declarations", "files"} ? 0 : -EINVAL;
	}
};

int openResolved(int directory, const char* path, int flags, bool beneath) {
#if !defined(SYS_openat2)
	(void)directory; (void)path; (void)flags; (void)beneath;
	return -ENOSYS;
#elif !defined(RESOLVE_BENEATH) || !defined(RESOLVE_NO_SYMLINKS) || !defined(RESOLVE_NO_MAGICLINKS) || !defined(RESOLVE_NO_XDEV)
	(void)directory; (void)path; (void)flags; (void)beneath;
	return -ENOTSUP;
#else
	struct open_how how{};
	how.flags = flags | O_CLOEXEC | O_NOFOLLOW;
	how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
	if (beneath) how.resolve |= RESOLVE_BENEATH | RESOLVE_NO_XDEV;
	int fd = syscall(SYS_openat2, directory, path, &how, sizeof(how));
	return fd < 0 ? -errno : fd;
#endif
}

int pinDirectory(int borrowed, Object& output) {
	if (borrowed < 0) return -EBADF;
	int opened = openat(borrowed, ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (opened < 0) return -errno;
	FD fd(opened);
	return Object::pin(fd.fd(), output);
}

bool sameObservation(const struct stat& a, const struct stat& b) {
	return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
		a.st_mode == b.st_mode && a.st_uid == b.st_uid && a.st_gid == b.st_gid &&
		a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
		a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}

int readCatalog(int directory, const std::string& name, size_t& budget, std::string& bytes, bool protect) {
	int opened = openResolved(directory, name.c_str(), O_RDONLY | O_NONBLOCK, true);
	if (opened < 0) return opened;
	FD fd(opened);
	if (protect) {
		int error = ProtectedInstallation::object(fd.fd());
		if (error < 0) return error;
	}
	struct stat before{}, after{};
	if (fstat(fd.fd(), &before) < 0) return -errno;
	if (!S_ISREG(before.st_mode)) return -EINVAL;
	if (before.st_size < 0 || static_cast<uint64_t>(before.st_size) > budget) return -E2BIG;
	char buffer[16384];
	for (;;) {
		ssize_t count = read(fd.fd(), buffer, sizeof(buffer));
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) break;
		if (static_cast<size_t>(count) > budget) return -E2BIG;
		budget -= count;
		bytes.append(buffer, count);
	}
	if (fstat(fd.fd(), &after) < 0) return -errno;
	if (!sameObservation(before, after) || static_cast<uint64_t>(after.st_size) != bytes.size()) return -ESTALE;
	return 0;
}

int catalogNames(int directory, std::vector<std::string>& names, bool& hasManifest, bool& hasPayloads) {
	// Every enumeration gets its own open description; the borrowed directory's
	// offset and the offset of any previous listing remain untouched.
	int opened = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (opened < 0) return -errno;
	DIR* raw = fdopendir(opened);
	if (!raw) { int error = -errno; close(opened); return error; }
	std::unique_ptr<DIR, int(*)(DIR*)> listing(raw, closedir);
	for (;;) {
		errno = 0;
		dirent* item = readdir(listing.get());
		if (!item) { if (errno) return -errno; break; }
		std::string name(item->d_name);
		if (name == "." || name == "..") continue;
		if (name == "generation.manifest") { hasManifest = true; continue; }
		if (name == "payloads.manifest") { hasPayloads = true; continue; }
		if (names.size() == InstallationDeclarations::maxCatalogs) return -E2BIG;
		if (name.size() <= 5 || name.compare(name.size() - 5, 5, ".json") ||
			!componentValid(name.substr(0, name.size() - 5))) return -EINVAL;
		names.push_back(std::move(name));
	}
	if (names.empty()) return -ENOENT;
	std::sort(names.begin(), names.end());
	return 0;
}

int digest(std::string_view bytes, DeclarationGeneration& output) {
	DeclarationGeneration candidate{};
	unsigned length = 0;
	if (EVP_Digest(bytes.data(), bytes.size(), candidate.data(), &length, EVP_sha256(), nullptr) != 1 ||
		length != candidate.size()) return -EIO;
	output = candidate;
	return 0;
}

int bindObject(int lower, const Declaration& declaration, bool protect, Object& output) {
	Object candidate;
	int error;
	if (protect) {
		error = ProtectedInstallation::openObject(lower, declaration.path, candidate);
		if (error < 0) return error;
	} else {
		int opened = openResolved(lower, declaration.path.c_str(), O_PATH, true);
		if (opened < 0) return opened;
		FD fd(opened);
		error = Object::pin(fd.fd(), candidate);
		if (error < 0) return error;
	}
	NativeMetadata metadata{};
	error = candidate.metadata(metadata);
	if (error < 0) return error;
	const auto kind = declaration.kind;
	if ((kind == Declaration::Kind::File && !S_ISREG(metadata.mode)) ||
		(kind == Declaration::Kind::Directory && !S_ISDIR(metadata.mode)) ||
		(kind == Declaration::Kind::Symlink && !S_ISLNK(metadata.mode))) return -ESTALE;
	if (kind == Declaration::Kind::Symlink) {
		char target[4096];
		ssize_t length = readlinkat(candidate.descriptor(), "", target, sizeof(target));
		if (length < 0) return -errno;
		if (static_cast<size_t>(length) != declaration.target.size() ||
			std::memcmp(target, declaration.target.data(), length)) return -ESTALE;
	}
	output = std::move(candidate);
	return 0;
}

bool sameDeclaration(const Declaration& a, const Declaration& b) {
	// Aliases/components may have different literal names; the object must have
	// one explicit intended metadata view while both native references live.
	return a.kind == b.kind && a.uid == b.uid && a.gid == b.gid && a.mode == b.mode && a.target == b.target;
}

int captureBytes(const ReadableObject& source, const InstallationDeclarations::PayloadDigest& expected,
	ReadableObject& output) {
#if !defined(SYS_memfd_create) || !defined(MFD_CLOEXEC) || !defined(MFD_ALLOW_SEALING) || \
	!defined(F_ADD_SEALS) || !defined(F_GET_SEALS) || !defined(F_SEAL_WRITE) || \
	!defined(F_SEAL_GROW) || !defined(F_SEAL_SHRINK) || !defined(F_SEAL_SEAL)
	(void)source; (void)expected; (void)output;
	return -ENOTSUP;
#else
	if (expected.size > InstallationDeclarations::maxPayloadBytes) return -EFBIG;
	if (expected.size > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) return -EOVERFLOW;
	struct stat before{}, after{};
	if (fstat(source.descriptor(), &before) < 0) return -errno;
	if (before.st_size < 0 || static_cast<uint64_t>(before.st_size) != expected.size) return -ESTALE;
	int created = syscall(SYS_memfd_create, "darling-installation-payload", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (created < 0) return -errno;
	FD copy(created);
	char buffer[16384];
	uint64_t offset = 0;
	while (offset < expected.size) {
		size_t count = 0;
		int error = source.readAt(buffer, std::min<uint64_t>(sizeof(buffer), expected.size - offset), offset, count);
		if (error == -EINTR) continue;
		if (error < 0) return error;
		if (!count) return -ESTALE;
		for (size_t written = 0; written < count;) {
			ssize_t result = pwrite(copy.fd(), buffer + written, count - written, static_cast<off_t>(offset + written));
			if (result < 0) { if (errno == EINTR) continue; return -errno; }
			if (!result) return -EIO;
			written += result;
		}
		offset += count;
	}
	size_t extra = 0;
	int error;
	do { error = source.readAt(buffer, 1, expected.size, extra); } while (error == -EINTR);
	if (error < 0) return error;
	if (extra) return -ESTALE;
	if (fstat(source.descriptor(), &after) < 0) return -errno;
	if (!sameObservation(before, after)) return -ESTALE;
	constexpr int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
	if (fcntl(copy.fd(), F_ADD_SEALS, seals) < 0) return -errno;
	int actualSeals = fcntl(copy.fd(), F_GET_SEALS);
	if (actualSeals < 0) return -errno;
	if ((actualSeals & seals) != seals) return -ENOTSUP;

	// Reopen only this newly created sealed memfd as O_RDONLY. The original
	// installation member is never reopened or given stronger native access.
	// Verify the reopened object before publishing or consuming its bytes.
	char name[64];
	std::snprintf(name, sizeof(name), "/proc/self/fd/%d", copy.fd());
	FD readOnly(open(name, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY));
	if (readOnly.fd() < 0) return -errno;
	ReadableObject candidate;
	error = ReadableObject::pin(readOnly.fd(), candidate);
	if (error < 0) return error;
	bool same = false;
	error = candidate.matches(copy.fd(), same);
	if (error < 0) return error;
	if (!same) return -ESTALE;
	if (fstat(candidate.descriptor(), &after) < 0) return -errno;
	if (after.st_size < 0 || static_cast<uint64_t>(after.st_size) != expected.size) return -ESTALE;

	// Hash after sealing the copy itself. Another same-native-UID process may
	// have found the temporary fd through procfs before seals were installed;
	// hashing only the source during copying would leave a mutation window.
	std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> hash(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	if (!hash) return -ENOMEM;
	if (EVP_DigestInit_ex(hash.get(), EVP_sha256(), nullptr) != 1) return -EIO;
	for (offset = 0; offset < expected.size;) {
		size_t count = 0;
		error = candidate.readAt(buffer, std::min<uint64_t>(sizeof(buffer), expected.size - offset), offset, count);
		if (error == -EINTR) continue;
		if (error < 0) return error;
		if (!count || EVP_DigestUpdate(hash.get(), buffer, count) != 1) return -EIO;
		offset += count;
	}
	DeclarationGeneration actual{};
	unsigned length = 0;
	if (EVP_DigestFinal_ex(hash.get(), actual.data(), &length) != 1 || length != actual.size()) return -EIO;
	if (actual != expected.digest) return -ESTALE;
	output = std::move(candidate);
	return 0;
#endif
}

}

class InstallationSnapshotIdentity final {
	friend class InstallationDeclarations;
	InstallationSnapshotIdentity() = default;
public:
	~InstallationSnapshotIdentity() = default;
	InstallationSnapshotIdentity(const InstallationSnapshotIdentity&) = delete;
	InstallationSnapshotIdentity& operator=(const InstallationSnapshotIdentity&) = delete;
};

struct InstallationDeclarations::Contents {
	Object lower;
	std::map<std::string, Declaration> entries;
	std::map<std::string, Object> objects;
	// Entries and objects are retained together. The declaration nodes stay at
	// fixed addresses for the entire immutable Contents lifetime.
	std::map<ObjectIdentity, const Declaration*> members;
	std::map<std::string, PayloadDigest> payloads;
	DeclarationGeneration generation{};
	DeclarationGeneration payloadGeneration{};
	InstallationSnapshot snapshot;
	bool hasPayloads = false;
	size_t catalogs = 0;
};

const Object& DeclaredObject::object() const noexcept { return _object; }
const GuestMetadataDeclaration& DeclaredObject::declaration() const noexcept { return _declaration; }
const DeclarationGeneration* DeclaredObject::generation() const noexcept { return _hasGeneration ? &_generation : nullptr; }
InstallationSnapshot DeclaredObject::snapshot() const noexcept { return _snapshot; }
bool DeclaredObject::protectedInput() const noexcept { return _protectedInput; }

const ReadableObject& CapturedPayload::bytes() const noexcept { return _bytes; }
const DeclaredObject& CapturedPayload::source() const noexcept { return _source; }
const DeclarationGeneration* CapturedPayload::payloadGeneration() const noexcept {
	return _bytes.descriptor() >= 0 ? &_payloadGeneration : nullptr;
}
const DeclarationGeneration* CapturedPayload::contentDigest() const noexcept {
	return _bytes.descriptor() >= 0 ? &_contentDigest : nullptr;
}
uint64_t CapturedPayload::size() const noexcept { return _bytes.descriptor() >= 0 ? _size : 0; }

int DeclaredObject::matches(int borrowedFd, bool& output) const {
	NativeMetadata ours{}, theirs{};
	int error = _object.metadata(ours);
	if (error < 0) return error;
	Object other;
	error = Object::pin(borrowedFd, other);
	if (error < 0) return error;
	error = other.metadata(theirs);
	if (error < 0) return error;
	output = ours.mountId == theirs.mountId && ours.deviceMajor == theirs.deviceMajor &&
		ours.deviceMinor == theirs.deviceMinor && ours.inode == theirs.inode;
	return 0;
}

InstallationDeclarations::InstallationDeclarations() = default;
InstallationDeclarations::~InstallationDeclarations() = default;
InstallationDeclarations::InstallationDeclarations(InstallationDeclarations&& other) noexcept:
	_contents(std::move(other._contents)), _state(other._state), _nativeError(other._nativeError) {
	other._state = State::Empty;
	other._nativeError = 0;
}
InstallationDeclarations& InstallationDeclarations::operator=(InstallationDeclarations&& other) noexcept {
	if (this != &other) {
		_contents = std::move(other._contents);
		_state = other._state;
		_nativeError = other._nativeError;
		other._state = State::Empty;
		other._nativeError = 0;
	}
	return *this;
}

int InstallationDeclarations::parse(std::string_view bytes, std::string& component, std::vector<Declaration>& output) {
	if (bytes.size() > maxBytes) return -E2BIG;
	try {
		std::string name;
		std::vector<Declaration> entries;
		int error = Parser(bytes).parse(name, entries);
		if (error < 0) return error;
		component = std::move(name);
		output = std::move(entries);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int InstallationDeclarations::parseManifest(std::string_view bytes, std::vector<CatalogDigest>& output) {
	constexpr std::string_view header = "darling-guest-metadata-generation 1\n";
	if (bytes.size() > maxManifestBytes) return -E2BIG;
	if (bytes.substr(0, header.size()) != header) return -EINVAL;
	try {
		std::vector<CatalogDigest> entries;
		for (size_t at = header.size(); at < bytes.size();) {
			if (entries.size() == maxCatalogs) return -E2BIG;
			size_t end = bytes.find('\n', at);
			if (end == std::string_view::npos) return -EINVAL;
			auto line = bytes.substr(at, end - at);
			if (line.size() < 71 || line[64] != ' ') return -EINVAL;
			CatalogDigest entry;
			for (size_t index = 0; index < entry.digest.size(); ++index) {
				unsigned value = 0;
				for (unsigned half = 0; half < 2; ++half) {
					char c = line[index * 2 + half];
					if (c >= '0' && c <= '9') value = value * 16 + (c - '0');
					else if (c >= 'a' && c <= 'f') value = value * 16 + (c - 'a') + 10;
					else return -EINVAL;
				}
				entry.digest[index] = value;
			}
			entry.filename = std::string(line.substr(65));
			if (entry.filename.size() <= 5 || entry.filename.compare(entry.filename.size() - 5, 5, ".json") ||
				!componentValid(entry.filename.substr(0, entry.filename.size() - 5))) return -EINVAL;
			if (!entries.empty() && !(entries.back().filename < entry.filename)) return -EINVAL;
			entries.push_back(std::move(entry));
			at = end + 1;
		}
		if (entries.empty()) return -EINVAL;
		output = std::move(entries);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int InstallationDeclarations::parsePayloadManifest(std::string_view bytes, DeclarationGeneration& declarations,
	std::vector<PayloadDigest>& output) {
	if (bytes.size() > maxPayloadManifestBytes) return -E2BIG;
	try {
		DeclarationGeneration generation{};
		std::vector<PayloadDigest> entries;
		int error = Parser(bytes).parsePayload(generation, entries);
		if (error < 0) return error;
		declarations = generation;
		output = std::move(entries);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int InstallationDeclarations::loadImpl(int borrowedLower, int borrowedCatalogDirectory,
	bool snapshot, bool protect, InstallationDeclarations& output) {
	try {
		auto candidate = std::make_unique<Contents>();
		int error = pinDirectory(borrowedLower, candidate->lower);
		if (error < 0) return error;
		if (borrowedCatalogDirectory < 0) return -EBADF;
		int opened = openat(borrowedCatalogDirectory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (opened < 0) return -errno;
		FD directory(opened);
		if (protect) {
			error = ProtectedInstallation::directoryHierarchy(candidate->lower.descriptor());
			if (error < 0) return error;
			error = ProtectedInstallation::directoryHierarchy(directory.fd());
			if (error < 0) return error;
		}
		std::vector<std::string> names;
		bool hasManifest = false, hasPayloads = false;
		error = catalogNames(directory.fd(), names, hasManifest, hasPayloads);
		if (error < 0) return error;
		std::vector<CatalogDigest> manifest;
		if (snapshot) {
			if (!hasManifest) return -ENOENT;
			size_t budget = maxManifestBytes;
			std::string bytes;
			error = readCatalog(directory.fd(), "generation.manifest", budget, bytes, protect);
			if (error < 0) return error;
			error = parseManifest(bytes, manifest);
			if (error < 0) return error;
			if (manifest.size() != names.size()) return -ESTALE;
			for (size_t i = 0; i < names.size(); ++i) if (names[i] != manifest[i].filename) return -ESTALE;
			error = digest(bytes, candidate->generation);
			if (error < 0) return error;
		}
		std::vector<Declaration> combined;
		size_t budget = maxBytes;
		for (size_t i = 0; i < names.size(); ++i) {
			const auto& name = names[i];
			std::string bytes, component;
			std::vector<Declaration> entries;
			error = readCatalog(directory.fd(), name, budget, bytes, protect);
			if (error < 0) return error;
			if (snapshot) {
				DeclarationGeneration actual{};
				error = digest(bytes, actual);
				if (error < 0) return error;
				if (actual != manifest[i].digest) return -ESTALE;
			}
			error = parse(bytes, component, entries);
			if (error < 0) return error;
			if (component + ".json" != name) return -EINVAL;
			if (entries.size() > maxEntries - combined.size()) return -E2BIG;
			for (auto& entry : entries) combined.push_back(std::move(entry));
		}
		error = validateSet(combined);
		if (error < 0) return error;
		for (auto& entry : combined) {
			std::string path = entry.path;
			candidate->entries.emplace(std::move(path), std::move(entry));
		}
		if (snapshot) {
			if (hasPayloads) {
				size_t budget = maxPayloadManifestBytes;
				std::string bytes;
				error = readCatalog(directory.fd(), "payloads.manifest", budget, bytes, protect);
				if (error < 0) return error;
				DeclarationGeneration declarations{};
				std::vector<PayloadDigest> payloads;
				error = parsePayloadManifest(bytes, declarations, payloads);
				if (error < 0) return error;
				if (declarations != candidate->generation) return -ESTALE;
				for (auto& payload : payloads) {
					auto declared = candidate->entries.find(payload.path);
					if (declared == candidate->entries.end() || declared->second.kind != Declaration::Kind::File) return -ESTALE;
					std::string path = payload.path;
					candidate->payloads.emplace(std::move(path), std::move(payload));
				}
				for (const auto& entry : candidate->entries) {
					if (entry.second.kind == Declaration::Kind::File && !candidate->payloads.count(entry.first)) return -ESTALE;
				}
				error = digest(bytes, candidate->payloadGeneration);
				if (error < 0) return error;
				candidate->hasPayloads = true;
			}
			for (const auto& entry : candidate->entries) {
				Object held;
				error = bindObject(candidate->lower.descriptor(), entry.second, protect, held);
				if (error < 0) return error;
				NativeMetadata native{};
				error = held.metadata(native);
				if (error < 0) return error;
				auto alias = candidate->members.emplace(objectIdentity(native), &entry.second);
				if (!alias.second && !sameDeclaration(*alias.first->second, entry.second)) return -EINVAL;
				if (!alias.second && candidate->hasPayloads && entry.second.kind == Declaration::Kind::File) {
					const auto& first = candidate->payloads.at(alias.first->second->path);
					const auto& next = candidate->payloads.at(entry.first);
					if (first.size != next.size || first.digest != next.digest) return -EINVAL;
				}
				candidate->objects.emplace(entry.first, std::move(held));
			}
			std::vector<std::string> finalNames;
			bool finalManifest = false, finalPayloads = false;
			error = catalogNames(directory.fd(), finalNames, finalManifest, finalPayloads);
			if (error < 0) return error;
			if (!finalManifest || finalPayloads != hasPayloads || finalNames != names) return -ESTALE;
			candidate->snapshot = InstallationSnapshot(new InstallationSnapshotIdentity());
		}
		candidate->catalogs = names.size();
		InstallationDeclarations result;
		result._contents = std::move(candidate);
		result._state = protect ? State::ProtectedSnapshot : (snapshot ? State::Snapshot : State::Loaded);
		output = std::move(result);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int InstallationDeclarations::loadAt(int borrowedLower, int borrowedCatalogDirectory, InstallationDeclarations& output) {
	return loadImpl(borrowedLower, borrowedCatalogDirectory, false, false, output);
}

int InstallationDeclarations::snapshotAt(int borrowedLower, int borrowedCatalogDirectory, InstallationDeclarations& output) {
	return loadImpl(borrowedLower, borrowedCatalogDirectory, true, false, output);
}

InstallationDeclarations InstallationDeclarations::load(const StartupDirectories& startup, const char* catalogDirectory) {
	InstallationDeclarations result;
	if (!startup.available()) {
		result._state = State::StartupUnavailable;
		result._nativeError = -ENOTSUP;
		return result;
	}
	result._state = State::Unavailable;
	if (!catalogDirectory || catalogDirectory[0] != '/') { result._nativeError = -EINVAL; return result; }
	result._nativeError = ProtectedInstallation::environment();
	if (result._nativeError < 0) return result;
	Object directory;
	result._nativeError = ProtectedInstallation::openDirectory(catalogDirectory, directory);
	if (result._nativeError < 0) return result;
	result._nativeError = loadImpl(startup.installedLower()->descriptor(), directory.descriptor(), true, true, result);
	return result;
}

InstallationDeclarations::State InstallationDeclarations::state() const noexcept { return _state; }
int InstallationDeclarations::nativeError() const noexcept { return _nativeError; }
size_t InstallationDeclarations::size() const noexcept { return _contents ? _contents->entries.size() : 0; }
size_t InstallationDeclarations::catalogCount() const noexcept { return _contents ? _contents->catalogs : 0; }
const DeclarationGeneration* InstallationDeclarations::generation() const noexcept {
	return _contents && (_state == State::Snapshot || _state == State::ProtectedSnapshot) ? &_contents->generation : nullptr;
}
const DeclarationGeneration* InstallationDeclarations::payloadGeneration() const noexcept {
	return _contents && _contents->hasPayloads ? &_contents->payloadGeneration : nullptr;
}
InstallationSnapshot InstallationDeclarations::snapshot() const noexcept {
	return _contents ? _contents->snapshot : InstallationSnapshot{};
}

int InstallationDeclarations::lookup(int borrowedFd, const InstallationSnapshot& expectedSnapshot, DeclaredObject& output) const {
	if (!_contents || !_contents->snapshot) return -ENODATA;
	if (!expectedSnapshot) return -EINVAL;
	// Shared lifetime ownership matters as well as the opaque object's address.
	// An independently constructed control block cannot redeem a raw address.
	if (expectedSnapshot != _contents->snapshot || expectedSnapshot.owner_before(_contents->snapshot) ||
		_contents->snapshot.owner_before(expectedSnapshot)) return -ESTALE;
	Object candidate;
	int error = Object::pin(borrowedFd, candidate);
	if (error < 0) return error;
	NativeMetadata native{};
	error = candidate.metadata(native);
	if (error < 0) return error;
	auto member = _contents->members.find(objectIdentity(native));
	if (member == _contents->members.end()) return -ENOENT;
	// The borrowed descriptor remains pinned until bind has duplicated our
	// retained member. bind does not resolve a pathname in an eager snapshot.
	return bind(member->second->path, output);
}

int InstallationDeclarations::capturePayload(int borrowedReadFd, const InstallationSnapshot& expectedSnapshot,
	CapturedPayload& output) const {
	if (!payloadGeneration()) return -ENODATA;
	ReadableObject source;
	int error = ReadableObject::pin(borrowedReadFd, source);
	if (error < 0) return error;
	CapturedPayload candidate;
	error = lookup(source.descriptor(), expectedSnapshot, candidate._source);
	if (error < 0) return error;
	auto expected = _contents->payloads.find(candidate._source.declaration().path);
	if (expected == _contents->payloads.end()) return -ENODATA;
	error = captureBytes(source, expected->second, candidate._bytes);
	if (error < 0) return error;
	candidate._payloadGeneration = _contents->payloadGeneration;
	candidate._contentDigest = expected->second.digest;
	candidate._size = expected->second.size;
	output = std::move(candidate);
	return 0;
}

int InstallationDeclarations::bind(const std::string& physicalPath, DeclaredObject& output) const {
	if (!_contents) return -ENODATA;
	auto found = _contents->entries.find(physicalPath);
	if (found == _contents->entries.end()) return -ENOENT;
	try {
		DeclaredObject candidate;
		candidate._declaration = found->second;
		if (generation()) {
			auto member = _contents->objects.find(physicalPath);
			if (member == _contents->objects.end()) return -ENODATA;
			int error = Object::pin(member->second.descriptor(), candidate._object);
			if (error < 0) return error;
			candidate._generation = _contents->generation;
			candidate._snapshot = _contents->snapshot;
			candidate._hasGeneration = true;
			candidate._protectedInput = _state == State::ProtectedSnapshot;
		} else {
			int error = bindObject(_contents->lower.descriptor(), found->second, false, candidate._object);
			if (error < 0) return error;
		}
		output = std::move(candidate);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

}
