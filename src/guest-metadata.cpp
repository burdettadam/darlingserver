#include <darlingserver/guest-metadata.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <darlingserver/protected-installation.hpp>
#include <darlingserver/sealed-payload.hpp>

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

#include "guest-metadata-schema.inc"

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
	return readPayloadManifest(bytes, declarations, output);
}

namespace {

using Declaration = GuestMetadataDeclaration;
using ObjectIdentity = std::tuple<uint64_t, uint32_t, uint32_t, uint64_t>;

ObjectIdentity objectIdentity(const NativeMetadata& native) {
	return {native.mountId, native.deviceMajor, native.deviceMinor, native.inode};
}

using MetadataParsing::digest;

#include "guest-metadata-binding.inc"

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
