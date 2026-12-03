#include <darlingserver/image-generation.hpp>
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/metadata-parser.hpp>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <set>
#include <sys/stat.h>
#include <tuple>
#include <unistd.h>

namespace DarlingServer::Filesystem {
namespace {
using Declaration = GuestMetadataDeclaration;
using Hash = DeclarationGeneration;
using Aliases = std::vector<std::vector<std::string>>;
constexpr uint64_t maxTotal = 16 * InstallationDeclarations::maxPayloadBytes;
constexpr size_t maxInput = InstallationDeclarations::maxBytes;

bool validId(std::string_view id) {
	return id.size() == 32 && std::all_of(id.begin(), id.end(), [](char c) {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
	});
}
bool sameDeclaration(const Declaration& a, const Declaration& b) {
	return a.path == b.path && a.kind == b.kind && a.uid == b.uid && a.gid == b.gid &&
		a.mode == b.mode && a.target == b.target;
}
struct Envelope {
	std::string staging;
	Declaration root;
	std::vector<std::string> components;
	Hash declarations{}, payloads{};
	Aliases aliases;
};
struct Manifest {
	std::string generation, staging;
	Declaration root;
	std::vector<Declaration> entries;
	Aliases aliases;
	Hash input{};
	std::map<std::string, Hash> metadata;
	uint32_t nativeUid = 0, nativeGid = 0;
	bool development = false, observed = false, developmentKind = false;
};
const std::set<std::string> qualifications{
	"runtime_admitted", "guest_execution_qualified", "native_backing_access_qualified",
	"indexed_overlay_qualified", "package_lifecycle_qualified", "migration_qualified", "power_loss_recovery_qualified"};

class GenerationParser : private MetadataParsing::Reader {
	bool literal(std::string_view expected) {
		std::string value;
		return string(value, expected.size()) && value == expected;
	}
	bool boolean(bool& value) {
		if (word("true")) { value = true; return true; }
		if (word("false")) { value = false; return true; }
		return false;
	}
	bool hash(Hash& value) {
		std::string text;
		return string(text, 64) && MetadataParsing::decodeDigest(text, value);
	}
	bool identifier(std::string& value) { return string(value, 32) && validId(value); }
	bool root(Declaration& value) {
		value.kind = Declaration::Kind::Directory;
		std::set<std::string> keys;
		if (!object([&](const std::string& key) {
			if (key == "uid") return number(value.uid) && value.uid != UINT32_MAX;
			if (key == "gid") return number(value.gid) && value.gid != UINT32_MAX;
			std::string mode;
			if (key != "mode" || !string(mode, 4) || mode.size() != 4) return false;
			for (char digit : mode) {
				if (digit < '0' || digit > '7') return false;
				value.mode = (value.mode << 3) | (digit - '0');
			}
			return true;
		}, keys)) return false;
		return keys == std::set<std::string>{"uid", "gid", "mode"};
	}
	bool aliases(Aliases& values) {
		if (!take('[')) return false;
		if (take(']')) return true;
		std::set<std::string> used;
		do {
			if (values.size() == InstallationDeclarations::maxEntries || !take('[')) return false;
			std::vector<std::string> group;
			do {
				std::string path;
				if (used.size() == InstallationDeclarations::maxEntries || !string(path) || !MetadataParsing::pathValid(path) ||
					!used.insert(path).second || (!group.empty() && group.back() >= path)) return false;
				group.push_back(std::move(path));
				if (take(']')) break;
				if (!take(',')) return false;
			} while (true);
			if (group.size() < 2 || (!values.empty() && values.back() >= group)) return false;
			values.push_back(std::move(group));
			if (take(']')) return true;
		} while (take(','));
		return false;
	}
	bool backing(Manifest& manifest) {
		std::set<std::string> keys;
		if (!object([&](const std::string& key) {
			if (key == "uid") return number(manifest.nativeUid) && manifest.nativeUid != UINT32_MAX;
			if (key == "gid") return number(manifest.nativeGid) && manifest.nativeGid != UINT32_MAX;
			if (key == "directory_mode") return literal("0700");
			if (key == "regular_mode") return literal("0600");
			if (key == "symlink_text") return literal("literal");
			return key == "native_set_id" && word("false");
		}, keys)) return false;
		return keys == std::set<std::string>{"uid", "gid", "directory_mode", "regular_mode", "symlink_text", "native_set_id"};
	}
public:
	explicit GenerationParser(std::string_view bytes): Reader(bytes) {}
	int envelope(Envelope& value) {
		std::set<std::string> keys;
		if (!object([&](const std::string& key) {
			if (key == "format") { uint32_t version; return number(version) && version == 1; }
			if (key == "kind") return literal("darling-complete-image-input");
			if (key == "coverage") return literal("complete");
			if (key == "installation_complete") return word("true");
			if (key == "runtime_admitted") return word("false");
			if (key == "staging_id") return identifier(value.staging);
			if (key == "root") return root(value.root);
			if (key == "regular_aliases") return aliases(value.aliases);
			if (key == "declarations_sha256") return hash(value.declarations);
			if (key == "payloads_sha256") return hash(value.payloads);
			if (key != "components" || !take('[')) return false;
			do {
				std::string name;
				if (value.components.size() == InstallationDeclarations::maxCatalogs || !string(name, 64) ||
					!MetadataParsing::componentValid(name) || (!value.components.empty() && value.components.back() >= name)) return false;
				value.components.push_back(std::move(name));
				if (take(']')) return true;
			} while (take(','));
			return false;
		}, keys)) return -EINVAL;
		return finished() && keys == std::set<std::string>{"format", "kind", "coverage", "installation_complete",
			"runtime_admitted", "staging_id", "root", "components", "declarations_sha256", "payloads_sha256", "regular_aliases"} ? 0 : -EINVAL;
	}
	int manifest(Manifest& value) {
		std::set<std::string> keys;
		int error = -EINVAL;
		if (!object([&](const std::string& key) {
			if (qualifications.count(key)) return word("false");
			if (key == "format") { uint32_t version; return number(version) && version == 1; }
			if (key == "kind") {
				std::string kind;
				if (!string(kind, 64)) return false;
				value.developmentKind = kind == "darling-development-image-generation";
				return value.developmentKind || kind == "darling-installed-image-generation";
			}
			if (key == "generation_id") return identifier(value.generation);
			if (key == "staging_id") return identifier(value.staging);
			if (key == "root") return root(value.root);
			if (key == "regular_aliases") return aliases(value.aliases);
			if (key == "input_sha256") return hash(value.input);
			if (key == "native_backing") return backing(value);
			if (key == "native_root_protection_observed") return boolean(value.observed);
			if (key == "development_untrusted") return boolean(value.development);
			if (key == "publication_protocol") return literal("independent-inodes-append-only-v1");
			if (key == "metadata_sha256") {
				std::set<std::string> names;
				return object([&](const std::string& name) {
					Hash digest{};
					if (value.metadata.size() == InstallationDeclarations::maxCatalogs + 2 || !hash(digest)) return false;
					return value.metadata.emplace(name, digest).second;
				}, names, 69);
			}
			if (key != "entries" || !take('[')) return false;
			do {
				if (value.entries.size() == InstallationDeclarations::maxEntries) { error = -E2BIG; return false; }
				Declaration next;
				if (!entry(next) || (!value.entries.empty() && value.entries.back().path >= next.path)) return false;
				value.entries.push_back(std::move(next));
				if (take(']')) return true;
			} while (take(','));
			return false;
		}, keys)) return error;
		auto expected = qualifications;
		expected.insert({"format", "kind", "generation_id", "staging_id", "root", "entries", "regular_aliases",
			"input_sha256", "metadata_sha256", "native_backing", "native_root_protection_observed", "development_untrusted", "publication_protocol"});
		return finished() && keys == expected ? 0 : -EINVAL;
	}
};

int ordinary(uint32_t& uid, uint32_t& gid) {
	uid_t real, effective, saved; gid_t realGroup, effectiveGroup, savedGroup;
	if (getresuid(&real, &effective, &saved) < 0 || getresgid(&realGroup, &effectiveGroup, &savedGroup) < 0) return -errno;
	if (!real || real == UINT32_MAX || real != effective || real != saved ||
		!realGroup || realGroup == UINT32_MAX || realGroup != effectiveGroup || realGroup != savedGroup) return -EPERM;
	uid = real; gid = realGroup; return 0;
}
bool sameObservation(const struct stat& a, const struct stat& b) {
	return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_mode == b.st_mode && a.st_uid == b.st_uid &&
		a.st_gid == b.st_gid && a.st_nlink == b.st_nlink && a.st_size == b.st_size &&
		a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
		a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}
struct Held {
	std::shared_ptr<const Object> object;
	struct stat observed{};
	uint64_t mount = 0;
	std::string path, target;
	Hash hash{};
	bool hashed = false;
};
using Pins = std::map<std::string, Held>;
std::pair<std::string, std::string> parentAndName(const std::string& path) {
	auto slash = path.rfind('/');
	return slash == std::string::npos ? std::make_pair(std::string(), path) :
		std::make_pair(path.substr(0, slash), path.substr(slash + 1));
}
int names(int fd, size_t maximum, std::vector<std::string>& output) {
	FD reopened(openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	if (reopened.fd() < 0) return -errno;
	int raw = reopened.extract(); DIR* directory = fdopendir(raw);
	if (!directory) { int error = -errno; close(raw); return error; }
	std::unique_ptr<DIR, int(*)(DIR*)> guard(directory, closedir);
	std::vector<std::string> value;
	errno = 0;
	while (auto* item = readdir(directory)) {
		if (!strcmp(item->d_name, ".") || !strcmp(item->d_name, "..")) continue;
		if (value.size() == maximum) return -ESTALE;
		value.emplace_back(item->d_name); errno = 0;
	}
	if (errno) return -errno;
	std::sort(value.begin(), value.end()); output = std::move(value); return 0;
}
int readBytes(const Held& held, size_t limit, std::string& output) {
	if (held.observed.st_size < 0 || static_cast<uint64_t>(held.observed.st_size) > limit) return -E2BIG;
	std::string bytes; char buffer[16384];
	for (;;) {
		ssize_t count = pread(held.object->descriptor(), buffer, sizeof(buffer), bytes.size());
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) break;
		if (static_cast<size_t>(count) > limit - bytes.size()) return -E2BIG;
		bytes.append(buffer, count);
	}
	struct stat after{}; if (fstat(held.object->descriptor(), &after) < 0) return -errno;
	if (!sameObservation(held.observed, after) || bytes.size() != static_cast<uint64_t>(after.st_size)) return -ESTALE;
	output = std::move(bytes); return 0;
}
int hashBytes(const Held& held, Hash& output) {
	std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	if (!context) return -ENOMEM;
	if (EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) return -EIO;
	char buffer[16384]; uint64_t offset = 0;
	while (offset < static_cast<uint64_t>(held.observed.st_size)) {
		size_t requested = std::min<uint64_t>(sizeof(buffer), held.observed.st_size - offset);
		ssize_t count = pread(held.object->descriptor(), buffer, requested, offset);
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) return -ESTALE;
		if (EVP_DigestUpdate(context.get(), buffer, count) != 1) return -EIO;
		offset += count;
	}
	struct stat after{}; if (fstat(held.object->descriptor(), &after) < 0) return -errno;
	if (!sameObservation(held.observed, after)) return -ESTALE;
	Hash hash{}; unsigned length = 0;
	if (EVP_DigestFinal_ex(context.get(), hash.data(), &length) != 1 || length != hash.size()) return -EIO;
	output = hash; return 0;
}
int linkText(int fd, std::string& output) {
	char bytes[4096]; ssize_t count = readlinkat(fd, "", bytes, sizeof(bytes));
	if (count < 0) return -errno;
	if (static_cast<size_t>(count) == sizeof(bytes)) return -ENAMETOOLONG;
	output.assign(bytes, count); return 0;
}
Records::Kind recordKind(Declaration::Kind kind) {
	return kind == Declaration::Kind::File ? Records::Kind::Regular :
		kind == Declaration::Kind::Directory ? Records::Kind::Directory : Records::Kind::Symlink;
}
}

struct PublishedGeneration::Contents {
	Manifest manifest;
	Hash manifestHash{};
	uint32_t uid = 0, gid = 0;
	uint64_t mount = 0;
	Pins pins;
	std::map<std::string, std::vector<std::string>> children;

	int pin(const std::string& path, int borrowed, Declaration::Kind kind) {
		Held value; value.path = path;
		Object object; int error = Object::pin(borrowed, object); if (error) return error;
		value.object = std::make_shared<const Object>(std::move(object));
		if (fstat(value.object->descriptor(), &value.observed) < 0) return -errno;
		NativeMetadata native{}; error = value.object->metadata(native); if (error) return error;
		value.mount = native.mountId;
		if (mount && value.mount != mount) return -EXDEV;
		if (value.observed.st_uid != uid || value.observed.st_gid != gid) return -EPERM;
		bool type = kind == Declaration::Kind::Directory ? S_ISDIR(value.observed.st_mode) :
			kind == Declaration::Kind::File ? S_ISREG(value.observed.st_mode) : S_ISLNK(value.observed.st_mode);
		if (!type) return -EINVAL;
		if (kind != Declaration::Kind::Symlink && (value.observed.st_mode & 07777) != (kind == Declaration::Kind::Directory ? 0700 : 0600)) return -EPERM;
		if (kind == Declaration::Kind::Symlink && value.observed.st_nlink != 1) return -EINVAL;
		if (kind == Declaration::Kind::Directory) children.emplace(path, std::vector<std::string>{});
		if (!path.empty()) {
			auto parts = parentAndName(path); auto parent = children.find(parts.first);
			if (parent == children.end()) return -EINVAL;
			parent->second.push_back(parts.second);
		}
		return pins.emplace(path, std::move(value)).second ? 0 : -EINVAL;
	}
	int open(const std::string& path, Declaration::Kind kind) {
		auto parts = parentAndName(path); auto parent = pins.find(parts.first);
		if (parent == pins.end()) return -EINVAL;
		int flags = O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
		flags |= kind == Declaration::Kind::Symlink ? O_PATH : O_RDONLY;
		if (kind == Declaration::Kind::Directory) flags |= O_DIRECTORY;
		FD fd(openat(parent->second.object->descriptor(), parts.second.c_str(), flags));
		if (fd.fd() < 0) return -errno;
		return pin(path, fd.fd(), kind);
	}
	int input(const std::string& path, size_t limit, std::string& bytes) {
		int error = open(path, Declaration::Kind::File); if (error) return error;
		auto& held = pins.at(path);
		if (held.observed.st_nlink != 1) return -EINVAL;
		error = readBytes(held, limit, bytes); if (error) return error;
		error = MetadataParsing::digest(bytes, held.hash); if (error) return error;
		held.hashed = true; return 0;
	}
	int verify() const {
		uint32_t currentUid, currentGid;
		int error = ordinary(currentUid, currentGid); if (error) return error;
		if (currentUid != uid || currentGid != gid) return -EPERM;
		for (const auto& item : pins) {
			const auto& held = item.second; struct stat now{}; NativeMetadata native{};
			if (fstat(held.object->descriptor(), &now) < 0) return -errno;
			error = held.object->metadata(native); if (error) return error;
			if (native.mountId != mount || !sameObservation(now, held.observed)) return -ESTALE;
			if (!item.first.empty()) {
				auto parts = parentAndName(item.first);
				FD named(openat(pins.at(parts.first).object->descriptor(), parts.second.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
				if (named.fd() < 0) return -errno;
				Object object; error = Object::pin(named.fd(), object); if (error) return error;
				error = object.metadata(native); if (error) return error;
				if (fstat(named.fd(), &now) < 0) return -errno;
				if (native.mountId != mount || !sameObservation(now, held.observed)) return -ESTALE;
			}
			if (S_ISDIR(held.observed.st_mode)) {
				std::vector<std::string> actual;
				const auto& expected = children.at(item.first);
				error = names(held.object->descriptor(), expected.size(), actual); if (error) return error;
				if (actual != expected) return -ESTALE;
			} else if (S_ISLNK(held.observed.st_mode)) {
				std::string target; error = linkText(held.object->descriptor(), target); if (error) return error;
				if (target != held.target) return -ESTALE;
			} else if (held.hashed) {
				Hash actual{}; error = hashBytes(held, actual); if (error) return error;
				if (actual != held.hash) return -ESTALE;
			}
		}
		return 0;
	}
};

int PublishedGeneration::readDevelopmentAt(int borrowed, const PublishedGenerationId& expected, PublishedGeneration& output) {
	if (!validId(expected)) return -EINVAL;
	try {
		auto candidate = std::make_shared<Contents>();
		int error = ordinary(candidate->uid, candidate->gid); if (error) return error;
		struct stat original{}; if (fstat(borrowed, &original) < 0) return -errno;
		FD directory(openat(borrowed, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (directory.fd() < 0) return -errno;
		error = candidate->pin("", directory.fd(), Declaration::Kind::Directory); if (error) return error;
		if (!sameObservation(original, candidate->pins.at("").observed)) return -ESTALE;
		candidate->mount = candidate->pins.at("").mount;
		std::string manifestBytes;
		error = candidate->input("generation.json", maxInput, manifestBytes); if (error) return error;
		error = GenerationParser(manifestBytes).manifest(candidate->manifest); if (error) return error;
		auto& manifest = candidate->manifest;
		if (!manifest.developmentKind || !manifest.development || manifest.observed ||
			manifest.nativeUid != candidate->uid || manifest.nativeGid != candidate->gid) return -EPERM;
		if (manifest.generation != expected) return -ESTALE;
		candidate->manifestHash = candidate->pins.at("generation.json").hash;
		std::string envelopeBytes; Envelope envelope;
		error = candidate->input("input.json", maxInput, envelopeBytes); if (error) return error;
		if (candidate->pins.at("input.json").hash != manifest.input) return -ESTALE;
		error = GenerationParser(envelopeBytes).envelope(envelope); if (error) return error;
		if (envelope.staging != manifest.staging || !sameDeclaration(envelope.root, manifest.root) || envelope.aliases != manifest.aliases) return -ESTALE;
		error = candidate->open("metadata", Declaration::Kind::Directory); if (error) return error;
		std::set<std::string> metadataNames{"generation.manifest", "payloads.manifest"};
		for (const auto& name : envelope.components) metadataNames.insert(name + ".json");
		if (manifest.metadata.size() != metadataNames.size()) return -EINVAL;
		std::map<std::string, std::string> files;
		size_t budget = maxInput;
		for (const auto& name : metadataNames) {
			auto expectedHash = manifest.metadata.find(name); if (expectedHash == manifest.metadata.end()) return -EINVAL;
			std::string bytes;
			size_t limit = name == "generation.manifest" ? std::min(budget, InstallationDeclarations::maxManifestBytes) : budget;
			error = candidate->input("metadata/" + name, limit, bytes); if (error) return error;
			budget -= bytes.size();
			if (candidate->pins.at("metadata/" + name).hash != expectedHash->second) return -ESTALE;
			files.emplace(name, std::move(bytes));
		}
		if (candidate->pins.at("metadata/generation.manifest").hash != envelope.declarations ||
			candidate->pins.at("metadata/payloads.manifest").hash != envelope.payloads) return -ESTALE;
		std::vector<InstallationDeclarations::CatalogDigest> catalogs;
		error = InstallationDeclarations::parseManifest(files.at("generation.manifest"), catalogs); if (error) return error;
		if (catalogs.size() != envelope.components.size()) return -EINVAL;
		std::map<std::string, Declaration> declarations;
		for (size_t index = 0; index < catalogs.size(); ++index) {
			const auto& catalog = catalogs[index];
			if (catalog.filename != envelope.components[index] + ".json" || catalog.digest != manifest.metadata.at(catalog.filename)) return -ESTALE;
			std::string component; std::vector<Declaration> entries;
			error = InstallationDeclarations::parse(files.at(catalog.filename), component, entries); if (error) return error;
			if (component != envelope.components[index]) return -EINVAL;
			for (auto& declaration : entries) {
				if (declarations.size() == InstallationDeclarations::maxEntries || !declarations.emplace(declaration.path, declaration).second) return -EINVAL;
			}
		}
		if (declarations.size() != manifest.entries.size()) return -ESTALE;
		for (const auto& entry : manifest.entries) {
			auto declared = declarations.find(entry.path);
			if (declared == declarations.end() || !sameDeclaration(declared->second, entry)) return -ESTALE;
			auto parent = parentAndName(entry.path).first;
			if (!parent.empty()) {
				auto ancestor = declarations.find(parent);
				if (ancestor == declarations.end() || ancestor->second.kind != Declaration::Kind::Directory) return -ENODATA;
			}
		}
		Hash payloadDeclarations{}; std::vector<InstallationDeclarations::PayloadDigest> payloadList;
		error = InstallationDeclarations::parsePayloadManifest(files.at("payloads.manifest"), payloadDeclarations, payloadList); if (error) return error;
		if (payloadDeclarations != envelope.declarations) return -ESTALE;
		std::map<std::string, InstallationDeclarations::PayloadDigest> payloads;
		uint64_t total = 0; size_t regulars = 0;
		for (const auto& entry : manifest.entries) if (entry.kind == Declaration::Kind::File) ++regulars;
		if (payloadList.size() != regulars) return -EINVAL;
		for (const auto& payload : payloadList) {
			auto entry = declarations.find(payload.path);
			if (entry == declarations.end() || entry->second.kind != Declaration::Kind::File) return -EINVAL;
			if (payload.size > InstallationDeclarations::maxPayloadBytes || payload.size > maxTotal - total) return -E2BIG;
			total += payload.size; payloads.emplace(payload.path, payload);
		}
		std::map<std::string, const std::vector<std::string>*> aliasGroups;
		size_t objects = manifest.entries.size() + 1;
		for (const auto& group : manifest.aliases) {
			const Declaration* first = nullptr; const InstallationDeclarations::PayloadDigest* firstPayload = nullptr;
			for (const auto& path : group) {
				auto entry = declarations.find(path); auto payload = payloads.find(path);
				if (entry == declarations.end() || entry->second.kind != Declaration::Kind::File || payload == payloads.end()) return -EINVAL;
				if (first && (first->uid != entry->second.uid || first->gid != entry->second.gid || first->mode != entry->second.mode ||
					firstPayload->size != payload->second.size || firstPayload->digest != payload->second.digest)) return -EINVAL;
				first = &entry->second; firstPayload = &payload->second;
				if (!aliasGroups.emplace(path, &group).second) return -EINVAL;
			}
			objects -= group.size() - 1;
		}
		// The image language's entry bound is larger than the authority's unique
		// object bound. Refuse the whole image before native key capture or stores.
		if (objects > Records::maxObjects || manifest.entries.size() > Records::maxEdges) return -E2BIG;
		error = candidate->open("tree", Declaration::Kind::Directory); if (error) return error;
		using Identity = std::tuple<dev_t, ino_t, uint64_t>;
		std::map<Identity, std::vector<std::string>> actualAliases;
		for (const auto& entry : manifest.entries) {
			std::string path = "tree/" + entry.path;
			error = candidate->open(path, entry.kind); if (error) return error;
			auto& held = candidate->pins.at(path);
			if (entry.kind == Declaration::Kind::File) {
				const auto& payload = payloads.at(entry.path);
				if (held.observed.st_size < 0 || static_cast<uint64_t>(held.observed.st_size) != payload.size) return -ESTALE;
				error = hashBytes(held, held.hash); if (error) return error;
				if (held.hash != payload.digest) return -ESTALE;
				held.hashed = true;
				actualAliases[{held.observed.st_dev, held.observed.st_ino, held.mount}].push_back(entry.path);
			} else if (entry.kind == Declaration::Kind::Symlink) {
				error = linkText(held.object->descriptor(), held.target); if (error) return error;
				if (held.target != entry.target) return -ESTALE;
			}
		}
		for (const auto& item : actualAliases) for (const auto& path : item.second) {
			auto explicitGroup = aliasGroups.find(path);
			std::vector<std::string> single{path};
			const auto& expectedGroup = explicitGroup == aliasGroups.end() ? single : *explicitGroup->second;
			if (item.second != expectedGroup || candidate->pins.at("tree/" + path).observed.st_nlink != expectedGroup.size()) return -ESTALE;
		}
		for (auto& item : candidate->children) std::sort(item.second.begin(), item.second.end());
		error = candidate->verify(); if (error) return error;
		output._contents = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

PublishedGenerationId PublishedGeneration::identifier() const { return _contents ? _contents->manifest.generation : std::string(); }
DeclarationGeneration PublishedGeneration::manifestDigest() const noexcept { return _contents ? _contents->manifestHash : Hash{}; }
size_t PublishedGeneration::entryCount() const noexcept { return _contents ? _contents->manifest.entries.size() : 0; }
int PublishedGeneration::revalidate() const {
	if (!_contents) return -EBADF;
	try { return _contents->verify(); } catch (const std::bad_alloc&) { return -ENOMEM; }
}

int FilesystemAuthority::constructDevelopmentGeneration(const PublishedGeneration& image, int stage, int store,
	const Records::VolumeId& volume, Records::NativeHandleProfile profile,
	bool fresh, std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output) {
	if (!Records::validNativeHandleProfile(profile) ||
		std::none_of(volume.begin(), volume.end(), [](uint8_t value) { return value != 0; })) return -EINVAL;
	if (!image._contents) return -EBADF;
	if (output._state && output.state() != ComponentState::Closed) return -EBUSY;
	try {
		auto input = image._contents;
		int error = input->verify(); if (error) return error;
		ComponentVolume configuration{volume, {}, true, profile};
		std::copy(input->manifest.generation.begin(), input->manifest.generation.end(), configuration.generation.begin());
		std::vector<ExplicitSeed> seeds;
		auto add = [&](const Declaration& declaration) {
			seeds.push_back({declaration.path, {recordKind(declaration.kind), declaration.uid, declaration.gid, declaration.mode, 1}});
		};
		add(input->manifest.root);
		for (const auto& entry : input->manifest.entries) add(entry);
		// Resume first checks the persisted identity domain and manifest. Native
		// handle requests can have side effects, so defer them until that check.
		auto capturePins = [input, configuration](std::vector<Records::Key>& keys,
			std::vector<std::shared_ptr<const Object>>& pins) {
			auto capture = [&](const Declaration& declaration) {
				const auto& held = input->pins.at(declaration.path.empty() ? "tree" : "tree/" + declaration.path);
				Records::Key key; uint64_t mount = 0;
				int status = Records::captureKey(held.object->descriptor(), configuration.volume, configuration.generation,
					configuration.handleProfile, key, mount);
				if (status) return status;
				if (mount != input->mount) return -EXDEV;
				keys.push_back(std::move(key)); pins.push_back(held.object); return 0;
			};
			int status = capture(input->manifest.root); if (status) return status;
			for (const auto& entry : input->manifest.entries) { status = capture(entry); if (status) return status; }
			return 0;
		};
		return constructDevelopmentBound(input->pins.at("tree").object->descriptor(), stage, store, configuration,
			fresh, seeds, input->manifestHash, std::move(capturePins),
			[input]() { return input->verify(); }, std::move(faults), output);
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
int FilesystemAuthority::seedDevelopmentGeneration(const PublishedGeneration& image, int stage, int store,
	const Records::VolumeId& volume, Records::NativeHandleProfile profile,
	std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output) {
	return constructDevelopmentGeneration(image, stage, store, volume, profile, true, std::move(faults), output);
}
int FilesystemAuthority::resumeDevelopmentGeneration(const PublishedGeneration& image, int stage, int store,
	const Records::VolumeId& volume, Records::NativeHandleProfile profile,
	std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output) {
	return constructDevelopmentGeneration(image, stage, store, volume, profile, false, std::move(faults), output);
}
}
