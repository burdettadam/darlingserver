// Shared installed and development generation schema. Included in Filesystem's anonymous namespace.
using Declaration = GuestMetadataDeclaration;
using Hash = DeclarationGeneration;
using Aliases = std::vector<std::vector<std::string>>;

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
