// Pure installation declaration and payload schema validation.
// Included by guest-metadata.cpp inside DarlingServer::Filesystem.
namespace {
using Declaration = GuestMetadataDeclaration;
using MetadataParsing::decodeDigest;
using MetadataParsing::componentValid;
using MetadataParsing::pathValid;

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
class Parser : private MetadataParsing::Reader {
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
	explicit Parser(std::string_view bytes): Reader(bytes) {}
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
