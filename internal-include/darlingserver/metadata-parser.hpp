#ifndef _DARLINGSERVER_METADATA_PARSER_HPP_
#define _DARLINGSERVER_METADATA_PARSER_HPP_

#include <darlingserver/guest-metadata.hpp>
#include <openssl/evp.h>
#include <algorithm>
#include <cerrno>
#include <set>

// Shared schema-directed ASCII tokens and explicit declaration fields.
// No generic JSON coercions, ignored fields, or recursive value language.
namespace DarlingServer::Filesystem::MetadataParsing {
using Declaration = GuestMetadataDeclaration;

template<size_t Size>
inline bool decodeHex(std::string_view text, std::array<uint8_t, Size>& output) {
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

inline bool decodeDigest(std::string_view text, DeclarationGeneration& output) {
	return decodeHex(text, output);
}

inline bool componentValid(const std::string& value) {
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

inline bool pathValid(const std::string& path) {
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

inline int digest(std::string_view bytes, DeclarationGeneration& output) {
	DeclarationGeneration candidate{};
	unsigned length = 0;
	if (EVP_Digest(bytes.data(), bytes.size(), candidate.data(), &length, EVP_sha256(), nullptr) != 1 ||
		length != candidate.size()) return -EIO;
	output = candidate;
	return 0;
}

// Shared by the held startup selection and the independently captured image.
// ASCII domain (no NUL), 32 publisher-ID bytes, raw policy and fs-verity
// digests, then the raw volume ID. Preserve the original key format.
inline int composefsKeyGeneration(std::string_view identifier, const DeclarationGeneration& manifest,
		const DeclarationGeneration& verity, const std::array<uint8_t, 16>& volume,
		DeclarationGeneration& output) {
	std::array<uint8_t, 16> decoded{};
	if (!decodeHex(identifier, decoded)) return -EINVAL;
	constexpr std::string_view domain = "darling.composefs.key.v1:";
	std::array<char, domain.size() + 32 + 32 + 32 + 16> bytes{};
	auto end = std::copy(domain.begin(), domain.end(), bytes.begin());
	end = std::copy(identifier.begin(), identifier.end(), end);
	end = std::copy(manifest.begin(), manifest.end(), end);
	end = std::copy(verity.begin(), verity.end(), end);
	std::copy(volume.begin(), volume.end(), end);
	return digest({bytes.data(), bytes.size()}, output);
}

class Reader {
protected:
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
	template<class Visitor> bool object(Visitor visitor, std::set<std::string>& keys, size_t keyLimit = 32) {
		if (!take('{')) return false;
		if (take('}')) return true;
		do {
			std::string key;
			if (!string(key, keyLimit) || !keys.insert(key).second || !take(':') || !visitor(key)) return false;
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
public:
	explicit Reader(std::string_view bytes): _bytes(bytes) {}
	bool finished() { whitespace(); return _at == _bytes.size(); }
};

}
#endif
