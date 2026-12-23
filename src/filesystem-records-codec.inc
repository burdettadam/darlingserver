// Bounded canonical record encoding and decoding: no filesystem I/O.
// Included by filesystem-records.cpp in the Records namespace.

namespace {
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
