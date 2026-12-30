// Pure key and record graph semantics: no filesystem I/O.
// Included by filesystem-records.cpp in the Records namespace.

namespace {
template<class T> bool nonzero(const T& bytes) {
	return std::any_of(bytes.begin(), bytes.end(), [](uint8_t value) { return value != 0; });
}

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
		// Validate ordering before using the snapshot itself as the index.
		// Keep link counts together without making copies of opaque handles.
		struct Counts {
			uint64_t incoming = 0, children = 0, outgoing = 0;
		};
		const auto& records = snapshot.records;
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
			previous = &record.key;
		}
		auto locate = [&](const Key& key) {
			auto it = std::lower_bound(records.begin(), records.end(), key,
				[](const Record& record, const Key& value) { return record.key < value; });
			return it != records.end() && it->key == key ? it : records.end();
		};
		auto root = locate(snapshot.root);
		if (root == records.end() || root->metadata.kind != Kind::Directory) return -EINVAL;
		std::vector<Counts> counts(records.size());
		const Edge* last = nullptr;
		for (const auto& edge : snapshot.edges) {
			if (!validName(edge.name) || (last && !(*last < edge)) || edge.target == snapshot.root) return -EINVAL;
			auto parent = locate(edge.parent), target = locate(edge.target);
			if (parent == records.end() || target == records.end() || parent->metadata.kind != Kind::Directory) return -EINVAL;
			auto& source = counts[parent - records.begin()];
			++counts[target - records.begin()].incoming;
			++source.outgoing;
			if (target->metadata.kind == Kind::Directory) {
				if (!parents.emplace(edge.target, &edge).second) return -EINVAL;
				++source.children;
			}
			last = &edge;
		}
		for (size_t index = 0; index < records.size(); ++index) {
			const auto& record = records[index];
			const auto& count = counts[index];
			uint64_t links = count.incoming;
			if (record.metadata.kind == Kind::Directory) {
				if (record.key == snapshot.root || links) links = 2 + count.children;
				else if (count.outgoing) return -EINVAL;
				Key cursor = record.key;
				unsigned depth = 0;
				while (cursor != snapshot.root && parents.count(cursor)) {
					if (++depth > maxDepth) return -ELOOP;
					cursor = parents.at(cursor)->parent;
				}
				if (count.incoming && cursor != snapshot.root) return -EINVAL;
			}
			if (record.logicalLinks != links || ((snapshot.clean || snapshot.developmentGeneration) && !links)) return -EINVAL;
		}
		// All aliases and every descendant of a moved directory participate in
		// the same accumulated-path invariant used by native admission scans.
		for (const auto& edge : snapshot.edges) {
			int error = boundedChildPath(snapshot.root, edge.parent, edge.name,
				locate(edge.target)->metadata.kind == Kind::Directory, [&](const Key& key) -> const Edge* {
					auto found = parents.find(key); return found == parents.end() ? nullptr : found->second;
				});
			if (error) return error;
		}
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
