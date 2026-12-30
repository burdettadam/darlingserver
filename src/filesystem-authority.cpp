#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/guest-device-reservation.hpp>
#include <darlingserver/sealed-payload.hpp>
#include <darlingserver/filesystem-object.hpp>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <map>
#include <mutex>
#include <new>
#include <set>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace DarlingServer::Filesystem {
using namespace Records;
namespace {
constexpr size_t maxTransfer = 1024 * 1024;
struct Node {
	Key key;
	Kind kind;
	FD descriptor;
	// Only typed read-only generation construction supplies a shared pin.
	// Mutable development components continue to own a separate descriptor.
	std::shared_ptr<const Object> generationPin;
	int fd() const { return generationPin ? generationPin->descriptor() : descriptor.fd(); }
};
using Nodes = std::map<Key, std::shared_ptr<Node>>;
using Paths = std::map<std::string, Key>;

bool sameFile(const struct stat& a, const struct stat& b) { return a.st_dev == b.st_dev && a.st_ino == b.st_ino; }

int nativeKind(mode_t mode, Kind& output) {
	if (S_ISREG(mode)) output = Kind::Regular;
	else if (S_ISDIR(mode)) output = Kind::Directory;
	else if (S_ISLNK(mode)) output = Kind::Symlink;
	else return -EOPNOTSUPP;
	return 0;
}
int privateDirectory(int borrowed, FD& output) {
	struct stat original{}, opened{};
	if (fstat(borrowed, &original) < 0) return -errno;
	FD candidate(openat(borrowed, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (candidate.fd() < 0 || fstat(candidate.fd(), &opened) < 0) return -errno;
	if (!sameFile(original, opened) || opened.st_uid != geteuid() || (opened.st_mode & 07777) != 0700) return -EPERM;
	output = std::move(candidate); return 0;
}
int names(int fd, std::vector<std::string>& output) {
	FD duplicate(openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (duplicate.fd() < 0) return -errno;
	int raw = duplicate.extract(); DIR* directory = fdopendir(raw);
	if (!directory) { int error = -errno; close(raw); return error; }
	std::unique_ptr<DIR, int(*)(DIR*)> guard(directory, closedir);
	std::vector<std::string> candidate;
	errno = 0;
	while (auto* item = readdir(directory)) {
		if (!strcmp(item->d_name, ".") || !strcmp(item->d_name, "..")) continue;
		if (candidate.size() == maxEdges) return -E2BIG;
		candidate.emplace_back(item->d_name); errno = 0;
	}
	if (errno) return -errno;
	std::sort(candidate.begin(), candidate.end()); output = std::move(candidate); return 0;
}
// Live descriptor ancestry only, never persistent identity. No handle encoding
// is requested for ancestors outside the caller-owned component directories.
int within(int child, int ancestor, bool& result) {
	struct stat target{}; if (fstat(ancestor, &target) < 0) return -errno;
	FD cursor(fcntl(child, F_DUPFD_CLOEXEC, 0)); if (cursor.fd() < 0) return -errno;
	for (unsigned depth = 0; depth < 256; ++depth) {
		struct stat here{}, parent{};
		if (fstat(cursor.fd(), &here) < 0) return -errno;
		if (sameFile(here, target)) { result = true; return 0; }
		FD next(openat(cursor.fd(), "..", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (next.fd() < 0 || fstat(next.fd(), &parent) < 0) return -errno;
		if (sameFile(here, parent)) { result = false; return 0; }
		cursor = std::move(next);
	}
	return -ELOOP;
}
int distinctDirectories(int root, int stage, int store, bool protectedWriter = false) {
	const int descriptors[] = {root, stage, store};
	for (int a : descriptors) for (int b : descriptors) {
		if (a == b || (protectedWriter && (a == -1 || b == -1))) continue;
		bool contained = false; int error = within(a, b, contained);
		if (error) return error;
		if (contained) return -EINVAL;
	}
	return root == stage || root == store || stage == store ? -EINVAL : 0;
}
Record* record(Snapshot& snapshot, const Key& key) {
	auto item = std::lower_bound(snapshot.records.begin(), snapshot.records.end(), key,
		[](const Record& value, const Key& wanted) { return value.key < wanted; });
	return item == snapshot.records.end() || item->key != key ? nullptr : &*item;
}
Edge* edge(Snapshot& snapshot, const Key& parent, const std::string& name) {
	auto item = std::find_if(snapshot.edges.begin(), snapshot.edges.end(), [&](const Edge& value) {
		return value.parent == parent && value.name == name;
	});
	return item == snapshot.edges.end() ? nullptr : &*item;
}
const Edge* parentEdge(const Snapshot& snapshot, const Key& key) {
	auto item = std::find_if(snapshot.edges.begin(), snapshot.edges.end(), [&](const Edge& value) { return value.target == key; });
	return item == snapshot.edges.end() ? nullptr : &*item;
}
void account(Snapshot& snapshot) {
	std::sort(snapshot.records.begin(), snapshot.records.end(), [](const Record& a, const Record& b) { return a.key < b.key; });
	std::sort(snapshot.edges.begin(), snapshot.edges.end());
	for (auto& value : snapshot.records) value.logicalLinks = value.key == snapshot.root ? 2 : 0;
	for (const auto& value : snapshot.edges) {
		auto* target = record(snapshot, value.target);
		if (target->metadata.kind == Kind::Directory) target->logicalLinks = 2;
		else ++target->logicalLinks;
	}
	// Opaque-key order has no relationship to tree depth. Establish every
	// directory baseline before counting its immediate child directories.
	for (const auto& value : snapshot.edges)
		if (record(snapshot, value.target)->metadata.kind == Kind::Directory)
			++record(snapshot, value.parent)->logicalLinks;
}
bool member(const OperationCredentials& credentials, uint32_t gid, bool real) {
	return gid == (real ? credentials.realGid : credentials.effectiveGid) ||
		std::find(credentials.supplementaryGroups.begin(), credentials.supplementaryGroups.end(), gid) != credentials.supplementaryGroups.end();
}
int permission(const Metadata& metadata, const OperationCredentials& credentials, int mask, bool real) {
	if ((mask & ~7) || credentials.umask > 0777 || credentials.supplementaryGroups.size() > 256) return -EINVAL;
	uint32_t uid = real ? credentials.realUid : credentials.effectiveUid;
	// Public Darwin access(2) permits privileged X_OK without an execute bit.
	if (!uid) return 0;
	unsigned bits = uid == metadata.uid ? metadata.mode >> 6 : member(credentials, metadata.gid, real) ? metadata.mode >> 3 : metadata.mode;
	return (bits & mask) == static_cast<unsigned>(mask) ? 0 : -EACCES;
}
bool validAccess(DataAccess access) { return access == DataAccess::Read || access == DataAccess::Write || access == DataAccess::ReadWrite; }
bool validBasis(CredentialBasis basis) { return basis == CredentialBasis::Effective || basis == CredentialBasis::Real; }
bool readable(DataAccess access) { return access == DataAccess::Read || access == DataAccess::ReadWrite; }
bool writable(DataAccess access) { return access == DataAccess::Write || access == DataAccess::ReadWrite; }
bool validCredentials(const OperationCredentials& credentials) {
	return credentials.umask <= 0777 && credentials.supplementaryGroups.size() <= 256 &&
		credentials.realUid != UINT32_MAX && credentials.effectiveUid != UINT32_MAX &&
		credentials.realGid != UINT32_MAX && credentials.effectiveGid != UINT32_MAX &&
		std::find(credentials.supplementaryGroups.begin(), credentials.supplementaryGroups.end(), UINT32_MAX) == credentials.supplementaryGroups.end();
}
int executablePreparationPolicy(const Metadata& metadata, const OperationCredentials& credentials,
	ExecutablePrivilegePolicy policy = ExecutablePrivilegePolicy::OrdinaryOnly) {
	if (!validCredentials(credentials) || metadata.uid == UINT32_MAX || metadata.gid == UINT32_MAX ||
		(metadata.mode & ~07777u)) return -EINVAL;
	if (metadata.kind != Kind::Regular || !(metadata.mode & 0111)) return -EACCES;
	// Keep ordinary and restricted staging disjoint. Candidate eligibility
	// uses authored object metadata, not the caller or native st_uid/st_gid.
	if (policy != ExecutablePrivilegePolicy::OrdinaryOnly &&
		policy != ExecutablePrivilegePolicy::RestrictedCandidate) return -EINVAL;
	if (bool(metadata.mode & 06000) != (policy == ExecutablePrivilegePolicy::RestrictedCandidate))
		return -EOPNOTSUPP;
	if (int error = permission(metadata, credentials, X_OK, false)) return error;
	// A returned read-only image descriptor exposes bytes. Execute-only
	// programs need an opaque loader handoff, not an implicit read grant.
	return permission(metadata, credentials, R_OK, false) ? -EOPNOTSUPP : 0;
}
int executablePreparationHeader(const ReadableObject& image, uint64_t size) {
    // Recognize the bounded direct executable form only. The existing loader
    // remains responsible for complete load-command validation.
    if (size < 32) return -ENOEXEC;
    uint8_t header[32]{}; size_t count = 0;
    int error = image.readAt(header, sizeof(header), 0, count); if (error) return error;
    if (count != sizeof(header)) return -ENOEXEC;
    auto word = [&](size_t offset) {
        return uint32_t(header[offset]) | uint32_t(header[offset + 1]) << 8 |
            uint32_t(header[offset + 2]) << 16 | uint32_t(header[offset + 3]) << 24;
    };
    if (word(0) != UINT32_C(0xfeedfacf) || word(4) != UINT32_C(0x01000007) || word(12) != 2)
        return -EOPNOTSUPP;
    if (!word(16) || uint64_t(word(16)) * 8 > word(20) || word(20) > size - sizeof(header))
        return -ENOEXEC;
    return 0;
}
bool validRange(uint64_t offset, size_t length = 0) {
	constexpr uint64_t maximum = std::numeric_limits<off_t>::max();
	return offset <= maximum && length <= maximum - offset;
}
bool hasChildren(const Snapshot& snapshot, const Key& directory) {
	return std::any_of(snapshot.edges.begin(), snapshot.edges.end(), [&](const Edge& edge) { return edge.parent == directory; });
}
void eraseEdge(Snapshot& snapshot, const Key& parent, const std::string& name) {
	snapshot.edges.erase(std::remove_if(snapshot.edges.begin(), snapshot.edges.end(), [&](const Edge& edge) {
		return edge.parent == parent && edge.name == name;
	}), snapshot.edges.end());
}
}

struct AuthorityReference {
	std::shared_ptr<AuthorityState> owner;
	std::shared_ptr<Node> node;
	FD data;
	DataAccess access;
	AuthorityReference(std::shared_ptr<AuthorityState> owner, std::shared_ptr<Node> node, FD data, DataAccess access);
	~AuthorityReference();
};
struct AuthorityState : std::enable_shared_from_this<AuthorityState> {
	std::timed_mutex mutex;
	std::atomic<ComponentState> phase{ComponentState::ActiveDevelopment};
	std::atomic<CloseStatus> closeState{CloseStatus::NotAttempted};
	std::atomic<size_t> issued{0};
	bool mutating = false;
	ComponentVolume configuration;
	// Process-local reporting identity, deliberately not serialized as part
	// of the authority record store. Shared by copies of the authority.
	std::optional<int32_t> readOnlyGuestDevice;
	std::optional<ReadonlyGuestStatPolicy> readOnlyGuestStatPolicy;
	// A unique device claim within the retained, process-owned namespace lease.
	std::shared_ptr<GuestDeviceReservation> guestNamespaceReservation;
	bool issuedReference = false;
	Snapshot snapshot;
	Store store;
	std::unique_ptr<Backend> protectedWriter;
	Backend& backing() { return protectedWriter ? *protectedWriter : store; }
	FD rootDirectory, stagingDirectory;
	std::function<int(int,int)> privateRootProof;
	int checkPrivateRoots() const {
		if (protectedWriter) {
			if (int error = protectedWriter->status()) return error;
		}
		return privateRootProof ? privateRootProof(rootDirectory.fd(), stagingDirectory.fd()) : 0;
	}
	uint64_t mountId = 0;
	Nodes nodes;
	// Nonempty only for typed published-generation construction/resume.
	// Retains that input's read-only pins and exact content binding through close.
	std::function<int()> revalidateImage;
	std::map<Key, std::shared_ptr<const Object>> imagePins;
	// Only the closed typed immutable-image joins supply these. Nodes here
	// contain identity and metadata only. An operation-local descriptor is
	// reopened through the captured root and verified before it is used.
	std::function<int(const Key&, bool, FD&)> openImmutableObject;
	std::function<int(const Key&, ImmutablePayload&)> immutablePayload;
	std::function<int()> immutableConfinement;

	template<class Function> NativeWorkOutcome performLocked(const NativeWorkContext& work,
		Function function, ComponentState* completedState) {
		auto completed = [&](NativeWorkOutcome outcome) {
			if (completedState) *completedState = phase.load();
			return outcome;
		};
		if (phase != ComponentState::ActiveDevelopment)
			return completed({phase == ComponentState::Poisoned ? -EUCLEAN : -EBADF});
		mutating = false;
		try {
			auto outcome = work.checkpoint(); if (!outcome.succeeded()) return completed(outcome);
			if (int error = checkPrivateRoots()) return completed({poison(error)});
			if (immutableConfinement) {
				int error = immutableConfinement();
				if (error) return completed({poison(error)});
			}
			outcome = work.checkpoint(); if (!outcome.succeeded()) return completed(outcome);
			outcome = function();
			if (!outcome.succeeded() && mutating) phase = ComponentState::Poisoned;
			// Each controlled operation checks before publishing its candidate.
			// A later checkpoint here could incorrectly stop an output already
			// committed by that operation, so completion does not poll again.
			mutating = false; return completed(outcome);
		} catch (const std::bad_alloc&) {
			if (mutating) phase = ComponentState::Poisoned;
			mutating = false; return completed({-ENOMEM});
		}
	}
	template<class Function> int perform(Function function, ComponentState* completedState = nullptr) {
		std::lock_guard<std::timed_mutex> lock(mutex);
		return performLocked(NativeWorkContext(), [&]() -> NativeWorkOutcome { return {function()}; },
			completedState).error;
	}
	template<class Function> NativeWorkOutcome perform(const NativeWorkContext& work,
		Function function, ComponentState* completedState = nullptr) {
		std::unique_lock<std::timed_mutex> lock(mutex, std::defer_lock);
		auto admitted = work.lock(lock);
		if (!admitted.succeeded()) {
			if (completedState) *completedState = phase.load();
			return admitted;
		}
		return performLocked(work, std::move(function), completedState);
	}
	int poison(int error = -ESTALE) { phase = ComponentState::Poisoned; return error; }
	int nativeDescriptor(const std::shared_ptr<Node>& node, FD& temporary, int& output) {
		if (!openImmutableObject) { output = node->fd(); return 0; }
		int error = openImmutableObject(node->key, false, temporary);
		if (error) return poison(error);
		if (temporary.fd() < 0) return poison(-EBADF);
		output = temporary.fd(); return 0;
	}
	int reference(const RecordedReference& value, std::shared_ptr<Node>& output) {
		if (!value._reference || value._reference->owner.get() != this) return -EBADF;
		if (!record(snapshot, value._reference->node->key)) return poison();
		output = value._reference->node; return 0;
	}
	std::shared_ptr<AuthorityReference> makeReference(const std::shared_ptr<Node>& node, FD data = FD(), DataAccess access = DataAccess::Read) {
		auto reference = std::make_shared<AuthorityReference>(shared_from_this(), node, std::move(data), access);
		issuedReference = true;
		return reference;
	}
	NativeWorkOutcome issueReference(const NativeWorkContext& work, const std::shared_ptr<Node>& node,
		RecordedReference& output, FD data = FD(), DataAccess access = DataAccess::Read) {
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		auto reference = std::make_shared<AuthorityReference>(shared_from_this(), node, std::move(data), access);
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		// A stopped candidate releases its temporary count and native owner.
		// Mark issuance only with publication, never for an abandoned candidate.
		issuedReference = true;
		output._reference = std::move(reference);
		return {};
	}
	int capture(int borrowed, std::shared_ptr<Node>& output) {
		FD owned(fcntl(borrowed, F_DUPFD_CLOEXEC, 0)); if (owned.fd() < 0) return -errno;
		struct stat state{}; if (fstat(owned.fd(), &state) < 0) return -errno;
		Kind kind; int error = nativeKind(state.st_mode, kind); if (error) return error;
		if (kind == Kind::Directory) {
			FD readableDirectory(openat(owned.fd(), ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
			if (readableDirectory.fd() < 0) return -errno;
			owned = std::move(readableDirectory);
		}
		Key key; uint64_t mount;
		error = captureKey(owned.fd(), configuration.volume, configuration.generation, configuration.handleProfile, key, mount); if (error) return error;
		if (mountId && mount != mountId) return -EXDEV;
		auto node = std::make_shared<Node>(); node->key = std::move(key); node->kind = kind;
		if (revalidateImage) {
			auto retained = imagePins.find(node->key);
			if (retained == imagePins.end() || !retained->second) return -ESTALE;
			struct stat pinned{};
			if (fstat(retained->second->descriptor(), &pinned) < 0) return -errno;
			if (!sameFile(state, pinned) || (state.st_mode & S_IFMT) != (pinned.st_mode & S_IFMT)) return -ESTALE;
			node->generationPin = retained->second;
		} else node->descriptor = std::move(owned);
		output = std::move(node); return 0;
	}
	int scan(const std::shared_ptr<Node>& directory, const std::string& path, unsigned depth,
		Nodes& found, Paths& paths, std::vector<Edge>& edges) {
		if (depth > maxDepth || found.size() > maxObjects) return -E2BIG;
		std::vector<std::string> children; int error = names(directory->fd(), children); if (error) return error;
		for (const auto& name : children) {
			if (!validName(name) || edges.size() == maxEdges) return -E2BIG;
			std::string childPath = path.empty() ? name : path + "/" + name;
			if (childPath.size() > maxRelativePathBytes) return -ENAMETOOLONG;
			FD fd(openat(directory->fd(), name.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
			if (fd.fd() < 0) return -errno;
			std::shared_ptr<Node> child; error = capture(fd.fd(), child); if (error) return error;
			auto existing = found.find(child->key);
			if (existing != found.end() && (child->kind == Kind::Directory || existing->second->kind != child->kind)) return -ELOOP;
			if (existing == found.end()) found.emplace(child->key, child);
			if (found.size() > maxObjects) return -E2BIG;
			paths.emplace(childPath, child->key); edges.push_back({directory->key, name, child->key});
			if (child->kind == Kind::Directory && (error = scan(child, childPath, depth + 1, found, paths, edges))) return error;
		}
		return 0;
	}
	int ancestry(const Key& directory, const OperationCredentials& credentials, bool real) {
		Key cursor = directory;
		for (unsigned depth = 0; depth <= maxDepth; ++depth) {
			auto* value = record(snapshot, cursor); if (!value || value->metadata.kind != Kind::Directory) return -ENOTDIR;
			if (!value->logicalLinks) return -ENOENT;
			int error = permission(value->metadata, credentials, X_OK, real); if (error) return error;
			if (cursor == snapshot.root) return 0;
			auto* parent = parentEdge(snapshot, cursor); if (!parent) return poison();
			cursor = parent->parent;
		}
		return poison(-ELOOP);
	}
	int resolve(const std::shared_ptr<Node>& directory, const std::string& name, std::shared_ptr<Node>& output) {
		if (!validName(name)) return -EINVAL;
		if (directory->kind != Kind::Directory) return -ENOTDIR;
		return resolveEdge(directory, name, edge(snapshot, directory->key, name), output);
	}
	// The caller holds the authority lock. Reuse a known edge while walking
	// the snapshot so validating N hard links does not require N table scans.
	int resolveEdge(const std::shared_ptr<Node>& directory, const std::string& name,
		const Edge* expected, std::shared_ptr<Node>& output) {
		FD parent; int descriptor;
		int error = nativeDescriptor(directory, parent, descriptor); if (error) return error;
		FD fd(openat(descriptor, name.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
		if (fd.fd() < 0) return errno == ENOENT && expected ? poison() : -errno;
		std::shared_ptr<Node> actual; error = capture(fd.fd(), actual); if (error) return poison(error);
		if (!expected || actual->key != expected->target) return poison();
		auto retained = nodes.find(actual->key);
		if (retained == nodes.end() || retained->second->kind != actual->kind) return poison();
		output = retained->second; return 0;
	}
	int parent(const RecordedReference& referenceValue, const OperationCredentials& credentials, bool mutation,
		std::shared_ptr<Node>& output, bool real = false) {
		if (!validCredentials(credentials)) return -EINVAL;
		int error = reference(referenceValue, output); if (error) return error;
		if (output->kind != Kind::Directory) return -ENOTDIR;
		if (mutation && configuration.readOnly) return -EROFS;
		error = ancestry(output->key, credentials, real); if (error) return error;
		return mutation ? permission(record(snapshot, output->key)->metadata, credentials, W_OK | X_OK, false) : 0;
	}
	int retainedDirectory(const RecordedReference& value, const OperationCredentials& credentials,
		CredentialBasis basis, std::shared_ptr<Node>& output) {
		if (!validCredentials(credentials) || !validBasis(basis)) return -EINVAL;
		int error = reference(value, output); if (error) return error;
		if (output->kind != Kind::Directory) return -ENOTDIR;
		error = permission(record(snapshot, output->key)->metadata, credentials, X_OK, basis == CredentialBasis::Real);
		if (error) return error;
		FD temporary; int descriptor;
		error = nativeDescriptor(output, temporary, descriptor); if (error) return error;
		return syscall(SYS_faccessat2, descriptor, "", X_OK, AT_EMPTY_PATH | AT_EACCESS) < 0 ? -errno : 0;
	}
	int namespaceParent(const RecordedReference& value, const OperationCredentials& credentials,
		bool mutation, bool retained, std::shared_ptr<Node>& output) {
		if (!retained) return parent(value, credentials, mutation, output);
		int error = retainedDirectory(value, credentials, CredentialBasis::Effective, output); if (error) return error;
		if (!mutation) return 0;
		if (configuration.readOnly) return -EROFS;
		const auto& entry = *record(snapshot, output->key);
		if (!entry.logicalLinks) return -ENOENT;
		return permission(entry.metadata, credentials, W_OK | X_OK, false);
	}
	int selected(const std::shared_ptr<Node>& directory, const std::string& name,
		const RecordedReference* expected, std::shared_ptr<Node>& output) {
		std::shared_ptr<Node> pinned;
		if (expected && *expected) {
			int error = reference(*expected, pinned); if (error) return error;
		}
		int error = resolve(directory, name, output);
		if (error && error != -ENOENT) return error;
		if (expected && (bool(pinned) != bool(output) || (pinned && pinned->key != output->key))) return -ESTALE;
		return error;
	}
	int accessNode(const std::shared_ptr<Node>& node, const OperationCredentials& credentials, int mask,
		CredentialBasis basis = CredentialBasis::Real, bool literalSymlink = false) {
		if (node->kind == Kind::Symlink && !literalSymlink) return -EOPNOTSUPP;
		if ((mask & W_OK) && configuration.readOnly) return -EROFS;
		int error = permission(record(snapshot, node->key)->metadata, credentials, mask, basis == CredentialBasis::Real); if (error) return error;
		// Guest permission cannot grant native rights to the ordinary process.
		FD temporary; int descriptor;
		error = nativeDescriptor(node, temporary, descriptor); if (error) return error;
		const int flags = AT_EMPTY_PATH | AT_EACCESS | (literalSymlink ? AT_SYMLINK_NOFOLLOW : 0);
		return syscall(SYS_faccessat2, descriptor, "", mask, flags) < 0 ? -errno : 0;
	}
	int openNode(const std::shared_ptr<Node>& directory, const std::string& name, const std::shared_ptr<Node>& node,
		const OperationCredentials& credentials, DataAccess access, RecordedReference& output) {
		return openNode(NativeWorkContext(), directory, name, node, credentials, access, output).error;
	}
	NativeWorkOutcome openNode(const NativeWorkContext& work, const std::shared_ptr<Node>& directory,
		const std::string& name, const std::shared_ptr<Node>& node, const OperationCredentials& credentials,
		DataAccess access, RecordedReference& output) {
		if (node->kind != Kind::Regular) return {node->kind == Kind::Symlink ? -EOPNOTSUPP : -EISDIR};
		if (writable(access) && configuration.readOnly) return {-EROFS};
		int mask = (readable(access) ? R_OK : 0) | (writable(access) ? W_OK : 0);
		int error = permission(record(snapshot, node->key)->metadata, credentials, mask, false); if (error) return {error};
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		int mode = access == DataAccess::Read ? O_RDONLY : access == DataAccess::Write ? O_WRONLY : O_RDWR;
		FD parent; int descriptor;
		error = nativeDescriptor(directory, parent, descriptor); if (error) return {error};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		FD data(openat(descriptor, name.c_str(), mode | O_NOFOLLOW | O_CLOEXEC));
		if (data.fd() < 0) return {-errno};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		Key actual; uint64_t mount;
		error = captureKey(data.fd(), configuration.volume, configuration.generation, configuration.handleProfile, actual, mount);
		if (error || actual != node->key || mount != mountId) return {poison(error ? error : -ESTALE)};
		// A writable open can copy up just one name. Before issuing the data
		// reference, verify each recorded name against the same full object
		// key. Native link counts can include private backing links.
		if (writable(access) && record(snapshot, node->key)->logicalLinks > 1) {
			for (const auto& link : snapshot.edges) {
				if (link.target != node->key) continue;
				outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
				auto anchor = nodes.find(link.parent);
				if (anchor == nodes.end() || anchor->second->kind != Kind::Directory) return {poison()};
				std::shared_ptr<Node> sibling;
				error = resolveEdge(anchor->second, link.name, &link, sibling);
				if (error) return {error};
			}
		}
		return issueReference(work, node, output, std::move(data), access);
	}
	int sticky(const std::shared_ptr<Node>& directory, const std::shared_ptr<Node>& target, const OperationCredentials& credentials) {
		const auto& parent = record(snapshot, directory->key)->metadata;
		return !(parent.mode & 01000) || !credentials.effectiveUid || credentials.effectiveUid == parent.uid ||
			credentials.effectiveUid == record(snapshot, target->key)->metadata.uid ? 0 : -EPERM;
	}
	int begin(Snapshot& next) {
		if (snapshot.sequence == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
		next = snapshot; next.sequence++; next.clean = false;
		return 0;
	}
	int nativeBegin() {
		mutating = true;
		return backing().fault(FaultPoint::BeforeNativeMutation);
	}
	int sync(int descriptor) {
		int error = backing().fault(FaultPoint::NativeSync); if (error) return error;
		return fsync(descriptor) < 0 ? -errno : 0;
	}
	int commit(Snapshot& next) {
		int error = backing().fault(FaultPoint::AfterNativeMutation); if (error) return error;
		if (int status = checkPrivateRoots()) return poison(status);
		account(next); error = backing().publish(next); if (error) return error;
		if (int status = checkPrivateRoots()) return poison(status);
		snapshot = std::move(next); return 0;
	}
};
AuthorityReference::AuthorityReference(std::shared_ptr<AuthorityState> ownerValue, std::shared_ptr<Node> nodeValue,
	FD descriptor, DataAccess accessValue): owner(std::move(ownerValue)), node(std::move(nodeValue)), data(std::move(descriptor)), access(accessValue) {
	++owner->issued;
}
AuthorityReference::~AuthorityReference() { --owner->issued; }

namespace {
int construct(int root, int stage, int store, const ComponentVolume& configuration,
	bool fresh, const std::vector<ExplicitSeed>* seeds, std::shared_ptr<Faults> faults, std::shared_ptr<AuthorityState>& output,
	const DevelopmentGenerationDigest* binding = nullptr,
	std::function<int(std::vector<Key>&, std::vector<std::shared_ptr<const Object>>&)> captureImagePins = {}, std::function<int()> revalidate = {},
	const WritableObjectPins* writablePins = nullptr, std::unique_ptr<Backend> writer = {},
	std::function<int(int,int)> privateRootProof = {},
	std::function<int(const Snapshot&, WritableObjectPins&)> capturePins = {}) {
	try {
		if (!validNativeHandleProfile(configuration.handleProfile) ||
			(configuration.readOnly && configuration.writableFileNumbers)) return -EINVAL;
		WritableObjectPins startupPins;
		if (capturePins) {
			if (!privateRootProof || writablePins) return -EINVAL;
			writablePins = &startupPins;
		}
		if (writablePins && !configuration.writableReporting) return -EINVAL;
		if (privateRootProof && !writer) return -EINVAL;
		if (writer && (store != -1 || faults || binding || configuration.readOnly ||
			!configuration.writableReporting || !writablePins)) return -EINVAL;
		if ((fresh && !seeds) || (binding && (!seeds || !configuration.readOnly || !captureImagePins || !revalidate)) ||
			(!binding && (captureImagePins || revalidate || (!fresh && seeds && !writablePins)))) return -EINVAL;
		if (!getuid() || getuid() != geteuid() || !getgid() || getgid() != getegid()) return -EPERM;
		auto state = std::make_shared<AuthorityState>(); state->configuration = configuration;
		state->protectedWriter = std::move(writer);
		state->privateRootProof = std::move(privateRootProof);
		if (configuration.writableReporting) {
			const auto& selection = *configuration.writableReporting;
			if (!configuration.writableFileNumbers || !selection.valid()) return -EINVAL;
			if (!writablePins) return -ENODATA;
			int error = GuestDeviceReservation::acquire(selection.device, state->guestNamespaceReservation);
			if (error) return error;
		}
		state->revalidateImage = std::move(revalidate);
		if (state->revalidateImage) { int error = state->revalidateImage(); if (error) return error; }
		int error = privateDirectory(root, state->rootDirectory); if (error) return error;
		error = privateDirectory(stage, state->stagingDirectory); if (error) return error;
		error = state->privateRootProof ? state->checkPrivateRoots() :
			distinctDirectories(state->rootDirectory.fd(), state->stagingDirectory.fd(), store, bool(state->protectedWriter));
		if (error) return error;
		std::vector<std::string> staged; error = names(state->stagingDirectory.fd(), staged); if (error) return error;
		if (!staged.empty()) return -EUCLEAN;
		// A persisted profile is a constraint on an explicit request, never an
		// instruction to choose or retry a native capture mode. Check it before
		// any handle encoding (which can itself have native side effects).
		if (!fresh) {
			if (!state->protectedWriter) { error = Store::openAt(store, false, std::move(faults), state->store); if (error) return error; }
			error = state->backing().read(state->snapshot); if (error) return error;
			if (!state->snapshot.clean) return -EUCLEAN;
			if (state->snapshot.handleProfile != configuration.handleProfile ||
				state->snapshot.writableFileNumbers != configuration.writableFileNumbers) return -ESTALE;
			if (state->snapshot.volume != configuration.volume || state->snapshot.generation != configuration.generation ||
				state->snapshot.readOnly != configuration.readOnly) return -ESTALE;
			if (binding) {
				if (!state->snapshot.developmentGeneration || *state->snapshot.developmentGeneration != *binding) return -ESTALE;
			} else if (state->snapshot.developmentGeneration) return -EOPNOTSUPP;
			if (state->snapshot.sequence == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
		}
		// Capture from the same checked snapshot that will be compared
		// against the independent backing scan. Never reread the writer.
		if (capturePins) {
			error = capturePins(state->snapshot, startupPins);
			if (error) return error;
		}
		std::vector<Key> expectedKeys;
		if (captureImagePins) {
			std::vector<std::shared_ptr<const Object>> pins;
			error = captureImagePins(expectedKeys, pins); if (error) return error;
			if (expectedKeys.size() != seeds->size() || pins.size() != expectedKeys.size()) return -EINVAL;
			for (size_t index = 0; index < pins.size(); ++index) {
				if (!pins[index]) return -EINVAL;
				state->imagePins.emplace(expectedKeys[index], std::move(pins[index]));
			}
		}
		Key rootKey, stageKey; uint64_t stageMount;
		error = captureKey(state->rootDirectory.fd(), configuration.volume, configuration.generation, configuration.handleProfile, rootKey, state->mountId); if (error) return error;
		error = captureKey(state->stagingDirectory.fd(), configuration.volume, configuration.generation, configuration.handleProfile, stageKey, stageMount); if (error) return error;
		if (stageMount != state->mountId || stageKey == rootKey) return -EXDEV;
		if (fresh && !state->protectedWriter) { error = Store::openAt(store, true, std::move(faults), state->store); if (error) return error; }
		std::shared_ptr<Node> rootNode; error = state->capture(state->rootDirectory.fd(), rootNode); if (error) return error;
		if (rootNode->key != rootKey) return -ESTALE;
		state->nodes.emplace(rootNode->key, rootNode); Paths paths{{"", rootNode->key}};
		std::vector<Edge> edges; error = state->scan(rootNode, "", 0, state->nodes, paths, edges); if (error) return error;
		std::sort(edges.begin(), edges.end());
		if (writablePins) {
			if (writablePins->size() != paths.size()) return -ENODATA;
			for (const auto& path : paths) {
				auto pin = writablePins->find(path.first);
				if (pin == writablePins->end() || !pin->second) return -ENODATA;
				Key expected; uint64_t mount;
				error = captureKey(pin->second->descriptor(), configuration.volume, configuration.generation,
					configuration.handleProfile, expected, mount);
				if (error) return error;
				if (mount != state->mountId) return -EXDEV;
				if (expected != path.second) return -ESTALE;
			}
		}
		std::map<Key, Metadata> metadata;
		if (seeds) {
			if (seeds->size() != paths.size() || seeds->empty()) return -ENODATA;
			std::set<std::string> declared;
			size_t index = 0;
			for (const auto& seed : *seeds) {
				auto found = paths.find(seed.path);
				if (found == paths.end() || !declared.insert(seed.path).second || seed.metadata.kind != state->nodes.at(found->second)->kind) return -EINVAL;
				if (binding && expectedKeys[index] != found->second) return -ESTALE;
				++index;
				auto inserted = metadata.emplace(found->second, seed.metadata);
				if (!inserted.second && !(inserted.first->second == seed.metadata)) return -EINVAL;
			}
		}
		if (fresh) {
			state->snapshot.volume = configuration.volume; state->snapshot.generation = configuration.generation;
			state->snapshot.handleProfile = configuration.handleProfile;
			if (binding) state->snapshot.developmentGeneration = *binding;
			state->snapshot.root = rootNode->key; state->snapshot.sequence = 1; state->snapshot.readOnly = configuration.readOnly;
			state->snapshot.writableFileNumbers = configuration.writableFileNumbers;
			uint64_t number = 0;
			for (const auto& value : metadata) {
				if (configuration.writableFileNumbers) ++number;
				state->snapshot.records.push_back({value.first, value.second, 0, number});
			}
			state->snapshot.edges = std::move(edges); account(state->snapshot);
		} else {
			const auto& snapshot = state->snapshot;
			if (snapshot.volume != configuration.volume || snapshot.generation != configuration.generation ||
				snapshot.readOnly != configuration.readOnly || snapshot.root != rootNode->key || snapshot.edges != edges ||
				snapshot.records.size() != state->nodes.size()) return -ESTALE;
			for (const auto& value : snapshot.records) {
				auto found = state->nodes.find(value.key);
				if (found == state->nodes.end() || value.metadata.kind != found->second->kind) return -ESTALE;
				if (seeds) {
					auto expected = metadata.find(value.key);
					if (expected == metadata.end() || !(expected->second == value.metadata)) return -ESTALE;
				}
			}
			state->snapshot.sequence++; state->snapshot.clean = false;
		}
		// A persisted active session encloses every operation. Restart requires a
		// later successful orderly-close checkpoint, even if no operation ran.
		if (state->revalidateImage) { error = state->revalidateImage(); if (error) return error; }
		if (int status = state->checkPrivateRoots()) return status;
		error = state->backing().publish(state->snapshot); if (error) return error;
		if (int status = state->checkPrivateRoots()) return status;
		// A change after publication must not expose authority. Leave the active
		// checkpoint in place: generic resume refuses it, and no cleanup guesses
		// remove a caller-owned record file after the publication boundary.
		if (state->revalidateImage) { error = state->revalidateImage(); if (error) return error; }
		output = std::move(state); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
}

int FilesystemAuthority::constructDevelopmentBound(int root, int stage, int store, const ComponentVolume& volume,
	bool fresh, const std::vector<ExplicitSeed>& seeds, const Records::DevelopmentGenerationDigest& binding,
	std::function<int(std::vector<Records::Key>&, std::vector<std::shared_ptr<const Object>>&)> capturePins,
	std::function<int()> revalidate, std::shared_ptr<Records::Faults> faults, FilesystemAuthority& output) {
	if (output._state && output._state->phase != ComponentState::Closed) return -EBUSY;
	std::shared_ptr<AuthorityState> state;
	int error = construct(root, stage, store, volume, fresh, &seeds, std::move(faults), state, &binding,
		std::move(capturePins), std::move(revalidate));
	if (!error) output._state = std::move(state);
	return error;
}

int FilesystemAuthority::constructImmutableBound(const Snapshot& snapshot, uint64_t mountId,
	std::function<int(const Key&, bool, FD&)> openObject,
	std::function<int(const Key&, ImmutablePayload&)> payload,
	std::function<int()> confinement, FilesystemAuthority& output,
	std::optional<ReadonlyGuestReportingSelection> reporting) {
	if (output._state && output._state->phase != ComponentState::Closed) return -EBUSY;
	try {
		if (!snapshot.readOnly || snapshot.handleProfile != NativeHandleProfile::IdentityOnly ||
			snapshot.developmentGeneration || !mountId || !openObject || !payload || !confinement ||
			(reporting && !reporting->valid())) return -EINVAL;
		int error = validate(snapshot); if (error) return error;
		error = confinement(); if (error) return error;
		std::shared_ptr<GuestDeviceReservation> namespaceReservation;
		if (reporting) {
			error = GuestDeviceReservation::acquire(reporting->device, namespaceReservation);
			if (error) return error;
		}
		auto state = std::make_shared<AuthorityState>();
		state->configuration = {snapshot.volume, snapshot.generation, true, NativeHandleProfile::IdentityOnly};
		if (reporting) {
			state->readOnlyGuestDevice = reporting->device;
			state->readOnlyGuestStatPolicy = reporting->policy;
			state->guestNamespaceReservation = std::move(namespaceReservation);
		}
		state->snapshot = snapshot; state->mountId = mountId;
		state->openImmutableObject = std::move(openObject);
		state->immutablePayload = std::move(payload);
		state->immutableConfinement = std::move(confinement);
		for (const auto& value : snapshot.records) {
			auto node = std::make_shared<Node>(); node->key = value.key; node->kind = value.metadata.kind;
			state->nodes.emplace(node->key, std::move(node));
		}
		// Recheck the retained mount before publishing the component. Individual
		// operations verify their selected native objects without retaining a
		// descriptor for every declaration or creating a mutable record store.
		FD root;
		error = state->openImmutableObject(snapshot.root, false, root); if (error) return error;
		Key observed; uint64_t observedMount;
		error = captureKey(root.fd(), snapshot.volume, snapshot.generation,
			NativeHandleProfile::IdentityOnly, observed, observedMount); if (error) return error;
		if (observed != snapshot.root || observedMount != mountId) return -ESTALE;
		error = state->immutableConfinement(); if (error) return error;
		output._state = std::move(state); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int FilesystemAuthority::seedDevelopment(int root, int stage, int store, const ComponentVolume& volume,
	const std::vector<ExplicitSeed>& seeds, std::shared_ptr<Faults> faults, FilesystemAuthority& output,
	const WritableObjectPins* pins) {
	if (output._state && output._state->phase != ComponentState::Closed) return -EBUSY;
	std::shared_ptr<AuthorityState> state; int error = construct(root, stage, store, volume, true, &seeds, std::move(faults), state, nullptr, {}, {}, pins);
	if (!error) output._state = std::move(state);
	return error;
}
int FilesystemAuthority::resumeDevelopment(int root, int stage, int store, const ComponentVolume& volume,
	std::shared_ptr<Faults> faults, FilesystemAuthority& output,
	const WritableObjectPins* pins, const std::vector<ExplicitSeed>* expected) {
	if (output._state && output._state->phase != ComponentState::Closed) return -EBUSY;
	std::shared_ptr<AuthorityState> state; int error = construct(root, stage, store, volume, false, expected, std::move(faults), state, nullptr, {}, {}, pins);
	if (!error) output._state = std::move(state);
	return error;
}
int FilesystemAuthority::seedProtectedBackend(int root, int stage, std::unique_ptr<Backend> writer,
	const ComponentVolume& volume, const std::vector<ExplicitSeed>& seeds, const WritableObjectPins& pins,
	FilesystemAuthority& output) {
	if (!writer) return -EINVAL;
	if (output._state && output._state->phase != ComponentState::Closed) return -EBUSY;
	std::shared_ptr<AuthorityState> state;
	int error = construct(root, stage, -1, volume, true, &seeds, {}, state, nullptr, {}, {}, &pins, std::move(writer));
	if (!error) output._state = std::move(state);
	return error;
}
int FilesystemAuthority::resumeProtectedBackend(int root, int stage, std::unique_ptr<Backend> writer,
	const ComponentVolume& volume, const WritableObjectPins& pins, FilesystemAuthority& output) {
	if (!writer) return -EINVAL;
	if (output._state && output._state->phase != ComponentState::Closed) return -EBUSY;
	std::shared_ptr<AuthorityState> state;
	int error = construct(root, stage, -1, volume, false, nullptr, {}, state, nullptr, {}, {}, &pins, std::move(writer));
	if (!error) output._state = std::move(state);
	return error;
}
int FilesystemAuthority::joinStartupBackend(int data, int stage, std::unique_ptr<Records::Backend> writer,
	const ComponentVolume& volume, const std::vector<ExplicitSeed>* seed,
	std::function<int(const Records::Snapshot&, WritableObjectPins&)> capturePins,
	std::function<int(int,int)> rootProof, FilesystemAuthority& output) {
	if (!writer || !rootProof || !capturePins) return -EINVAL;
	if (output._state && output._state->phase != ComponentState::Closed) return -EBUSY;
	std::shared_ptr<AuthorityState> state;
	int error = construct(data, stage, -1, volume, seed != nullptr, seed, {}, state,
		nullptr, {}, {}, nullptr, std::move(writer), std::move(rootProof), std::move(capturePins));
	if (!error) output._state = std::move(state);
	return error;
}
int FilesystemAuthority::productionActivationStatus() noexcept { return -EOPNOTSUPP; }
int FilesystemAuthority::validateReadonlyGuestDevice(int32_t device) {
	return GuestDeviceDetail::nativeMountDeviceCollision(device);
}
ComponentState FilesystemAuthority::state() const noexcept { return _state ? _state->phase.load() : ComponentState::Closed; }
CloseStatus FilesystemAuthority::closeStatus() const noexcept { return _state ? _state->closeState.load() : CloseStatus::NotAttempted; }

int FilesystemAuthority::bindReadonlyGuestDevice(int32_t device, std::optional<ReadonlyGuestStatPolicy> policy) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!_state->configuration.readOnly) return -EOPNOTSUPP;
		if (!device || (policy && policy->source != ReadonlyGuestStatSource::BackingObservation)) return -EINVAL;
		if (_state->readOnlyGuestDevice && *_state->readOnlyGuestDevice != device) return -EBUSY;
		if (_state->readOnlyGuestStatPolicy && policy && !(*_state->readOnlyGuestStatPolicy == *policy)) return -EBUSY;
		const bool newDevice = !_state->readOnlyGuestDevice;
		const bool newPolicy = policy && !_state->readOnlyGuestStatPolicy;
		if ((newDevice || newPolicy) && _state->issuedReference) return -EBUSY;
		if (newDevice) _state->readOnlyGuestDevice = device;
		if (newPolicy) _state->readOnlyGuestStatPolicy = policy;
		return 0;
	});
}

bool RecordedReference::sameObject(const RecordedReference& other) const noexcept {
	return _reference && other._reference && _reference->owner == other._reference->owner &&
		_reference->node == other._reference->node;
}

bool FilesystemAuthority::owns(const RecordedReference& object) const noexcept {
	return object._reference && object._reference->owner == _state;
}

int FilesystemAuthority::startupKey(const std::vector<std::string>& components,
	const VolumeId& volume, const GenerationId& generation, Key& output) const {
	if (!_state) return -EBADF;
	if (components.size() > maxDepth) return -ENAMETOOLONG;
	return _state->perform([&] {
		const bool data = components.empty();
		if (data && (!_state->protectedWriter || !_state->privateRootProof)) return -EPERM;
		auto& inventory = _state->snapshot;
		if (inventory.readOnly == data || inventory.volume != volume || inventory.generation != generation)
			return -ESTALE;
		const Key* key = &inventory.root;
		for (const auto& name : components) {
			if (!validName(name)) return -EINVAL;
			const auto* child = edge(inventory, *key, name);
			if (!child) return -ENOENT;
			const auto* entry = record(inventory, child->target);
			if (!entry || entry->metadata.kind != Kind::Directory) return -ENOTDIR;
			key = &entry->key;
		}
		output = *key;
		return 0;
	});
}

int FilesystemAuthority::validateMountPoint(const RecordedReference& covered, const FilesystemAuthority& writable) {
	if (!_state || !writable._state) return -EBADF;
	// A retained root keeps the writer alive. Never nest the two volume locks.
	bool requireProtected = false;
	int error = _state->perform([&] {
		std::shared_ptr<Node> node;
		if (int result = _state->reference(covered, node)) return result;
		if (!_state->configuration.readOnly || !_state->readOnlyGuestDevice) return -EOPNOTSUPP;
		if (node->kind != Kind::Directory) return -ENOTDIR;
		if (node->key == _state->snapshot.root) return -EBUSY;
		if (hasChildren(_state->snapshot, node->key)) return -ENOTEMPTY;
		requireProtected = bool(_state->immutableConfinement);
		return 0;
	});
	if (error) return error;
	return writable._state->perform([&] {
		const auto& config = writable._state->configuration;
		if (config.readOnly || !config.writableReporting) return -EOPNOTSUPP;
		if (config.volume == _state->configuration.volume ||
			config.writableReporting->device == *_state->readOnlyGuestDevice) return -EBUSY;
		if (requireProtected && (!writable._state->protectedWriter || !writable._state->privateRootProof))
			return -EPERM;
		return 0;
	});
}

int FilesystemAuthority::root(RecordedReference& output) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		auto value = _state->makeReference(_state->nodes.at(_state->snapshot.root));
		output._reference = std::move(value); return 0;
	});
}
int FilesystemAuthority::lookup(const RecordedReference& directory, const std::string& name,
	const OperationCredentials& credentials, RecordedReference& output) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		std::shared_ptr<Node> parent, object;
		int error = _state->parent(directory, credentials, false, parent); if (error) return error;
		error = _state->resolve(parent, name, object); if (error) return error;
		auto value = _state->makeReference(object); output._reference = std::move(value); return 0;
	});
}
// Birth time is optional even on a successful native statx. Use the held
// descriptor, and never substitute ctime or a synthetic epoch. This separate
// observation does not promise an atomic snapshot with the preceding fstat.
static void observeBirthTime(int descriptor, BackingStatObservations& backing) {
#if defined(SYS_statx) && defined(STATX_BTIME) && defined(AT_EMPTY_PATH)
	struct statx observed{};
	if (syscall(SYS_statx, descriptor, "", AT_EMPTY_PATH, STATX_BTIME, &observed) < 0) {
		backing.birthStatus = -errno;
		return;
	}
	if (!(observed.stx_mask & STATX_BTIME)) {
		backing.birthStatus = -ENODATA;
		return;
	}
	if (observed.stx_btime.tv_nsec >= 1000000000u) {
		backing.birthStatus = -EIO;
		return;
	}
	backing.birthTime = BackingTimestamp{observed.stx_btime.tv_sec, observed.stx_btime.tv_nsec};
	backing.birthStatus = 0;
#else
	(void)descriptor;
	backing.birthStatus = -EOPNOTSUPP;
#endif
}

int FilesystemAuthority::status(const RecordedReference& object, RecordedStatus& output) {
	return status(NativeWorkContext(), object, output).error;
}
NativeWorkOutcome FilesystemAuthority::status(const NativeWorkContext& work,
	const RecordedReference& object, RecordedStatus& output) {
	if (!_state) return {-EBADF};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		std::shared_ptr<Node> node; int error = _state->reference(object, node); if (error) return {error};
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		FD temporary; int descriptor;
		error = _state->nativeDescriptor(node, temporary, descriptor); if (error) return {error};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		struct stat native{}; if (fstat(descriptor, &native) < 0) return {-errno};
		Kind kind; error = nativeKind(native.st_mode, kind);
		if (error || kind != node->kind || native.st_size < 0) return {_state->poison()};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		const auto& value = *record(_state->snapshot, node->key);
		// Preserve the observation we already made on this verified object.
		// Keep its timestamps/allocation separate from the guest record.
		BackingStatObservations backing{
			{native.st_atim.tv_sec, native.st_atim.tv_nsec},
			{native.st_mtim.tv_sec, native.st_mtim.tv_nsec},
			{native.st_ctim.tv_sec, native.st_ctim.tv_nsec},
			native.st_blocks, native.st_blksize};
		if (_state->readOnlyGuestStatPolicy || _state->configuration.writableReporting)
			observeBirthTime(descriptor, backing);
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		RecordedStatus candidate{node->key, value.metadata, value.logicalLinks,
			static_cast<uint64_t>(native.st_size), backing};
		if (_state->configuration.writableFileNumbers) {
			candidate.writableFileNumber = value.fileNumber;
			candidate.writableReporting = _state->configuration.writableReporting;
		}
		// Reuse the index in the validated, unchanged canonical read-only
		// vector under the existing authority lock. No separate identity table
		// or truncated hash of the opaque key.
		if (_state->configuration.readOnly) {
			candidate.readOnlyObjectOrdinal =
				static_cast<uint64_t>(&value - _state->snapshot.records.data()) + 1;
			if (_state->readOnlyGuestDevice)
				candidate.readOnlyGuestIdentity = ReadonlyGuestObjectIdentity{
					*_state->readOnlyGuestDevice, *candidate.readOnlyObjectOrdinal};
			candidate.readOnlyGuestStatPolicy = _state->readOnlyGuestStatPolicy;
		}
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		output = std::move(candidate); return {};
	});
}
int FilesystemAuthority::readlink(const RecordedReference& object, std::string& output) {
	return readlink(NativeWorkContext(), object, output).error;
}
NativeWorkOutcome FilesystemAuthority::readlink(const NativeWorkContext& work,
	const RecordedReference& object, std::string& output) {
	if (!_state) return {-EBADF};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		std::shared_ptr<Node> node; int error = _state->reference(object, node); if (error) return {error};
		if (node->kind != Kind::Symlink) return {-EINVAL};
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		FD temporary; int descriptor;
		error = _state->nativeDescriptor(node, temporary, descriptor); if (error) return {error};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		char bytes[4097]; ssize_t count = readlinkat(descriptor, "", bytes, sizeof(bytes));
		if (count < 0) return {-errno};
		if (static_cast<size_t>(count) == sizeof(bytes)) return {-ENAMETOOLONG};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		std::string candidate(bytes, count);
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		output = std::move(candidate); return {};
	});
}
int FilesystemAuthority::access(const RecordedReference& directory, const std::string& name,
	const OperationCredentials& credentials, int mask) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if ((mask & ~7) || !validCredentials(credentials)) return -EINVAL;
		std::shared_ptr<Node> parent, node;
		int error = _state->parent(directory, credentials, false, parent, true); if (error) return error;
		error = _state->resolve(parent, name, node); if (error) return error;
		return _state->accessNode(node, credentials, mask);
	});
}
int FilesystemAuthority::open(const RecordedReference& directory, const std::string& name,
	const OperationCredentials& credentials, DataAccess accessValue, RecordedReference& output) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!validAccess(accessValue)) return -EINVAL;
		std::shared_ptr<Node> parent, node;
		int error = _state->parent(directory, credentials, false, parent); if (error) return error;
		error = _state->resolve(parent, name, node); if (error) return error;
		return _state->openNode(parent, name, node, credentials, accessValue, output);
	});
}
int FilesystemAuthority::searchRetainedDirectory(const RecordedReference& directory,
	const OperationCredentials& credentials, CredentialBasis basis) {
	return searchRetainedDirectory(NativeWorkContext(), directory, credentials, basis).error;
}
NativeWorkOutcome FilesystemAuthority::searchRetainedDirectory(const NativeWorkContext& work,
	const RecordedReference& directory, const OperationCredentials& credentials, CredentialBasis basis) {
	if (!_state) return {-EBADF};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		std::shared_ptr<Node> node;
		int error = _state->retainedDirectory(directory, credentials, basis, node); if (error) return {error};
		return work.checkpoint();
	});
}
int FilesystemAuthority::parentRetainedDirectory(const RecordedReference& directory,
	const OperationCredentials& credentials, CredentialBasis basis, RecordedReference& output) {
	return parentRetainedDirectory(NativeWorkContext(), directory, credentials, basis, output).error;
}
NativeWorkOutcome FilesystemAuthority::parentRetainedDirectory(const NativeWorkContext& work,
	const RecordedReference& directory, const OperationCredentials& credentials, CredentialBasis basis,
	RecordedReference& output) {
	if (!_state) return {-EBADF};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		std::shared_ptr<Node> node;
		int error = _state->retainedDirectory(directory, credentials, basis, node); if (error) return {error};
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		if (node->key != _state->snapshot.root) {
			// Removed directories retain their object, but the record graph does
			// not retain their former parent. Do not invent a parent or use root.
			if (!record(_state->snapshot, node->key)->logicalLinks) return {-EOPNOTSUPP};
			auto* parent = parentEdge(_state->snapshot, node->key); if (!parent) return {_state->poison()};
			auto found = _state->nodes.find(parent->parent);
			if (found == _state->nodes.end() || found->second->kind != Kind::Directory) return {_state->poison()};
			outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
			FD temporary; int descriptor;
			error = _state->nativeDescriptor(node, temporary, descriptor); if (error) return {error};
			outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
			FD native(openat(descriptor, "..", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
			if (native.fd() < 0) return {-errno};
			outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
			std::shared_ptr<Node> actual; error = _state->capture(native.fd(), actual); if (error) return {_state->poison(error)};
			if (actual->key != found->second->key) return {_state->poison()};
			node = found->second;
		}
		return _state->issueReference(work, node, output);
	});
}
int FilesystemAuthority::openDirectoryRetained(const RecordedReference& directory,
	const OperationCredentials& credentials, RecordedReference& output) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!validCredentials(credentials)) return -EINVAL;
		std::shared_ptr<Node> node;
		int error = _state->reference(directory, node); if (error) return error;
		if (node->kind != Kind::Directory) return -ENOTDIR;
		// Public open uses effective IDs. An access query grants no retained
		// data or directory-read permission, regardless of its credential basis.
		error = permission(record(_state->snapshot, node->key)->metadata, credentials, R_OK, false);
		if (error) return error;
		FD temporary; int descriptor;
		error = _state->nativeDescriptor(node, temporary, descriptor); if (error) return error;
		if (syscall(SYS_faccessat2, descriptor, "", R_OK, AT_EMPTY_PATH | AT_EACCESS) < 0) return -errno;
		auto value = _state->makeReference(node);
		output._reference = std::move(value);
		return 0;
	});
}

int FilesystemAuthority::directoryPath(const RecordedReference& directory, size_t capacity, std::string& output) {
	if (!_state) return -EBADF;
	if (!capacity || capacity > maxRelativePathBytes + 2) return -EINVAL;
	return _state->perform([&] {
		std::shared_ptr<Node> node;
		int error = _state->reference(directory, node); if (error) return error;
		if (node->kind != Kind::Directory) return -ENOTDIR;
		std::vector<const Edge*> parents;
		Key cursor = node->key;
		while (cursor != _state->snapshot.root) {
			const auto* current = record(_state->snapshot, cursor);
			if (!current || current->metadata.kind != Kind::Directory) return _state->poison();
			if (!current->logicalLinks) return -ENOENT;
			if (parents.size() >= maxDepth) return _state->poison(-ELOOP);
			const auto* parent = parentEdge(_state->snapshot, cursor);
			if (!parent || !validName(parent->name)) return _state->poison();
			parents.push_back(parent);
			cursor = parent->parent;
		}
		std::string candidate = "/";
		for (auto parent = parents.rbegin(); parent != parents.rend(); ++parent) {
			if (candidate.size() > 1) candidate += '/';
			candidate += (*parent)->name;
			if (candidate.size() >= capacity) return -ENAMETOOLONG;
		}
		if (candidate.size() >= capacity) return -ENAMETOOLONG;
		// Check the graph's actual retained names under this same authority
		// lock. No host pathname, input spelling or independently sampled cwd
		// is used to report the selected object.
		auto root = _state->nodes.find(_state->snapshot.root);
		if (root == _state->nodes.end()) return _state->poison();
		auto actual = root->second;
		for (auto parent = parents.rbegin(); parent != parents.rend(); ++parent) {
			std::shared_ptr<Node> child;
			error = _state->resolve(actual, (*parent)->name, child); if (error) return error;
			if (child->key != (*parent)->target) return _state->poison();
			actual = std::move(child);
		}
		if (actual->key != node->key) return _state->poison();
		output.swap(candidate);
		return 0;
	});
}

int FilesystemAuthority::directoryEntries(const RecordedReference& directory, uint64_t position, size_t limit,
	std::vector<ReadonlyDirectoryEntry>& output, uint64_t& total) {
	return directoryEntries(NativeWorkContext(), directory, position, limit, output, total).error;
}

NativeWorkOutcome FilesystemAuthority::directoryEntries(const NativeWorkContext& work,
	const RecordedReference& directory, uint64_t position, size_t limit,
	std::vector<ReadonlyDirectoryEntry>& output, uint64_t& total) {
	if (!_state) return {-EBADF};
	if (limit > maxEdges + 2) return {-EINVAL};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		std::shared_ptr<Node> node;
		int error = _state->reference(directory, node); if (error) return {error};
		if (node->kind != Kind::Directory) return {-ENOTDIR};
		if (!_state->configuration.readOnly || !_state->snapshot.readOnly) return {-EOPNOTSUPP};
		if (!_state->readOnlyGuestDevice) return {-ENODATA};
		const auto* self = record(_state->snapshot, node->key);
		const auto* parent = self;
		if (node->key != _state->snapshot.root) {
			const auto* link = parentEdge(_state->snapshot, node->key);
			if (!link || !(parent = record(_state->snapshot, link->parent)) ||
				parent->metadata.kind != Kind::Directory) return {_state->poison()};
		}
		uint64_t count = 2;
		for (const auto& link : _state->snapshot.edges) {
			auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
			if (link.parent == node->key) ++count;
		}
		if (position > count) return {-EINVAL};
		std::vector<ReadonlyDirectoryEntry> candidate;
		candidate.reserve(std::min<uint64_t>(limit, count - position));
		uint64_t index = 0;
		auto append = [&](const Record& value, const std::string& name) {
			if (index++ < position || candidate.size() == limit) return;
			candidate.push_back({static_cast<uint64_t>(&value - _state->snapshot.records.data()) + 1,
				value.metadata.kind, name});
		};
		append(*self, "."); append(*parent, "..");
		for (const auto& link : _state->snapshot.edges) {
			auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
			if (link.parent != node->key) continue;
			const auto* child = record(_state->snapshot, link.target);
			if (!child || !validName(link.name)) return {_state->poison()};
			append(*child, link.name);
		}
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		total = count;
		output.swap(candidate);
		return {};
	});
}

int FilesystemAuthority::filesystemStatus(const RecordedReference& object, darling_recorded_statfs& output) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		std::shared_ptr<Node> node;
		int error = _state->reference(object, node); if (error) return error;
		if (!_state->configuration.readOnly || !_state->snapshot.readOnly) return -EOPNOTSUPP;
		if (!_state->readOnlyGuestDevice) return -ENODATA;
		darling_recorded_statfs candidate{};
		candidate.present = DARLING_RECORDED_STATFS_REQUIRED | DARLING_RECORDED_STATFS_FILES;
		candidate.files = _state->snapshot.records.size();
		candidate.fsid0 = *_state->readOnlyGuestDevice;
		candidate.flags = DARLING_RECORDED_STATFS_READONLY;
		const char type[] = "recorded", mount[] = "/", source[] = "recorded:";
		candidate.type_name_length = sizeof(type);
		std::memcpy(candidate.type_name, type, sizeof(type));
		candidate.mount_name_length = sizeof(mount);
		std::memcpy(candidate.mount_name, mount, sizeof(mount));
		std::memcpy(candidate.source_name, source, sizeof(source) - 1);
		const char hex[] = "0123456789abcdef";
		size_t index = sizeof(source) - 1;
		for (uint8_t byte : _state->snapshot.volume) {
			candidate.source_name[index++] = hex[byte >> 4];
			candidate.source_name[index++] = hex[byte & 15];
		}
		candidate.source_name_length = static_cast<uint32_t>(index + 1);
		// This logical view has no authored allocation geometry, mounting uid,
		// numeric filesystem type or subtype. Their availability stays absent;
		// public projection uses the documented undefined-field sentinel.
		if (!darling_recorded_statfs_valid_transport(&candidate)) return -EIO;
		output = candidate;
		return 0;
	});
}

int FilesystemAuthority::lookupRetained(const RecordedReference& directory, const std::string& name,
	const OperationCredentials& credentials, CredentialBasis basis, RecordedReference& output) {
	return lookupRetained(NativeWorkContext(), directory, name, credentials, basis, output).error;
}
NativeWorkOutcome FilesystemAuthority::lookupRetained(const NativeWorkContext& work,
	const RecordedReference& directory, const std::string& name, const OperationCredentials& credentials,
	CredentialBasis basis, RecordedReference& output) {
	if (!_state) return {-EBADF};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		std::shared_ptr<Node> parent, node;
		int error = _state->retainedDirectory(directory, credentials, basis, parent); if (error) return {error};
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		error = _state->resolve(parent, name, node); if (error) return {error};
		return _state->issueReference(work, node, output);
	});
}
int FilesystemAuthority::accessRetained(const RecordedReference& object, const OperationCredentials& credentials, int mask,
	CredentialBasis basis, bool literalSymlink) {
	return accessRetained(NativeWorkContext(), object, credentials, mask, basis, literalSymlink).error;
}
NativeWorkOutcome FilesystemAuthority::accessRetained(const NativeWorkContext& work,
	const RecordedReference& object, const OperationCredentials& credentials, int mask,
	CredentialBasis basis, bool literalSymlink) {
	if (!_state) return {-EBADF};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		if ((mask & ~7) || !validCredentials(credentials) || !validBasis(basis)) return {-EINVAL};
		std::shared_ptr<Node> node; int error = _state->reference(object, node); if (error) return {error};
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		error = _state->accessNode(node, credentials, mask, basis, literalSymlink); if (error) return {error};
		return work.checkpoint();
	});
}
int FilesystemAuthority::prepareExecutable(const RecordedReference& object, const OperationCredentials& credentials,
	uint64_t maximumSize, ReadableObject& output, uint64_t& imageSize) {
	std::shared_ptr<const ExecutableImage> image;
	int error = prepareExecutableImage(object, credentials, maximumSize, image);
	if (error) return error;
	ReadableObject candidate;
	if ((error = ReadableObject::pin(image->source()->descriptor(), candidate))) return error;
	output = std::move(candidate);
	imageSize = image->payload().size;
	return 0;
}
int FilesystemAuthority::prepareExecutableImage(const RecordedReference& object, const OperationCredentials& credentials,
	uint64_t maximumSize, std::shared_ptr<const ExecutableImage>& output) {
	return prepareExecutableImage(NativeWorkContext(), object, credentials, maximumSize, output).error;
}

NativeWorkOutcome FilesystemAuthority::prepareExecutableImage(const NativeWorkContext& work,
	const RecordedReference& object, const OperationCredentials& credentials,
	uint64_t maximumSize, std::shared_ptr<const ExecutableImage>& output) {
	return prepareExecutableImageImpl(work, object, credentials, maximumSize,
		ExecutablePrivilegePolicy::OrdinaryOnly, output);
}

NativeWorkOutcome FilesystemAuthority::prepareSupervisedExecutableImage(const NativeWorkContext& work,
	const RecordedReference& object, const OperationCredentials& credentials,
	uint64_t maximumSize, std::shared_ptr<const ExecutableImage>& output) {
	return prepareExecutableImageImpl(work, object, credentials, maximumSize, std::nullopt, output);
}

NativeWorkOutcome FilesystemAuthority::prepareRestrictedExecutableCandidate(const NativeWorkContext& work,
	const RecordedReference& object, const OperationCredentials& credentials,
	uint64_t maximumSize, std::shared_ptr<const ExecutableImage>& output) {
	return prepareExecutableImageImpl(work, object, credentials, maximumSize,
		ExecutablePrivilegePolicy::RestrictedCandidate, output);
}

NativeWorkOutcome FilesystemAuthority::prepareExecutableImageImpl(const NativeWorkContext& work,
	const RecordedReference& object, const OperationCredentials& credentials,
	uint64_t maximumSize, std::optional<ExecutablePrivilegePolicy> required, std::shared_ptr<const ExecutableImage>& output) {
	if (!_state) return {-EBADF};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		if (!maximumSize) return {-EINVAL};
		// The expected payload comes only from the typed immutable capture,
		// never a development snapshot or a digest supplied by this caller.
		if (!_state->configuration.readOnly || !_state->openImmutableObject || !_state->immutablePayload)
			return {-EOPNOTSUPP};
		std::shared_ptr<Node> node;
		int error = _state->reference(object, node); if (error) return {error};
		const auto& metadata = record(_state->snapshot, node->key)->metadata;
		const auto policy = required.value_or((metadata.mode & 06000) ?
			ExecutablePrivilegePolicy::RestrictedCandidate : ExecutablePrivilegePolicy::OrdinaryOnly);
		error = executablePreparationPolicy(metadata, credentials, policy); if (error) return {error};
		ImmutablePayload expected;
		error = _state->immutablePayload(node->key, expected); if (error) return {error};
		if (expected.size > maximumSize) return {-EFBIG};
		if (expected.size < 32) return {-ENOEXEC};
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		FD native;
		error = _state->openImmutableObject(node->key, true, native); if (error) return {_state->poison(error)};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		ReadableObject source, candidate;
		error = ReadableObject::pin(native.fd(), source); if (error) return {error};
		outcome = SealedPayload::capture(work, source, expected.size, expected.digest, maximumSize, candidate);
		if (!outcome.succeeded()) return outcome;
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		error = executablePreparationHeader(candidate, expected.size); if (error) return {error};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		// The source, record and payload are selected in the same authority
		// transaction. No later path lookup or native stat can replace them.
		auto held = std::make_shared<const ReadableObject>(std::move(candidate));
		std::shared_ptr<const ExecutableImage> prepared(new ExecutableImage(std::move(held),
			node->key, metadata, expected, policy));
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		output = std::move(prepared);
		return {};
	});
}
int FilesystemAuthority::openRetained(const RecordedReference& directory, const std::string& name,
	const RecordedReference& expectedObject, const OperationCredentials& credentials, DataAccess access,
	RecordedReference& output) {
	return openRetained(NativeWorkContext(), directory, name, expectedObject, credentials, access, output).error;
}
NativeWorkOutcome FilesystemAuthority::openRetained(const NativeWorkContext& work,
	const RecordedReference& directory, const std::string& name, const RecordedReference& expectedObject,
	const OperationCredentials& credentials, DataAccess access, RecordedReference& output) {
	if (!_state) return {-EBADF};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		if (!validAccess(access)) return {-EINVAL};
		std::shared_ptr<Node> expected, parent, node;
		int error = _state->reference(expectedObject, expected); if (error) return {error};
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		error = _state->retainedDirectory(directory, credentials, CredentialBasis::Effective, parent); if (error) return {error};
		outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		error = _state->resolve(parent, name, node); if (error) return {error};
		if (node->key != expected->key) return {-ESTALE};
		return _state->openNode(work, parent, name, node, credentials, access, output);
	});
}
int FilesystemAuthority::read(const RecordedReference& object, uint64_t offset, size_t size, std::vector<uint8_t>& output) {
	return read(NativeWorkContext(), object, offset, size, output).error;
}

NativeWorkOutcome FilesystemAuthority::read(const NativeWorkContext& work, const RecordedReference& object,
	uint64_t offset, size_t size, std::vector<uint8_t>& output) {
	if (!_state) return {-EBADF};
	return _state->perform(work, [&]() -> NativeWorkOutcome {
		if (size > maxTransfer || !validRange(offset, size)) return {-EFBIG};
		std::shared_ptr<Node> node; int error = _state->reference(object, node); if (error) return {error};
		const auto& held = *object._reference;
		if (node->kind != Kind::Regular || held.data.fd() < 0 || !readable(held.access)) return {-EBADF};
		std::vector<uint8_t> candidate(size);
		ssize_t count;
		do {
			auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
			count = pread(held.data.fd(), candidate.data(), size, static_cast<off_t>(offset));
		} while (count < 0 && errno == EINTR);
		if (count < 0) return {-errno};
		auto outcome = work.checkpoint(); if (!outcome.succeeded()) return outcome;
		candidate.resize(count); output = std::move(candidate); return {};
	});
}
int FilesystemAuthority::syncFile(const RecordedReference& object) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		std::shared_ptr<Node> node;
		if (int error = _state->reference(object, node)) return error;
		const auto& held = *object._reference;
		if (node->kind != Kind::Regular || held.data.fd() < 0) return -EBADF;
		if (_state->configuration.readOnly) return -EROFS;
		// A delayed writeback error precludes recording a clean shutdown.
		const int error = _state->sync(held.data.fd());
		if (!error || error == -EINTR) return error;
		return _state->poison(error);
	});
}
int FilesystemAuthority::write(const RecordedReference& object, const OperationCredentials& credentials,
	uint64_t offset, const std::vector<uint8_t>& bytes) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!validCredentials(credentials)) return -EINVAL;
		if (bytes.size() > maxTransfer || !validRange(offset, bytes.size())) return -EFBIG;
		std::shared_ptr<Node> node; int error = _state->reference(object, node); if (error) return error;
		const auto& held = *object._reference;
		if (node->kind != Kind::Regular || held.data.fd() < 0 || !writable(held.access)) return -EBADF;
		if (_state->configuration.readOnly) return -EROFS;
		if (bytes.empty()) return 0;
		Snapshot next; error = _state->begin(next); if (error) return error;
		auto& metadata = record(next, node->key)->metadata;
		if (metadata.contentRevision == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
		++metadata.contentRevision;
		if (credentials.effectiveUid) metadata.mode &= ~06000;
		error = _state->nativeBegin(); if (error) return error;
		size_t used = 0;
		while (used < bytes.size()) {
			ssize_t count = pwrite(held.data.fd(), bytes.data() + used, bytes.size() - used, static_cast<off_t>(offset + used));
			if (count < 0 && errno == EINTR) continue;
			if (count <= 0) return count < 0 ? -errno : -EIO;
			used += count;
		}
		error = _state->sync(held.data.fd()); if (error) return error;
		return _state->commit(next);
	});
}
CountedWriteOutcome FilesystemAuthority::writeCounted(const RecordedReference& object,
	const OperationCredentials& credentials, uint64_t offset, WritePlacement placement, const std::vector<uint8_t>& bytes) {
	CountedWriteOutcome outcome;
	outcome.requested = bytes.size();
	ComponentState completedState = ComponentState::Closed;
	if (!_state) {
		outcome.error = -EBADF;
	} else outcome.error = _state->perform([&] {
		if (!validCredentials(credentials) || (placement != WritePlacement::Offset && placement != WritePlacement::Append))
			return -EINVAL;
		if (bytes.size() > maxTransfer) return -EFBIG;
		std::shared_ptr<Node> node; int error = _state->reference(object, node); if (error) return error;
		const auto& held = *object._reference;
		if (node->kind != Kind::Regular || held.data.fd() < 0 || !writable(held.access)) return -EBADF;
		if (_state->configuration.readOnly) return -EROFS;
		if (placement == WritePlacement::Append) {
			struct stat native{};
			if (fstat(held.data.fd(), &native) < 0) return -errno;
			if (native.st_size < 0) return -EOVERFLOW;
			offset = static_cast<uint64_t>(native.st_size);
		}
		if (!validRange(offset, bytes.size())) return -EFBIG;
		outcome.startOffset = offset;
		outcome.offsetSelected = true;
		if (bytes.empty()) return 0;
		// Prepare record ownership and all revision checks before native data.
		Snapshot next; error = _state->begin(next); if (error) return error;
		auto& metadata = record(next, node->key)->metadata;
		if (metadata.contentRevision == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
		++metadata.contentRevision;
		if (credentials.effectiveUid) metadata.mode &= ~06000;
		error = _state->nativeBegin(); if (error) return error;
		outcome.nativeAttempted = true;
		ssize_t count;
		do { count = pwrite(held.data.fd(), bytes.data(), bytes.size(), static_cast<off_t>(offset)); }
		while (count < 0 && errno == EINTR);
		if (count <= 0) return count < 0 ? -errno : -EIO;
		// A positive short result is this operation's actual transfer. Never
		// silently finish its remainder or discard it after a later failure.
		outcome.transferred = static_cast<size_t>(count);
		error = _state->sync(held.data.fd()); if (error) return error;
		outcome.publication = WritePublication::Unconfirmed;
		error = _state->commit(next); if (error) return error;
		outcome.publication = WritePublication::Confirmed;
		return 0;
	}, &completedState);
	outcome.authorityState = completedState;
	return outcome;
}

int FilesystemAuthority::truncate(const RecordedReference& object, const OperationCredentials& credentials, uint64_t size) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!validCredentials(credentials)) return -EINVAL;
		if (!validRange(size)) return -EFBIG;
		std::shared_ptr<Node> node; int error = _state->reference(object, node); if (error) return error;
		const auto& held = *object._reference;
		if (node->kind != Kind::Regular || held.data.fd() < 0 || !writable(held.access)) return -EBADF;
		if (_state->configuration.readOnly) return -EROFS;
		Snapshot next; error = _state->begin(next); if (error) return error;
		auto& metadata = record(next, node->key)->metadata;
		if (metadata.contentRevision == std::numeric_limits<uint64_t>::max()) return -EOVERFLOW;
		++metadata.contentRevision;
		if (credentials.effectiveUid) metadata.mode &= ~06000;
		error = _state->nativeBegin(); if (error) return error;
		if (ftruncate(held.data.fd(), static_cast<off_t>(size)) < 0) return -errno;
		error = _state->sync(held.data.fd()); if (error) return error;
		return _state->commit(next);
	});
}

int FilesystemAuthority::create(const RecordedReference& directory, const std::string& name,
	const OperationCredentials& credentials, Kind kind, uint16_t mode, const std::string& symlinkTarget,
	DataAccess initialAccess, RecordedReference& output) {
	return createImpl(directory, name, credentials, kind, mode, symlinkTarget, initialAccess, output, false);
}
int FilesystemAuthority::createRetained(const RecordedReference& directory, const std::string& name,
	const OperationCredentials& credentials, Kind kind, uint16_t mode, const std::string& symlinkTarget,
	DataAccess initialAccess, RecordedReference& output) {
	return createImpl(directory, name, credentials, kind, mode, symlinkTarget, initialAccess, output, true);
}
int FilesystemAuthority::createImpl(const RecordedReference& directory, const std::string& name,
	const OperationCredentials& credentials, Kind kind, uint16_t mode, const std::string& symlinkTarget,
	DataAccess initialAccess, RecordedReference& output, bool retained) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!validName(name) || !validCredentials(credentials) || !validAccess(initialAccess)) return -EINVAL;
		if (kind != Kind::Regular && kind != Kind::Directory && kind != Kind::Symlink) return -EOPNOTSUPP;
		// Special creation bits and symlink permission semantics need a future
		// guest adapter contract. This component's literal symlink policy is
		// explicitly 0777; it does not follow or interpret that target.
		if (mode > 0777 || (kind == Kind::Symlink && mode != 0777)) return -EOPNOTSUPP;
		if (kind != Kind::Regular && initialAccess != DataAccess::Read) return -EINVAL;
		if (kind == Kind::Symlink) {
			if (symlinkTarget.empty() || symlinkTarget.size() > 4096 || symlinkTarget.find('\0') != std::string::npos) return -EINVAL;
		} else if (!symlinkTarget.empty()) return -EINVAL;
		std::shared_ptr<Node> parent, existing;
		int error = _state->namespaceParent(directory, credentials, true, retained, parent); if (error) return error;
		error = _state->resolve(parent, name, existing);
		if (!error) return -EEXIST;
		if (error != -ENOENT) return error;
		error = validateChildPath(_state->snapshot, parent->key, name, kind == Kind::Directory); if (error) return error;
		if (_state->snapshot.records.size() == maxObjects || _state->snapshot.edges.size() == maxEdges) return -ENOSPC;
		std::vector<std::string> staged; error = names(_state->stagingDirectory.fd(), staged); if (error) return error;
		if (!staged.empty()) return _state->poison(-EUCLEAN);
		Snapshot next; error = _state->begin(next); if (error) return error;
		if (next.writableFileNumbers && next.sequence > std::numeric_limits<uint64_t>::max() - fileNumberBase)
			return -EOVERFLOW;
		next.records.reserve(next.records.size() + 1); next.edges.reserve(next.edges.size() + 1);
		const auto& parentMetadata = record(next, parent->key)->metadata;
		Metadata metadata{kind, credentials.effectiveUid, parentMetadata.gid,
			static_cast<uint16_t>(kind == Kind::Symlink ? 0777 : mode & ~credentials.umask), 1};
		error = _state->nativeBegin(); if (error) return error;
		FD native;
		if (kind == Kind::Regular) {
			native = FD(openat(_state->stagingDirectory.fd(), "pending", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
			if (native.fd() < 0) return -errno;
			if (fchmod(native.fd(), 0600) < 0) return -errno;
		} else if (kind == Kind::Directory) {
			if (mkdirat(_state->stagingDirectory.fd(), "pending", 0700) < 0) return -errno;
			native = FD(openat(_state->stagingDirectory.fd(), "pending", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
			if (native.fd() < 0 || fchmod(native.fd(), 0700) < 0) return -errno;
		} else {
			if (symlinkat(symlinkTarget.c_str(), _state->stagingDirectory.fd(), "pending") < 0) return -errno;
			native = FD(openat(_state->stagingDirectory.fd(), "pending", O_PATH | O_NOFOLLOW | O_CLOEXEC));
			if (native.fd() < 0) return -errno;
		}
		std::shared_ptr<Node> node; error = _state->capture(native.fd(), node); if (error) return error;
		if (node->kind != kind || _state->nodes.count(node->key)) return -ESTALE;
		// Allocate records, retained owners, and the output token while the new
		// object is still unpublished in the component's private staging area.
		next.records.push_back({node->key, metadata, 0, next.writableFileNumbers ? fileNumberBase + next.sequence : 0});
		next.edges.push_back({parent->key, name, node->key});
		account(next); error = validate(next); if (error) return error;
		FD data;
		if (kind == Kind::Regular) { data = FD(fcntl(native.fd(), F_DUPFD_CLOEXEC, 0)); if (data.fd() < 0) return -errno; }
		auto value = _state->makeReference(node, std::move(data), initialAccess);
		_state->nodes.emplace(node->key, node);
		if (kind != Kind::Symlink && (error = _state->sync(native.fd()))) return error;
		error = _state->sync(_state->stagingDirectory.fd()); if (error) return error;
		// Validate the name to be moved against our retained object. There is no
		// concurrent native writer in this component contract; mismatches refuse.
		FD named(openat(_state->stagingDirectory.fd(), "pending", O_PATH | O_NOFOLLOW | O_CLOEXEC));
		if (named.fd() < 0) return -errno;
		Key actual; uint64_t mount;
		error = captureKey(named.fd(), _state->configuration.volume, _state->configuration.generation,
			_state->configuration.handleProfile, actual, mount);
		if (error || actual != node->key || mount != _state->mountId) return error ? error : -ESTALE;
		if (syscall(SYS_renameat2, _state->stagingDirectory.fd(), "pending", parent->fd(), name.c_str(), RENAME_NOREPLACE) < 0) return -errno;
		error = _state->sync(parent->fd()); if (error) return error;
		error = _state->sync(_state->stagingDirectory.fd()); if (error) return error;
		error = _state->commit(next); if (error) return error;
		output._reference = std::move(value); return 0;
	});
}
int FilesystemAuthority::chmod(const RecordedReference& object, const OperationCredentials& credentials, uint16_t mode) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!validCredentials(credentials) || mode > 07777) return -EINVAL;
		std::shared_ptr<Node> node; int error = _state->reference(object, node); if (error) return error;
		if (_state->configuration.readOnly) return -EROFS;
		if (node->kind == Kind::Symlink) return -EOPNOTSUPP;
		const auto& old = record(_state->snapshot, node->key)->metadata;
		if (credentials.effectiveUid && credentials.effectiveUid != old.uid) return -EPERM;
		if (node->kind == Kind::Regular && (mode & 01000) && credentials.effectiveUid) return -EPERM;
		// Do not silently approximate a privileged set-GID chmod for a caller
		// outside the recorded group. A future adapter may implement that case.
		if ((mode & 02000) && credentials.effectiveUid && !member(credentials, old.gid, false)) return -EOPNOTSUPP;
		if (old.mode == mode) return 0;
		Snapshot next; error = _state->begin(next); if (error) return error;
		record(next, node->key)->metadata.mode = mode;
		_state->mutating = true; return _state->commit(next);
	});
}
int FilesystemAuthority::chown(const RecordedReference& object, const OperationCredentials& credentials,
	std::optional<uint32_t> uid, std::optional<uint32_t> gid) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!validCredentials(credentials) || (uid && *uid == UINT32_MAX) || (gid && *gid == UINT32_MAX)) return -EINVAL;
		std::shared_ptr<Node> node; int error = _state->reference(object, node); if (error) return error;
		if (_state->configuration.readOnly) return -EROFS;
		const auto& old = record(_state->snapshot, node->key)->metadata;
		if (credentials.effectiveUid && (credentials.effectiveUid != old.uid ||
			(uid && *uid != old.uid) || (gid && !member(credentials, *gid, false)))) return -EPERM;
		Snapshot next; error = _state->begin(next); if (error) return error;
		auto& metadata = record(next, node->key)->metadata;
		if (uid) metadata.uid = *uid;
		if (gid) metadata.gid = *gid;
		if (credentials.effectiveUid) metadata.mode &= ~06000;
		if (metadata == old) return 0;
		_state->mutating = true; return _state->commit(next);
	});
}
int FilesystemAuthority::link(const RecordedReference& sourceDirectory, const std::string& sourceName,
	const RecordedReference& targetDirectory, const std::string& targetName, const OperationCredentials& credentials) {
	return linkImpl(sourceDirectory, sourceName, targetDirectory, targetName, credentials, false, nullptr);
}
int FilesystemAuthority::linkRetained(const RecordedReference& sourceDirectory, const std::string& sourceName,
	const RecordedReference& expectedSource, const RecordedReference& targetDirectory,
	const std::string& targetName, const OperationCredentials& credentials) {
	if (!expectedSource) return -EBADF;
	return linkImpl(sourceDirectory, sourceName, targetDirectory, targetName, credentials, true, &expectedSource);
}
int FilesystemAuthority::linkImpl(const RecordedReference& sourceDirectory, const std::string& sourceName,
	const RecordedReference& targetDirectory, const std::string& targetName, const OperationCredentials& credentials,
	bool retained, const RecordedReference* expectedSource) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!validName(sourceName) || !validName(targetName)) return -EINVAL;
		std::shared_ptr<Node> sourceParent, targetParent, source, target;
		int error = _state->namespaceParent(sourceDirectory, credentials, false, retained, sourceParent); if (error) return error;
		error = _state->namespaceParent(targetDirectory, credentials, true, retained, targetParent); if (error) return error;
		error = _state->selected(sourceParent, sourceName, expectedSource, source); if (error) return error;
		if (source->kind == Kind::Directory) return -EPERM;
		error = _state->resolve(targetParent, targetName, target);
		if (!error) return -EEXIST;
		if (error != -ENOENT) return error;
		error = validateChildPath(_state->snapshot, targetParent->key, targetName, false); if (error) return error;
		if (_state->snapshot.edges.size() == maxEdges) return -ENOSPC;
		Snapshot next; error = _state->begin(next); if (error) return error;
		next.edges.push_back({targetParent->key, targetName, source->key});
		account(next); error = validate(next); if (error) return error;
		error = _state->nativeBegin(); if (error) return error;
		if (linkat(sourceParent->fd(), sourceName.c_str(), targetParent->fd(), targetName.c_str(), 0) < 0) return -errno;
		error = _state->sync(targetParent->fd()); if (error) return error;
		return _state->commit(next);
	});
}
int FilesystemAuthority::rename(const RecordedReference& sourceDirectory, const std::string& sourceName,
	const RecordedReference& targetDirectory, const std::string& targetName, const OperationCredentials& credentials) {
	return renameImpl(sourceDirectory, sourceName, targetDirectory, targetName, credentials, false, nullptr, nullptr);
}
int FilesystemAuthority::renameRetained(const RecordedReference& sourceDirectory, const std::string& sourceName,
	const RecordedReference& expectedSource, const RecordedReference& targetDirectory,
	const std::string& targetName, const RecordedReference& expectedTarget, const OperationCredentials& credentials) {
	if (!expectedSource) return -EBADF;
	return renameImpl(sourceDirectory, sourceName, targetDirectory, targetName, credentials, true, &expectedSource, &expectedTarget);
}
int FilesystemAuthority::renameImpl(const RecordedReference& sourceDirectory, const std::string& sourceName,
	const RecordedReference& targetDirectory, const std::string& targetName, const OperationCredentials& credentials,
	bool retained, const RecordedReference* expectedSource, const RecordedReference* expectedTarget) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (!validName(sourceName) || !validName(targetName)) return -EINVAL;
		std::shared_ptr<Node> sourceParent, targetParent, source, target;
		int error = _state->namespaceParent(sourceDirectory, credentials, true, retained, sourceParent); if (error) return error;
		error = _state->namespaceParent(targetDirectory, credentials, true, retained, targetParent); if (error) return error;
		error = _state->selected(sourceParent, sourceName, expectedSource, source); if (error) return error;
		error = _state->selected(targetParent, targetName, expectedTarget, target); if (error && error != -ENOENT) return error;
		if (target && source->key == target->key) return 0;
		error = _state->sticky(sourceParent, source, credentials); if (error) return error;
		if (target && (error = _state->sticky(targetParent, target, credentials))) return error;
		// Darwin rename(2) also requires directory-write permission on the
		// directories being renamed/replaced. Keep the legacy component policy
		// unchanged; the new pathname route supplies this documented check.
		if (retained && source->kind == Kind::Directory) {
			error = permission(record(_state->snapshot, source->key)->metadata, credentials, W_OK, false);
			if (error) return error;
		}
		if (retained && target && target->kind == Kind::Directory) {
			error = permission(record(_state->snapshot, target->key)->metadata, credentials, W_OK, false);
			if (error) return error;
		}
		if (target && source->kind == Kind::Directory && target->kind != Kind::Directory) return -ENOTDIR;
		if (target && source->kind != Kind::Directory && target->kind == Kind::Directory) return -EISDIR;
		if (target && target->kind == Kind::Directory && hasChildren(_state->snapshot, target->key)) return -ENOTEMPTY;
		if (source->kind == Kind::Directory) {
			Key cursor = targetParent->key;
			for (unsigned depth = 0; depth <= maxDepth; ++depth) {
				if (cursor == source->key) return -EINVAL;
				if (cursor == _state->snapshot.root) break;
				auto* ancestor = parentEdge(_state->snapshot, cursor); if (!ancestor) return _state->poison();
				cursor = ancestor->parent;
				if (depth == maxDepth) return _state->poison(-ELOOP);
			}
		}
		Snapshot next; error = _state->begin(next); if (error) return error;
		eraseEdge(next, sourceParent->key, sourceName); eraseEdge(next, targetParent->key, targetName);
		next.edges.push_back({targetParent->key, targetName, source->key});
		// In particular, reject a move that would exceed the bounded directory
		// depth before invoking the native rename.
		account(next); error = validate(next); if (error) return error;
		error = _state->nativeBegin(); if (error) return error;
		if (renameat(sourceParent->fd(), sourceName.c_str(), targetParent->fd(), targetName.c_str()) < 0) return -errno;
		error = _state->sync(sourceParent->fd()); if (error) return error;
		if (sourceParent->key != targetParent->key && (error = _state->sync(targetParent->fd()))) return error;
		return _state->commit(next);
	});
}
int FilesystemAuthority::remove(const RecordedReference& directory, const std::string& name,
	const OperationCredentials& credentials, bool removeDirectory) {
	return removeImpl(directory, name, credentials, removeDirectory, false, nullptr);
}
int FilesystemAuthority::removeRetained(const RecordedReference& directory, const std::string& name,
	const RecordedReference& expectedObject, const OperationCredentials& credentials, bool removeDirectory) {
	if (!expectedObject) return -EBADF;
	return removeImpl(directory, name, credentials, removeDirectory, true, &expectedObject);
}
int FilesystemAuthority::removeImpl(const RecordedReference& directory, const std::string& name,
	const OperationCredentials& credentials, bool removeDirectory, bool retained,
	const RecordedReference* expectedObject) {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		std::shared_ptr<Node> parent, node;
		int error = _state->namespaceParent(directory, credentials, true, retained, parent); if (error) return error;
		error = _state->selected(parent, name, expectedObject, node); if (error) return error;
		if (removeDirectory && node->kind != Kind::Directory) return -ENOTDIR;
		if (!removeDirectory && node->kind == Kind::Directory) return -EISDIR;
		if (node->kind == Kind::Directory && hasChildren(_state->snapshot, node->key)) return -ENOTEMPTY;
		error = _state->sticky(parent, node, credentials); if (error) return error;
		Snapshot next; error = _state->begin(next); if (error) return error;
		eraseEdge(next, parent->key, name);
		error = _state->nativeBegin(); if (error) return error;
		if (unlinkat(parent->fd(), name.c_str(), removeDirectory ? AT_REMOVEDIR : 0) < 0) return -errno;
		error = _state->sync(parent->fd()); if (error) return error;
		return _state->commit(next);
	});
}
int FilesystemAuthority::close() {
	if (!_state) return -EBADF;
	return _state->perform([&] {
		if (_state->issued) { _state->closeState = CloseStatus::ReferencesOutstanding; return -EBUSY; }
		if (_state->openImmutableObject) {
			_state->nodes.clear();
			_state->openImmutableObject = {}; _state->immutablePayload = {}; _state->immutableConfinement = {};
			_state->guestNamespaceReservation.reset();
			_state->phase = ComponentState::Closed; _state->closeState = CloseStatus::Confirmed;
			return 0;
		}
		_state->closeState = CloseStatus::FailedBeforeRename;
		Snapshot next; int error = _state->begin(next); if (error) return error;
		next.records.erase(std::remove_if(next.records.begin(), next.records.end(), [](const Record& value) {
			return !value.logicalLinks;
		}), next.records.end());
		// Reconcile all surviving names and native keys at the orderly boundary.
		Nodes actual; auto root = _state->nodes.at(next.root); actual.emplace(root->key, root);
		Paths paths{{"", root->key}}; std::vector<Edge> edges;
		error = _state->scan(root, "", 0, actual, paths, edges); if (error) return _state->poison(error);
		std::sort(edges.begin(), edges.end());
		if (edges != next.edges || actual.size() != next.records.size()) return _state->poison();
		for (const auto& value : next.records) {
			auto found = actual.find(value.key);
			if (found == actual.end() || found->second->kind != value.metadata.kind) return _state->poison();
		}
		std::vector<std::string> staged; error = names(_state->stagingDirectory.fd(), staged); if (error) return _state->poison(error);
		if (!staged.empty()) return _state->poison(-EUCLEAN);
		if (_state->revalidateImage) { error = _state->revalidateImage(); if (error) return _state->poison(error); }
		if (int status = _state->checkPrivateRoots()) return _state->poison(status);
		next.clean = true; _state->mutating = true;
		error = _state->backing().publish(next);
		if (error) {
			if (_state->backing().publicationRenamed()) _state->closeState = CloseStatus::IndeterminateAfterRename;
			return error;
		}
		// Record replacement has happened even if the following verification
		// throws (for example, while allocating its complete namespace scan).
		_state->closeState = CloseStatus::IndeterminateAfterRename;
		if (int status = _state->checkPrivateRoots()) return _state->poison(status);
		if (_state->revalidateImage) {
			error = _state->revalidateImage();
			if (error) return _state->poison(error);
		}
		_state->closeState = CloseStatus::Confirmed;
		_state->snapshot = std::move(next); _state->phase = ComponentState::Closed;
		_state->guestNamespaceReservation.reset();
		_state->nodes.clear(); _state->rootDirectory = FD(); _state->stagingDirectory = FD(); _state->store = Store(); _state->protectedWriter.reset();
		_state->imagePins.clear(); _state->revalidateImage = {}; _state->privateRootProof = {};
		return 0;
	});
}

}
