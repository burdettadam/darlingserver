#include <darlingserver/image-generation.hpp>
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <darlingserver/protected-installation.hpp>
#include <darlingserver/startup-protected-generation.hpp>
#include <darlingserver/native-generation-transition.hpp>
#include <darlingserver/legacy-lower-projection.hpp>
#include <darlingserver/exec-publication.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <endian.h>
#include <fcntl.h>
#include <grp.h>
#include <map>
#include <linux/capability.h>
#include <linux/magic.h>
#include <darlingserver/native-statmount.hpp>
#if defined(__has_include)
#if __has_include(<linux/fsverity.h>)
#include <linux/fsverity.h>
#endif
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#endif
#endif
#include <set>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <tuple>
#include <sysexits.h>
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
	if (!HeldOwnership::unchanged(held.observed, after) || bytes.size() != static_cast<uint64_t>(after.st_size)) return -ESTALE;
	output = std::move(bytes); return 0;
}
int hashBytes(const Held& held, Hash& output) {
	if (held.observed.st_size < 0) return -EINVAL;
	Hash hash{};
	if (int error = fileDigest(held.object->descriptor(), held.observed.st_size, hash)) return error;
	struct stat after{};
	if (fstat(held.object->descriptor(), &after) < 0) return -errno;
	if (!HeldOwnership::unchanged(held.observed, after)) return -ESTALE;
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

namespace {
// Count complete and in-progress protected captures, not development input.
// Startup may change dumpability only while this process owns none of them.
std::atomic<size_t> protectedCaptures{0};
struct ProtectedCaptureLifetime {
	ProtectedCaptureLifetime() { protectedCaptures.fetch_add(1, std::memory_order_relaxed); }
	~ProtectedCaptureLifetime() { protectedCaptures.fetch_sub(1, std::memory_order_relaxed); }
	ProtectedCaptureLifetime(const ProtectedCaptureLifetime&) = delete;
	ProtectedCaptureLifetime& operator=(const ProtectedCaptureLifetime&) = delete;
};

int nativeIdentity(bool root) {
	uid_t real, effective, saved; gid_t realGroup, effectiveGroup, savedGroup;
	if (getresuid(&real, &effective, &saved) < 0 || getresgid(&realGroup, &effectiveGroup, &savedGroup) < 0) return -errno;
	if (root) {
		if (real || effective || saved || realGroup || effectiveGroup || savedGroup) return -EPERM;
	} else if (!real || !realGroup || real == UINT32_MAX || realGroup == UINT32_MAX ||
		real != effective || real != saved || realGroup != effectiveGroup || realGroup != savedGroup) return -EPERM;
	if (static_cast<uid_t>(setfsuid(static_cast<uid_t>(-1))) != effective ||
		static_cast<gid_t>(setfsgid(static_cast<gid_t>(-1))) != effectiveGroup) return -EPERM;
	int dumpable = prctl(PR_GET_DUMPABLE);
	if (dumpable < 0) return -errno;
	if (dumpable != 0) return -EPERM;
	if (root) return 0;
#if !defined(SYS_capget)
	return -ENOSYS;
#else
	struct __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
	struct __user_cap_data_struct capabilities[2]{};
	if (syscall(SYS_capget, &header, capabilities) < 0) return -errno;
	for (const auto& part : capabilities)
		if (part.effective || part.permitted || part.inheritable) return -EPERM;
	return 0;
#endif
}

int procOpen(int parent, const char* path, int flags) {
#if !defined(SYS_openat2)
	(void)parent; (void)path; (void)flags;
	return -ENOSYS;
#elif !defined(RESOLVE_BENEATH) || !defined(RESOLVE_NO_SYMLINKS) || !defined(RESOLVE_NO_MAGICLINKS) || !defined(RESOLVE_NO_XDEV)
	(void)parent; (void)path; (void)flags;
	return -ENOTSUP;
#else
	struct open_how how{};
	how.flags = flags | O_CLOEXEC | O_NOFOLLOW;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
	int opened = syscall(SYS_openat2, parent, path, &how, sizeof(how));
	return opened < 0 ? -errno : opened;
#endif
}

struct NamespaceObservation {
	std::array<FD, 3> descriptors;
	std::array<struct stat, 3> objects{};
};
bool sameIdentity(const struct stat& a, const struct stat& b) {
	return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
bool sameNamespaces(const NamespaceObservation& a, const NamespaceObservation& b) {
	for (size_t index = 0; index < a.objects.size(); ++index)
		if (!sameIdentity(a.objects[index], b.objects[index])) return false;
	return true;
}
int openNamespace(int directory, const char* name, FD& output, struct stat& identity) {
	// This is the one intentional magic-link traversal: an entry in an actual
	// held procfs task/ns directory. Require its result to be a real nsfs inode.
	FD descriptor(openat(directory, name, O_RDONLY | O_CLOEXEC));
	if (descriptor.fd() < 0) return -errno;
	struct statfs filesystem{};
	if (fstatfs(descriptor.fd(), &filesystem) < 0 || fstat(descriptor.fd(), &identity) < 0) return -errno;
#if !defined(NSFS_MAGIC)
	return -ENOTSUP;
#else
	if (filesystem.f_type != NSFS_MAGIC || !S_ISREG(identity.st_mode)) return -ENOTSUP;
	output = std::move(descriptor); return 0;
#endif
}
int identityMapAt(int task, const char* name) {
	int opened = procOpen(task, name, O_RDONLY | O_NONBLOCK); if (opened < 0) return opened;
	FD descriptor(opened); char bytes[256]; size_t used = 0;
	for (;;) {
		if (used == sizeof(bytes)) return -E2BIG;
		ssize_t count = read(descriptor.fd(), bytes + used, sizeof(bytes) - used);
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) break;
		used += count;
	}
	return ProtectedInstallation::identityMap(std::string_view(bytes, used)) ? 0 : -ENOTSUP;
}
int observeNamespaces(bool captureRoot, NamespaceObservation& output) {
	FD proc(open("/proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (proc.fd() < 0) return -errno;
	struct statfs filesystem{};
	if (fstatfs(proc.fd(), &filesystem) < 0) return -errno;
	if (filesystem.f_type != PROC_SUPER_MAGIC) return -ENOTSUP;
	int opened = procOpen(proc.fd(), "thread-self", O_PATH); if (opened < 0) return opened;
	FD self(opened); std::string path;
	int error = linkText(self.fd(), path); if (error) return error;
	const auto separator = path.find("/task/");
	auto numeric = [](std::string_view value) {
		return !value.empty() && value.size() < 32 && std::all_of(value.begin(), value.end(), [](char c) { return c >= '0' && c <= '9'; });
	};
	if (separator == std::string::npos || !numeric(std::string_view(path).substr(0, separator)) ||
		!numeric(std::string_view(path).substr(separator + 6))) return -EINVAL;
	opened = procOpen(proc.fd(), path.c_str(), O_PATH | O_DIRECTORY); if (opened < 0) return opened;
	FD task(opened);
	if (captureRoot) {
		error = identityMapAt(task.fd(), "uid_map"); if (error) return error;
		error = identityMapAt(task.fd(), "gid_map"); if (error) return error;
	}
	opened = procOpen(task.fd(), "ns", O_PATH | O_DIRECTORY); if (opened < 0) return opened;
	FD namespaces(opened); NamespaceObservation candidate;
	const char* names[] = {"user", "mnt", "pid"};
	for (size_t index = 0; index < candidate.objects.size(); ++index) {
		error = openNamespace(namespaces.fd(), names[index], candidate.descriptors[index], candidate.objects[index]);
		if (error) return error;
	}
	if (captureRoot) {
		opened = procOpen(proc.fd(), "1/ns", O_PATH | O_DIRECTORY); if (opened < 0) return opened;
		FD initial(opened), userNamespace; struct stat identity{};
		error = openNamespace(initial.fd(), "user", userNamespace, identity); if (error) return error;
		if (!sameIdentity(candidate.objects[0], identity)) return -ENOTSUP;
	}
	output = std::move(candidate); return 0;
}

// Native startup needs these two capabilities only during the confined read:
// DAC_READ_SEARCH for private root-owned input, SYS_ADMIN for statmount's
// unmapped-mount observation. Neither survives the final native UID commit.
constexpr uint64_t captureCapabilities = (uint64_t{1} << CAP_DAC_READ_SEARCH) |
	(uint64_t{1} << CAP_SYS_ADMIN);
using NativeCapabilities = std::array<struct __user_cap_data_struct, 2>;

int readNativeCapabilities(NativeCapabilities& output) {
#if !defined(SYS_capget)
	(void)output;
	return -ENOSYS;
#else
	struct __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
	return syscall(SYS_capget, &header, output.data()) < 0 ? -errno : 0;
#endif
}
int setNativeCapabilities(uint64_t wanted) {
#if !defined(SYS_capset)
	(void)wanted;
	return -ENOSYS;
#else
	NativeCapabilities capabilities{};
	for (size_t index = 0; index < capabilities.size(); ++index)
		capabilities[index].effective = capabilities[index].permitted = static_cast<uint32_t>(wanted >> (32 * index));
	struct __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
	return syscall(SYS_capset, &header, capabilities.data()) < 0 ? -errno : 0;
#endif
}
int requireCaptureCapabilities(bool initial) {
	NativeCapabilities capabilities{};
	int error = readNativeCapabilities(capabilities); if (error) return error;
	const uint64_t wanted = captureCapabilities | (initial ?
		(uint64_t{1} << CAP_SETUID) | (uint64_t{1} << CAP_SETGID) : 0);
	for (size_t index = 0; index < capabilities.size(); ++index) {
		uint32_t mask = static_cast<uint32_t>(wanted >> (32 * index));
		const auto& part = capabilities[index];
		if (part.inheritable || (initial ?
			(part.effective & mask) != mask || (part.permitted & mask) != mask :
			part.effective != mask || part.permitted != mask)) return -EPERM;
	}
	// Reject inherited KEEP_CAPS/NO_SETUID_FIXUP policies rather than guessing
	// which capabilities the final zero-to-nonzero real/saved UID change drops.
	int bits = prctl(PR_GET_SECUREBITS);
	return bits < 0 ? -errno : (bits ? -ENOTSUP : 0);
}
int preparedNativeIdentity(uid_t uid, gid_t gid) {
	uid_t real, effective, saved; gid_t realGroup, effectiveGroup, savedGroup;
	if (getresuid(&real, &effective, &saved) < 0 || getresgid(&realGroup, &effectiveGroup, &savedGroup) < 0) return -errno;
	if (real || saved || effective != uid || realGroup != gid || effectiveGroup != gid || savedGroup != gid ||
		static_cast<uid_t>(setfsuid(static_cast<uid_t>(-1))) != uid ||
		static_cast<gid_t>(setfsgid(static_cast<gid_t>(-1))) != gid) return -EPERM;
	int dumpable = prctl(PR_GET_DUMPABLE);
	if (dumpable < 0) return -errno;
	if (dumpable) return -EPERM;
	return requireCaptureCapabilities(false);
}
int sameNativeGroups(const std::vector<gid_t>& expected) {
	int count = getgroups(0, nullptr); if (count < 0) return -errno;
	if (static_cast<size_t>(count) != expected.size()) return -EPERM;
	std::vector<gid_t> actual(count);
	if (count) {
		int read = getgroups(count, actual.data());
		if (read < 0) return -errno;
		if (read != count) return -ESTALE;
	}
	std::sort(actual.begin(), actual.end());
	return actual == expected ? 0 : -EPERM;
}
int singleNativeThread() {
#if !defined(SYS_gettid)
	return -ENOSYS;
#else
	if (syscall(SYS_gettid) != getpid()) return -EPERM;
	FD proc(open("/proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (proc.fd() < 0) return -errno;
	struct statfs filesystem{};
	if (fstatfs(proc.fd(), &filesystem) < 0) return -errno;
	if (filesystem.f_type != PROC_SUPER_MAGIC) return -ENOTSUP;
	int opened = procOpen(proc.fd(), "thread-self", O_PATH); if (opened < 0) return opened;
	FD self(opened); std::string task;
	int error = linkText(self.fd(), task); if (error) return error;
	const auto process = std::to_string(getpid());
	if (task != process + "/task/" + process) return -ENOTSUP;
	opened = procOpen(proc.fd(), (process + "/task").c_str(), O_RDONLY | O_DIRECTORY);
	if (opened < 0) return opened;
	FD descriptor(opened);
	std::unique_ptr<DIR, int(*)(DIR*)> directory(fdopendir(descriptor.fd()), closedir);
	if (!directory) return -errno;
	descriptor.extract();
	size_t count = 0;
	for (;;) {
		errno = 0; auto entry = readdir(directory.get());
		if (!entry) return errno ? -errno : (count == 1 ? 0 : -EPERM);
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
		if (process != entry->d_name || ++count != 1) return -EPERM;
	}
#endif
}

// Fixed native operations shared by the two private capture adapters below.
// This translation-unit-local type never opens a selected source and cannot
// manufacture a captured generation. Its callers cannot supply callbacks.
struct NativeCaptureTransition {
	uid_t uid;
	gid_t gid;
	const std::vector<gid_t>& groups;
	bool noNewPrivileges;
	pid_t process = -1;
	NamespaceObservation originalNamespaces;
	sigset_t originalSignals{};
	NativeCaptureTransition(uid_t user, gid_t group, const std::vector<gid_t>& supplementary,
		bool requireNoNewPrivileges = false): uid(user), gid(group), groups(supplementary),
		noNewPrivileges(requireNoNewPrivileges) {}

	int preflight() {
		int error = nativeIdentity(true); if (error) return error;
		error = requireCaptureCapabilities(true); if (error) return error;
		error = singleNativeThread(); if (error) return error;
		// Observe PID 1 while still native root. This retains only namespace
		// witnesses, never source/image descriptors or generation contents.
		error = observeNamespaces(true, originalNamespaces); if (error) return error;
		process = getpid(); return 0;
	}
	int blockSignals() {
		sigset_t all; if (sigfillset(&all) < 0) return -errno;
		if (sigprocmask(SIG_SETMASK, &all, &originalSignals) < 0) return -errno;
		// A preinstalled handler could have run since preflight. Rebind the
		// empty/single-threaded root state before attempting any ID change.
		int error = 0;
		try {
			if (getpid() != process || protectedCaptures.load(std::memory_order_relaxed)) error = -EBUSY;
			if (!error) error = nativeIdentity(true);
			if (!error) error = requireCaptureCapabilities(true);
			if (!error) error = singleNativeThread();
			NamespaceObservation current;
			if (!error) error = observeNamespaces(false, current);
			if (!error && !sameNamespaces(originalNamespaces, current)) error = -ESTALE;
			if (!error && protectedCaptures.load(std::memory_order_relaxed)) error = -EBUSY;
		} catch (...) {
			if (sigprocmask(SIG_SETMASK, &originalSignals, nullptr) < 0) terminate(-errno);
			throw;
		}
		if (error && sigprocmask(SIG_SETMASK, &originalSignals, nullptr) < 0) terminate(-errno);
		return error;
	}
	int setSupplementaryGroups() {
		return setgroups(groups.size(), groups.data()) < 0 ? -errno : 0;
	}
	int setGroupIds() { return setresgid(gid, gid, gid) < 0 ? -errno : 0; }
	int setEffectiveUser() { return setresuid(0, uid, 0) < 0 ? -errno : 0; }
	int restrictCapabilities() { return setNativeCapabilities(captureCapabilities); }
	int confineEmptyProcess() {
		if (protectedCaptures.load(std::memory_order_relaxed)) return -EBUSY;
		// Every effective/filesystem ID transition is finished. No protected
		// source has been opened, so this cannot conceal exposure of one.
		if (noNewPrivileges && prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) < 0) return -errno;
		return prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) < 0 ? -errno : 0;
	}
	int verifyPrepared() {
		if (getpid() != process) return -EPERM;
		int error = preparedNativeIdentity(uid, gid); if (error) return error;
		if (noNewPrivileges) {
			int value = prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL);
			if (value < 0) return -errno;
			if (value != 1) return -EPERM;
		}
		error = sameNativeGroups(groups); if (error) return error;
		error = singleNativeThread(); if (error) return error;
		NamespaceObservation current;
		error = observeNamespaces(false, current); if (error) return error;
		return sameNamespaces(originalNamespaces, current) ? 0 : -ESTALE;
	}
	int commitUserIds() {
		// Prepared checks bind the already-current effective and filesystem
		// UID. Only real/saved IDs change; Linux does not reset dumpability
		// for those changes. No post-capture PR_SET_DUMPABLE is permitted.
		return setresuid(uid, uid, uid) < 0 ? -errno : 0;
	}
	int clearCapabilities() { return setNativeCapabilities(0); }
	int verifyFinal() {
		if (getpid() != process) return -EPERM;
		int error = nativeIdentity(false); if (error) return error;
		if (getuid() != uid || getgid() != gid) return -EPERM;
		int bits = prctl(PR_GET_SECUREBITS);
		if (bits < 0) return -errno;
		if (bits) return -ENOTSUP;
		error = sameNativeGroups(groups); if (error) return error;
		error = singleNativeThread(); if (error) return error;
		// Each fixed adapter next checks its exact candidate's confinement,
		// including the namespace identity bound during prepared capture.
		return 0;
	}
	int restoreSignals() { return sigprocmask(SIG_SETMASK, &originalSignals, nullptr) < 0 ? -errno : 0; }
	[[noreturn]] void terminate(int error) {
		fprintf(stderr, "Cannot complete protected generation startup: %s\n", strerror(-error));
		_exit(EX_OSERR);
	}
};

bool validNativeSourcePath(const char* path) {
	if (!path || path[0] != '/') return false;
	size_t length = strnlen(path, 4096);
	if (length < 2 || length == 4096 || path[length - 1] == '/') return false;
	std::string_view value(path, length);
	for (size_t start = 1; start < length;) {
		size_t end = value.find('/', start);
		if (end == std::string_view::npos) end = length;
		auto part = value.substr(start, end - start);
		if (part.empty() || part == "." || part == "..") return false;
		start = end + 1;
	}
	return true;
}

int protectedObject(int descriptor, bool ancestor) {
	struct stat native{}; struct statfs filesystem{};
	if (fstat(descriptor, &native) < 0 || fstatfs(descriptor, &filesystem) < 0) return -errno;
	if (filesystem.f_type != EXT4_SUPER_MAGIC) return -ENOTSUP;
	int error = ProtectedInstallation::unmappedMount(descriptor); if (error) return error;
	if (native.st_uid || native.st_gid) return -EPERM;
	if (ancestor && !S_ISDIR(native.st_mode)) return -ENOTDIR;
	if (!S_ISLNK(native.st_mode) && (native.st_mode & 0022)) return -EPERM;
	return 0;
}

struct ProtectedAncestor {
	Object object;
	NativeMetadata native{};
	struct stat observed{};
};
int captureAncestors(int borrowed, std::vector<ProtectedAncestor>& output) {
	std::vector<ProtectedAncestor> candidate;
	Object current; int error = Object::pin(borrowed, current); if (error) return error;
	for (size_t depth = 0; depth < 256; ++depth) {
		ProtectedAncestor entry; entry.object = std::move(current);
		error = protectedObject(entry.object.descriptor(), true); if (error) return error;
		error = entry.object.metadata(entry.native); if (error) return error;
		if (fstat(entry.object.descriptor(), &entry.observed) < 0) return -errno;
		FD parent(openat(entry.object.descriptor(), "..", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (parent.fd() < 0) return -errno;
		error = Object::pin(parent.fd(), current); if (error) return error;
		NativeMetadata above{}; error = current.metadata(above); if (error) return error;
		bool top = sameNativeIdentity(entry.native, above);
		candidate.push_back(std::move(entry));
		if (!top) continue;
		FD root(open("/", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (root.fd() < 0) return -errno;
		Object rootObject; error = Object::pin(root.fd(), rootObject); if (error) return error;
		NativeMetadata nativeRoot{}; error = rootObject.metadata(nativeRoot); if (error) return error;
		if (!sameNativeIdentity(above, nativeRoot)) return -ESTALE;
		output = std::move(candidate); return 0;
	}
	return -ELOOP;
}
int verifyAncestors(const std::vector<ProtectedAncestor>& ancestors, bool names) {
	for (size_t index = 0; index < ancestors.size(); ++index) {
		const auto& ancestor = ancestors[index]; struct stat now{}; NativeMetadata native{};
		if (fstat(ancestor.object.descriptor(), &now) < 0) return -errno;
		int error = ancestor.object.metadata(native); if (error) return error;
		if (!sameNativeIdentity(native, ancestor.native) || now.st_uid != ancestor.observed.st_uid ||
			now.st_gid != ancestor.observed.st_gid || now.st_mode != ancestor.observed.st_mode) return -ESTALE;
		if (!names) continue;
		error = protectedObject(ancestor.object.descriptor(), true); if (error) return error;
		FD parent(openat(ancestor.object.descriptor(), "..", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (parent.fd() < 0) return -errno;
		Object object; error = Object::pin(parent.fd(), object); if (error) return error;
		error = object.metadata(native); if (error) return error;
		const auto& expected = ancestors[std::min(index + 1, ancestors.size() - 1)].native;
		if (!sameNativeIdentity(native, expected)) return -ESTALE;
	}
	return 0;
}

struct GenerationContents {
	Manifest manifest;
	Hash manifestHash{};
	uint32_t uid = 0, gid = 0;
	uint64_t mount = 0;
	bool protectedInput = false;
	Pins pins;
	HeldOwnership owners;
	std::map<std::string, std::vector<std::string>> children;

	int pin(const std::string& path, int borrowed, Declaration::Kind kind) {
		Held value; value.path = path;
		Object object; int error = Object::pin(borrowed, object); if (error) return error;
		value.object = std::make_shared<const Object>(std::move(object));
		if (protectedInput) { error = protectedObject(value.object->descriptor(), false); if (error) return error; }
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
	int verify(bool verifyNames = true) const {
		int error;
		for (const auto& item : pins) {
			const auto& held = item.second; struct stat now{}; NativeMetadata native{};
			if (fstat(held.object->descriptor(), &now) < 0) return -errno;
			error = held.object->metadata(native); if (error) return error;
			if (native.mountId != mount || !HeldOwnership::unchanged(now, held.observed)) return -ESTALE;
			if (verifyNames && !item.first.empty()) {
				auto parts = parentAndName(item.first);
				FD named(openat(pins.at(parts.first).object->descriptor(), parts.second.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
				if (named.fd() < 0) return -errno;
				Object object; error = Object::pin(named.fd(), object); if (error) return error;
				error = object.metadata(native); if (error) return error;
				if (fstat(named.fd(), &now) < 0) return -errno;
				if (native.mountId != mount || !HeldOwnership::unchanged(now, held.observed)) return -ESTALE;
			}
			if (S_ISDIR(held.observed.st_mode)) {
				if (!verifyNames) continue;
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

struct GenerationPolicy {
	std::map<std::string, InstallationDeclarations::PayloadDigest> payloads;
	std::map<std::string, const std::vector<std::string>*> aliasGroups;
};

// Shared policy validation. The native private-tree and EROFS readers then
// bind this same explicit policy to their own, distinct native objects.
int readGenerationPolicyAt(int borrowed, const PublishedGenerationId& expected,
	GenerationContents* candidate, const Hash* selectedManifest, GenerationPolicy& policy) {
		int error;
		struct stat original{}; if (fstat(borrowed, &original) < 0) return -errno;
		FD directory(openat(borrowed, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (directory.fd() < 0) return -errno;
		error = candidate->pin("", directory.fd(), Declaration::Kind::Directory); if (error) return error;
		if (!HeldOwnership::unchanged(original, candidate->pins.at("").observed)) return -ESTALE;
		candidate->mount = candidate->pins.at("").mount;
		std::string manifestBytes;
		error = candidate->input("generation.json", maxInput, manifestBytes); if (error) return error;
		error = GenerationParser(manifestBytes).manifest(candidate->manifest); if (error) return error;
		auto& manifest = candidate->manifest;
		if (candidate->protectedInput) {
			if (manifest.developmentKind || manifest.development || !manifest.observed) return -EPERM;
		} else if (!manifest.developmentKind || !manifest.development || manifest.observed) return -EPERM;
		if (manifest.nativeUid != candidate->uid || manifest.nativeGid != candidate->gid) return -EPERM;
		if (manifest.generation != expected) return -ESTALE;
		candidate->manifestHash = candidate->pins.at("generation.json").hash;
		if (selectedManifest && candidate->manifestHash != *selectedManifest) return -ESTALE;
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
		auto& payloads = policy.payloads;
		uint64_t total = 0; size_t regulars = 0;
		for (const auto& entry : manifest.entries) if (entry.kind == Declaration::Kind::File) ++regulars;
		if (payloadList.size() != regulars) return -EINVAL;
		for (const auto& payload : payloadList) {
			auto entry = declarations.find(payload.path);
			if (entry == declarations.end() || entry->second.kind != Declaration::Kind::File) return -EINVAL;
			if (payload.size > InstallationDeclarations::maxPayloadBytes || payload.size > maxTotal - total) return -E2BIG;
			total += payload.size; payloads.emplace(payload.path, payload);
		}
		auto& aliasGroups = policy.aliasGroups;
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
		return 0;
}

int readGenerationAt(int borrowed, const PublishedGenerationId& expected,
	GenerationContents* candidate, const Hash* selectedManifest) {
		GenerationPolicy policy;
		int error = readGenerationPolicyAt(borrowed, expected, candidate, selectedManifest, policy);
		if (error) return error;
		const auto& manifest = candidate->manifest;
		const auto& payloads = policy.payloads;
		const auto& aliasGroups = policy.aliasGroups;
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
		if (candidate->protectedInput) {
			auto bind = [&](const Held& held, const Declaration& declaration) {
				return candidate->owners.add(held.object, held.mount, held.observed,
					{declaration.uid, declaration.gid, declaration.mode});
			};
			if ((error = bind(candidate->pins.at("tree"), manifest.root))) return error;
			for (const auto& entry : manifest.entries)
				if ((error = bind(candidate->pins.at("tree/" + entry.path), entry))) return error;
		}
		for (auto& item : candidate->children) std::sort(item.second.begin(), item.second.end());
		return 0;
}

int readHeldRegular(const GenerationContents& input, std::string_view path,
	uint64_t offset, size_t count, std::vector<uint8_t>& output) {
	if (path.size() > 4095) return -ENAMETOOLONG;
	std::string relative(path);
	if (!MetadataParsing::pathValid(relative)) return -EINVAL;
	if (count > ProtectedGeneration::maxReadBytes) return -E2BIG;
	if (offset > static_cast<uint64_t>(INT64_MAX)) return -EOVERFLOW;
	auto selected = input.pins.find("tree/" + relative);
	if (selected == input.pins.end()) return -ENOENT;
	const auto& held = selected->second;
	if (!S_ISREG(held.observed.st_mode)) return -EINVAL;
	if (!held.hashed || held.observed.st_size < 0) return -ESTALE;
	Hash actual{}; int error = hashBytes(held, actual); if (error) return error;
	if (actual != held.hash) return -ESTALE;
	NativeMetadata native{}; error = held.object->metadata(native); if (error) return error;
	if (native.mountId != input.mount) return -ESTALE;
	const uint64_t size = held.observed.st_size;
	size_t requested = offset >= size ? 0 : std::min<uint64_t>(count, size - offset);
	std::vector<uint8_t> bytes(requested); size_t used = 0;
	while (used != requested) {
		ssize_t read = pread(held.object->descriptor(), bytes.data() + used, requested - used, offset + used);
		if (read < 0) { if (errno == EINTR) continue; return -errno; }
		if (!read) return -ESTALE;
		used += read;
	}
	struct stat after{}; if (fstat(held.object->descriptor(), &after) < 0) return -errno;
	if (!HeldOwnership::unchanged(held.observed, after)) return -ESTALE;
	output = std::move(bytes); return 0;
}
}

struct PublishedGeneration::Contents : GenerationContents {
	int verify() const {
		uint32_t currentUid, currentGid;
		int error = ordinary(currentUid, currentGid); if (error) return error;
		if (currentUid != uid || currentGid != gid) return -EPERM;
		return GenerationContents::verify();
	}
};

int PublishedGeneration::readDevelopmentAt(int borrowed, const PublishedGenerationId& expected, PublishedGeneration& output) {
	if (!validId(expected)) return -EINVAL;
	try {
		auto candidate = std::make_shared<Contents>();
		int error = ordinary(candidate->uid, candidate->gid); if (error) return error;
		error = readGenerationAt(borrowed, expected, candidate.get(), nullptr); if (error) return error;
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

// The first base is destroyed last, after every source descriptor and parsed
// input owned by GenerationContents and the derived members has been retired.
struct ProtectedGeneration::Contents : private ProtectedCaptureLifetime, GenerationContents {
	pid_t process = -1;
	NamespaceObservation namespaces;
	std::vector<ProtectedAncestor> ancestors;
	Contents() = default;
	Contents(const Contents&) = delete;
	Contents& operator=(const Contents&) = delete;

	int publicProjectionEntries(std::vector<LegacyProjectionEntry>& entries) const {
		std::map<std::string, std::string> aliases;
		for (const auto& group : manifest.aliases)
			for (const auto& path : group) aliases.emplace(path, group.front());
		entries.push_back({manifest.root, 0, {}, {}});
		for (const auto& entry : manifest.entries) {
			const auto& pin = pins.at("tree/" + entry.path);
			LegacyProjectionEntry record{entry, 0, {}, {}};
			if (entry.kind == GuestMetadataDeclaration::Kind::File) {
				if (!pin.hashed || pin.observed.st_size < 0) return -ESTALE;
				record.size = static_cast<uint64_t>(pin.observed.st_size);
				record.digest = pin.hash;
				auto alias = aliases.find(entry.path);
				record.alias = alias == aliases.end() ? entry.path : alias->second;
			}
			entries.push_back(std::move(record));
		}
		return LegacyProjectionDetail::publicSubset(entries);
	}
};

int ProtectedGeneration::verifyPublicCopy(const Object& lower, const LegacyProjectionRoot& proof, size_t& count,
	std::initializer_list<ProjectionExecutable> executables) const {
	try {
		if (int error = observeRetained()) return error;
		std::vector<LegacyProjectionEntry> entries;
		if (int error = _contents->publicProjectionEntries(entries)) return error;
		if (int error = proof.verify(lower, entries, executables)) return error;
		if (int error = confinementStatus()) return error;
		count = entries.size() - 1; // Exclude the root, like entryCount().
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int ProtectedGeneration::captureWithNativeTransition(const char* path,
	const ProtectedGenerationSelection& expected, uid_t uid, gid_t gid,
	const std::vector<gid_t>& groups, ProtectedGeneration& output) {
	if (output || protectedCaptures.load(std::memory_order_relaxed)) return -EBUSY;
	if (!validNativeSourcePath(path) || !validId(expected.identifier) || !uid || !gid ||
		uid == static_cast<uid_t>(-1) || gid == static_cast<gid_t>(-1) ||
		std::none_of(expected.manifestDigest.begin(), expected.manifestDigest.end(), [](uint8_t byte) { return byte != 0; }) ||
		groups.size() > 65536 || !std::is_sorted(groups.begin(), groups.end()) ||
		std::adjacent_find(groups.begin(), groups.end()) != groups.end() ||
		std::find(groups.begin(), groups.end(), static_cast<gid_t>(-1)) != groups.end()) return -EINVAL;

	// The fixed adapter cannot be supplied by a caller or export an intermediate
	// identity permit. Only its directory-specific capture differs from Composefs.
	struct Bootstrap : NativeCaptureTransition {
		const char* path;
		const ProtectedGenerationSelection& expected;
		ProtectedGeneration candidate;
		Bootstrap(const char* source, const ProtectedGenerationSelection& selection,
			uid_t user, gid_t group, const std::vector<gid_t>& supplementary):
			NativeCaptureTransition(user, group, supplementary), path(source), expected(selection) {}

		int capture() {
			auto contents = std::make_shared<Contents>();
			contents->protectedInput = true; contents->process = process;
			FD source(open(path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
			if (source.fd() < 0) return -errno;
			int error = captureAncestors(source.fd(), contents->ancestors); if (error) return error;
			error = readGenerationAt(source.fd(), expected.identifier, contents.get(), &expected.manifestDigest); if (error) return error;
			error = verifyAncestors(contents->ancestors, true); if (error) return error;
			error = contents->verify(); if (error) return error;
			error = observeNamespaces(false, contents->namespaces); if (error) return error;
			if (!sameNamespaces(originalNamespaces, contents->namespaces)) return -ESTALE;
			candidate._contents = std::move(contents); return 0;
		}
		int verifyFinal() {
			int error = NativeCaptureTransition::verifyFinal();
			return error ? error : candidate.confinementStatus();
		}
		void retire() noexcept { candidate = ProtectedGeneration(); }
	} bootstrap{path, expected, uid, gid, groups};
	int error = Detail::captureWithNativeTransition(bootstrap);
	if (error) return error;
	output = std::move(bootstrap.candidate); return 0;
}

int ProtectedGeneration::captureAt(int borrowed, const ProtectedGenerationSelection& expected, ProtectedGeneration& output) {
	if (!validId(expected.identifier) || std::none_of(expected.manifestDigest.begin(), expected.manifestDigest.end(),
		[](uint8_t byte) { return byte != 0; })) return -EINVAL;
	int error = nativeIdentity(true); if (error) return error;
	try {
		auto candidate = std::make_shared<Contents>();
		candidate->protectedInput = true; candidate->process = getpid();
		error = observeNamespaces(true, candidate->namespaces); if (error) return error;
		error = captureAncestors(borrowed, candidate->ancestors); if (error) return error;
		error = readGenerationAt(borrowed, expected.identifier, candidate.get(), &expected.manifestDigest); if (error) return error;
		// Every root-only pathname check belongs to this capture transaction.
		// Post-drop methods must never try to reopen these private directories.
		error = verifyAncestors(candidate->ancestors, true); if (error) return error;
		error = candidate->verify(); if (error) return error;
		error = nativeIdentity(true); if (error) return error;
		NamespaceObservation after;
		error = observeNamespaces(true, after); if (error) return error;
		if (candidate->process != getpid() || !sameNamespaces(candidate->namespaces, after)) return -ESTALE;
		output._contents = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

PublishedGenerationId ProtectedGeneration::identifier() const { return _contents ? _contents->manifest.generation : std::string(); }
DeclarationGeneration ProtectedGeneration::manifestDigest() const noexcept { return _contents ? _contents->manifestHash : Hash{}; }
size_t ProtectedGeneration::entryCount() const noexcept { return _contents ? _contents->manifest.entries.size() : 0; }
int ProtectedGeneration::confinementStatus() const {
	if (!_contents) return -EBADF;
	if (_contents->process != getpid()) return -EPERM;
	int error = nativeIdentity(false); if (error) return error;
	try {
		NamespaceObservation current;
		error = observeNamespaces(false, current); if (error) return error;
		return sameNamespaces(_contents->namespaces, current) ? 0 : -ESTALE;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
int ProtectedGeneration::observeRetained() const {
	int error = confinementStatus(); if (error) return error;
	try {
		error = verifyAncestors(_contents->ancestors, false); if (error) return error;
		error = _contents->verify(false); if (error) return error;
		return confinementStatus();
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
int ProtectedGeneration::ownerOf(const Object& held, GuestOwner& output) const {
	if (int error = confinementStatus()) return error;
	GuestOwner owner{};
	if (int error = _contents->owners.lookup(held, owner)) return error;
	if (int error = confinementStatus()) return error;
	output = owner;
	return 0;
}
int ProtectedGeneration::readRegular(std::string_view path, uint64_t offset, size_t count, std::vector<uint8_t>& output) const {
	int error = confinementStatus(); if (error) return error;
	try {
		std::vector<uint8_t> bytes;
		error = readHeldRegular(*_contents, path, offset, count, bytes); if (error) return error;
		error = confinementStatus(); if (error) return error;
		output = std::move(bytes); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

namespace {
enum class ImmutableImageProfile { Erofs, Composefs };

struct ImmutableImageSelection {
	ProtectedGenerationSelection generation;
	Hash imageDigest{};
	Records::VolumeId volume{};
	uid_t finalUid = 0;
	gid_t finalGid = 0;
	std::vector<gid_t> finalGroups;
};

struct ImmutableObjectObservation {
	std::string path;
	Records::Kind kind;
	struct stat native{};
	std::optional<ImmutablePayload> payload;
};

int erofsMount(int descriptor) {
#if !defined(EROFS_SUPER_MAGIC_V1)
	(void)descriptor;
	return -ENOTSUP;
#else
	struct statfs filesystem{};
	if (fstatfs(descriptor, &filesystem) < 0) return -errno;
	constexpr unsigned long required = ST_RDONLY | ST_NOSUID | ST_NODEV;
	return filesystem.f_type == EROFS_SUPER_MAGIC_V1 &&
		(static_cast<unsigned long>(filesystem.f_flags) & required) == required ? 0 : -ENOTSUP;
#endif
}

int readonlyOverlayMount(int descriptor) {
#if !defined(OVERLAYFS_SUPER_MAGIC)
	(void)descriptor;
	return -ENOTSUP;
#else
	struct statfs filesystem{};
	if (fstatfs(descriptor, &filesystem) < 0) return -errno;
	constexpr unsigned long required = ST_RDONLY | ST_NOSUID | ST_NODEV;
	return filesystem.f_type == OVERLAYFS_SUPER_MAGIC &&
		(static_cast<unsigned long>(filesystem.f_flags) & required) == required ? 0 : -ENOTSUP;
#endif
}

int immutableMount(int descriptor, ImmutableImageProfile profile) {
	return profile == ImmutableImageProfile::Erofs ? erofsMount(descriptor) : readonlyOverlayMount(descriptor);
}

// Capture-time profile observation. statmount requires native privilege;
// post-drop reads use the retained root, fixed namespace and exact object FIDs.
// The trusted mount owner must keep the attached view and its configuration
// alive for those reads, as required by upstream Composefs collection.
int composefsMountProfile(int descriptor) {
#if !defined(SYS_statx) || !defined(SYS_statmount) || !defined(STATX_MNT_ID_UNIQUE) || !defined(STATMOUNT_MNT_BASIC) || !defined(STATMOUNT_SB_BASIC) || !defined(STATMOUNT_MNT_OPTS) || !defined(MNT_ID_REQ_SIZE_VER0) || !defined(MOUNT_ATTR_IDMAP) || !defined(OVERLAYFS_SUPER_MAGIC)
	(void)descriptor;
	return -ENOTSUP;
#else
	struct statx inode{};
	if (syscall(SYS_statx, descriptor, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
		STATX_MNT_ID_UNIQUE, &inode) < 0) return -errno;
	if (!(inode.stx_mask & STATX_MNT_ID_UNIQUE)) return -ENOTSUP;
	struct mnt_id_req request{};
	request.size = MNT_ID_REQ_SIZE_VER0;
	request.mnt_id = inode.stx_mnt_id;
	request.param = STATMOUNT_MNT_BASIC | STATMOUNT_SB_BASIC | STATMOUNT_MNT_OPTS;
	// The public variable-length ABI needs aligned storage beyond statmount.
	// Bound both the kernel write and all string reads to this 64-KiB buffer.
	std::vector<uint64_t> storage(8192);
	auto* mount = reinterpret_cast<struct statmount*>(storage.data());
	const size_t capacity = storage.size() * sizeof(uint64_t);
	if (syscall(SYS_statmount, &request, mount, capacity, 0) < 0) return -errno;
	if ((mount->mask & request.param) != request.param) return -ENOTSUP;
	if (mount->mnt_id != inode.stx_mnt_id) return -ESTALE;
	constexpr uint64_t required = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
	if (mount->sb_magic != OVERLAYFS_SUPER_MAGIC || (mount->mnt_attr & required) != required ||
		(mount->mnt_attr & MOUNT_ATTR_IDMAP)) return -ENOTSUP;
	const size_t stringsAt = offsetof(struct statmount, str);
	if (mount->size <= stringsAt || mount->size > capacity || mount->mnt_opts >= mount->size - stringsAt) return -EIO;
	const char* options = reinterpret_cast<const char*>(mount) + stringsAt + mount->mnt_opts;
	const size_t available = mount->size - stringsAt - mount->mnt_opts;
	const char* end = static_cast<const char*>(memchr(options, '\0', available));
	if (!end) return -EIO;
	std::string_view remaining(options, end - options);
	bool redirects = false, metacopy = false, verity = false;
	while (!remaining.empty()) {
		const auto comma = remaining.find(',');
		const auto option = remaining.substr(0, comma);
		auto selected = [&](std::string_view name, std::string_view value, bool& seen) {
			if (option.substr(0, name.size()) != name) return true;
			if (seen || option.substr(name.size()) != value) return false;
			seen = true; return true;
		};
		if (!selected("redirect_dir=", "on", redirects) || !selected("metacopy=", "on", metacopy) ||
			!selected("verity=", "require", verity) || option.substr(0, 9) == "upperdir=" ||
			option.substr(0, 8) == "workdir=") return -ENOTSUP;
		if (comma == std::string_view::npos) break;
		remaining.remove_prefix(comma + 1);
	}
	return redirects && metacopy && verity ? 0 : -ENOTSUP;
#endif
}

int verityImageDigest(const Held& image, Hash& output) {
#if !defined(FS_IOC_MEASURE_VERITY) || !defined(FS_IOC_READ_VERITY_METADATA) || !defined(FS_VERITY_METADATA_TYPE_DESCRIPTOR) || !defined(FS_VERITY_HASH_ALG_SHA256)
	(void)image; (void)output;
	return -ENOTSUP;
#else
	// This is a kernel-defined flexible-array ABI, bounded to one SHA-256.
	alignas(struct fsverity_digest) uint8_t bytes[sizeof(struct fsverity_digest) + 32]{};
	auto* digest = reinterpret_cast<struct fsverity_digest*>(bytes);
	digest->digest_size = 32;
	if (ioctl(image.object->descriptor(), FS_IOC_MEASURE_VERITY, digest) < 0) return -errno;
	if (digest->digest_algorithm != FS_VERITY_HASH_ALG_SHA256 || digest->digest_size != 32) return -ENOTSUP;
	struct fsverity_descriptor descriptor{};
	struct fsverity_read_metadata_arg request{};
	request.metadata_type = FS_VERITY_METADATA_TYPE_DESCRIPTOR;
	request.length = sizeof(descriptor);
	request.buf_ptr = reinterpret_cast<uintptr_t>(&descriptor);
	int length = ioctl(image.object->descriptor(), FS_IOC_READ_VERITY_METADATA, &request);
	if (length < 0) return -errno;
	if (static_cast<size_t>(length) != sizeof(descriptor)) return -EIO;
	if (descriptor.version != 1 || descriptor.hash_algorithm != FS_VERITY_HASH_ALG_SHA256 ||
		descriptor.log_blocksize != 12 || descriptor.salt_size ||
		le64toh(descriptor.data_size) != static_cast<uint64_t>(image.observed.st_size)) return -ENOTSUP;
	struct stat after{};
	if (fstat(image.object->descriptor(), &after) < 0) return -errno;
	if (!HeldOwnership::unchanged(image.observed, after)) return -ESTALE;
	std::copy(digest->digest, digest->digest + output.size(), output.begin());
	return 0;
#endif
}

int immutableProjection(const struct stat& observed, Declaration::Kind kind) {
	if (observed.st_uid || observed.st_gid || observed.st_size < 0) return -EPERM;
	mode_t mode = observed.st_mode & 07777;
	if (kind == Declaration::Kind::Directory)
		return S_ISDIR(observed.st_mode) && mode == 0555 ? 0 : -EPERM;
	if (kind == Declaration::Kind::File)
		return S_ISREG(observed.st_mode) && (mode == 0444 || mode == 0555) ? 0 : -EPERM;
	return S_ISLNK(observed.st_mode) && mode == 0777 && observed.st_nlink == 1 ? 0 : -EPERM;
}

bool sameNamespaceObjects(const std::array<struct stat, 3>& expected, const NamespaceObservation& current) {
	for (size_t index = 0; index < expected.size(); ++index)
		if (!sameIdentity(expected[index], current.objects[index])) return false;
	return true;
}

int noAmbientCapabilities() {
#if !defined(PR_CAP_AMBIENT) || !defined(PR_CAP_AMBIENT_IS_SET)
	return -ENOTSUP;
#else
	for (unsigned capability = 0; capability < 128; ++capability) {
		int present = prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, capability, 0UL, 0UL);
		if (present < 0) return errno == EINVAL && capability > 0 ? 0 : -errno;
		if (present) return -EPERM;
	}
	return -E2BIG;
#endif
}

int heldRegular(int borrowed, Held& output) {
	int flags = fcntl(borrowed, F_GETFL);
	if (flags < 0) return -errno;
	if ((flags & O_PATH) || (flags & O_ACCMODE) != O_RDONLY) return -EPERM;
	Object object; int error = Object::pin(borrowed, object); if (error) return error;
	Held candidate; candidate.object = std::make_shared<const Object>(std::move(object));
	if (fstat(candidate.object->descriptor(), &candidate.observed) < 0) return -errno;
	if (!S_ISREG(candidate.observed.st_mode) || candidate.observed.st_size < 0) return -EINVAL;
	output = std::move(candidate); return 0;
}

struct ImmutableGenerationContents : private ProtectedCaptureLifetime {
	FD root;
	Records::Snapshot snapshot;
	std::map<Records::Key, ImmutableObjectObservation> objects;
	uint64_t mount = 0;
	ImmutableImageSelection selected;
	ImmutableImageProfile profile = ImmutableImageProfile::Erofs;
	struct stat imageObservation{};
	pid_t process = -1;
	std::array<struct stat, 3> namespaces{};
	size_t entries = 0;

	int confinement() const {
		if (process != getpid()) return -EPERM;
		int error = nativeIdentity(false); if (error) return error;
		if (getuid() != selected.finalUid || getgid() != selected.finalGid) return -EPERM;
		error = sameNativeGroups(selected.finalGroups); if (error) return error;
		error = noAmbientCapabilities(); if (error) return error;
		int noNewPrivileges = prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL);
		if (noNewPrivileges < 0) return -errno;
		if (noNewPrivileges != 1) return -EPERM;
		NamespaceObservation current;
		error = observeNamespaces(false, current); if (error) return error;
		return sameNamespaceObjects(namespaces, current) ? 0 : -ESTALE;
	}

	int openObject(const Records::Key& key, bool data, FD& output) const {
		int error = confinement(); if (error) return error;
		auto found = objects.find(key); if (found == objects.end()) return -ESTALE;
		const auto& observed = found->second;
		if (data && observed.kind != Records::Kind::Regular) return -EINVAL;
		int flags = data ? O_RDONLY | O_NONBLOCK : O_PATH;
		int opened = procOpen(root.fd(), observed.path.empty() ? "." : observed.path.c_str(), flags);
		if (opened < 0) return opened;
		FD candidate(opened); struct stat current{};
		if (fstat(candidate.fd(), &current) < 0) return -errno;
		if (!HeldOwnership::unchanged(observed.native, current)) return -ESTALE;
		error = immutableMount(candidate.fd(), profile); if (error) return error;
		Records::Key actual; uint64_t actualMount = 0;
		error = Records::captureKey(candidate.fd(), snapshot.volume, snapshot.generation,
			Records::NativeHandleProfile::IdentityOnly, actual, actualMount);
		if (error) return error;
		if (actual != key || actualMount != mount) return -ESTALE;
		error = confinement(); if (error) return error;
		output = std::move(candidate); return 0;
	}
	int payloadFor(const Records::Key& key, ImmutablePayload& output) const {
		auto found = objects.find(key);
		if (found == objects.end() || found->second.kind != Records::Kind::Regular ||
			!found->second.payload) return -ENODATA;
		output = *found->second.payload;
		return 0;
	}
};

// Mounted roots have an OverlayFS type; their enclosing private native paths
// are validated separately using the existing ext-family ancestor contract.
struct ImmutableCapturePath {
	FD parent;
	FD object;
	std::string name;
	std::vector<ProtectedAncestor> ancestors;
	NativeMetadata selected{};

	int open(const char* path, int flags) {
		const std::string source(path);
		const auto slash = source.rfind('/');
		const std::string directory = slash == 0 ? "/" : source.substr(0, slash);
		name = source.substr(slash + 1);
		parent = FD(::open(directory.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (parent.fd() < 0) return -errno;
		int error = captureAncestors(parent.fd(), ancestors); if (error) return error;
		object = FD(openat(parent.fd(), name.c_str(), flags | O_NOFOLLOW | O_CLOEXEC));
		if (object.fd() < 0) return -errno;
		Object held; error = Object::pin(object.fd(), held); if (error) return error;
		return held.metadata(selected);
	}
	int verify() const {
		int error = verifyAncestors(ancestors, true); if (error) return error;
		FD current(openat(parent.fd(), name.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
		if (current.fd() < 0) return -errno;
		Object held; error = Object::pin(current.fd(), held); if (error) return error;
		NativeMetadata native{}; error = held.metadata(native); if (error) return error;
		return sameNativeIdentity(native, selected) ? 0 : -ESTALE;
	}
};

bool validImmutableSelection(const ImmutableImageSelection& expected) {
	auto nonzero = [](const auto& bytes) {
		return std::any_of(bytes.begin(), bytes.end(), [](uint8_t value) { return value != 0; });
	};
	return validId(expected.generation.identifier) && nonzero(expected.generation.manifestDigest) &&
		nonzero(expected.imageDigest) && nonzero(expected.volume) && expected.finalUid && expected.finalGid &&
		expected.finalUid != static_cast<uid_t>(-1) && expected.finalGid != static_cast<gid_t>(-1) &&
		expected.finalGroups.size() <= 65536 && std::is_sorted(expected.finalGroups.begin(), expected.finalGroups.end()) &&
		std::adjacent_find(expected.finalGroups.begin(), expected.finalGroups.end()) == expected.finalGroups.end() &&
		std::find(expected.finalGroups.begin(), expected.finalGroups.end(), static_cast<gid_t>(-1)) == expected.finalGroups.end();
}

template<class Contents>
int captureImmutableGeneration(int borrowedRoot, int borrowedImage, int borrowedGeneration,
	const ImmutableImageSelection& expected, ImmutableImageProfile profile,
	std::shared_ptr<const Contents>& output, NativeCaptureTransition* prepared = nullptr) {
	// Only the fixed path-based native transaction supplies the private prepared
	// state. Public borrowed-FD investigation calls retain their root-only rule.
	int error = prepared ? prepared->verifyPrepared() : nativeIdentity(true);
	if (error) return error;
	if (!validImmutableSelection(expected)) return -EINVAL;
	try {
		error = singleNativeThread(); if (error) return error;
		auto candidate = std::make_shared<Contents>();
		candidate->process = getpid(); candidate->selected = expected; candidate->profile = profile;
		NamespaceObservation initial;
		error = observeNamespaces(!prepared, initial); if (error) return error;
		if (prepared && !sameNamespaces(prepared->originalNamespaces, initial)) return -ESTALE;
		candidate->namespaces = initial.objects;

		Held image; error = heldRegular(borrowedImage, image); if (error) return error;
		error = protectedObject(image.object->descriptor(), false); if (error) return error;
		if (!image.observed.st_nlink || !image.observed.st_size ||
			static_cast<uint64_t>(image.observed.st_size) > maxTotal) return -EPERM;
		if (profile == ImmutableImageProfile::Erofs &&
			((image.observed.st_mode & 07777) != 0600 || image.observed.st_nlink != 1)) return -EPERM;
		auto measureImage = [&](Hash& digest) {
			return profile == ImmutableImageProfile::Erofs ? hashBytes(image, digest) : verityImageDigest(image, digest);
		};
		Hash imageHash{}; error = measureImage(imageHash); if (error) return error;
		if (imageHash != expected.imageDigest) return -ESTALE;
		candidate->imageObservation = image.observed;

		GenerationContents policyInput; policyInput.protectedInput = true;
		GenerationPolicy policy;
		error = readGenerationPolicyAt(borrowedGeneration, expected.generation.identifier, &policyInput,
			&expected.generation.manifestDigest, policy); if (error) return error;
		const auto& manifest = policyInput.manifest;
		candidate->entries = manifest.entries.size();
		candidate->snapshot.volume = expected.volume;
		if (profile == ImmutableImageProfile::Erofs) {
			std::copy(manifest.generation.begin(), manifest.generation.end(), candidate->snapshot.generation.begin());
		} else {
			// Fixed byte encoding: ASCII domain (without NUL), 32 publisher-ID
			// ASCII bytes, then 32 raw manifest, 32 raw verity and 16 raw volume
			// bytes. Equal image-local FIDs in another image or guest policy
			// cannot acquire the same complete key by reusing publisher IDs.
			std::string binding = "darling.composefs.key.v1:";
			binding += manifest.generation;
			for (const auto& digest : {expected.generation.manifestDigest, expected.imageDigest})
				binding.append(reinterpret_cast<const char*>(digest.data()), digest.size());
			binding.append(reinterpret_cast<const char*>(expected.volume.data()), expected.volume.size());
			error = MetadataParsing::digest(binding, candidate->snapshot.generation); if (error) return error;
		}
		candidate->snapshot.sequence = 1; candidate->snapshot.readOnly = true;
		candidate->snapshot.handleProfile = Records::NativeHandleProfile::IdentityOnly;

		struct stat borrowedObservation{};
		if (fstat(borrowedRoot, &borrowedObservation) < 0) return -errno;
		int opened = procOpen(borrowedRoot, ".", O_PATH | O_DIRECTORY);
		if (opened < 0) return opened;
		candidate->root = FD(opened);
		error = immutableMount(candidate->root.fd(), profile); if (error) return error;
		error = ProtectedInstallation::unmappedMount(candidate->root.fd()); if (error) return error;
		if (profile == ImmutableImageProfile::Composefs) {
			error = composefsMountProfile(candidate->root.fd()); if (error) return error;
		}
		struct stat heldRoot{};
		if (fstat(candidate->root.fd(), &heldRoot) < 0) return -errno;
		if (!HeldOwnership::unchanged(borrowedObservation, heldRoot)) return -ESTALE;

		std::map<std::string, Records::Key> paths;
		std::map<std::string, std::vector<std::string>> children{{"", {}}};
		for (const auto& declaration : manifest.entries) {
			if (declaration.kind == Declaration::Kind::Directory) children.emplace(declaration.path, std::vector<std::string>{});
			auto parent = parentAndName(declaration.path);
			auto found = children.find(parent.first); if (found == children.end()) return -ENODATA;
			found->second.push_back(parent.second);
		}
		for (auto& entry : children) std::sort(entry.second.begin(), entry.second.end());
		std::map<Records::Key, std::vector<std::string>> aliases;
		std::map<Records::Key, Records::Metadata> metadata;
		auto capture = [&](const Declaration& declaration) -> int {
			int flags = declaration.kind == Declaration::Kind::File ? O_RDONLY | O_NONBLOCK : O_PATH;
			int value = procOpen(candidate->root.fd(), declaration.path.empty() ? "." : declaration.path.c_str(), flags);
			if (value < 0) return value;
			FD descriptor(value); struct stat native{};
			if (fstat(descriptor.fd(), &native) < 0) return -errno;
			int status = immutableProjection(native, declaration.kind); if (status) return status;
			Records::Key key; uint64_t mount = 0;
			status = Records::captureKey(descriptor.fd(), candidate->snapshot.volume, candidate->snapshot.generation,
				Records::NativeHandleProfile::IdentityOnly, key, mount); if (status) return status;
			if (candidate->mount && mount != candidate->mount) return -EXDEV;
			if (declaration.path.empty()) { candidate->mount = mount; candidate->snapshot.root = key; }
			Records::Metadata guest{recordKind(declaration.kind), declaration.uid, declaration.gid, declaration.mode, 1};
			auto previous = metadata.emplace(key, guest);
			if (!previous.second && (!(previous.first->second == guest) || guest.kind != Records::Kind::Regular)) return -ESTALE;
			auto retained = candidate->objects.emplace(key, ImmutableObjectObservation{declaration.path, guest.kind, native, std::nullopt});
			if (!retained.second && !HeldOwnership::unchanged(retained.first->second.native, native)) return -ESTALE;
			if (!paths.emplace(declaration.path, key).second) return -EINVAL;
			if (!declaration.path.empty()) {
				auto parent = parentAndName(declaration.path);
				auto parentKey = paths.find(parent.first); if (parentKey == paths.end()) return -ENODATA;
				candidate->snapshot.edges.push_back({parentKey->second, parent.second, key});
			}
			if (declaration.kind == Declaration::Kind::Directory) {
				std::vector<std::string> actual;
				status = names(descriptor.fd(), children.at(declaration.path).size(), actual); if (status) return status;
				if (actual != children.at(declaration.path)) return -ESTALE;
			} else if (declaration.kind == Declaration::Kind::Symlink) {
				std::string target; status = linkText(descriptor.fd(), target); if (status) return status;
				if (target != declaration.target) return -ESTALE;
			} else {
				const auto& payload = policy.payloads.at(declaration.path);
				if (static_cast<uint64_t>(native.st_size) != payload.size) return -ESTALE;
				Held held; status = heldRegular(descriptor.fd(), held); if (status) return status;
				Hash hash{}; status = hashBytes(held, hash); if (status) return status;
				if (hash != payload.digest) return -ESTALE;
				// Preserve the admitted manifest content by complete object key.
				// Hard-link aliases must agree; no later read creates this proof.
				auto& expectedPayload = retained.first->second.payload;
				if (expectedPayload && (expectedPayload->size != payload.size ||
					expectedPayload->digest != payload.digest)) return -ESTALE;
				expectedPayload = ImmutablePayload{payload.size, payload.digest};
				aliases[key].push_back(declaration.path);
			}
			struct stat after{}; if (fstat(descriptor.fd(), &after) < 0) return -errno;
			return HeldOwnership::unchanged(native, after) ? 0 : -ESTALE;
		};
		error = capture(manifest.root); if (error) return error;
		for (const auto& declaration : manifest.entries) { error = capture(declaration); if (error) return error; }
		for (const auto& object : aliases) for (const auto& path : object.second) {
			auto declared = policy.aliasGroups.find(path);
			const std::vector<std::string> single{path};
			const auto& group = declared == policy.aliasGroups.end() ? single : *declared->second;
			if (object.second != group || candidate->objects.at(object.first).native.st_nlink != group.size()) return -ESTALE;
		}
		std::map<Records::Key, uint64_t> links;
		for (const auto& entry : metadata) links.emplace(entry.first, entry.second.kind == Records::Kind::Directory ? 2 : 0);
		for (const auto& edge : candidate->snapshot.edges) {
			if (metadata.at(edge.target).kind == Records::Kind::Directory) ++links.at(edge.parent);
			else ++links.at(edge.target);
		}
		for (const auto& entry : metadata) candidate->snapshot.records.push_back({entry.first, entry.second, links.at(entry.first)});
		std::sort(candidate->snapshot.edges.begin(), candidate->snapshot.edges.end());
		error = Records::validate(candidate->snapshot); if (error) return error;
		// Recheck only the retained policy inputs, not the publisher's old tree.
		error = policyInput.verify(false); if (error) return error;
		error = measureImage(imageHash); if (error) return error;
		if (imageHash != expected.imageDigest) return -ESTALE;
		error = immutableMount(candidate->root.fd(), profile); if (error) return error;
		if (profile == ImmutableImageProfile::Composefs) {
			error = composefsMountProfile(candidate->root.fd()); if (error) return error;
		}
		error = prepared ? prepared->verifyPrepared() : nativeIdentity(true); if (error) return error;
		error = singleNativeThread(); if (error) return error;
		NamespaceObservation final;
		error = observeNamespaces(!prepared, final); if (error) return error;
		if (prepared && !sameNamespaces(prepared->originalNamespaces, final)) return -ESTALE;
		if (getpid() != candidate->process || !sameNamespaceObjects(candidate->namespaces, final)) return -ESTALE;
		output = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
}

struct ErofsGeneration::Contents : ImmutableGenerationContents {};
struct ComposefsGeneration::Contents : ImmutableGenerationContents {};

int ErofsGeneration::captureInvestigationAt(int borrowedRoot, int borrowedImage, int borrowedGeneration,
	const ErofsGenerationSelection& expected, ErofsGeneration& output) {
	// The root check precedes even selection copies or allocations.
	int error = nativeIdentity(true); if (error) return error;
	try {
		ImmutableImageSelection selected{expected.generation, expected.imageDigest, expected.volume,
			expected.finalUid, expected.finalGid, expected.finalGroups};
		return captureImmutableGeneration(borrowedRoot, borrowedImage, borrowedGeneration, selected,
			ImmutableImageProfile::Erofs, output._contents);
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int ComposefsGeneration::captureInvestigationAt(int borrowedRoot, int borrowedImage, int borrowedGeneration,
	const ComposefsGenerationSelection& expected, ComposefsGeneration& output) {
	int error = nativeIdentity(true); if (error) return error;
	try {
		ImmutableImageSelection selected{expected.generation, expected.imageVerityDigest, expected.volume,
			expected.finalUid, expected.finalGid, expected.finalGroups};
		return captureImmutableGeneration(borrowedRoot, borrowedImage, borrowedGeneration, selected,
			ImmutableImageProfile::Composefs, output._contents);
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int ComposefsGeneration::captureAndDrop(const char* generationPath, const char* imagePath,
	const char* mountedRootPath, const ComposefsGenerationSelection& expected, ComposefsGeneration& output) {
	if (output || protectedCaptures.load(std::memory_order_relaxed)) return -EBUSY;
	if (!validNativeSourcePath(generationPath) || !validNativeSourcePath(imagePath) ||
		!validNativeSourcePath(mountedRootPath)) return -EINVAL;
	try {
		ImmutableImageSelection selected{expected.generation, expected.imageVerityDigest, expected.volume,
			expected.finalUid, expected.finalGid, expected.finalGroups};
		if (!validImmutableSelection(selected)) return -EINVAL;
		struct Bootstrap : NativeCaptureTransition {
			const char* generationPath;
			const char* imagePath;
			const char* mountedRootPath;
			const ImmutableImageSelection& selected;
			ComposefsGeneration candidate;
			Bootstrap(const char* generation, const char* image, const char* mount,
				const ImmutableImageSelection& selection):
				NativeCaptureTransition(selection.finalUid, selection.finalGid, selection.finalGroups, true),
				generationPath(generation), imagePath(image), mountedRootPath(mount), selected(selection) {}
			int capture() {
				// No source descriptor exists before verifyPrepared and the empty
				// confinement phase. Each borrowed source and ancestor retires here.
				int error = verifyPrepared(); if (error) return error;
				ImmutableCapturePath generation, image, root;
				error = generation.open(generationPath, O_PATH | O_DIRECTORY); if (error) return error;
				error = image.open(imagePath, O_RDONLY | O_NONBLOCK); if (error) return error;
				error = root.open(mountedRootPath, O_PATH | O_DIRECTORY); if (error) return error;
				error = captureImmutableGeneration(root.object.fd(), image.object.fd(), generation.object.fd(),
					selected, ImmutableImageProfile::Composefs, candidate._contents, this);
				if (error) return error;
				error = generation.verify(); if (error) return error;
				error = image.verify(); if (error) return error;
				return root.verify();
			}
			int verifyFinal() {
				int error = NativeCaptureTransition::verifyFinal();
				return error ? error : candidate.confinementStatus();
			}
			void retire() noexcept { candidate = ComposefsGeneration(); }
		} bootstrap{generationPath, imagePath, mountedRootPath, selected};
		int error = Detail::captureWithNativeTransition(bootstrap);
		if (error) return error;
		// Publishing this move-only capsule cannot allocate. No caller callback
		// or fallible activation occurs after the completed native transaction.
		output = std::move(bootstrap.candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

PublishedGenerationId ErofsGeneration::identifier() const { return _contents ? _contents->selected.generation.identifier : std::string(); }
DeclarationGeneration ErofsGeneration::manifestDigest() const noexcept { return _contents ? _contents->selected.generation.manifestDigest : Hash{}; }
DeclarationGeneration ErofsGeneration::imageDigest() const noexcept { return _contents ? _contents->selected.imageDigest : Hash{}; }
size_t ErofsGeneration::entryCount() const noexcept { return _contents ? _contents->entries : 0; }
int ErofsGeneration::activationStatus() noexcept { return -EOPNOTSUPP; }
int ErofsGeneration::confinementStatus() const {
	if (!_contents) return -EBADF;
	try { return _contents->confinement(); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int FilesystemAuthority::constructErofsInvestigation(ErofsGeneration&& generation, FilesystemAuthority& output) {
	if (!generation._contents) return -EBADF;
	try {
		auto input = generation._contents;
		int error = constructImmutableBound(input->snapshot, input->mount,
			[input](const Records::Key& key, bool data, FD& descriptor) { return input->openObject(key, data, descriptor); },
			[input](const Records::Key& key, ImmutablePayload& payload) { return input->payloadFor(key, payload); },
			[input]() { return input->confinement(); }, output);
		if (!error) generation._contents.reset();
		return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

PublishedGenerationId ComposefsGeneration::identifier() const { return _contents ? _contents->selected.generation.identifier : std::string(); }
DeclarationGeneration ComposefsGeneration::manifestDigest() const noexcept { return _contents ? _contents->selected.generation.manifestDigest : Hash{}; }
DeclarationGeneration ComposefsGeneration::imageVerityDigest() const noexcept { return _contents ? _contents->selected.imageDigest : Hash{}; }
size_t ComposefsGeneration::entryCount() const noexcept { return _contents ? _contents->entries : 0; }
int ComposefsGeneration::activationStatus() noexcept { return -EOPNOTSUPP; }
int ComposefsGeneration::confinementStatus() const {
	if (!_contents) return -EBADF;
	try { return _contents->confinement(); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
}

int FilesystemAuthority::constructComposefsInvestigation(ComposefsGeneration&& generation, FilesystemAuthority& output,
	std::optional<ReadonlyGuestReportingSelection> reporting) {
	if (!generation._contents) return -EBADF;
	try {
		auto input = generation._contents;
		int error = constructImmutableBound(input->snapshot, input->mount,
			[input](const Records::Key& key, bool data, FD& descriptor) { return input->openObject(key, data, descriptor); },
			[input](const Records::Key& key, ImmutablePayload& payload) { return input->payloadFor(key, payload); },
			[input]() { return input->confinement(); }, output, reporting);
		if (!error) generation._contents.reset();
		return error;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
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

int DarlingServer::StartupProtectedGeneration::captureAndDrop(const char* path,
	const Filesystem::ProtectedGenerationSelection& expected, uid_t uid, gid_t gid,
	const std::vector<gid_t>& groups, StartupProtectedGeneration& output) {
	if (output) return -EBUSY;
	Filesystem::ProtectedGeneration captured;
	int error = Filesystem::ProtectedGeneration::captureWithNativeTransition(path, expected, uid, gid, groups, captured);
	if (error) return error;
	// Native mutation has completed: a later confinement/ownership failure is
	// still terminal. In particular, never retry through the legacy drop path.
	try { error = prepare(std::move(captured), uid, gid, output); }
	catch (const std::bad_alloc&) { error = -ENOMEM; }
	catch (...) { error = -EIO; }
	if (error) {
		captured = Filesystem::ProtectedGeneration();
		output = StartupProtectedGeneration();
		fprintf(stderr, "Cannot transfer protected generation into startup: %s\n", strerror(-error));
		_exit(EX_OSERR);
	}
	return 0;
}

int DarlingServer::StartupProtectedGeneration::verifyLower(const Filesystem::Object& lower) const {
	const Filesystem::ProtectedGeneration* generation = nullptr;
	if (int error = get(generation)) return error;
	if (!generation) return -ENODATA;
	const auto& pins = generation->_contents->pins;
	const auto root = pins.find("tree");
	if (root == pins.end()) return -ESTALE;
	Filesystem::NativeMetadata expected{}, actual{};
	if (int error = root->second.object->metadata(expected)) return error;
	if (int error = lower.metadata(actual)) return error;
	if (!Filesystem::sameNativeIdentity(expected, actual)) return -ESTALE;
	return generation->observeRetained();
}

namespace DarlingServer {
namespace {
int overlayIdentity(const Filesystem::Object& object, const Filesystem::DeclarationGeneration& digest,
	Filesystem::Records::Key& key, uint64_t& mount) {
	// Local discriminator only. The entire manifest digest and separately
	// pinned live mount scope this in-memory index, never a persisted volume.
	Filesystem::Records::VolumeId domain{'o','v','l','-','o','w','n','e','r'};
	return Filesystem::Records::captureKey(object.descriptor(), domain, digest,
		Filesystem::Records::NativeHandleProfile::IdentityOnly, key, mount);
}
}

// Kept separate from the owner index. An overlay copy-up can preserve
// the kernel origin handle while changing the executable contents.
struct StartupProtectedGeneration::PublishedImages {
	std::map<Filesystem::Records::Key, std::shared_ptr<const ExecPublication>> entries;
};

int StartupProtectedGeneration::execPublication(int descriptor,
	std::shared_ptr<const ExecPublication>& output) const {
	output.reset();
	if (!_publishedImages || _publishedImages->entries.empty()) return 0;
	const Filesystem::ProtectedGeneration* generation = nullptr;
	if (int error = get(generation)) return error;
	if (!generation || !_origins || !_projectedLower) return -ESTALE;
	if (int error = Filesystem::LegacyProjectionDetail::readOnlyMount(*_projectedLower)) return error;
	Filesystem::Object held;
	if (int error = Filesystem::Object::pin(descriptor, held)) return error;
	Filesystem::NativeMetadata observed{};
	if (int error = held.metadata(observed)) return error;
	if (!_origins->containsMount(observed.mountId)) return 0;
	Filesystem::Records::Key key;
	uint64_t mount = 0;
	if (int error = overlayIdentity(held, generation->manifestDigest(), key, mount)) return error;
	if (mount != observed.mountId) return -ESTALE;
	auto match = _publishedImages->entries.find(key);
	if (match == _publishedImages->entries.end()) return 0;
	if (!S_ISREG(observed.mode) || observed.size != match->second->size) return -ESTALE;
	output = match->second;
	return 0;
}

int StartupProtectedGeneration::bindOverlay(const Filesystem::Object& lower, const Filesystem::Object& merged,
	const Filesystem::MountDomain& reference, const Filesystem::LegacyProjectionRoot* publicProjection) {
	if (_origins || _projectedLower) return -EBUSY;
	const int exact = verifyLower(lower);
	// A projection is a separate, explicitly verified input, never a blanket
	// replacement for an identity failure or an unselected protected input.
	if (exact && (exact != -ESTALE || !publicProjection)) return exact;
	if (int error = Filesystem::readonlyOverlayMount(reference.root().descriptor())) return error;
	Filesystem::NativeMetadata live{}, source{};
	if (int error = merged.metadata(live)) return error;
	if (int error = reference.root().metadata(source)) return error;
	if (!live.mountRootKnown || !live.mountRoot || live.mountId == source.mountId) return -EXDEV;
	try {
		auto index = std::make_shared<Filesystem::OverlayOwnerIndex>(live.mountId);
		auto published = std::make_shared<PublishedImages>();
		const auto& input = *_generation._contents;
		std::shared_ptr<const Filesystem::Object> projected;
		std::vector<Filesystem::LegacyProjectionEntry> entries;
		if (exact) {
			if (int error = _generation.observeRetained()) return error;
			if (int error = input.publicProjectionEntries(entries)) return error;
			// The private manifest supplies the complete public graph and payloads. The
			// actual lower and the reference overlay must each match it. Never
			// make the private generation's own tree public or executable.
			if (int error = publicProjection->verify(lower, entries)) return error;
			if (int error = Filesystem::LegacyProjectionDetail::verifyContents(reference.root(), entries, 0, 0)) return error;
			Filesystem::Object held;
			if (int error = Filesystem::Object::pin(lower.descriptor(), held)) return error;
			projected = std::make_shared<const Filesystem::Object>(std::move(held));
		}
		auto addOrigin = [&](const auto& entry) -> int {
			Filesystem::Object object;
			int error = reference.openAt(reference.root(), entry.path.c_str(),
				Filesystem::FinalSymlink::NoFollow, object);
			if (error) return error;
			const auto& pin = input.pins.at("tree/" + entry.path);
			struct stat current{};
			if (fstat(object.descriptor(), &current)) return -errno;
			if ((current.st_mode & S_IFMT) != (pin.observed.st_mode & S_IFMT)) return -ESTALE;
			Filesystem::Records::Key key;
			uint64_t mount = 0;
			if ((error = overlayIdentity(object, input.manifestHash, key, mount))) return error;
			if (mount != source.mountId) return -EXDEV;
			if (projected && S_ISREG(current.st_mode) && (entry.mode & 06000) && (entry.mode & 0111)) {
				if (!pin.hashed || pin.observed.st_size <= 0) return -ESTALE;
				ExecPublication expected{input.manifestHash, pin.hash, static_cast<uint64_t>(pin.observed.st_size),
					entry.uid, entry.gid, entry.mode};
				auto inserted = published->entries.emplace(key, std::make_shared<const ExecPublication>(expected));
				if (!inserted.second && !inserted.first->second->sameDeclaration(expected)) return -ESTALE;
			}
			return index->add(key, pin.object);
		};
		if (projected) {
			if (int error = Filesystem::LegacyProjectionDetail::indexPublicOrigins(entries, addOrigin))
				return error;
		} else {
			for (const auto& entry : input.manifest.entries)
				if (int error = addOrigin(entry)) return error;
		}
		if (int error = _generation.observeRetained()) return error;
		if (projected) {
			if (int error = publicProjection->status(lower)) return error;
			if (int error = Filesystem::readonlyOverlayMount(reference.root().descriptor())) return error;
		}
		_projectedLower = std::move(projected);
		_origins = std::move(index);
		_publishedImages = std::move(published);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int StartupProtectedGeneration::lowerOwner(const Filesystem::Object& held, Filesystem::GuestOwner& output) const {
	const Filesystem::ProtectedGeneration* generation = nullptr;
	if (int error = get(generation)) return error;
	if (!generation) return -ENODATA;
	if (!_projectedLower) return generation->ownerOf(held, output);
	Filesystem::NativeMetadata root{}, current{};
	if (int error = _projectedLower->metadata(root)) return error;
	if (int error = held.metadata(current)) return error;
	if (!Filesystem::sameNativeIdentity(root, current)) return -ESTALE;
	if (int error = Filesystem::LegacyProjectionDetail::readOnlyMount(held)) return error;
	const auto& declaration = generation->_contents->manifest.root;
	if (int error = generation->confinementStatus()) return error;
	output = {declaration.uid, declaration.gid, declaration.mode};
	return 0;
}

int StartupProtectedGeneration::overlayOwner(const Filesystem::Object& held, std::optional<Filesystem::GuestOwner>& output) const {
	const Filesystem::ProtectedGeneration* generation = nullptr;
	if (int error = get(generation)) return error;
	if (!generation) return -ENODATA;
	if (_projectedLower) {
		if (int error = Filesystem::LegacyProjectionDetail::readOnlyMount(*_projectedLower)) return error;
	}
	auto publish = [&](const Filesystem::Object& object) {
		Filesystem::GuestOwner owner{};
		if (int error = generation->ownerOf(object, owner)) return error;
		output = owner;
		return 0;
	};
	if (!_origins) return publish(held);
	Filesystem::NativeMetadata observed{};
	if (int error = held.metadata(observed)) return error;
	// A different mount or an unindexed upper has no declaration. Keep
	// native stat reporting in those cases. Lookup and identity errors
	// for a retained origin must still fail the entire operation.
	if (!_origins->containsMount(observed.mountId)) {
		output.reset();
		return 0;
	}
	Filesystem::Records::Key key;
	uint64_t mount = 0;
	if (int error = overlayIdentity(held, generation->manifestDigest(), key, mount)) return error;
	const Filesystem::Object* lower = nullptr;
	int error = _origins->find(key, mount, observed, lower);
	if (error == -ENODATA) {
		output.reset();
		return 0;
	}
	if (error) return error;
	return publish(*lower);
}
}
