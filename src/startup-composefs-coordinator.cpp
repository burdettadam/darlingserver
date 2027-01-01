// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-enrollment.hpp>
#include <darlingserver/startup-birth-report.hpp>
#if DARLING_COMPOSEFS_EXEC_SUPERVISOR
#include <darlingserver/startup-writable-session.hpp>
#endif
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <darlingserver/startup-protected-generation.hpp>
#include <darlingserver/startup-composefs-selection.hpp>
#include <darlingserver/protected-installation.hpp>
#include <darlingserver/utility.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/native-null.hpp>
#include <darlingserver/native-child.hpp>
#include <darlingserver/native-process-identity.hpp>
#include <darlingserver/native-standard-descriptors.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <climits>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/close_range.h>
#include <linux/magic.h>
#include <darlingserver/native-beneath.hpp>
#include <new>
#include <darlingserver/file-digest.hpp>
#include <poll.h>
#include <signal.h>
#include <string>
#include <string_view>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sched.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <sysexits.h>
#include <time.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include <sys/ioctl.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <sys/eventfd.h>

namespace DarlingServer {
namespace {

constexpr int helperDeadlineMilliseconds = 15000;
constexpr size_t helperReceiptLimit = 128;
constexpr size_t helperDiagnosticsLimit = 4096;
constexpr off_t helperSizeLimit = 128 * 1024 * 1024;

bool absoluteInstallationPath(const char* path) {
	if (!path || path[0] != '/') return false;
	size_t size = strnlen(path, 4096);
	if (size < 2 || size == 4096 || path[size - 1] == '/') return false;
	std::string_view value(path, size);
	for (size_t at = 1; at < size;) {
		size_t end = value.find('/', at);
		if (end == std::string_view::npos) end = size;
		auto part = value.substr(at, end - at);
		if (part.empty() || part == "." || part == "..") return false;
		at = end + 1;
	}
	return true;
}

bool validSelection(const Filesystem::ComposefsGenerationSelection& selected) {
	auto nonzero = [](const auto& bytes) {
		return std::any_of(bytes.begin(), bytes.end(), [](uint8_t byte) { return byte != 0; });
	};
	const auto& identifier = selected.generation.identifier;
	return identifier.size() == 32 && std::all_of(identifier.begin(), identifier.end(), [](char byte) {
		return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
	}) && nonzero(selected.generation.manifestDigest) && nonzero(selected.imageVerityDigest) &&
		nonzero(selected.volume) && selected.finalUid && selected.finalGid &&
		selected.finalUid != static_cast<uid_t>(-1) && selected.finalGid != static_cast<gid_t>(-1) &&
		selected.finalGroups.size() <= 65536 &&
		std::is_sorted(selected.finalGroups.begin(), selected.finalGroups.end()) &&
		std::adjacent_find(selected.finalGroups.begin(), selected.finalGroups.end()) == selected.finalGroups.end() &&
		std::find(selected.finalGroups.begin(), selected.finalGroups.end(), static_cast<gid_t>(-1)) == selected.finalGroups.end();
}

using NativePath::beneath;

bool sameObject(const struct stat& left, const struct stat& right) {
	return left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

int rootEnvironment(std::array<struct stat, 3>* identities = nullptr) {
	uid_t real, effective, saved; gid_t group, effectiveGroup, savedGroup;
	if (getresuid(&real, &effective, &saved) < 0 || getresgid(&group, &effectiveGroup, &savedGroup) < 0) return -errno;
	if (real || effective || saved || group || effectiveGroup || savedGroup ||
		setfsuid(static_cast<uid_t>(-1)) != 0 || setfsgid(static_cast<gid_t>(-1)) != 0) return -EPERM;
	int dumpable = prctl(PR_GET_DUMPABLE);
	if (dumpable < 0) return -errno;
	if (dumpable) return -EPERM;
	if (syscall(SYS_gettid) != getpid()) return -EPERM;
	struct sigaction childSignal{};
	if (sigaction(SIGCHLD, nullptr, &childSignal) < 0) return -errno;
	if (childSignal.sa_handler != SIG_DFL || (childSignal.sa_flags & SA_NOCLDWAIT)) return -ENOTSUP;
	int bits = prctl(PR_GET_SECUREBITS);
	if (bits < 0) return -errno;
	if (bits) return -ENOTSUP;
	struct __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
	struct __user_cap_data_struct capabilities[2]{};
	if (syscall(SYS_capget, &header, capabilities) < 0) return -errno;
	const uint64_t required = (uint64_t{1} << CAP_SYS_ADMIN) | (uint64_t{1} << CAP_DAC_READ_SEARCH) |
		(uint64_t{1} << CAP_SETUID) | (uint64_t{1} << CAP_SETGID) | (uint64_t{1} << CAP_KILL);
	for (size_t index = 0; index < 2; ++index) {
		uint32_t mask = static_cast<uint32_t>(required >> (32 * index));
		if ((capabilities[index].effective & mask) != mask || (capabilities[index].permitted & mask) != mask ||
			capabilities[index].inheritable) return -EPERM;
	}
	FD proc(open("/proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (proc.fd() < 0) return -errno;
	struct statfs filesystem{};
	if (fstatfs(proc.fd(), &filesystem) < 0) return -errno;
	if (filesystem.f_type != PROC_SUPER_MAGIC) return -ENOTSUP;
	const auto process = std::to_string(getpid());
	int opened = beneath(proc.fd(), process.c_str(), O_PATH | O_DIRECTORY);
	if (opened < 0) return opened;
	FD self(opened);
	for (const char* name : {"uid_map", "gid_map"}) {
		opened = beneath(self.fd(), name, O_RDONLY | O_NONBLOCK);
		if (opened < 0) return opened;
		FD map(opened); char bytes[256]; size_t used = 0;
		for (;;) {
			if (used == sizeof(bytes)) return -E2BIG;
			ssize_t count = read(map.fd(), bytes + used, sizeof(bytes) - used);
			if (count < 0) { if (errno == EINTR) continue; return -errno; }
			if (!count) break;
			used += count;
		}
		if (!Filesystem::ProtectedInstallation::identityMap(std::string_view(bytes, used))) return -ENOTSUP;
	}
	opened = beneath(self.fd(), "task", O_RDONLY | O_DIRECTORY);
	if (opened < 0) return opened;
	std::unique_ptr<DIR, int(*)(DIR*)> directory(fdopendir(opened), closedir);
	if (!directory) { int error = errno; close(opened); return -error; }
	size_t count = 0;
	for (;;) {
		errno = 0; auto entry = readdir(directory.get());
		if (!entry) { if (errno) return -errno; break; }
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
		if (process != entry->d_name || ++count != 1) return -EPERM;
	}
	if (count != 1) return -EPERM;
	// Deliberate kernel namespace magic-link traversals. Match the user
	// namespace of PID 1 in this visible procfs and require full native ID
	// maps. This excludes ordinary delegated mappings; it does not attest an
	// arbitrary namespace created by already-privileged native root.
	FD ownUser(openat(self.fd(), "ns/user", O_RDONLY | O_CLOEXEC));
	FD initialUser(openat(proc.fd(), "1/ns/user", O_RDONLY | O_CLOEXEC));
	if (ownUser.fd() < 0 || initialUser.fd() < 0) return -errno;
	struct stat own{}, initial{};
	if (fstat(ownUser.fd(), &own) < 0 || fstat(initialUser.fd(), &initial) < 0 ||
		fstatfs(ownUser.fd(), &filesystem) < 0) return -errno;
	if (filesystem.f_type != NSFS_MAGIC || !sameObject(own, initial)) return -ENOTSUP;
	if (identities) {
		(*identities)[0] = own;
		const char* names[] = {"ns/mnt", "ns/pid"};
		for (size_t index = 0; index < 2; ++index) {
			FD descriptor(openat(self.fd(), names[index], O_RDONLY | O_CLOEXEC));
			if (descriptor.fd() < 0 || fstat(descriptor.fd(), &(*identities)[index + 1]) < 0 ||
				fstatfs(descriptor.fd(), &filesystem) < 0) return -errno;
			if (filesystem.f_type != NSFS_MAGIC) return -ENOTSUP;
		}
	}
	return 0;
}

}
namespace StartupComposefsDetail {
struct ProtectedNode {
	FD descriptor;
	struct stat observed{};
	Filesystem::NativeMetadata native{};
	std::string name;
	std::string linkTarget;
	size_t parent = 0;
	bool directory = false;
	bool symbolic = false;
};
}
namespace {
using StartupComposefsDetail::ProtectedNode;

int protectedNode(int fd, bool directory, struct stat& observed, Filesystem::NativeMetadata& native, bool symbolic = false) {
	struct statfs filesystem{};
	if (fstat(fd, &observed) < 0 || fstatfs(fd, &filesystem) < 0) return -errno;
	if (filesystem.f_type != EXT4_SUPER_MAGIC) return -ENOTSUP;
	int error = Filesystem::ProtectedInstallation::unmappedMount(fd);
	if (error) return error;
	if (observed.st_uid || observed.st_gid || (!symbolic && (observed.st_mode & 0022))) return -EPERM;
	if (directory ? !S_ISDIR(observed.st_mode) : symbolic ? !S_ISLNK(observed.st_mode) : !S_ISREG(observed.st_mode)) return -EINVAL;
	// POSIX access ACL write permissions for any non-owner are bounded by the
	// group-class mask represented in st_mode. The root owner is trusted.
	Filesystem::Object held;
	error = Filesystem::Object::pin(fd, held);
	return error ? error : held.metadata(native);
}

bool sameNativeObject(const Filesystem::NativeMetadata& a, const Filesystem::NativeMetadata& b) {
	return a.mountId == b.mountId && a.deviceMajor == b.deviceMajor && a.deviceMinor == b.deviceMinor && a.inode == b.inode;
}

int addNode(std::vector<ProtectedNode>& nodes, size_t parent, const std::string& name,
	bool directory, bool sameMount, size_t& index) {
	int opened = beneath(nodes[parent].descriptor.fd(), name.c_str(),
		directory ? O_RDONLY | O_DIRECTORY : O_RDONLY | O_NONBLOCK, sameMount);
	if (opened < 0) return opened;
	ProtectedNode node; node.descriptor = FD(opened); node.name = name; node.parent = parent; node.directory = directory;
	int error = protectedNode(node.descriptor.fd(), directory, node.observed, node.native);
	if (error) return error;
	index = nodes.size(); nodes.push_back(std::move(node)); return 0;
}

int verifyNodes(const std::vector<ProtectedNode>& nodes) {
	for (size_t index = 0; index < nodes.size(); ++index) {
		const auto& node = nodes[index]; struct stat current{}; Filesystem::NativeMetadata native{};
		int error = protectedNode(node.descriptor.fd(), node.directory, current, native, node.symbolic);
		if (error) return error;
		if (!sameNativeObject(node.native, native) || current.st_mode != node.observed.st_mode ||
			current.st_nlink != node.observed.st_nlink || (!node.directory &&
			(current.st_size != node.observed.st_size || current.st_mtim.tv_sec != node.observed.st_mtim.tv_sec ||
			current.st_mtim.tv_nsec != node.observed.st_mtim.tv_nsec || current.st_ctim.tv_sec != node.observed.st_ctim.tv_sec ||
			current.st_ctim.tv_nsec != node.observed.st_ctim.tv_nsec))) return -ESTALE;
		int opened = index ? beneath(nodes[node.parent].descriptor.fd(), node.name.c_str(), O_PATH, false) :
			open("/", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (opened < 0) return index ? opened : -errno;
		FD named(opened); Filesystem::Object held;
		error = Filesystem::Object::pin(named.fd(), held); if (error) return error;
		error = held.metadata(native); if (error) return error;
		if (!sameNativeObject(node.native, native)) return -ESTALE;
		if (node.symbolic) {
			char target[128]; ssize_t count = readlinkat(node.descriptor.fd(), "", target, sizeof(target));
			if (count < 0) return -errno;
			if (std::string_view(target, count) != node.linkTarget) return -ESTALE;
		}
	}
	return 0;
}

int imageRegistration(std::vector<ProtectedNode>& nodes, size_t images, const std::string& digest) {
	int opened = beneath(nodes[images].descriptor.fd(), digest.c_str(), O_PATH);
	if (opened < 0) return opened;
	ProtectedNode node; node.descriptor = FD(opened); node.name = digest; node.parent = images; node.symbolic = true;
	int error = protectedNode(node.descriptor.fd(), false, node.observed, node.native, true); if (error) return error;
	node.linkTarget = "../objects/" + digest.substr(0, 2) + "/" + digest.substr(2);
	char target[128]; ssize_t count = readlinkat(node.descriptor.fd(), "", target, sizeof(target));
	if (count < 0) return -errno;
	if (std::string_view(target, count) != node.linkTarget) return -ESTALE;
	nodes.push_back(std::move(node)); return 0;
}

int readAt(int fd, void* bytes, size_t size, off_t offset) {
	auto* cursor = static_cast<unsigned char*>(bytes);
	while (size) {
		ssize_t count = pread(fd, cursor, size, offset);
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) return -ENOEXEC;
		cursor += count; size -= count; offset += count;
	}
	return 0;
}

int helperDigestMatches(int fd, const Filesystem::DeclarationGeneration& expected) {
	struct stat before{}, after{};
	if (fstat(fd, &before) < 0) return -errno;
	if (!S_ISREG(before.st_mode) || before.st_size <= 0 || before.st_size > helperSizeLimit) return -ENOEXEC;
	Filesystem::DeclarationGeneration actual{};
	if (int error = Filesystem::fileDigest<65536>(fd, before.st_size, actual)) return error;
	if (fstat(fd, &after) < 0) return -errno;
	if (!sameObject(before, after) || before.st_size != after.st_size || before.st_mode != after.st_mode ||
		before.st_mtim.tv_sec != after.st_mtim.tv_sec || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
		before.st_ctim.tv_sec != after.st_ctim.tv_sec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec) return -ESTALE;
	return actual == expected ? 0 : -ESTALE;
}

int staticExecutable(int fd) {
	struct stat metadata{};
	if (fstat(fd, &metadata) < 0) return -errno;
	if (!S_ISREG(metadata.st_mode) || metadata.st_nlink != 1 || !(metadata.st_mode & S_IXUSR) ||
		(metadata.st_mode & (S_ISUID | S_ISGID)) || metadata.st_size < static_cast<off_t>(sizeof(Elf64_Ehdr)) ||
		metadata.st_size > helperSizeLimit) return -ENOEXEC;
	// Executing file capabilities or a set-ID file may clear PDEATHSIG.
	errno = 0;
	if (fgetxattr(fd, "security.capability", nullptr, 0) >= 0) return -EPERM;
	if (errno != ENODATA) return -errno;
	Elf64_Ehdr header{};
	int error = readAt(fd, &header, sizeof(header), 0); if (error) return error;
	if (memcmp(header.e_ident, ELFMAG, SELFMAG) || header.e_ident[EI_CLASS] != ELFCLASS64 ||
		header.e_ident[EI_DATA] != ELFDATA2LSB || header.e_ident[EI_VERSION] != EV_CURRENT ||
		header.e_version != EV_CURRENT || header.e_machine != EM_X86_64 ||
		(header.e_type != ET_EXEC && header.e_type != ET_DYN) || header.e_ehsize != sizeof(header) ||
		header.e_phentsize != sizeof(Elf64_Phdr) || !header.e_phnum || header.e_phnum > 128 ||
		header.e_phoff > static_cast<uint64_t>(metadata.st_size) ||
		uint64_t(header.e_phnum) * sizeof(Elf64_Phdr) > static_cast<uint64_t>(metadata.st_size) - header.e_phoff) return -ENOEXEC;
	bool load = false, dynamic = false;
	for (size_t index = 0; index < header.e_phnum; ++index) {
		Elf64_Phdr segment{};
		error = readAt(fd, &segment, sizeof(segment), header.e_phoff + index * sizeof(segment)); if (error) return error;
		if (segment.p_type == PT_INTERP || segment.p_type == PT_SHLIB) return -ENOEXEC;
		if (segment.p_offset > static_cast<uint64_t>(metadata.st_size) ||
			segment.p_filesz > static_cast<uint64_t>(metadata.st_size) - segment.p_offset) return -ENOEXEC;
		if (segment.p_type == PT_LOAD && segment.p_filesz && (segment.p_flags & PF_X)) load = true;
		if (segment.p_type != PT_DYNAMIC) continue;
		if (dynamic || segment.p_filesz % sizeof(Elf64_Dyn) || segment.p_filesz / sizeof(Elf64_Dyn) > 4096) return -ENOEXEC;
		dynamic = true; bool terminated = false;
		for (size_t at = 0; at < segment.p_filesz; at += sizeof(Elf64_Dyn)) {
			Elf64_Dyn entry{};
			error = readAt(fd, &entry, sizeof(entry), segment.p_offset + at); if (error) return error;
			if (entry.d_tag == DT_NULL) { terminated = true; break; }
			if (entry.d_tag == DT_NEEDED || entry.d_tag == DT_FILTER || entry.d_tag == DT_AUXILIARY ||
				entry.d_tag == DT_AUDIT || entry.d_tag == DT_DEPAUDIT) return -ENOEXEC;
		}
		if (!terminated) return -ENOEXEC;
	}
	return load ? 0 : -ENOEXEC;
}

int emptyDirectory(int fd) {
	int copy = fcntl(fd, F_DUPFD_CLOEXEC, 5);
	if (copy < 0) return -errno;
	std::unique_ptr<DIR, int(*)(DIR*)> directory(fdopendir(copy), closedir);
	if (!directory) { int error = errno; close(copy); return -error; }
	rewinddir(directory.get());
	for (;;) {
		errno = 0; auto entry = readdir(directory.get());
		if (!entry) return errno ? -errno : 0;
		if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) return -ENOTEMPTY;
	}
}

int addPolicyFiles(std::vector<ProtectedNode>& nodes, size_t generation) {
	size_t file, metadata;
	int error = addNode(nodes, generation, "generation.json", false, true, file); if (error) return error;
	error = addNode(nodes, generation, "input.json", false, true, file); if (error) return error;
	error = addNode(nodes, generation, "metadata", true, true, metadata); if (error) return error;
	int copy = fcntl(nodes[metadata].descriptor.fd(), F_DUPFD_CLOEXEC, 5);
	if (copy < 0) return -errno;
	std::unique_ptr<DIR, int(*)(DIR*)> directory(fdopendir(copy), closedir);
	if (!directory) { int saved = errno; close(copy); return -saved; }
	// The existing policy parser remains the only semantic reader. This walk
	// protects the declared catalog inputs without introducing a second parser.
	size_t count = 0;
	for (;;) {
		errno = 0; auto entry = readdir(directory.get());
		if (!entry) return errno ? -errno : 0;
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
		if (++count > 256) return -E2BIG;
		error = addNode(nodes, metadata, entry->d_name, false, true, file); if (error) return error;
	}
}

using NativeChild::milliseconds;
using NativeChild::waitStartupChild;
using NativeChild::checkWaitingChild;
using NativeChild::killAndReap;

int waitingChildIdentity(pid_t process, int pidfd, const Filesystem::ComposefsGenerationSelection& selected,
	const std::array<struct stat, 3>& namespaces) {
	if (int error = checkWaitingChild(process, pidfd)) return error;
	int pinned;
	if (int error = ExecNativeObservers::lifetimePid(pidfd, pinned, getpid())) return error;
	if (pinned != process) return -ESTALE;
	FD proc(open("/proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (proc.fd() < 0) return -errno;
	struct statfs filesystem{};
	if (fstatfs(proc.fd(), &filesystem) < 0) return -errno;
	if (filesystem.f_type != PROC_SUPER_MAGIC) return -ENOTSUP;
	int opened = beneath(proc.fd(), std::to_string(process).c_str(), O_PATH | O_DIRECTORY);
	if (opened < 0) return opened;
	FD task(opened);
	opened = beneath(task.fd(), "status", O_RDONLY | O_NONBLOCK);
	if (opened < 0) return opened;
	FD status(opened); std::string bytes; bytes.reserve(4096);
	for (;;) {
		char block[4096]; ssize_t count = read(status.fd(), block, sizeof(block));
		if (count < 0) { if (errno == EINTR) continue; return -errno; }
		if (!count) break;
		if (size_t(count) > 1024 * 1024 - bytes.size()) return -E2BIG;
		bytes.append(block, count);
	}
	if (int error = NativeProcessIdentity::credentials(bytes, selected.finalUid, selected.finalGid,
		selected.finalGroups)) return error;
	const char* names[] = {"ns/user", "ns/mnt"};
	for (size_t index = 0; index < 2; ++index) {
		FD descriptor(openat(task.fd(), names[index], O_RDONLY | O_CLOEXEC)); struct stat current{};
		if (descriptor.fd() < 0 || fstat(descriptor.fd(), &current) < 0 || fstatfs(descriptor.fd(), &filesystem) < 0) return -errno;
		if (filesystem.f_type != NSFS_MAGIC || !sameObject(current, namespaces[index])) return -ESTALE;
	}
	return checkWaitingChild(process, pidfd);
}

// The caller has already allocated all strings and pinned all inputs. Only
// fixed, async-signal-safe setup occurs in this fork child. Exec receives no
// ambient environment, loader search, inherited cwd or server descriptors.
[[noreturn]] void executeHelper(pid_t parent, int executable, int repository, int target,
	int output, int diagnostics, const char* digest) {
	if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != parent) _exit(126);
	int descriptors[] = {executable, repository, target, output, diagnostics};
	for (int& fd : descriptors) {
		fd = fcntl(fd, F_DUPFD_CLOEXEC, 5);
		if (fd < 0) _exit(126);
	}
	int null = open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	struct stat metadata{};
	if (null < 0 || fstat(null, &metadata) < 0 || !S_ISCHR(metadata.st_mode) || major(metadata.st_rdev) != 1 || minor(metadata.st_rdev) != 3 ||
		dup2(null, STDIN_FILENO) < 0 || fcntl(STDIN_FILENO, F_SETFD, 0) < 0 || dup2(descriptors[3], STDOUT_FILENO) < 0 ||
		dup2(descriptors[4], STDERR_FILENO) < 0 || dup2(descriptors[1], 3) < 0 || dup2(descriptors[2], 4) < 0 ||
		chdir("/") < 0) _exit(126);
#if !defined(SYS_close_range) || !defined(SYS_execveat)
	_exit(126);
#else
	if (syscall(SYS_close_range, 5U, UINT_MAX, CLOSE_RANGE_CLOEXEC) < 0) _exit(126);
	struct rlimit core{0, 0};
	if (setrlimit(RLIMIT_CORE, &core) < 0) _exit(126);
	umask(077);
	for (int number = 1; number < NSIG; ++number) {
		if (number == SIGKILL || number == SIGSTOP) continue;
		struct sigaction action{}; action.sa_handler = SIG_DFL; sigemptyset(&action.sa_mask);
		if (sigaction(number, &action, nullptr) < 0 && errno != EINVAL) _exit(126);
	}
	sigset_t empty; sigemptyset(&empty);
	if (sigprocmask(SIG_SETMASK, &empty, nullptr) < 0) _exit(126);
	char name[] = "darling-composefs-mount";
	char locale[] = "LC_ALL=C";
	char openssl[] = "OPENSSL_CONF=/dev/null";
	char* arguments[] = {name, const_cast<char*>(digest), nullptr};
	char* environment[] = {locale, openssl, nullptr};
	syscall(SYS_execveat, descriptors[0], "", arguments, environment, AT_EMPTY_PATH);
	_exit(126);
#endif
}

int drain(int fd, std::string& text, size_t limit, bool& eof) {
	char bytes[512];
	for (;;) {
		ssize_t count = read(fd, bytes, sizeof(bytes));
		if (count < 0) { if (errno == EINTR) continue; return errno == EAGAIN ? 0 : -errno; }
		if (!count) { eof = true; return 0; }
		if (size_t(count) > limit - text.size()) return -E2BIG;
		text.append(bytes, count);
	}
}

int helperReceipt(std::string_view receipt, std::string_view digest, int exitCode) {
	if (exitCode == 0) return receipt == std::string("DSCM1 OK ") + std::string(digest) + "\n" ? 0 : -EPROTO;
	constexpr std::string_view prefix = "DSCM1 ERR ";
	if (exitCode != 2 || receipt.substr(0, prefix.size()) != prefix || receipt.empty() || receipt.back() != '\n') return -EPROTO;
	auto number = receipt.substr(prefix.size(), receipt.size() - prefix.size() - 1);
	if (number.empty() || number.size() > 4 || number.front() == '0') return -EPROTO;
	int error = 0;
	for (char byte : number) { if (byte < '0' || byte > '9') return -EPROTO; error = error * 10 + byte - '0'; }
	return error > 0 && error <= 4095 ? -error : -EPROTO;
}

int runHelper(int executable, int repository, int target, const std::string& digest, bool& started) {
	int outputs[2], diagnostics[2];
	if (pipe2(outputs, O_CLOEXEC | O_NONBLOCK) < 0) return -errno;
	FD outputRead(outputs[0]), outputWrite(outputs[1]);
	if (pipe2(diagnostics, O_CLOEXEC | O_NONBLOCK) < 0) return -errno;
	FD diagnosticRead(diagnostics[0]), diagnosticWrite(diagnostics[1]);
	// Fixed bounds are allocated before fork and before any mount mutation.
	std::string receipt, diagnostic; receipt.reserve(helperReceiptLimit); diagnostic.reserve(helperDiagnosticsLimit);
	int64_t start = milliseconds(); if (start < 0) return -errno;
	const pid_t parent = getpid();
	pid_t helper = fork();
	if (helper < 0) return -errno;
	if (!helper) executeHelper(parent, executable, repository, target, outputWrite.fd(), diagnosticWrite.fd(), digest.c_str());
	started = true;
	outputWrite = FD(); diagnosticWrite = FD();
	FD pidfd;
#if defined(SYS_pidfd_open)
	pidfd = FD(syscall(SYS_pidfd_open, helper, 0));
	if (pidfd.fd() < 0) { int error = -errno; killAndReap(helper, -1); return error; }
#else
	killAndReap(helper, -1); return -ENOSYS;
#endif
	bool outputDone = false, diagnosticDone = false, exited = false;
	siginfo_t status{};
	int error = 0;
	for (;;) {
		error = drain(outputRead.fd(), receipt, helperReceiptLimit, outputDone); if (error) break;
		error = drain(diagnosticRead.fd(), diagnostic, helperDiagnosticsLimit, diagnosticDone); if (error) break;
		if (!exited) {
			error = waitStartupChild(helper, pidfd.fd(), status, 0);
			if (error && error != -EINTR) break;
			exited = !error && status.si_pid != 0;
		}
		if (exited && outputDone && diagnosticDone) break;
		int64_t now = milliseconds();
		if (now < 0) { error = -errno; break; }
		int64_t remaining = helperDeadlineMilliseconds - (now - start);
		if (remaining <= 0) { error = -ETIMEDOUT; break; }
		if (error == -EINTR) continue;
		struct pollfd watched[] = {{outputDone ? -1 : outputRead.fd(), POLLIN, 0},
			{diagnosticDone ? -1 : diagnosticRead.fd(), POLLIN, 0}, {exited ? -1 : pidfd.fd(), POLLIN, 0}};
		int ready = poll(watched, 3, static_cast<int>(remaining));
		if (ready < 0 && errno != EINTR) { error = -errno; break; }
	}
	if (error) { if (!exited) killAndReap(helper, pidfd.fd()); return error; }
	if (status.si_code != CLD_EXITED) return -ECHILD;
	return helperReceipt(receipt, digest, status.si_status);
}

[[noreturn]] void terminateStartup(const char* stage, int error, StartupComposefsChild& child) {
	child.retire();
	fprintf(stderr, "Cannot complete protected Composefs startup: %s: %s (errno=%d)\n", stage, strerror(-error), -error);
	_exit(EX_OSERR);
}

constexpr int pipeHandoffMilliseconds = 15000;

// Report a lost recipient as a broken handoff even if an inherited socket
// reference still permits writes. Preserve errors observing the pidfd.
int startupRecipientStatus(int pidfd) {
	const int error = processLifetimeStatus(pidfd);
	return error == -ESRCH ? -EPIPE : error;
}

int streamSocket(int descriptor) {
	if (descriptor < 3) return -EINVAL;
	int type = 0, domain = 0;
	socklen_t size = sizeof(type);
	if (getsockopt(descriptor, SOL_SOCKET, SO_TYPE, &type, &size) < 0) return -errno;
	size = sizeof(domain);
	if (getsockopt(descriptor, SOL_SOCKET, SO_DOMAIN, &domain, &size) < 0) return -errno;
	if (type != SOCK_STREAM || domain != AF_UNIX) return -EINVAL;
	int flags = fcntl(descriptor, F_GETFD);
	if (flags < 0) return -errno;
	return flags & FD_CLOEXEC ? 0 : -EINVAL;
}

int waitStream(int descriptor, short events, int64_t deadline) {
	for (;;) {
		int64_t now = milliseconds();
		if (now < 0) return -errno;
		if (now >= deadline) return -ETIMEDOUT;
		struct pollfd observed{descriptor, events, 0};
		int ready = poll(&observed, 1, static_cast<int>(deadline - now));
		if (ready < 0) { if (errno == EINTR) continue; return -errno; }
		if (!ready) return -ETIMEDOUT;
		if (observed.revents & POLLNVAL) return -EBADF;
		if (observed.revents & (events | POLLHUP | POLLERR)) return 0;
	}
}

int streamByte(int descriptor, char expected, bool sending, int64_t deadline) {
	for (;;) {
		if (int error = waitStream(descriptor, sending ? POLLOUT : POLLIN, deadline); error) return error;
		char byte = expected;
		ssize_t count = sending ? send(descriptor, &byte, 1, MSG_NOSIGNAL | MSG_DONTWAIT) :
			recv(descriptor, &byte, 1, MSG_DONTWAIT);
		if (count < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; return -errno; }
		if (count != 1) return -ECONNRESET;
		return byte == expected ? 0 : -EPROTO;
	}
}

}

struct StartupComposefsRequest::Contents {
	Filesystem::ComposefsGenerationSelection selected;
	Filesystem::DeclarationGeneration helperDigest{};
	std::optional<Filesystem::ReadonlyGuestReportingSelection> reporting;
	std::string installationPath, generationPath, imagePath, mountPath, digest;
	std::vector<ProtectedNode> nodes;
	size_t installationNode = 0, executable = 0, repository = 0, target = 0;
	pid_t process = -1;
	std::array<struct stat, 3> namespaces{};
	bool selectedFromInstallation = false;

	int openRoot(const char* path) {
		int error = rootEnvironment(&namespaces); if (error) return error;
		process = getpid(); installationPath = path;
		generationPath = installationPath + "/generation";
		mountPath = installationPath + "/mount";
		ProtectedNode root; root.descriptor = FD(open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)); root.directory = true;
		if (root.descriptor.fd() < 0) return -errno;
		error = protectedNode(root.descriptor.fd(), true, root.observed, root.native); if (error) return error;
		nodes.push_back(std::move(root));
		for (size_t at = 1; at < installationPath.size();) {
			size_t end = installationPath.find('/', at); if (end == std::string::npos) end = installationPath.size();
			if (nodes.size() == 256) return -ELOOP;
			error = addNode(nodes, installationNode, installationPath.substr(at, end - at), true, false, installationNode);
			if (error) return error;
			at = end + 1;
		}
		// A private exposure directory cannot become guest-reachable before
		// capture, even if the selected image contains searchable roots.
		return nodes[installationNode].observed.st_mode & 0077 ? -EPERM : 0;
	}

	int checkHelper() const {
		int error = staticExecutable(nodes[executable].descriptor.fd());
		return error || !selectedFromInstallation ? error : helperDigestMatches(nodes[executable].descriptor.fd(), helperDigest);
	}

	int complete() {
		digest = StartupComposefsSelection::imageDigestText(selected.imageVerityDigest);
		imagePath = installationPath + "/repo/objects/" + digest.substr(0, 2) + "/" + digest.substr(2);
		if (imagePath.size() >= 4096) return -ENAMETOOLONG;
		size_t code, generation, objects, prefix, image, images, repositoryMetadata;
		int error = addNode(nodes, installationNode, "code", true, true, code); if (error) return error;
		error = addNode(nodes, code, "darling-composefs-mount", false, true, executable); if (error) return error;
		error = checkHelper(); if (error) return error;
		error = addNode(nodes, installationNode, "repo", true, true, repository); if (error) return error;
		error = addNode(nodes, repository, "meta.json", false, true, repositoryMetadata); if (error) return error;
		error = addNode(nodes, repository, "images", true, true, images); if (error) return error;
		error = imageRegistration(nodes, images, digest); if (error) return error;
		error = addNode(nodes, repository, "objects", true, true, objects); if (error) return error;
		error = addNode(nodes, objects, digest.substr(0, 2), true, true, prefix); if (error) return error;
		error = addNode(nodes, prefix, digest.substr(2), false, true, image); if (error) return error;
		error = addNode(nodes, installationNode, "generation", true, true, generation); if (error) return error;
		error = addPolicyFiles(nodes, generation); if (error) return error;
		// Target is deliberately last: prepare retires only its path check after
		// helper attachment, then revalidates every other node including selection.
		error = addNode(nodes, installationNode, "mount", true, true, target); if (error) return error;
		error = emptyDirectory(nodes[target].descriptor.fd()); if (error) return error;
		return verifyNodes(nodes);
	}
};

StartupComposefsRequest::StartupComposefsRequest() noexcept = default;
StartupComposefsRequest::~StartupComposefsRequest() = default;
StartupComposefsRequest::StartupComposefsRequest(StartupComposefsRequest&&) noexcept = default;
StartupComposefsRequest& StartupComposefsRequest::operator=(StartupComposefsRequest&&) noexcept = default;
StartupComposefsRequest::operator bool() const noexcept { return bool(_contents); }
bool StartupComposefsRequest::matchesNativeIdentity(uid_t uid, gid_t gid) const noexcept {
	return _contents && _contents->selected.finalUid == uid && _contents->selected.finalGid == gid;
}

int StartupComposefsRequest::installedImageDomain(Filesystem::Records::Domain& output) const {
	if (!_contents || !_contents->selectedFromInstallation || _contents->process != getpid()) return -EPERM;
	try {
		std::array<struct stat, 3> namespaces{};
		if (int error = rootEnvironment(&namespaces)) return error;
		for (size_t i = 0; i < namespaces.size(); ++i)
			if (!sameObject(namespaces[i], _contents->namespaces[i])) return -ESTALE;
		if (int error = verifyNodes(_contents->nodes)) return error;
		const auto& image = _contents->selected;
		Filesystem::Records::Domain candidate{image.volume, {}};
		if (int error = Filesystem::MetadataParsing::composefsKeyGeneration(image.generation.identifier,
				image.generation.manifestDigest, image.imageVerityDigest, image.volume, candidate.generation))
			return error;
		output = candidate;
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int StartupComposefsRequest::protectedInstallation(const char* path,
	const Filesystem::ComposefsGenerationSelection& selected, StartupComposefsRequest& output) {
	if (output) return -EBUSY;
	if (!absoluteInstallationPath(path) || !validSelection(selected)) return -EINVAL;
	try {
		auto candidate = std::make_unique<Contents>();
		int error = candidate->openRoot(path); if (error) return error;
		candidate->selected = selected;
		error = candidate->complete(); if (error) return error;
		output._contents = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

int StartupComposefsRequest::installedSelection(const char* path, uid_t launcherUid, gid_t launcherGid,
	const std::vector<gid_t>& launcherGroups, StartupComposefsRequest& output) {
	return selectInstalled(path, launcherUid, launcherGid, launcherGroups, output, nullptr);
}

int StartupComposefsRequest::selectInstalled(const char* path, uid_t launcherUid, gid_t launcherGid,
	const std::vector<gid_t>& launcherGroups, StartupComposefsRequest& output, Inventory* inventory) {
	if (output) return -EBUSY;
	if (!absoluteInstallationPath(path) || !validInvokingIds(launcherUid, launcherGid) || !StartupComposefsSelection::validGroups(launcherGroups)) return -EINVAL;
	try {
		auto candidate = std::make_unique<Contents>();
		int error = candidate->openRoot(path); if (error) return error;
		size_t record;
		error = addNode(candidate->nodes, candidate->installationNode, "selection.json", false, true, record);
		if (error) return error;
		const auto& input = candidate->nodes[record];
		StartupComposefsSelection authored;
		error = StartupComposefsSelection::readInstalled(input.descriptor.fd(), input.observed, authored);
		if (error) return error;
		if (!authored.matchesLauncher(launcherUid, launcherGid)) return -EPERM;
		candidate->selected.generation = std::move(authored.generation);
		candidate->selected.imageVerityDigest = authored.imageVerityDigest;
		candidate->selected.volume = authored.volume;
		candidate->selected.finalUid = launcherUid;
		candidate->selected.finalGid = launcherGid;
		candidate->selected.finalGroups = launcherGroups;
		candidate->helperDigest = authored.helperDigest;
		candidate->reporting = authored.reporting;
		candidate->selectedFromInstallation = true;
		if (inventory) {
			if (!authored.reporting) return -ENODATA;
			inventory->imageDevice = authored.reporting->device;
			// Bind to every selector byte, including launcher and reporting
			// fields outside the image key. Finish with input before addNode
			// can relocate the vector. Both pins survive through helper exit.
			std::string bytes(input.observed.st_size, '\0');
			if ((error = readAt(input.descriptor.fd(), bytes.data(), bytes.size(), 0))) return error;
			if ((error = Filesystem::MetadataParsing::digest(bytes, inventory->selector))) return error;
			size_t plan;
			error = addNode(candidate->nodes, candidate->installationNode, "writable.json", false, true, plan);
			if (error) return error;
			const auto& node = candidate->nodes[plan];
			const auto& info = node.observed;
			if (info.st_nlink != 1 || (info.st_mode & 07777) != 0600) return -EPERM;
			if (info.st_size <= 0 || info.st_size > static_cast<off_t>(Filesystem::Records::maxBytes)) return -E2BIG;
			inventory->bytes.resize(info.st_size);
			if ((error = readAt(node.descriptor.fd(), inventory->bytes.data(), inventory->bytes.size(), 0))) return error;
			Filesystem::DeclarationGeneration actual{};
			if ((error = Filesystem::MetadataParsing::digest(inventory->bytes, actual))) return error;
			if (actual != inventory->expected) return -ESTALE;
		}
		if (!validSelection(candidate->selected)) return -EINVAL;
		error = candidate->complete(); if (error) return error;
		output._contents = std::move(candidate); return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

StartupComposefsChild::~StartupComposefsChild() { retire(); }

static int checkReadinessSocket(int readiness) {
	if (readiness < 0) return -EINVAL;
	int type = 0; socklen_t length = sizeof(type);
	if (getsockopt(readiness, SOL_SOCKET, SO_TYPE, &type, &length) < 0) return -errno;
	if (type != SOCK_STREAM) return -EINVAL;
	int domain = 0; length = sizeof(domain);
	if (getsockopt(readiness, SOL_SOCKET, SO_DOMAIN, &domain, &length) < 0) return -errno;
	if (domain != AF_UNIX) return -EINVAL;
	int flags = fcntl(readiness, F_GETFD);
	if (flags < 0) return -errno;
	if (!(flags & FD_CLOEXEC)) return -EINVAL;
	return 0;
}

#ifdef DSERVER_OBSERVED_APPARMOR
int StartupBirthReport::armStartupFork(pid_t& tracer, FD& lifetime) const {
	if (tracer || lifetime) return -EBUSY;
	if (getuid() || geteuid() || getgid() || getegid()) return -EPERM;
	ucred peer{};
	if (int error = readChannelPeer(channel.fd(), peer)) return error;
	if (peer.pid <= 1 || peer.uid || peer.gid) return -EPERM;
	// exchange enables SO_PASSCRED before sending and retains the actual
	// socket peer across both packets. Neither packet carries any rights.
	const char ready = 'B';
	char attached = 0;
	bool started = false;
	SupervisorTransport::Reply reply;
	auto outcome = SupervisorTransport::exchange(
		NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + SupervisorTransport::timeout),
		channel.fd(), peer, &ready, sizeof(ready), &attached, sizeof(attached), 0, -1, reply, started);
	if (!outcome.succeeded()) return outcome.stop == NativeWorkStop::TimedOut ? -ETIMEDOUT : outcome.error;
	if (attached != 'A') return -EPROTO;
	// SCM_CREDENTIALS identifies the process. Require its leader to be
	// the actual tracer thread before creating the namespace init.
	std::unique_ptr<char[]> buffer(new (std::nothrow) char[NativeProcessIdentity::statusCapacity]);
	if (!buffer) return -ENOMEM;
	std::string_view record;
	if (int error = NativeProc::readRecord("/proc/self/status", buffer.get(),
			NativeProcessIdentity::statusCapacity, record)) return error;
	if (int error = ExecNativeObservers::procNamespace(record, getpid())) return error;
	if (int error = ExecNativeObservers::checkStatus(record, getpid(),
			ExecNativeObservers::ThreadPolicy::Single, nullptr, peer.pid)) return error;
	if (int error = SupervisorTransport::supervisorStatus(reply.peer.fd())) return error;
	tracer = peer.pid;
	lifetime = std::move(reply.peer);
	return 0;
}
#endif

int StartupComposefsChild::inspectWaitingChild(bool namespaceInit) const {
	if (_expectedTracer) {
		if (int error = SupervisorTransport::supervisorStatus(_tracerPin.fd())) return error;
	}
	const int error = namespaceInit ?
		ExecNativeObservers::inspectNamespaceInit(_pidfd, _process, getpid(), _expectedTracer) :
		ExecNativeObservers::inspect(_pidfd, _process, getpid(), nullptr, _expectedTracer);
	if (error || !_expectedTracer) return error;
	return SupervisorTransport::supervisorStatus(_tracerPin.fd());
}

// All selected startup resources are prepared under the same permanent
// identity drop and single-threaded waiting-child requirement.
int StartupComposefsChild::startupResourceStatus(bool namespaceInit) const {
	uid_t real, effective, saved;
	gid_t group, effectiveGroup, savedGroup;
	if (getresuid(&real, &effective, &saved) < 0 || getresgid(&group, &effectiveGroup, &savedGroup) < 0)
		return -errno;
	if (!real || real != effective || real != saved || !group || group != effectiveGroup || group != savedGroup)
		return -EPERM;
	return inspectWaitingChild(namespaceInit);
}

int StartupComposefsChild::cloneInit(int readiness, NativeChild::Birth birth, const StartupBirthReport* report) {
	if (*this) return -EBUSY;
	if (int error = checkReadinessSocket(readiness)) return error;
	FD tracerPin;
	pid_t tracer = 0;
#ifdef DSERVER_OBSERVED_APPARMOR
	if (birth == NativeChild::Birth::Observed) {
		if (!report) return -ENODATA;
		if (int error = report->armStartupFork(tracer, tracerPin)) return error;
	} else if (report) return -EINVAL;
#else
	if (report) return -EINVAL;
#endif
	int pin = -1;
	const pid_t child = DarlingServer::NativeChild::create(DarlingServer::NativeChild::PidNamespace::New, pin, birth);
	if (child <= 0) return child;
	if (pin < 0) {
		shutdown(readiness, SHUT_RDWR);
		killAndReap(child, -1);
		return -ENOTSUP;
	}
	_process = child;
	_readiness = readiness;
	_pidfd = pin;
	_expectedTracer = tracer;
	_tracerPin = std::move(tracerPin);
	if (int error = checkWaitingChild(child, pin)) {
		retire();
		return error;
	}
	return child;
}

int StartupComposefsChild::adopt(pid_t process, int readiness, StartupComposefsChild& output) {
	if (output) return -EBUSY;
	if (process <= 0 || process == getpid()) return -EINVAL;
	if (int error = checkReadinessSocket(readiness)) return error;
	siginfo_t observation{};
	if (int error = waitStartupChild(process, -1, observation, 0)) return error;
	if (observation.si_pid) return -ECHILD;
#if !defined(SYS_pidfd_open)
	shutdown(readiness, SHUT_RDWR); killAndReap(process, -1);
	return -ENOSYS;
#else
	int pidfd = syscall(SYS_pidfd_open, process, 0);
	if (pidfd < 0) {
		int error = -errno;
		shutdown(readiness, SHUT_RDWR); killAndReap(process, -1);
		return error;
	}
	output._process = process; output._readiness = readiness; output._pidfd = pidfd; return 0;
#endif
}

void StartupComposefsChild::retire() noexcept {
	_tracerPin = {};
	_expectedTracer = 0;
	_releaseControl = {};
	_legacyEnrollment.reset();
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
	_pendingPeers = {};
#endif
	_pipeStreams = {};
	_nullDevice = {};
	_imageMemoryCapture = {};
	_replacementImageMemoryCapture = {};
	if (_pidfd < 0) return;
	shutdown(_readiness, SHUT_RDWR);
	killAndReap(_process, _pidfd);
	close(_pidfd); _pidfd = -1; _process = -1; _readiness = -1;
}

int StartupComposefsChild::prepareNullDevice() {
	if (_pidfd < 0) return -ENOENT;
	auto refuse = [&](int error) { retire(); return error; };
	if (_nullDevice) return refuse(-EBUSY);
	if (int error = startupResourceStatus()) return refuse(error);
	if (int error = NativeNull::capture(_nullDevice)) return refuse(error);
	return 0;
}

int StartupComposefsChild::prepareExecutionSupervisor(const StartupComposefsGeneration& generation,
	SupervisorMemoryMode mode, bool escrowStandardPlans,
	StartupBirthReport* report, const Filesystem::StartupWritableSession* writable) {
	// The authority consumes both birth endpoints even on a partial transfer.
	// Retire our end on early refusal too, including a failed peer check.
	StartupBirthReport attempt;
	if (report) attempt = std::move(*report);
	if (_pidfd < 0) return -ENOENT;
	const Filesystem::ComposefsGeneration* image = nullptr;
	int error = generation.get(image);
	if (error || !image) { retire(); return error ? error : -ENODATA; }
	return enrollSupervisor(image->manifestDigest(), mode, escrowStandardPlans, report ? &attempt : nullptr, writable);
}

int StartupComposefsChild::prepareExecutionSupervisor(const StartupProtectedGeneration& generation,
	SupervisorMemoryMode mode, bool escrowStandardPlans) {
	if (_pidfd < 0) return -ENOENT;
	const Filesystem::ProtectedGeneration* image = nullptr;
	int error = generation.get(image);
	if (!error && !image) error = -ENODATA;
	if (!error && _pipeStreams) error = -EINVAL;
	if (!error) error = image->observeRetained();
	if (error) { retire(); return error; }
	const auto manifest = image->manifestDigest();
	if (int result = enrollSupervisor(manifest, mode, escrowStandardPlans)) return result;
	_legacyEnrollment = manifest;
	return 0;
}

int StartupComposefsChild::enrollSupervisor(const Filesystem::DeclarationGeneration& manifest,
	SupervisorMemoryMode mode, bool escrowStandardPlans,
	StartupBirthReport* report, const Filesystem::StartupWritableSession* writable) {
	auto refuse = [&](int error) { retire(); return error; };
	if (mode != SupervisorMemoryMode::WriteOnly && mode != SupervisorMemoryMode::IndependentReadWrite) return refuse(-EINVAL);
	if (escrowStandardPlans && mode != SupervisorMemoryMode::IndependentReadWrite) return refuse(-EINVAL);
	if (_imageMemoryCapture || _replacementImageMemoryCapture) return refuse(-EBUSY);
	if (!_nullDevice) return refuse(-ENODATA);
	if (int error = startupResourceStatus(true)) return refuse(error);

	SupervisorEndpoint::NativeConnection connection;
	if (int error = SupervisorEndpoint::connectNative(_process, connection)) return refuse(error);
	const auto& peer = connection.peer;
	if (_expectedTracer && (!report || !escrowStandardPlans || peer.pid != _expectedTracer))
		return refuse(-ESTALE);
	if (report) {
		if (int error = report->matchControl(connection.control.fd(), peer)) return refuse(error);
		if (writable) {
#if DARLING_COMPOSEFS_EXEC_SUPERVISOR
			if (int error = writable->reportStartupChildren(std::move(report->channel), _process, _pidfd, _expectedTracer))
				return refuse(error);
#else
			return refuse(-ENOTSUP);
#endif
		} else if (int error = std::move(*report).send(_process, _pidfd)) return refuse(error);
	}
	FD initial, replacement;
	if (int error = SupervisorTransport::enroll(connection.control.fd(), peer,
		{4, _process, manifest}, _pidfd, initial, replacement, report && escrowStandardPlans, _expectedTracer))
		return refuse(error);
	if (int error = prepareImageMemory(std::move(initial), peer, mode)) return error;
	if (int error = prepareReplacementImageMemory(std::move(replacement), peer, true, true, escrowStandardPlans))
		return error;
	if (report) _releaseControl = std::move(connection.control);
	return 0;
}

int StartupComposefsChild::prepareImageMemory(FD channel, const struct ucred& supervisor, SupervisorMemoryMode mode) {
	if (_pidfd < 0) return -ENOENT;
	auto refuse = [&](int error) { retire(); return error; };
	if (_imageMemoryCapture) return refuse(-EBUSY);
	if (supervisor.pid == _process) return refuse(-EPERM);
	if (int error = startupResourceStatus()) return refuse(error);
	if (int error = InitialImageMemoryCapture::prepare(_process, std::move(channel), supervisor,
		_imageMemoryCapture, mode)) return refuse(error);
	return 0;
}

int StartupComposefsChild::prepareReplacementImageMemory(FD channel, const struct ucred& supervisor,
	bool observeStandardDescriptors, bool disposeStandardDescriptors, bool escrowStandardPlans) {
	if (_pidfd < 0) return -ENOENT;
	auto refuse = [&](int error) { retire(); return error; };
	if (_replacementImageMemoryCapture) return refuse(-EBUSY);
	if (int error = startupResourceStatus()) return refuse(error);
	if (!_imageMemoryCapture || supervisor.pid != _imageMemoryCapture->_supervisor.pid ||
		supervisor.uid != _imageMemoryCapture->_supervisor.uid ||
		supervisor.gid != _imageMemoryCapture->_supervisor.gid) return refuse(-EINVAL);
	if (escrowStandardPlans && (_imageMemoryCapture->_mode != SupervisorMemoryMode::IndependentReadWrite ||
		!observeStandardDescriptors || !disposeStandardDescriptors)) return refuse(-EINVAL);
	if (int error = SupervisorTransport::prepareChannelPair(
		_imageMemoryCapture->_channel.fd(), channel.fd(), supervisor)) return refuse(error);
	if (int error = processLifetimeStatus(_pidfd)) return refuse(error);
	if (int error = ReplacementImageMemoryCapture::prepare(_process, std::move(channel), supervisor,
		_replacementImageMemoryCapture, observeStandardDescriptors, disposeStandardDescriptors,
		_imageMemoryCapture->_mode, escrowStandardPlans)) return refuse(error);
	return 0;
}

int StartupComposefsChild::preparePipeStreams(StartupPipePeers& output) {
	if (_pidfd < 0) return -ENOENT;
	auto refuse = [&](int error) { retire(); return error; };
	if (_pipeStreams || output.input || output.output || output.error) return refuse(-EBUSY);
	if (int error = streamSocket(_readiness); error) return refuse(error);
	if (int error = startupRecipientStatus(_pidfd)) return refuse(error);
	if (int error = startupResourceStatus()) return refuse(error);
	int64_t start = milliseconds();
	if (start < 0) return refuse(-errno);
	const int64_t deadline = start + pipeHandoffMilliseconds;
	StartupPipePeers peers;
	std::array<FD, 3> endpoints;
	std::shared_ptr<std::array<std::shared_ptr<NativePipe>, 3>> grants;
	try {
		grants = std::make_shared<std::array<std::shared_ptr<NativePipe>, 3>>();
		(*grants)[0] = NativePipe::create(endpoints[0], peers.input);
		(*grants)[1] = NativePipe::create(peers.output, endpoints[1]);
		(*grants)[2] = NativePipe::create(peers.error, endpoints[2]);
	} catch (const std::bad_alloc&) { return refuse(-ENOMEM); }
	catch (const std::system_error& error) { return refuse(error.code().value() > 0 ? -error.code().value() : -EIO); }
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
	if (!getuid() || getuid()!=geteuid() || _sessionMaster) return refuse(-EPERM);
    FD root(open("/", O_CLOEXEC|O_PATH|O_DIRECTORY));
    if (!root) return refuse(-errno);
    int pts = NativePath::beneath(root.fd(),"run/darling/pts", O_PATH|O_DIRECTORY,false);
    if (pts<0) return refuse(pts);
    FD dir(pts);
    struct statfs fs{};
    struct stat mount{},host{},master{},slave{};
    if (fstatfs(pts,&fs) || fstat(pts,&mount) || lstat("/dev/pts",&host)) return refuse(-errno);
    if (fs.f_type!=DEVPTS_SUPER_MAGIC || mount.st_dev==host.st_dev || mount.st_uid || (mount.st_mode&0022)) return refuse(-EPERM);
    int m = NativePath::beneath(pts,"ptmx",O_RDWR|O_NOCTTY|O_NONBLOCK);
    if (m<0) return refuse(m);
    _sessionMaster=FD(m);
    int lock=0;
    if (fstat(m,&master) || !S_ISCHR(master.st_mode) || master.st_dev!=mount.st_dev ||
        ioctl(m,TIOCSPTLCK,&lock)) return refuse(-EPERM);
    FD replica(ioctl(m,TIOCGPTPEER,O_RDWR|O_NOCTTY|O_CLOEXEC));
    if (!replica || fstat(replica.fd(),&slave) || slave.st_dev!=mount.st_dev || !S_ISCHR(slave.st_mode) ||
        slave.st_uid!=getuid() || (slave.st_mode&0777)!=0600) return refuse(-EPERM);
    unsigned int number=0;
    if (ioctl(m,TIOCGPTN,&number)) return refuse(-errno);
    char name[16]{};
    if (snprintf(name,sizeof(name),"%u",number)<=0) return refuse(-EINVAL);
    int snapshot=NativePath::beneath(pts,name,O_PATH);
    if (snapshot<0) return refuse(snapshot);
    FD pin(snapshot);
    struct stat pinned{};
    if (fstat(snapshot,&pinned) || pinned.st_dev!=slave.st_dev || pinned.st_ino!=slave.st_ino ||
        pinned.st_rdev!=slave.st_rdev || pinned.st_mode!=slave.st_mode || pinned.st_uid!=slave.st_uid ||
        pinned.st_gid!=slave.st_gid) return refuse(-ESTALE);
    try { _terminalPin=std::make_shared<const std::pair<FD,unsigned>>(std::move(pin),number); }
    catch(const std::bad_alloc&) {return refuse(-ENOMEM);}
    char marker = 'T';
    const int descriptors[] = {endpoints[0].fd(), endpoints[1].fd(), endpoints[2].fd(), replica.fd()};
#else
	char marker = 'P';
	const int descriptors[] = {endpoints[0].fd(), endpoints[1].fd(), endpoints[2].fd()};
#endif
	struct iovec bytes{&marker, sizeof(marker)};
	alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(sizeof(descriptors))]{};
	struct msghdr message{};
	message.msg_iov = &bytes; message.msg_iovlen = 1;
	message.msg_control = control; message.msg_controllen = sizeof(control);
	auto header = CMSG_FIRSTHDR(&message);
	header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
	header->cmsg_len = CMSG_LEN(sizeof(descriptors));
	memcpy(CMSG_DATA(header), descriptors, sizeof(descriptors));
	for (;;) {
		if (int error = waitStream(_readiness, POLLOUT, deadline); error) return refuse(error);
		ssize_t sent = sendmsg(_readiness, &message, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (sent < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; return refuse(-errno); }
		if (sent != 1) return refuse(-EIO);
		break;
	}
	// SCM_RIGHTS has transferred these references. Do not retain an extra
	// reader/writer while waiting for acknowledgment or throughout Server life.
	endpoints = {};
	if (int error = streamByte(_readiness, 'S', false, deadline); error) return refuse(error);
	_pipeStreams = std::move(grants);
	output = std::move(peers);
	return 0;
}

// Private readiness socket, distinct from the authenticated service connection.
// Own every installed right before checking the marker or descriptor count.
static int receiveStartupRights(int readiness, char expected, size_t rights,
		std::array<FD, 4>& incoming, int64_t* streamDeadline) {
	auto refuse = [&](int error) { if (readiness >= 0) shutdown(readiness, SHUT_RDWR); return error; };
	if (int error = streamSocket(readiness); error) return refuse(error);
	// The final image replaces the original blocking readiness byte.
	// The owner bounds the entire startup, including generation preparation.
	// Only the separate pipe handshake starts a local transfer clock.
	if (streamDeadline) {
		const auto start = milliseconds();
		if (start < 0) return refuse(-errno);
		*streamDeadline = start + pipeHandoffMilliseconds;
	}
	char marker = 0;
	struct iovec bytes{&marker, sizeof(marker)};
	alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(4 * sizeof(int))]{};
	struct msghdr message{};
	message.msg_iov = &bytes; message.msg_iovlen = 1;
	message.msg_control = control;
	ssize_t received;
	for (;;) {
		if (streamDeadline) {
			if (int error = waitStream(readiness, POLLIN, *streamDeadline)) return refuse(error);
		}
		message.msg_controllen = sizeof(control); message.msg_flags = 0;
		received = recvmsg(readiness, &message, MSG_CMSG_CLOEXEC | (streamDeadline ? MSG_DONTWAIT : 0));
		if (received < 0 && (errno == EINTR || (streamDeadline && (errno == EAGAIN || errno == EWOULDBLOCK)))) continue;
		break;
	}
	if (received < 0) return refuse(-errno);
	// Alignment padding can hold one extra int. Own every delivered right
	// before rejecting an invalid shape; the kernel closes truncated excess.
	size_t count = 0, headers = 0;
	bool malformed = false;
	for (auto header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
		++headers;
		if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
			header->cmsg_len < CMSG_LEN(0)) { malformed = true; continue; }
		const size_t length = header->cmsg_len - CMSG_LEN(0);
		if (length % sizeof(int)) malformed = true;
		for (size_t offset = 0; offset + sizeof(int) <= length; offset += sizeof(int)) {
			int descriptor;
			memcpy(&descriptor, CMSG_DATA(header) + offset, sizeof(descriptor));
			if (count < incoming.size()) incoming[count++] = FD(descriptor);
			else { close(descriptor); malformed = true; }
		}
	}
	if (received != 1 || marker != expected || malformed || headers != 1 || count != rights ||
		(message.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) return refuse(-EPROTO);
	return 0;
}

int StartupComposefsChild::receiveInitialImage(int readiness, FD& output) {
	if (output) return -EBUSY;
	std::array<FD, 4> incoming;
	if (int error = receiveStartupRights(readiness, 'I', 1, incoming, nullptr)) return error;
	if (int error = moveAboveStdio(incoming[0])) return error;
	output = std::move(incoming[0]);
	return 0;
}

int StartupComposefsChild::receivePipeStreams(int readiness) {
	std::array<FD, 4> incoming;
	int64_t deadline;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
	if (int error = receiveStartupRights(readiness, 'T', 4, incoming, &deadline)) return error;
    if (!incoming[3] || incoming[3].fd()<3 || getsid(0)!=getpid() ||
        ioctl(incoming[3].fd(),TIOCSCTTY,0) || tcgetpgrp(incoming[3].fd())!=getpgrp()) return -ENOTTY;
    incoming[3]={};
#else
	if (int error = receiveStartupRights(readiness, 'P', 3, incoming, &deadline)) return error;
#endif
	auto refuse = [&](int error) { shutdown(readiness, SHUT_RDWR); return error; };
	auto validate = [](int descriptor, unsigned index, void*) -> int {
		struct stat observed{};
		int flags;
		do { flags = fcntl(descriptor, F_GETFL); } while (flags < 0 && errno == EINTR);
		if (flags < 0) return -errno;
		int result;
		do { result = fstat(descriptor, &observed); } while (result < 0 && errno == EINTR);
		if (result < 0) return -errno;
		if (!S_ISFIFO(observed.st_mode) || (flags & (O_PATH | O_NONBLOCK)) ||
			(flags & O_ACCMODE) != (index == 0 ? O_RDONLY : O_WRONLY)) return -EINVAL;
		return 0;
	};
	int owned[3] = { incoming[0].extract(), incoming[1].extract(), incoming[2].extract() };
	if (int error = dserver_native_standard_install_owned(owned, DSERVER_NATIVE_STANDARD_MASK, validate, nullptr))
		return refuse(error);
	if (int error = streamByte(readiness, 'S', true, deadline); error) return refuse(error);
	return 0;
}

int StartupComposefsChild::allowReady(bool requireImage) {
	if (_pidfd < 0) return -ENOENT;
	if (int error = startupRecipientStatus(_pidfd)) { retire(); return error; }
	// Recheck the original peer pair after Server construction, before
	// release. A dead peer or replaced channel must retire the child.
	if (_replacementImageMemoryCapture) {
		if (!_imageMemoryCapture) { retire(); return -ESTALE; }
		if (int error = SupervisorTransport::prepareChannelPair(
			_imageMemoryCapture->_channel.fd(), _replacementImageMemoryCapture->_channel.fd(),
			_imageMemoryCapture->_supervisor)) { retire(); return error; }
	}
	if (_releaseControl) {
		if (int error = SupervisorTransport::channelShutdownStatus(_releaseControl.fd())) { retire(); return error; }
	}
	if (int error = inspectWaitingChild()) { retire(); return error; }
	FD initialImage;
	if (_releaseControl && _replacementImageMemoryCapture &&
		_replacementImageMemoryCapture->standardPlanEscrowEnabled()) {
		if (int error = SupervisorTransport::awaitObserver(_releaseControl.fd(),
				_imageMemoryCapture->_supervisor, _pidfd, requireImage ? &initialImage : nullptr)) { retire(); return error; }
		if (int error = SupervisorTransport::channelShutdownStatus(_imageMemoryCapture->_channel.fd(),
				_replacementImageMemoryCapture->_channel.fd())) { retire(); return error; }
	}
	if (requireImage && !initialImage) { retire(); return -ENODATA; }
	if (_expectedTracer) {
		if (!requireImage) { retire(); return -EPROTO; }
		if (int error = inspectWaitingChild(true)) { retire(); return error; }
	}
	if (initialImage) _replacementImageMemoryCapture->_holdCompletion.store(true);
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
	if (!initialImage || !_pipeStreams || !_releaseControl || !_expectedTracer) { retire(); return -EPERM; }
	const int peers[] = {_pendingPeers.input.fd(), _pendingPeers.output.fd(), _pendingPeers.error.fd()};
	int sent;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
	const int master = _sessionMaster.fd();
    if (master<3) { retire(); return -EBADF; }
    do { sent=sendSupervisorPacket(_releaseControl.fd(),"T",1,&master,1); } while(sent==-EINTR);
    _sessionMaster={};
    if (sent) { retire(); return sent; }
#endif
    do { sent = sendSupervisorPacket3(_releaseControl.fd(), "P", 1, peers, 3); } while (sent == -EINTR);
	_pendingPeers = {};
	if (sent) { retire(); return sent; }
#endif
	const int descriptor = initialImage.fd();
	const char marker = requireImage ? 'I' : '.';
	int release;
	do { release = sendSupervisorPacket(_readiness, &marker, 1, &descriptor, requireImage ? 1 : 0); }
	while (release == -EINTR);
	if (release) { retire(); return release; }
	if (_releaseControl) {
		int error;
		do { error = sendSupervisorPacket(_releaseControl.fd(), &supervisorChildReleased, sizeof(supervisorChildReleased)); }
		while (error == -EINTR);
		if (error) { retire(); return error; }
		_releaseControl = {};
	}
	_legacyEnrollment.reset();
	_pipeStreams = {};
	_nullDevice = {};
	_imageMemoryCapture = {};
	_replacementImageMemoryCapture = {};
	_tracerPin = {};
	_expectedTracer = 0;
	close(_pidfd); _pidfd = -1; _process = -1; _readiness = -1; return 0;
}

int StartupComposefsCoordinator::prepare(StartupComposefsRequest&& request, StartupComposefsChild& child,
	StartupComposefsGeneration& output) {
	if (!request) return 0;
	auto selected = std::move(request._contents);
	bool started = false;
	bool signalsBlocked = false; sigset_t originalSignals{};
	auto refuse = [&](int error) {
		// Retire all protected inputs before an originally unblocked handler
		// could run again. Child retirement also occurs under the same mask.
		selected.reset();
		child.retire();
		if (signalsBlocked && sigprocmask(SIG_SETMASK, &originalSignals, nullptr) < 0)
			terminateStartup("signals", -errno, child);
		signalsBlocked = false;
		return error;
	};
	if (output) return refuse(-EBUSY);
	if (!child || selected->process != getpid()) return refuse(-EPERM);
	try {
		std::array<struct stat, 3> namespaces{};
		int error = rootEnvironment(&namespaces); if (error) return refuse(error);
		sigset_t all;
		if (sigfillset(&all) < 0 || sigprocmask(SIG_SETMASK, &all, &originalSignals) < 0) return refuse(-errno);
		signalsBlocked = true;
		// Rebind after blocking: a previously installed handler could have run
		// between the first root preflight and this single-threaded boundary.
		error = rootEnvironment(&namespaces); if (error) return refuse(error);
		for (size_t index = 0; index < namespaces.size(); ++index)
			if (!sameObject(namespaces[index], selected->namespaces[index])) return refuse(-ESTALE);
		error = waitingChildIdentity(child._process, child._pidfd, selected->selected, selected->namespaces);
		if (error) return refuse(error);
		if (int observer = child.inspectWaitingChild()) return refuse(observer);
		error = verifyNodes(selected->nodes); if (error) return refuse(error);
		error = selected->checkHelper(); if (error) return refuse(error);
		error = emptyDirectory(selected->nodes[selected->target].descriptor.fd()); if (error) return refuse(error);
		error = runHelper(selected->nodes[selected->executable].descriptor.fd(), selected->nodes[selected->repository].descriptor.fd(),
			selected->nodes[selected->target].descriptor.fd(), selected->digest, started);
		if (error) { if (started) terminateStartup("helper", error, child); return refuse(error); }
		// Mount attachment changes the named target, while the held directory
		// remains the original protected underlying node. Verify every other
		// path and its ancestry after the helper has exited and been reaped.
		struct stat target{}; Filesystem::NativeMetadata targetIdentity{};
		error = protectedNode(selected->nodes[selected->target].descriptor.fd(), true, target, targetIdentity);
		if (error || !sameNativeObject(targetIdentity, selected->nodes[selected->target].native) ||
			target.st_mode != selected->nodes[selected->target].observed.st_mode)
			terminateStartup("target", error ? error : -ESTALE, child);
		selected->nodes.pop_back();
		error = verifyNodes(selected->nodes); if (error) terminateStartup("installation", error, child);
		error = rootEnvironment(&namespaces); if (error) terminateStartup("parent", error, child);
		for (size_t index = 0; index < namespaces.size(); ++index)
			if (!sameObject(namespaces[index], selected->namespaces[index])) terminateStartup("namespace", -ESTALE, child);
		error = waitingChildIdentity(child._process, child._pidfd, selected->selected, selected->namespaces);
		if (error) terminateStartup("child", error, child);
		selected->nodes.clear();
		// No root-granted source descriptor crosses a credential transition.
		// The complete existing factory independently checks the fixed selected
		// identities, protected ancestry, fs-verity and native mount profile.
		error = StartupComposefsGeneration::captureAndDrop(selected->generationPath.c_str(), selected->imagePath.c_str(),
			selected->mountPath.c_str(), selected->selected, output);
		if (error) terminateStartup("capture", error, child);
		// The optional reporting selection was authenticated as part of the
		// same protected installation record. Copy only its scalar values;
		// no root-granted descriptor crosses the native transition.
		output._reporting = selected->reporting;
		// The nested capture transaction restored our blocked mask. Publish
		// only after restoring the caller's original mask under final native
		// confinement; no privilege or dumpability repair occurs here.
		if (sigprocmask(SIG_SETMASK, &originalSignals, nullptr) < 0) terminateStartup("signals", -errno, child);
		signalsBlocked = false;
		return 0;
	} catch (const std::bad_alloc&) {
		if (started) terminateStartup("allocation", -ENOMEM, child);
		return refuse(-ENOMEM);
	} catch (...) {
		if (started) terminateStartup("exception", -EIO, child);
		return refuse(-EIO);
	}
}

}
