#ifndef DARLINGSERVER_DEVELOPMENT_COPY_HPP
#define DARLINGSERVER_DEVELOPMENT_COPY_HPP

#include <darlingserver/development-declarations.hpp>
#include <fcntl.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <unistd.h>

namespace DarlingServer::Filesystem {

// Walk a quiescent tree one descriptor at a time. No pins escape a partial walk.
enum class DevelopmentTree { Private, ReadOnlyInput };

inline int pinDevelopmentTree(int root, const DevelopmentDeclarations& expected,
		WritableObjectPins& output, DevelopmentTree tree) {
	const bool input = tree == DevelopmentTree::ReadOnlyInput;
	const uid_t owner = input ? 0 : getuid();
	const gid_t group = input ? 0 : getgid();
	const mode_t directoryMode = S_IFDIR | (input ? 0555 : 0700);
	const mode_t fileMode = S_IFREG | (input ? 0444 : 0600);
	if (!output.empty() || expected.seeds.empty() || expected.seeds.size() > InstallationDeclarations::maxEntries)
		return -EINVAL;
	try {
		std::map<std::string, Records::Kind> ordered;
		for (const auto& seed : expected.seeds)
			if (!ordered.emplace(seed.path, seed.metadata.kind).second) return -EINVAL;
		if (ordered.begin()->first != "" || ordered.begin()->second != Records::Kind::Directory) return -EINVAL;
		WritableObjectPins pins;
		for (const auto& [path, kind] : ordered) {
			const bool directory = kind == Records::Kind::Directory;
			if (!directory && kind != Records::Kind::Regular) return -EOPNOTSUPP;
			const auto slash = path.rfind('/');
			const auto leaf = path.empty() ? "." : path.substr(slash + 1);
			int parent = root;
			if (!path.empty()) {
				if (path.front() == '/' || !Records::validName(leaf)) return -EINVAL;
				const auto it = pins.find(slash == std::string::npos ? "" : path.substr(0, slash));
				if (it == pins.end()) return -EINVAL;
				parent = it->second->descriptor();
			}
			struct stat before{};
			if (fstatat(parent, leaf.c_str(), &before, AT_SYMLINK_NOFOLLOW)) return -errno;
			if (before.st_uid != owner || before.st_gid != group ||
				before.st_mode != (directory ? directoryMode : fileMode)) return -EPERM;
			FD fd(openat(parent, leaf.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW |
				(directory ? O_DIRECTORY : 0)));
			if (fd.fd() < 0) return -errno;
			struct stat current{};
			if (fstat(fd.fd(), &current)) return -errno;
			if (before.st_dev != current.st_dev || before.st_ino != current.st_ino ||
				before.st_mode != current.st_mode || before.st_uid != current.st_uid ||
				before.st_gid != current.st_gid) return -ESTALE;
			auto pin = std::make_shared<Object>();
			if (int error = Object::pin(fd.fd(), *pin)) return error;
			pins.emplace(path, std::move(pin));
		}
		output.swap(pins);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

inline int pinPrivateDevelopment(int root, const DevelopmentDeclarations& expected, WritableObjectPins& output) {
	return pinDevelopmentTree(root, expected, output, DevelopmentTree::Private);
}

// Disposable, quiescent development backing only. The caller provides an
// exclusive private parent and readable installation pins. On any failure
// discard the entire scratch tree. Never merge, repair or adopt existing data.
// The destination still needs its own snapshot and seedDeclaredDevelopment.
inline int copyDeclaredDevelopment(int parent, const std::string& name, const ComponentVolume& volume,
	const DevelopmentDeclarations& expected, const InstallationDeclarations& input,
	const WritableObjectPins& source, WritableObjectPins& output) {
	if (!Records::validName(name) || !output.empty()) return -EINVAL;
	struct stat base{};
	if (fstat(parent, &base)) return -errno;
	if (!getuid() || !getgid() || geteuid() != getuid() || getegid() != getgid() ||
		!S_ISDIR(base.st_mode) || base.st_uid != getuid() || base.st_gid != getgid() ||
		(base.st_mode & 07777) != 0700) return -EPERM;
	if (int error = checkDevelopmentDeclarations(volume, expected, input, source)) return error;
	try {
		std::map<std::string, std::string> aliases;
		for (const auto& group : expected.regularAliases)
			for (size_t i = 1; i < group.size(); ++i) aliases.emplace(group[i], group.front());
		WritableObjectPins result;
		// Ordered keys put parents and canonical hard links first.
		for (const auto& [path, pin] : source) {
			const auto slash = path.rfind('/');
			const auto leaf = path.empty() ? name : path.substr(slash + 1);
			if (!Records::validName(leaf)) return -EINVAL;
			int dir = parent;
			if (!path.empty()) {
				const auto it = result.find(slash == std::string::npos ? "" : path.substr(0, slash));
				if (it == result.end()) return -EINVAL;
				dir = it->second->descriptor();
			}
			NativeMetadata native{};
			if (int error = pin->metadata(native)) return error;
			const bool directory = S_ISDIR(native.mode);
			if (directory) {
				if (mkdirat(dir, leaf.c_str(), 0700)) return -errno;
			} else if (auto alias = aliases.find(path); alias != aliases.end()) {
				const auto first = result.find(alias->second);
				if (first == result.end()) return -EINVAL;
				const auto held = "/proc/self/fd/" + std::to_string(first->second->descriptor());
				if (linkat(AT_FDCWD, held.c_str(), dir, leaf.c_str(), AT_SYMLINK_FOLLOW)) return -errno;
				result.emplace(path, first->second);
				continue;
			} else {
				if (path.empty() || !S_ISREG(native.mode)) return -EINVAL;
				CapturedPayload payload;
				if (int error = input.capturePayload(pin->descriptor(), input.snapshot(), payload)) return error;
				FD file(openat(dir, leaf.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600));
				if (file.fd() < 0) return -errno;
				off_t offset = 0;
				while (uint64_t(offset) < payload.size()) {
					auto n = sendfile(file.fd(), payload.bytes().descriptor(), &offset, payload.size() - offset);
					if (n < 0 && errno == EINTR) continue;
					if (n <= 0) return n ? -errno : -EIO;
				}
			}
			FD read(openat(dir, leaf.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC |
				(directory ? O_DIRECTORY : 0)));
			if (read.fd() < 0) return -errno;
			auto copy = std::make_shared<Object>();
			if (int error = Object::pin(read.fd(), *copy)) return error;
			NativeMetadata current{};
			if (int error = copy->metadata(current)) return error;
			if (current.owner != getuid() || current.group != getgid() ||
				current.mode != (directory ? (S_IFDIR | 0700) : (S_IFREG | 0600))) return -ESTALE;
			result.emplace(path, std::move(copy));
		}
		output.swap(result);
		return 0;
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}
}
#endif
