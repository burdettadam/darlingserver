// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/observed-apparmor.hpp>
#include <darlingserver/native-private-fd.hpp>
#include <dirent.h>
#include <linux/magic.h>
#include <memory>
#include <poll.h>
#include <string_view>
#include <sys/vfs.h>

namespace DarlingServer::ObservedAppArmor {
namespace {
constexpr char digest[] = DSERVER_OBSERVED_POLICY_SHA256;
static_assert(sizeof(digest) == 65);

int filesystem(int fd, long magic) noexcept {
	struct statfs info{};
	if (fstatfs(fd, &info)) return -errno;
	return info.f_type == magic ? 0 : -EPROTO;
}

int match(int directory, const char* attribute, std::string_view expected, long magic = AAFS_MAGIC) noexcept {
	// Only the kernel's raw_sha256 link may be followed.
	const bool raw = magic == AAFS_MAGIC && std::string_view(attribute) == "raw_sha256";
	FD fd(openat(directory, attribute, O_RDONLY | O_NONBLOCK | O_CLOEXEC | (raw ? 0 : O_NOFOLLOW)));
	if (!fd) return -errno;
	if (int error = filesystem(fd.fd(), magic)) return error;
	char line[80];
	const auto size = read(fd.fd(), line, sizeof(line));
	if (size < 0) return -errno;
	if (size != static_cast<ssize_t>(expected.size() + 1) || line[size - 1] != '\n' ||
		std::string_view(line, expected.size()) != expected) return -ESTALE;
	return 0;
}

struct CloseDirectory {
	void operator()(DIR* directory) const noexcept { closedir(directory); }
};

int verifyProfiles() noexcept {
	constexpr std::string_view roles[]{supervisorLabel, "darling-qual-client", "darling-qual-runtime"};
	std::unique_ptr<DIR, CloseDirectory> directory(opendir("/sys/kernel/security/apparmor/policy/profiles"));
	if (!directory) return -errno;
	const int root = dirfd(directory.get());
	if (int error = filesystem(root, AAFS_MAGIC)) return error;
	unsigned seen = 0;
	for (;;) {
		errno = 0;
		auto* entry = readdir(directory.get());
		if (!entry) return errno ? -errno : (seen == 7 ? 0 : -ENODATA);
		const std::string_view name(entry->d_name);
		for (unsigned i = 0; i < 3; ++i) {
			const auto role = roles[i];
			if (name.size() <= role.size() || name.substr(0, role.size()) != role || name[role.size()] != '.') continue;
			if (seen & (1u << i)) return -ESTALE;
			FD profile(openat(root, entry->d_name, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY));
			if (!profile) return -errno;
			if (int error = match(profile.fd(), "name", role)) return error;
			if (int error = match(profile.fd(), "mode", "enforce")) return error;
			if (int error = match(profile.fd(), "raw_sha256", digest)) return error;
			seen |= 1u << i;
		}
	}
}
}

int policyStatus(const FD& revision) noexcept {
	if (revision.fd() < 0) return -ENODATA;
	// The VM owner selects administrator-only tracing before launch.
	// Never change a host sysctl. A role label alone cannot exclude
	// unrelated same-UID tasks, and scope 3 forbids our observer too.
	if (int error = match(AT_FDCWD, "/proc/sys/kernel/yama/ptrace_scope", "2", PROC_SUPER_MAGIC)) return error;
	pollfd watch{revision.fd(), POLLIN, 0};
	const int result = poll(&watch, 1, 0);
	if (result < 0) return -errno;
	return result || watch.revents ? -ESTALE : 0;
}

int pinPolicy(FD& output) noexcept {
	if (output) return -EBUSY;
	FD revision(open("/sys/kernel/security/apparmor/revision", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
	if (!revision) return -errno;
	if (int error = moveAboveStdio(revision)) return error;
	if (int error = filesystem(revision.fd(), SECURITYFS_MAGIC)) return error;
	// A complete read arms the namespace revision watch. Never consume a
	// second revision, even when a replacement restores the original bytes.
	char value[64];
	const auto size = read(revision.fd(), value, sizeof(value));
	if (size < 0) return -errno;
	if (size < 2 || size >= static_cast<ssize_t>(sizeof(value)) || value[size - 1] != '\n') return -EPROTO;
	if (int error = verifyProfiles()) return error;
	if (int error = policyStatus(revision)) return error;
	output = std::move(revision);
	return 0;
}
}
