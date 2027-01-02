// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/utility.hpp>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <sys/prctl.h>
#include <fcntl.h>
#include <initializer_list>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::SupervisorRecord {
// Only literal components or hex encoded digest bytes, never supplied paths.
enum class RecordUse { Read, Executable, Caller, Loader };
inline int openParents(std::initializer_list<const char*> parents, FD& output) {
	FD directory(open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
	if (directory.fd() < 0) return -errno;
	for (const char* name : parents) {
		FD next(openat(directory.fd(), name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (next.fd() < 0) return -errno;
		struct stat info{};
		if (fstat(next.fd(), &info)) return -errno;
		if (info.st_uid || (info.st_mode & 0022)) return -EPERM;
		directory = std::move(next);
	}
	output = std::move(directory);
	return 0;
}

inline int openRecord(std::initializer_list<const char*> parents, const char* leaf, FD& file, struct stat& record,
	RecordUse use = RecordUse::Read) {
	FD directory;
	if (int error = openParents(parents, directory)) return error;
	// Launch children need only O_PATH pins. Preserve the independent
	// readability check for the installed CLI and server.
	const bool pin = use == RecordUse::Caller || use == RecordUse::Loader;
	const int access = pin ? O_PATH : O_RDONLY | O_NONBLOCK | O_NOCTTY;
	FD input(openat(directory.fd(), leaf, access | O_NOFOLLOW | O_CLOEXEC));
	if (input.fd() < 0) return -errno;
	struct stat info{};
	if (fstat(input.fd(), &info)) return -errno;
	if (!S_ISREG(info.st_mode) || info.st_uid || (info.st_mode & 0022)) return -EPERM;
	if (use != RecordUse::Read && (!(info.st_mode & S_IXUSR) || !info.st_size)) return -ENOEXEC;
	if (use == RecordUse::Caller) {
#if defined(SYS_faccessat2) && defined(AT_EMPTY_PATH)
		if (syscall(SYS_faccessat2, input.fd(), "", R_OK, AT_EMPTY_PATH | AT_EACCESS)) return -errno;
#else
		return -ENOSYS;
#endif
	}
	file = std::move(input);
	record = info;
	return 0;
}

// Fixed command words are space-separated by the installation contract.
inline std::string_view selectedExecutable(std::string_view command) {
	return command.substr(0, command.find(' '));
}

inline int consumeLoader(std::string_view& args, std::string_view target) {
	constexpr std::string_view loader = "/usr/libexec/darling/usr/libexec/darling/mldr!";
	if (args.substr(0, loader.size()) != loader) return -ESTALE;
	args.remove_prefix(loader.size());
	if (args.substr(0, args.find('\0')) != target || args.size() <= target.size()) return -ESTALE;
	args.remove_prefix(target.size() + 1);
	return 0;
}

// Only a finalized ordinary fork can re-enter its selected image. The
// argument vector is guest data, never an executable or credential grant.
inline int bindOrdinaryReentry(std::string_view args, std::string_view target, std::string& bound, bool confirm) {
	if (target.empty() || target.front() != '/' || target.back() == '/' ||
			target.find(' ') != target.npos || target.find('\0') != target.npos) return -EINVAL;
	if (int error = consumeLoader(args, target)) return error;
	if (args.empty() || args.back() != '\0') return -ESTALE;
	const auto name = args.substr(0, args.find('\0'));
	if (name != target && name != target.substr(target.rfind('/') + 1)) return -ESTALE;
	if (confirm) return bound == args ? 0 : -ESTALE;
	if (!bound.empty()) return -EALREADY;
	try { bound.assign(args); }
	catch (const std::bad_alloc&) { return -ENOMEM; }
	return 0;
}

// The first mldr runs vchroot. The selected replacement carries the
// guest path in the loader word as well as in the guest's own argv[0].
// Read the original NUL-separated kernel arguments before each image runs.
inline int matchCommand(std::string_view args, std::string_view command, bool replacement) {
	if (command.empty() || command.front() != '/') return -EINVAL;
	if (replacement) {
		const auto target = selectedExecutable(command);
		if (int error = consumeLoader(args, target)) return error;
	} else {
		constexpr std::string_view initial[] = {
			"mldr!/usr/libexec/darling/usr/libexec/darling/vchroot", "vchroot", "--managed-root", "/var/lib/darling-owner/prefix"
		};
		for (auto part : initial) {
			const auto end = args.find('\0');
			if (end == args.npos || args.substr(0, end) != part) return -ESTALE;
			args.remove_prefix(end + 1);
		}
	}
	if (args.size() != command.size() + 1 || args.back() != '\0') return -ESTALE;
	for (size_t i = 0; i < command.size(); ++i)
		if (args[i] != (command[i] == ' ' ? '\0' : command[i])) return -ESTALE;
	return 0;
}

inline int pinInstalledLoader(FD& loader, struct stat& mldr) {
	if (int error = openRecord({"usr", "libexec", "darling", "usr", "libexec", "darling"},
		"mldr", loader, mldr, RecordUse::Loader))
		return error;
	if (mldr.st_mode & (S_ISUID | S_ISGID)) return -EPERM;
	return 0;
}

inline int pinServer(FD& file, struct stat& info) {
	if (int error = openRecord({"usr", "bin"}, "darlingserver", file, info, RecordUse::Caller)) return error;
	return (info.st_mode & (S_ISUID | S_ISGID)) ? -EPERM : 0;
}

// The caller separately authenticates its parent. This only verifies
// the unprivileged native identity and the manager-owned state contract.
inline bool ordinaryDirectory(std::string& directory) {
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return false;
	uid_t real, effective, saved;
	gid_t group, primary, previous;
	if (getresuid(&real, &effective, &saved) || !real || real != effective || real != saved ||
		getresgid(&group, &primary, &previous) || !group || group != primary || group != previous)
		return false;
	char cwd[PATH_MAX];
	struct stat info{};
	if (!getcwd(cwd, sizeof(cwd)) ||
		strncmp(cwd, "/var/lib/", 9) || strchr(cwd, ':') || stat(".", &info) ||
		info.st_uid != real || info.st_gid != group || (info.st_mode & 07777) != 0700) return false;
	directory = cwd;
	return true;
}

inline bool ordinaryState(std::string& directory) {
	const char* state = getenv("STATE_DIRECTORY");
	return state && ordinaryDirectory(directory) && directory == state;
}

inline int pinCaller(FD& file, struct stat& info) {
	return openRecord({"usr", "bin"}, "darling", file, info, RecordUse::Caller);
}
}
