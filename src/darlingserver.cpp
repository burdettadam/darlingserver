/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#define _GNU_SOURCE 1
#include <stdio.h>
#include <unistd.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <errno.h>
#include <string.h>
#include <stdbool.h>
#include <sys/prctl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <pwd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <iostream>
#include <linux/sched.h>
#include <sys/syscall.h>
#include <sys/signal.h>
#include <sys/socket.h>
#if !defined(__ANDROID__) && !defined(__BIONIC__) && defined(__has_include)
	#if __has_include(<linux/openat2.h>)
		#include <linux/openat2.h>
	#endif
#endif
#include <filesystem>
#include <climits>
#include <string>
#include <sys/wait.h>
#include <darlingserver/monitor.hpp>
#include <sysexits.h>
#include <grp.h>
#include <vector>
#include <utility>
#include <algorithm>
#include <new>
#include <execinfo.h>

#include <darling-config.h>

#include <darlingserver/server.hpp>
#include <darlingserver/config.hpp>
#include <darlingserver/prefix-setup.hpp>
#include <darlingserver/kernel-overlay.hpp>
#include <darlingserver/indexed-overlay-preparation.hpp>
#include <darlingserver/startup-directories.hpp>
#include <darlingserver/startup-mounts.hpp>
#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/run-mode.hpp>
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/startup-readiness.hpp>
#include <darlingserver/native-data-volume.hpp>
#include <darlingserver/protected-legacy.hpp>
#include <darlingserver/installed-writable.hpp>
#ifdef DSERVER_OBSERVED_INITIAL_IMAGE
#include <supervisor-initial-image.hpp>
#endif
#include <darlingserver/supervisor-record.hpp>
#include <darlingserver/startup-birth-report.hpp>
#include <darlingserver/startup-wait.hpp>
#include <darlingserver/native-inherited-fds.hpp>
#include <darlingserver/legacy-lower-projection.hpp>
#include <darlingserver/system-config.hpp>
#include <darlingserver/translation-job.hpp>

#ifndef DARLINGSERVER_INIT_PROCESS
	#define DARLINGSERVER_INIT_PROCESS "/sbin/launchd"
#endif

#if DSERVER_ASAN
	#include <sanitizer/lsan_interface.h>
#endif

// TODO: most of the code here was ported over from startup/darling.c; we should C++-ify it.

// How this process was started. Root until main() has looked at the kernel's facts about the process;
// only Root has privileges to take care with.
static DarlingServer::RunMode::Mode runMode = DarlingServer::RunMode::Mode::Root;

static bool runningAsRoot() {
	return runMode == DarlingServer::RunMode::Mode::Root;
}

// The user's directory of this kind (an xdg-user-dirs name such as "DOWNLOAD"), exactly as
// xdg-user-dir prints it, including its fallback to $HOME (or $HOME/Desktop) when the file or the
// entry is missing. The configuration file is read and parsed here rather than by running
// xdg-user-dir, a shell script that sources it: this runs with the user's ids only, and nothing the
// user configures gets to run. An empty result (xdg-user-dir printing an empty line) means no link.
static bool xdgDirectory(const std::string& config, const char* name, const char* home, std::string& dir)
{
	dir = DarlingServer::PrefixSetup::userDirOrDefault(config, name, home);
	return !dir.empty();
}

// Reads the user's user-dirs.dirs, from $XDG_CONFIG_HOME or else ~/.config. Without one, contents
// stays empty and every directory gets xdg-user-dir's fallback.
static bool readUserDirsConfig(const char* home, std::string& contents)
{
	const char* configHome = getenv("XDG_CONFIG_HOME");
	std::string path = (configHome && configHome[0] == '/') ? std::string(configHome) : std::string(home) + "/.config";
	path += "/user-dirs.dirs";

	int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return false;

	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
	{
		close(fd);
		return false;
	}

	char buffer[4096];
	ssize_t got;
	while (contents.size() < 65536 && (got = read(fd, buffer, sizeof(buffer))) > 0)
		contents.append(buffer, got);
	close(fd);
	return true;
}

void setupUserHome(const char* prefix, uid_t originalUID)
{
	char buf[4096], buf2[4096];

	snprintf(buf, sizeof(buf), "%s/Users", prefix);

	// Remove the old /Users symlink that may exist
	unlink(buf);

	// mkdir /Users
	mkdir(buf, 0777);

	// mkdir /Users/Shared
	strcat(buf, "/Shared");
	mkdir(buf, 0777);

	const char* home = getenv("HOME");

	const char* login = NULL;
	struct passwd* pw = getpwuid(originalUID);

	if (pw != NULL) {
		login = pw->pw_name;
		// The supervised launcher passes a minimal environment. Use the
		// invoking account, never the setup process's home, when HOME is absent.
		if (!home && pw->pw_dir && pw->pw_dir[0] == '/')
			home = pw->pw_dir;
	}

	if (!login)
		login = getlogin();

	if (!login)
	{
		fprintf(stderr, "Cannot determine your user name\n");
		exit(1);
	}
	if (!home)
	{
		fprintf(stderr, "Cannot determine your home directory\n");
		exit(1);
	}

	snprintf(buf, sizeof(buf), "%s/Users/%s", prefix, login);

	// mkdir /Users/$LOGIN
	mkdir(buf, 0755);

	snprintf(buf2, sizeof(buf2), "/Volumes/SystemRoot%s", home);

	strcat(buf, "/LinuxHome");
	unlink(buf);

	// symlink /Users/$LOGIN/LinuxHome -> $HOME
	symlink(buf2, buf);

	std::string userDirsConfig;
	readUserDirsConfig(home, userDirsConfig);

	static const char* xdgmap[][2] = {
		{ "DESKTOP", "Desktop" },
		{ "DOWNLOAD", "Downloads" },
		{ "PUBLICSHARE", "Public" },
		{ "DOCUMENTS", "Documents" },
		{ "MUSIC", "Music" },
		{ "PICTURES", "Pictures" },
		{ "VIDEOS", "Movies" },
	};

	for (int i = 0; i < sizeof(xdgmap) / sizeof(xdgmap[0]); i++)
	{
		std::string dir;
		if (!xdgDirectory(userDirsConfig, xdgmap[i][0], home, dir))
			continue;

		snprintf(buf2, sizeof(buf2), "/Volumes/SystemRoot%s", dir.c_str());
		snprintf(buf, sizeof(buf), "%s/Users/%s/%s", prefix, login, xdgmap[i][1]);

		unlink(buf);
		symlink(buf2, buf);
	}

	// Give the home what a new macOS account gets: what it lacks of the user template. This is where
	// Library/Preferences comes from, which applications write into without checking it exists.
	snprintf(buf, sizeof(buf), "%s/Users/%s", prefix, login);
	int homeFd = open(buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	std::string templatePath = DarlingServer::Config::libexecPath() + "/System/Library/User Template";
	int templateFd = open(templatePath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (homeFd >= 0 && templateFd >= 0) {
		DarlingServer::PrefixSetup::fillTree(templateFd, homeFd);
	}
	if (homeFd >= 0) {
		close(homeFd);
	}
	if (templateFd >= 0) {
		close(templateFd);
	}
}

void setupCoredumpPattern(void)
{
	FILE* f = fopen("/proc/sys/kernel/core_pattern", "w");
	if (f != NULL)
	{
		// This is how macOS saves core dumps
		fputs("/cores/core.%p\n", f);
		fclose(f);
	}
}

// Walks the relative `path` below `parentFd` one component at a time, refusing links but not mounts.
static int openDirBelowWalk(int parentFd, const char* path)
{
	int fd = fcntl(parentFd, F_DUPFD_CLOEXEC, 0);
	for (std::string rest = path; fd >= 0 && !rest.empty();)
	{
		size_t slash = rest.find('/');
		int next = openat(fd, rest.substr(0, slash).c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		int error = errno;
		close(fd);
		errno = error;
		fd = next;
		rest.erase(0, (slash == std::string::npos) ? slash : slash + 1);
	}
	return fd;
}

// Opens the directory at the relative `path` below `parentFd` without following
// a symbolic link or, on Linux hosts with openat2(), entering another mount.
static int openDirBelow(int parentFd, const char* path)
{
#if !defined(__ANDROID__) && !defined(__BIONIC__) && defined(SYS_openat2) && defined(RESOLVE_BENEATH)
	struct open_how how = {};
	how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS;
	int fd = syscall(SYS_openat2, parentFd, path, &how, sizeof(how));
	// kernels before 5.6 (ENOSYS) and seccomp filters (EPERM) lack openat2()
	if (fd >= 0 || (errno != ENOSYS && errno != EPERM))
		return fd;
#endif
	// Android's app seccomp filter can kill on openat2(), and an app cannot
	// mount anything, so only links are refused
	return openDirBelowWalk(parentFd, path);
}

// Empties the directory `name` below `parentFd`, staying within Darling's own files.
// Directories it could not empty are counted in `skipped`; `reason` keeps why the first was.
static void wipeDir(int parentFd, const char* name, int depth, int& skipped, const char*& reason)
{
	// one descriptor and one stack frame per level; runtime state is shallow
	if (depth >= 64)
	{
		if (skipped++ == 0)
			reason = "nested too deeply";
		return;
	}

	int fd = openDirBelow(parentFd, name);
	DIR* dir = (fd < 0) ? NULL : fdopendir(fd);

	if (!dir)
	{
		if (errno != ENOENT && skipped++ == 0)
			reason = strerror(errno);
		if (fd >= 0)
			close(fd);
		return;
	}

	struct dirent* ent;
	while ((ent = readdir(dir)) != NULL)
	{
		if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
			continue;

		if (ent->d_type == DT_DIR)
		{
			wipeDir(fd, ent->d_name, depth + 1, skipped, reason);
			unlinkat(fd, ent->d_name, AT_REMOVEDIR);
		}
		else if (ent->d_type == DT_SOCK)
		{
			/* Leave sockets alone. wipeDir runs on every container start, and
			 * /var/run is where out-of-container services put their
			 * listeners - a host service binding a socket under the prefix has
			 * it deleted out from under it at every boot, so a guest can never
			 * connect to it. Nothing here owns a socket: the container's own
			 * state in this directory is files and directories, and the one
			 * socket the container itself needs (shellspawn.sock) is created
			 * after this runs. */
		}
		else
			unlinkat(fd, ent->d_name, 0);
	}

	closedir(dir);
}

static void darlingPreInit(int prefixFd)
{
	// TODO: Run /usr/libexec/makewhatis
	// Clear runtime state, not /var/tmp files that applications may need
	// across separate server invocations using the same prefix.
	// var is a link to private/var, except in a prefix the launcher has not converted
	struct stat st;
	bool plainVar = fstatat(prefixFd, "var", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode);
	int skipped = 0;
	const char* reason = NULL;
	wipeDir(prefixFd, plainVar ? "var/run" : "private/var/run", 0, skipped, reason);
	if (skipped)
		fprintf(stderr, "Not emptying all of /var/run in the prefix (%d skipped): %s\n", skipped, reason);
}

static void detachStdio(void)
{
	int fd = open("/dev/null", O_RDWR);

	if (fd < 0)
		return;

	dup2(fd, STDIN_FILENO);
	dup2(fd, STDOUT_FILENO);
	dup2(fd, STDERR_FILENO);

	if (fd > STDERR_FILENO)
		close(fd);
}

// The server's end always leaves a line in its log (<prefix>/private/var/log/dserver.log), so that a server that
// went away while applications froze can be told apart from one that hung. After the server detaches from the
// launcher, its stdout and stderr go to the log instead of /dev/null (a duct-tape panic's text, "Server exited main
// loop!", std::terminate's "terminate called after throwing ...", glibc's malloc and stack-protector aborts). With
// DSERVER_LOG_STDERR set, log messages therefore appear twice in the log. A fatal signal is logged with a backtrace
// before the default action (the core is still dumped); a terminating signal is logged with the pid and uid that sent
// it; exit() is logged with its status. Only a SIGKILL (OOM killer, a kill -9) leaves nothing here: then look in
// the kernel's log (journalctl -k: "Killed process").
static int g_evidenceFd = -1;

static void evidenceWrite(const char* s) {
	if (g_evidenceFd >= 0) {
		ssize_t r = write(g_evidenceFd, s, strlen(s));
		(void)r;
	}
}

// async-signal-safe decimal
static char* evidenceNumber(char* end, long v) {
	bool neg = v < 0;
	unsigned long u = neg ? -(unsigned long)v : (unsigned long)v;
	*--end = '\0';
	do { *--end = '0' + (u % 10); u /= 10; } while (u);
	if (neg) *--end = '-';
	return end;
}

static const char* signalAbbreviation(int sig) {
#ifdef __GLIBC_PREREQ
	#if __GLIBC_PREREQ(2, 32)
	if (const char* name = sigabbrev_np(sig))
		return name;
	#endif
#endif
	return "?";
}

static void evidenceLine(const char* what, int sig, const siginfo_t* si) {
	char a[24], b[24], c[24], d[24];
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	evidenceWrite("[");
	evidenceWrite(evidenceNumber(a + sizeof(a), ts.tv_sec));
	evidenceWrite("](server, Error) darlingserver ");
	evidenceWrite(evidenceNumber(d + sizeof(d), getpid()));
	evidenceWrite(": ");
	evidenceWrite(what);
	evidenceWrite(" ");
	evidenceWrite(evidenceNumber(a + sizeof(a), sig));
	evidenceWrite(" (");
	evidenceWrite(signalAbbreviation(sig));
	evidenceWrite(") code ");
	evidenceWrite(evidenceNumber(b + sizeof(b), si ? si->si_code : 0));
	if (si && si->si_code <= 0) {
		// sent by a process (kill, tgkill, sigqueue): who
		evidenceWrite(" from pid ");
		evidenceWrite(evidenceNumber(c + sizeof(c), si->si_pid));
		evidenceWrite(" uid ");
		evidenceWrite(evidenceNumber(d + sizeof(d), si->si_uid));
	} else if (si) {
		static const char hex[] = "0123456789abcdef";
		char x[20];
		uintptr_t v = (uintptr_t)si->si_addr;
		int k = 19;
		x[k] = '\0';
		do { x[--k] = hex[v & 15]; v >>= 4; } while (v && k > 2);
		x[--k] = 'x'; x[--k] = '0';
		evidenceWrite(" addr ");
		evidenceWrite(x + k);
	}
	evidenceWrite("\n");
}

static void evidenceFatal(int sig, siginfo_t* si, void*) {
	evidenceLine("fatal signal", sig, si);
	void* frames[64];
	int n = backtrace(frames, 64);
	if (g_evidenceFd >= 0) {
		backtrace_symbols_fd(frames, n, g_evidenceFd);
	}
	signal(sig, SIG_DFL);
	// a fault the kernel raised (SEGV, BUS, ILL, FPE) happens again on return, now with the default action (the core
	// shows where); everything else (abort()'s raise, a kill, a breakpoint trap or a seccomp SIGSYS, which would not
	// happen again) is raised again
	bool refaults = sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE;
	if (refaults && si && si->si_code > 0) {
		return;
	}
	raise(sig);
}

static void evidenceTerminating(int sig, siginfo_t* si, void*) {
	evidenceLine("terminated by signal", sig, si);
	signal(sig, SIG_DFL);
	raise(sig);
}

// Only glibc supplies the exit status to an exit handler. The service
// owner can still collect the process status with waitpid on Bionic.
#ifdef __GLIBC__
static void evidenceExit(int status, void*) {
	char a[24];
	evidenceWrite("darlingserver: exit(");
	evidenceWrite(evidenceNumber(a + sizeof(a), status));
	evidenceWrite(")\n");
}
#endif

static void leaveEvidence(const char* prefix) {
	std::string path = std::string(prefix) + "/private/var/log/dserver.log";
	std::error_code ec;
	std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
	g_evidenceFd = open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	if (g_evidenceFd < 0) {
		return;
	}
	// stdout + stderr: the log (stdin stays /dev/null)
	dup2(g_evidenceFd, STDOUT_FILENO);
	dup2(g_evidenceFd, STDERR_FILENO);
	setvbuf(stdout, NULL, _IOLBF, 0);

	// backtrace() loads libgcc on its first call: not in a signal handler
	void* warm[1];
	backtrace(warm, 1);

	// the handlers run on their own stack on this (the epoll) thread: a microthread's stack overflow is reported too
	static char altStack[64 * 1024];
	stack_t ss = {};
	ss.ss_sp = altStack;
	ss.ss_size = sizeof(altStack);
	sigaltstack(&ss, NULL);

	struct sigaction sa = {};
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
	sa.sa_sigaction = evidenceFatal;
	for (int sig: { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGSYS, SIGTRAP }) {
		sigaction(sig, &sa, NULL);
	}
	sa.sa_sigaction = evidenceTerminating;
	for (int sig: { SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGALRM, SIGVTALRM, SIGXCPU, SIGXFSZ, SIGUSR2, SIGPWR, SIGSTKFLT }) {
		sigaction(sig, &sa, NULL);
	}
#ifdef __GLIBC__
	on_exit(evidenceExit, NULL);
#endif
}

void spawnLaunchd(const char* prefix, DarlingServer::FD initialImage)
{
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
	if (!initialImage) _exit(EX_OSERR);
#else
	puts("Bootstrapping the container with launchd...");
#endif

	// putenv("KQUEUE_DEBUG=1");

	auto tmp = (std::string(prefix) + "/.darlingserver.sock");

	const char* initPath = getenv("DSERVER_INIT");

	if (!initPath) {
		initPath = DARLINGSERVER_INIT_PROCESS;
	}

	const std::string& libexec = DarlingServer::Config::libexecPath();
	setenv("__mldr_DYLD_ROOT_PATH", libexec.c_str(), 1);
	setenv("__mldr_sockpath", tmp.c_str(), 1);

	// Without a PID namespace launchd is not process 1 and has no procfs of its own; it is told so.
	// This is the server's own finding about itself, not a setting taken from anyone's environment.
	if (runMode == DarlingServer::RunMode::Mode::NonRoot) {
		setenv("DARLING_NONROOT", "1", 1);
	} else {
		unsetenv("DARLING_NONROOT");
	}

	// These describe the host user and its host paths. launchd sets them for
	// each job from the job's own account, but never replaces inherited ones.
	static const char* const hostIdentityVars[] = { "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR" };
	for (const char* var: hostIdentityVars) {
		unsetenv(var);
	}

#ifndef DSERVER_QUALIFY_PRIVATE_STREAMS
	detachStdio();
#endif
	std::string mldrPath = DarlingServer::Config::defaultMldrPath();
	std::string vchrootArg0 = "mldr!" + libexec + "/usr/libexec/darling/vchroot";
#ifdef DSERVER_OBSERVED_INITIAL_IMAGE
	// Only the service snapshot crosses the loader exec. Reject an
	// inherited carrier or invalid seal rather than reopening by path.
	if (DarlingServer::SupervisorInitialImage::exportForLoader(initialImage.fd())) _exit(EX_OSERR);
#endif
	execl(mldrPath.c_str(), vchrootArg0.c_str(), "vchroot",
#ifdef DSERVER_OBSERVED_USER_COMMAND
		"--managed-root",
#endif
		prefix, initPath,
#ifdef DSERVER_FIXED_ARGS
		DSERVER_FIXED_ARGS,
#endif
		NULL);

	fprintf(stderr, "Failed to exec launchd: %s\n", strerror(errno));
	abort();
}

static bool testEnvVar(const char* var_name) {
	const char* var = getenv(var_name);

	if (!var) {
		return false;
	}

	auto len = strlen(var);

	if (len > 0 && (var[0] == '1' || var[0] == 't' || var[0] == 'T')) {
		return true;
	}

	return false;
};

using DarlingServer::StartupMounts::isOnWsl1;

static void temp_drop_privileges(uid_t uid, gid_t gid) {
	// without root there is nothing to drop; the ids are already the user's
	if (!runningAsRoot()) {
		return;
	}
	// it's important to drop GID first, because non-root users can't change their GID
	if (setresgid(gid, gid, 0) < 0) {
		fprintf(stderr, "Failed to temporarily drop group privileges\n");
		exit(1);
	}
	if (setresuid(uid, uid, 0) < 0) {
		fprintf(stderr, "Failed to temporarily drop user privileges\n");
		exit(1);
	}
};

// The launcher formats these with %d, so an id above INT_MAX arrives negative and must round-trip.
// Anything else is rejected rather than left at a default, because (uid_t)-1 makes
// setresuid()/setresgid() leave the id unchanged.
static long long parseNumericArgument(const char* what, const char* str, long long min, long long max) {
	char* end;
	errno = 0;
	bool negative = (str[0] == '-');
	const char* digits = negative ? str + 1 : str;
	if (digits[0] < '0' || digits[0] > '9') {
		fprintf(stderr, "darlingserver: invalid %s argument \"%s\"\n", what, str);
		exit(1);
	}
	long long value = strtoll(str, &end, 10);
	if (*end != '\0' || errno != 0 || value < min || value > max) {
		fprintf(stderr, "darlingserver: invalid %s argument \"%s\"\n", what, str);
		exit(1);
	}
	return value;
};

static uint32_t parseIdArgument(const char* what, const char* str) {
	uint32_t id = (uint32_t)parseNumericArgument(what, str, INT_MIN, UINT_MAX);
	if (id == UINT_MAX) {
		fprintf(stderr, "darlingserver: invalid %s argument \"%s\"\n", what, str);
		exit(1);
	}
	return id;
};

static bool dropIdsMatch(uid_t uid, gid_t gid, uid_t ruid, uid_t euid, uid_t suid, gid_t rgid, gid_t egid, gid_t sgid) {
	return ruid == uid && euid == uid && suid == uid && rgid == gid && egid == gid && sgid == gid;
};

static bool dropTookEffect(uid_t uid, gid_t gid) {
	uid_t ruid, euid, suid;
	gid_t rgid, egid, sgid;
	return getresuid(&ruid, &euid, &suid) == 0 && getresgid(&rgid, &egid, &sgid) == 0 &&
	       dropIdsMatch(uid, gid, ruid, euid, suid, rgid, egid, sgid);
};

// The launcher pipe and the launchd socket pair use the same ready byte.
static bool sendReadyByte(int fd) {
	ssize_t ret;
	do {
		ret = write(fd, ".", 1);
	} while (ret < 0 && errno == EINTR);
	return ret == 1;
};

// false when the other side exited (or closed its end) without saying it is ready
static bool readReadyByte(int fd) {
	char byte;
	ssize_t ret;
	do {
		ret = read(fd, &byte, 1);
	} while (ret < 0 && errno == EINTR);
	return ret == 1 && byte == '.';
};

// The core size limit launchd starts with, which every process of the container inherits. As on macOS,
// where processes start with XNU's initial limit (DFLCSIZ, 0) and may raise it up to MAXCSIZ (no cap), a
// crashing program writes no core file unless it (or the shell that started it) raised the limit; the
// hard limit is the server's, so `ulimit -c unlimited` still turns them on.
static struct rlimit guestCoreLimit(const struct rlimit& serverLimit) {
	struct rlimit limit = serverLimit;
	limit.rlim_cur = 0;
	return limit;
};

// Identity transitions can reset dumpability. Cover the waiting child
// before enrollment as well as the server opening the protected inputs.
// This check makes no claim about later execs or prior observers.
static int protectStartupMemory() {
	if (prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) < 0) return -errno;
	const int state = prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
	if (state < 0) return -errno;
	return state == 0 ? 0 : -EPERM;
}

static void perma_drop_privileges(uid_t uid, gid_t gid) {
	if (!runningAsRoot()) {
		return;
	}
	if (setresgid(gid, gid, gid) < 0) {
		fprintf(stderr, "Failed to drop group privileges\n");
		exit(1);
	}
	if (setresuid(uid, uid, uid) < 0) {
		fprintf(stderr, "Failed to drop user privileges\n");
		exit(1);
	}
	if (!dropTookEffect(uid, gid)) {
		fprintf(stderr, "Privilege drop did not take effect\n");
		exit(1);
	}
};

static void regain_privileges() {
	if (!runningAsRoot()) {
		return;
	}
	if (seteuid(0) < 0) {
		fprintf(stderr, "Failed to regain root EUID\n");
		exit(1);
	}
	if (setegid(0) < 0) {
		fprintf(stderr, "Failed to regain root EGID\n");
		exit(1);
	}

	if (setresuid(0, 0, 0) < 0) {
		fprintf(stderr, "Failed to regain root privileges\n");
		exit(1);
	}
	if (setresgid(0, 0, 0) < 0) {
		fprintf(stderr, "Failed to regain root privileges\n");
		exit(1);
	}
};

// Keep only readiness and, for an installed supervised launch, its
// validated private report socket. Neither may survive another exec.
static void closeInheritedFds(int keep, int report) {
	if (DarlingServer::closeInheritedRanges(keep, report)) return;
	// kernels before 5.9
	std::vector<int> fds;
	DIR* dir = opendir("/proc/self/fd");
	if (!dir) {
		fprintf(stderr, "Cannot list the inherited file descriptors: %s\n", strerror(errno));
		exit(1);
	}
	while (struct dirent* ent = readdir(dir)) {
		char* end;
		long fd = strtol(ent->d_name, &end, 10);
		if (*end == '\0' && end != ent->d_name && fd > STDERR_FILENO && fd != keep && fd != report && fd != dirfd(dir)) {
			fds.push_back(fd);
		}
	}
	closedir(dir);
	for (int fd: fds) {
		close(fd);
	}
};

// The umask the user started darling with; the user's own processes get it back.
static mode_t userUmask = 022;

// The launcher starts us as root, but with the process state the user started the launcher with.
// Reset what could make the root part of the start-up act differently or stop half-way, or leave a
// core file of a root process somewhere the user chose.
static void sanitizeProcessState(int pipefd, int report = -1) {
	// Missing standard descriptors would be taken by the files and directories opened as root below.
	for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; fd++) {
		if (fcntl(fd, F_GETFD) < 0 && errno == EBADF) {
			int null = open("/dev/null", O_RDWR);
			if (null != fd) {
				exit(1);
			}
		}
	}

	closeInheritedFds(pipefd, report);

	// Ignored and blocked signals survive exec. An ignored SIGCHLD would make the waits for our own
	// helper processes fail; others would change how a failure ends.
	for (int sig = 1; sig < NSIG; sig++) {
		if (sig != SIGKILL && sig != SIGSTOP) {
			signal(sig, SIG_DFL);
		}
	}
	sigset_t none;
	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, NULL);

	// No core file while we are root; the user's limit is restored (and raised) after the drop.
	prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
	struct rlimit core;
	if (getrlimit(RLIMIT_CORE, &core) == 0) {
		core.rlim_cur = 0;
		setrlimit(RLIMIT_CORE, &core);
	}

	// Files root makes get the modes it asks for, and no relative path means the user's directory.
	userUmask = umask(022);
	if (chdir("/") != 0) {
		fprintf(stderr, "Cannot change to /: %s\n", strerror(errno));
		exit(1);
	}
};

// The invoking user's supplementary groups, as the launcher passed them on.
static std::vector<gid_t> userGroups;

// Whether the process's supplementary groups are already userGroups. In an unprivileged user
// namespace (an unprivileged user namespace) setgroups() is denied for good, but there the list
// never changed from the user's, so it is left alone.
static bool groupsAreUsers() {
	int count = getgroups(0, nullptr);
	if (count < 0 || (size_t)count != userGroups.size())
		return false;
	std::vector<gid_t> current(count);
	return count == 0 || (getgroups(count, current.data()) == count && current == userGroups);
}

// Runs fn in a child process that has given up root for good, and waits for it. Work in the user's
// prefix that root is not needed for runs like this, so that nothing it does can get root back.
template<typename Fn>
static bool runAsUser(uid_t uid, gid_t gid, Fn&& fn) {
	fflush(stdout);
	fflush(stderr);
	pid_t pid = fork();
	if (pid < 0) {
		fprintf(stderr, "Cannot fork: %s\n", strerror(errno));
		return false;
	} else if (pid == 0) {
		// Without root the process already has only the user's ids (or, in a user namespace, ids that
		// stand for the user), and may not change the groups there; the separate process still keeps
		// whatever fn does to its own state away from the server.
		// the groups and gids first, while the uid can still change them
		if (runningAsRoot() && ((!groupsAreUsers() && setgroups(userGroups.size(), userGroups.data()) != 0) || setresgid(gid, gid, gid) != 0 ||
			setresuid(uid, uid, uid) != 0 || !dropTookEffect(uid, gid) || (uid != 0 && setresuid(-1, 0, -1) == 0)))
		{
			fprintf(stderr, "Cannot switch to your user and group ids\n");
			_exit(1);
		}
		umask(userUmask);
		_exit(fn() ? 0 : 1);
	}

	int status = 0;
	while (waitpid(pid, &status, 0) != pid) {
		if (errno != EINTR) {
			fprintf(stderr, "Cannot wait for a child process: %s\n", strerror(errno));
			return false;
		}
	}
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
};

// Opens a path in or next to the user's prefix with the user's ids, so that it resolves exactly as
// it would for the user, and nowhere the user could not go.
static int openAsUser(int dirFd, const char* path, int flags, uid_t uid, gid_t gid) {
	temp_drop_privileges(uid, gid);
	int fd = openat(dirFd, path, flags | O_CLOEXEC);
	int error = errno;
	regain_privileges();
	errno = error;
	return fd;
};

static std::string procFdPath(int fd) {
	return "/proc/self/fd/" + std::to_string(fd);
};

// The prefix is a directory the user owns and can change at any time, also while root works in it.
// So it is opened once, as the user, and checked; everything root does inside it from then on is
// done relative to this descriptor, one name at a time and without following symbolic links, and the
// prefix is mounted on through the descriptor rather than its path.
struct PinnedPrefix {
	std::string parent; // the directory holding the prefix
	std::string name;   // the prefix's name in it
	int fd = -1;
};

static PinnedPrefix pinPrefix(const char* prefix, uid_t uid, gid_t gid) {
	PinnedPrefix pinned;

	// Paths built from the prefix go into fixed-size buffers; the launcher allows far less than this.
	if (strlen(prefix) > PATH_MAX / 2 || !DarlingServer::PrefixSetup::splitPath(prefix, pinned.parent, pinned.name)) {
		fprintf(stderr, "darlingserver: the prefix must be an absolute path other than / and shorter than %d bytes: %s\n", PATH_MAX / 2, prefix);
		exit(1);
	}

	// A symbolic link as the prefix's last component is resolved with the user's ids, and what it
	// leads to is checked like any other prefix.
	pinned.fd = openAsUser(AT_FDCWD, prefix, O_RDONLY | O_DIRECTORY, uid, gid);
	if (pinned.fd < 0) {
		fprintf(stderr, "Cannot open the prefix %s: %s\n", prefix, strerror(errno));
		exit(1);
	}

	struct stat st;
	if (fstat(pinned.fd, &st) != 0 || !DarlingServer::PrefixSetup::prefixDirAcceptable(st, uid, gid)) {
		fprintf(stderr, "The prefix %s must be a directory that you own and that nobody else can write to\n", prefix);
		exit(1);
	}

	return pinned;
};

// The overlay's work directory, in the "<prefix>.workdir" directory the launcher creates next to the
// prefix. overlayfs and fuse-overlayfs create, empty and rename entries in it as root, so they get a
// directory inside it that only root can use. Returns -1, after a message, if that is not possible.
static int openOverlayWorkDir(const PinnedPrefix& prefix, uid_t uid, gid_t gid) {
	static const char privateName[] = "private";
	std::string workName = prefix.name + ".workdir";
	struct stat st;

	int parentFd = openAsUser(AT_FDCWD, prefix.parent.c_str(), O_PATH | O_DIRECTORY, uid, gid);
	if (parentFd < 0) {
		fprintf(stderr, "Cannot open %s: %s\n", prefix.parent.c_str(), strerror(errno));
		return -1;
	}
	int workFd = openAsUser(parentFd, workName.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW, uid, gid);
	int error = errno;
	close(parentFd);
	if (workFd < 0) {
		fprintf(stderr, "Cannot open the work directory %s: %s\n", workName.c_str(), strerror(error));
		return -1;
	}
	if (fstat(workFd, &st) != 0 || !DarlingServer::PrefixSetup::workDirAcceptable(st, uid)) {
		fprintf(stderr, "The work directory %s must be a directory that you own and that nobody else can write to\n", workName.c_str());
		close(workFd);
		return -1;
	}

	if (mkdirat(workFd, privateName, 0700) != 0 && errno != EEXIST) {
		fprintf(stderr, "Cannot create %s/%s: %s\n", workName.c_str(), privateName, strerror(errno));
		close(workFd);
		return -1;
	}
	int privateFd = openat(workFd, privateName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	error = errno;
	close(workFd);
	if (privateFd < 0 || fstat(privateFd, &st) != 0 || !DarlingServer::PrefixSetup::privateRootDirAcceptable(st)) {
		fprintf(stderr, "%s/%s must be a directory that only root can use: %s\n", workName.c_str(), privateName, privateFd < 0 ? strerror(error) : "it is not");
		if (privateFd >= 0) {
			close(privateFd);
		}
		return -1;
	}
	return privateFd;
};

// Root's own directory for assembling the prefix, on the new /dev/shm that only this mount namespace
// sees: nothing in a path below it can be renamed or replaced by the user.
static const char setupDir[] = "/dev/shm/.darlingserver-setup";

static bool makeSetupDir(const std::string& path) {
	if (mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) {
		fprintf(stderr, "Cannot create %s: %s\n", path.c_str(), strerror(errno));
		return false;
	}
	struct stat st;
	if (lstat(path.c_str(), &st) != 0 || !DarlingServer::PrefixSetup::privateRootDirAcceptable(st)) {
		fprintf(stderr, "%s is not a directory that only root can use\n", path.c_str());
		return false;
	}
	return true;
};

static bool optionPathsArePlain(std::initializer_list<std::string> paths) {
	for (const auto& path: paths) {
		if (!DarlingServer::PrefixSetup::isPlainOptionPath(path)) {
			fprintf(stderr, "Cannot use an overlay: overlay mount options cannot carry the path %s, which has ',', ':', '\\' or control characters\n", path.c_str());
			return false;
		}
	}
	return true;
};

// Opens the assembled prefix where it was mounted in the setup directory, then moves that mount onto
// the prefix directory (named through its descriptor). Returns the descriptor of the assembled
// prefix's root, or -1 after a message.
static int moveOntoPrefix(const std::string& mountPoint, int prefixFd) {
	int mergedFd = open(mountPoint.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (mergedFd < 0) {
		fprintf(stderr, "Cannot open %s: %s\n", mountPoint.c_str(), strerror(errno));
		return -1;
	}
	if (mount(mountPoint.c_str(), procFdPath(prefixFd).c_str(), NULL, MS_MOVE, NULL) != 0) {
		fprintf(stderr, "Cannot move the assembled prefix into place: %s\n", strerror(errno));
		close(mergedFd);
		return -1;
	}
	return mergedFd;
};

// How the prefix is assembled on top of the read-only system image.
enum class FsMode {
	Overlayfs,
	IndexedOverlayfs,
	FuseOverlayfs,
	Copy,
};

// The mode chosen for a prefix is recorded in this file at the root of the prefix by the darling client
// The legacy choices are "overlayfs", "fuse-overlayfs" and "copy".
// "indexed-overlayfs" is an explicit new-prefix development profile.
static const char fsModeFileName[] = ".darling-fsmode";

static bool readRecordedFsMode(const char* prefix, int prefixFd, uid_t uid, gid_t gid, FsMode& mode) {
	// The file is the user's: read it as the user, and only if it is a regular file.
	int fd = openAsUser(prefixFd, fsModeFileName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK, uid, gid);
	if (fd < 0) {
		return false;
	}
	struct stat st;
	FILE* file = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) ? fdopen(fd, "r") : NULL;
	if (!file) {
		close(fd);
		return false;
	}

	char buffer[32] = {0};
	bool haveLine = fgets(buffer, sizeof(buffer), file) != NULL;
	fclose(file);
	if (!haveLine) {
		return false;
	}

	buffer[strcspn(buffer, "\r\n")] = '\0';

	if (strcmp(buffer, "overlayfs") == 0) {
		mode = FsMode::Overlayfs;
	} else if (strcmp(buffer, "indexed-overlayfs") == 0) {
		mode = FsMode::IndexedOverlayfs;
	} else if (strcmp(buffer, "fuse-overlayfs") == 0) {
		mode = FsMode::FuseOverlayfs;
	} else if (strcmp(buffer, "copy") == 0) {
		mode = FsMode::Copy;
	} else {
		fprintf(stderr, "Ignoring unknown filesystem mode \"%s\" recorded in %s/%s\n", buffer, prefix, fsModeFileName);
		return false;
	}
	return true;
};

static FsMode resolveFsMode(const char* prefix, int prefixFd, uid_t uid, gid_t gid) {
	FsMode recorded;
	bool hasRecorded = readRecordedFsMode(prefix, prefixFd, uid, gid, recorded);
	// An indexed prefix must not silently reopen with a different backend.
	if (hasRecorded && recorded == FsMode::IndexedOverlayfs) return recorded;
	// For legacy choices an explicit environment setting wins.
	if (testEnvVar("DARLING_NOOVERLAYFS")) {
		return FsMode::Copy;
	} else if (getenv("DARLING_NOOVERLAYFS")) {
		return FsMode::Overlayfs;
	}

	if (hasRecorded) {
		return recorded;
	}

	// https://github.com/microsoft/WSL/issues/8748
	// Microsoft is being dumb with its overlayfs implementation and they don't seem to be willing to be fix WSL1-related bugs.
	// We therefore have to enable this hack on WSL1.
	if (isOnWsl1()) {
		return FsMode::Copy;
	}

	return FsMode::Overlayfs;
};

// A measured lower is an observation, never the source of mount authority.
// Compare the independently opened directory while both references are live.
static int checkImageSource(const DarlingServer::Filesystem::OverlaySource* measured, int opened) {
	return measured ? measured->check(opened) : 0;
};

// Mounts the kernel's overlayfs with the prefix as its upper directory. The upper and work
// directories are named through their descriptors, so the option string holds no path the user chose.
static int mountOverlayfs(int prefixFd, int workFd, DarlingServer::FD* installedLower = nullptr,
	int* lowerBindingError = nullptr, const DarlingServer::Filesystem::OverlaySource* measured = nullptr,
	DarlingServer::PrefixSetup::OverlayIndex index = DarlingServer::PrefixSetup::OverlayIndex::Legacy) {
	using DarlingServer::PrefixSetup::OverlayIndex;
	// Indexing is a distinct profile requiring the exact read-only lower.
	// Do not begin an assembly or permit the legacy pathname fallback without it.
	if (index == OverlayIndex::Required && (!installedLower || !measured || !measured->readOnly)) {
		errno = EINVAL;
		return -1;
	}
	std::string merged = std::string(setupDir) + "/merged";
	std::string upper = procFdPath(prefixFd);
	std::string work = procFdPath(workFd);
	if (!makeSetupDir(setupDir) || !makeSetupDir(merged) || !optionPathsArePlain({ DarlingServer::Config::libexecPath(), upper, work })) {
		return -1;
	}

	DarlingServer::FD lower;
	int bindingError = 0;
	std::string lowerPath = DarlingServer::Config::libexecPath();
	if (measured && !installedLower) {
		errno = EINVAL;
		return -1;
	}
	if (installedLower) {
		// Root's optional registration must retain the source actually used by
		// this kernel mount, not a separately reopened directory afterward.
		lower = DarlingServer::FD(open(lowerPath.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
		if (lower.fd() >= 0) {
			int error = checkImageSource(measured, lower.fd());
			if (error) {
				errno = -error;
				return -1;
			}
			lowerPath = procFdPath(lower.fd());
		} else {
			// Never switch to a pathname after selecting a measured source.
			if (measured) return -1;
			// An unavailable optional binding does not disable ordinary startup.
			// Keep the existing pathname setup and publish no lower reference.
			bindingError = -errno;
		}
	}
	int mounted = index == OverlayIndex::Required ?
		DarlingServer::PrefixSetup::mountKernelOverlay<OverlayIndex::Required>(mount, merged.c_str(), lowerPath, upper, work) :
		DarlingServer::PrefixSetup::mountKernelOverlay<OverlayIndex::Legacy>(mount, merged.c_str(), lowerPath, upper, work,
			runMode == DarlingServer::RunMode::Mode::Rootless && !measured && !installedLower);
	if (mounted != 0) {
		fprintf(stderr, "Cannot mount overlay: %s\n", strerror(errno));
		return -1;
	}

	int mergedFd = moveOntoPrefix(merged, prefixFd);
	if (mergedFd >= 0) {
		if (installedLower) *installedLower = std::move(lower);
		if (lowerBindingError) *lowerBindingError = bindingError;
		rmdir(merged.c_str());
		rmdir(setupDir);
	}
	return mergedFd;
};

// Obtain kernel overlay identifiers for the measured lower without consulting
// the user's writable prefix. A read-only overlay needs a second, empty layer.
// Create it only after clone, inside the launcher's private setup directory.
// The detached reference is closed before the waiting child is released.
static int captureOwnerReference(const DarlingServer::Filesystem::Object& lower,
	DarlingServer::Filesystem::MountDomain& output) {
	const std::string target = std::string(setupDir) + "/owner-view";
	const std::string empty = std::string(setupDir) + "/owner-empty";
	const std::string options = "lowerdir=" + procFdPath(lower.descriptor()) + ":" + empty +
		",nfs_export=off,uuid=on,metacopy=off";
	if (!makeSetupDir(setupDir)) return -EPERM;
	if (mkdir(empty.c_str(), 0700)) return -errno;
	if (mkdir(target.c_str(), 0700)) {
		int error = -errno;
		rmdir(empty.c_str());
		return error;
	}
	int error = 0;
	if (mount("overlay", target.c_str(), "overlay", MS_RDONLY | MS_NODEV | MS_NOSUID | MS_NOEXEC,
		options.c_str()) < 0) {
		error = -errno;
	} else {
		DarlingServer::FD root(open(target.c_str(), O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC));
		error = root.fd() < 0 ? -errno : DarlingServer::Filesystem::MountDomain::capture(root.fd(), output);
		if (umount2(target.c_str(), MNT_DETACH) < 0) return -errno;
	}
	if (rmdir(target.c_str()) && !error) error = -errno;
	// The detached reference still uses the empty layer. Leave its private
	// directory intact until the launcher's private tmpfs is retired.
	if (error) {
		rmdir(empty.c_str());
		rmdir(setupDir);
	}
	return error;
}
// A mounted overlay can still be unusable: the kernel mounts it read-only when it cannot use the work
// directory, and opening proc through it has been seen to fail in a virtual machine.
static bool overlayIsUsable(int mergedFd) {
	struct statvfs st;
	if (fstatvfs(mergedFd, &st) != 0) {
		fprintf(stderr, "Cannot check the overlay: %s\n", strerror(errno));
		return false;
	}
	if (st.f_flag & ST_RDONLY) {
		fprintf(stderr, "The kernel mounted the overlay read-only: it cannot use the overlay's work directory (check free space too)\n");
		return false;
	}
	int procFd = openat(mergedFd, "proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (procFd < 0) {
		fprintf(stderr, "Cannot open proc through the overlay: %s\n", strerror(errno));
		return false;
	}
	close(procFd);
	return true;
};

// Unlike the kernel's overlayfs, fuse-overlayfs does not place restrictions on the filesystem holding the upper layer.
// It takes paths, and resolves them again after starting, so it gets paths in root's setup directory,
// where the prefix and the work directory are bind-mounted (through their descriptors) for as long as
// the container runs.
static int mountFuseOverlayfs(int prefixFd, int workFd) {
	std::string upper = std::string(setupDir) + "/upper";
	std::string work = std::string(setupDir) + "/work";
	std::string merged = std::string(setupDir) + "/merged";
	if (!makeSetupDir(setupDir) || !makeSetupDir(upper) || !makeSetupDir(work) || !makeSetupDir(merged) ||
		!optionPathsArePlain({ DarlingServer::Config::libexecPath(), upper, work }))
	{
		return -1;
	}
	if (mount(procFdPath(prefixFd).c_str(), upper.c_str(), NULL, MS_BIND, NULL) != 0 ||
		mount(procFdPath(workFd).c_str(), work.c_str(), NULL, MS_BIND, NULL) != 0)
	{
		fprintf(stderr, "Cannot bind-mount the prefix for fuse-overlayfs: %s\n", strerror(errno));
		return -1;
	}

	std::string opts = "lowerdir=" + DarlingServer::Config::libexecPath() + ",upperdir=" + upper + ",workdir=" + work + ",allow_other";

	pid_t pid = fork();
	if (pid < 0) {
		fprintf(stderr, "Failed to fork to run fuse-overlayfs: %s\n", strerror(errno));
		return -1;
	} else if (pid == 0) {
		// It runs as root: only a PATH of root's directories, as the launcher gives us.
		static char* env[] = { (char*) "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };
		environ = env;
		execlp("fuse-overlayfs", "fuse-overlayfs", "-o", opts.c_str(), merged.c_str(), NULL);
		fprintf(stderr, "Failed to run fuse-overlayfs: %s\n", strerror(errno));
		_exit(127);
	}

	int status = 0;
	if (waitpid(pid, &status, 0) != pid) {
		fprintf(stderr, "Failed to wait for fuse-overlayfs: %s\n", strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "fuse-overlayfs failed\n");
		return -1;
	}

	return moveOntoPrefix(merged, prefixFd);
};

// Copies the system image into the prefix, as root so that the files keep their owners. Without root
// the files cannot be given other owners, and belong to the user.
// Returns the prefix's descriptor again, or -1.
static int copyIntoPrefix(int prefixFd) {
	const std::string& libexec = DarlingServer::Config::libexecPath();
	int lowerFd = open(libexec.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (lowerFd < 0) {
		fprintf(stderr, "Cannot open %s: %s\n", libexec.c_str(), strerror(errno));
		return -1;
	}
	bool ok = DarlingServer::PrefixSetup::copyTree(lowerFd, prefixFd, runningAsRoot());
	close(lowerFd);
	if (!ok) {
		fprintf(stderr, "Cannot copy %s into the prefix\n", libexec.c_str());
		return -1;
	}
	return fcntl(prefixFd, F_DUPFD_CLOEXEC, 0);
};

// A directory of the prefix that was made where the image had none must not keep hiding what the image
// has there now. overlayfs keeps the mark in trusted.*, which only root can remove, or, for the rootless
// mount with userxattr (mountOverlayfs), in user.*.
static void showImageDirectoriesInPrefix(int prefixFd) {
	const std::string& libexec = DarlingServer::Config::libexecPath();
	int lowerFd = open(libexec.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (lowerFd < 0) {
		fprintf(stderr, "Cannot open %s: %s\n", libexec.c_str(), strerror(errno));
		return;
	}
	const char* mark = runMode == DarlingServer::RunMode::Mode::Rootless ? "user.overlay.opaque" : "trusted.overlay.opaque";
	DarlingServer::PrefixSetup::showImageDirectories(lowerFd, prefixFd, mark);
	close(lowerFd);
};

// The directories of the system image are mirrored into the prefix when it is created, so that the user owns
// them and can create files in them (a root-owned directory that only exists in the read-only lower layer
// refuses the user, also as the guest's root). A newer Darling can bring directories the prefix has never
// seen, so the mirroring is repeated when the image has changed since the last time. A stamp in the prefix
// records what the image looked like then: the newest modification time and the number of directories in
// the top levels of the image. Adding or removing a directory changes its parent's modification time, so
// this finds every change that creates something in the top levels, without walking the whole image; one
// deeper than the levels examined is only found together with a change above it.
static const int mirrorStampDepth = 4;

static void measureImage(int dirFd, int depth, long long& newest, size_t& count) {
	DIR* dir = fdopendir(dirFd);
	if (!dir) {
		close(dirFd);
		return;
	}
	struct stat self;
	if (fstat(dirFd, &self) == 0) {
		long long mtime = (long long) self.st_mtim.tv_sec * 1000000000LL + self.st_mtim.tv_nsec;
		if (mtime > newest) {
			newest = mtime;
		}
	}
	count++;
	if (depth < mirrorStampDepth) {
		while (struct dirent* entry = readdir(dir)) {
			if (entry->d_name[0] == '.' && (entry->d_name[1] == '\0' || (entry->d_name[1] == '.' && entry->d_name[2] == '\0'))) {
				continue;
			}
			if (entry->d_type != DT_DIR && entry->d_type != DT_UNKNOWN) {
				continue;
			}
			int childFd = openat(dirFd, entry->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			if (childFd >= 0) {
				measureImage(childFd, depth + 1, newest, count);
			}
		}
	}
	closedir(dir);
};

static bool imageIdentity(std::string& identity, const DarlingServer::Filesystem::OverlaySource* measured) {
	// Reopen the configured path independently. The user's reference is only
	// for comparison, and measureImage consumes its own directory descriptor.
	int fd = open(DarlingServer::Config::libexecPath().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) return false;
	if (checkImageSource(measured, fd)) {
		close(fd);
		return false;
	}
	long long newest = 0;
	size_t count = 0;
	measureImage(fd, 0, newest, count);
	identity = "2 " + std::to_string(newest) + " " + std::to_string(count) + "\n";
	return count > 0;
};

static bool prefixMirrorIsCurrent(int prefixFd, const std::string& identity, uid_t uid, gid_t gid) {
	int fd = openAsUser(prefixFd, DarlingServer::PrefixSetup::mirrorStampFileName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK, uid, gid);
	if (fd < 0) {
		return false;
	}
	char buffer[128] = {0};
	struct stat st;
	ssize_t length = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) ? read(fd, buffer, sizeof(buffer) - 1) : -1;
	close(fd);
	return length > 0 && identity == std::string(buffer, length);
};

static bool mirrorDirectoriesIntoPrefix(int prefixFd, uid_t uid, gid_t gid, const std::string* identity,
		const DarlingServer::Filesystem::OverlaySource* measured,
		DarlingServer::PrefixSetup::OverlayIndex index = DarlingServer::PrefixSetup::OverlayIndex::Legacy) {
	using DarlingServer::PrefixSetup::OverlayIndex;
	if (index == OverlayIndex::Required && (!measured || !measured->readOnly)) return false;
	return runAsUser(uid, gid, [prefixFd, identity, measured, index]() {
		const std::string& libexec = DarlingServer::Config::libexecPath();
		if (index == OverlayIndex::Required) {
			using namespace DarlingServer::PrefixSetup;
			return prepareIndexedOverlay(*measured, libexec, prefixFd) == IndexedPreparation::Complete;
		}
		int lowerFd = open(libexec.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (lowerFd < 0) {
			fprintf(stderr, "Cannot open %s: %s\n", libexec.c_str(), strerror(errno));
			return false;
		}
		if (checkImageSource(measured, lowerFd)) {
			close(lowerFd);
			return false;
		}
		// Keep legacy first launch best-effort. The walker records a successful
		// refresh itself, leaving incomplete updates eligible for retry.
		DarlingServer::PrefixSetup::mirrorDirectories(lowerFd, prefixFd, identity);
		if (!measured) DarlingServer::PrefixSetup::mirrorEditedFiles(lowerFd, prefixFd);
		close(lowerFd);
		return true;
	});
};

// What the prefix's /proc is in the unprivileged modes without a PID namespace of their own. launchd's
// processes then share the host's process table, and the guest's /proc is the host's, reached through
// the host root that every prefix links in as /Volumes/SystemRoot.
static const char hostProcLinkTarget[] = "/Volumes/SystemRoot/proc";

// NonRoot: makes the prefix's /proc a link to the host's. The prefix is the user's own copy and no
// mount takes its place, so this is the whole setup. Everything is relative to the descriptor.
static bool linkHostProc(int prefixFd) {
	struct stat st;
	if (fstatat(prefixFd, "proc", &st, AT_SYMLINK_NOFOLLOW) == 0) {
		char current[sizeof(hostProcLinkTarget) + 1];
		if (S_ISLNK(st.st_mode)) {
			ssize_t len = readlinkat(prefixFd, "proc", current, sizeof(current) - 1);
			if (len == (ssize_t)(sizeof(hostProcLinkTarget) - 1) && memcmp(current, hostProcLinkTarget, len) == 0) {
				return true;
			}
		}
		// an empty directory (what the copy brings along) or another link is replaced; a directory with
		// contents is not the mount point the image holds, so it stays and the failure is reported
		if (unlinkat(prefixFd, "proc", S_ISDIR(st.st_mode) ? AT_REMOVEDIR : 0) != 0) {
			fprintf(stderr, "Cannot replace the prefix's /proc: %s\n", strerror(errno));
			return false;
		}
	} else if (errno != ENOENT) {
		fprintf(stderr, "Cannot look at the prefix's /proc: %s\n", strerror(errno));
		return false;
	}
	if (symlinkat(hostProcLinkTarget, prefixFd, "proc") != 0) {
		fprintf(stderr, "Cannot link the prefix's /proc to the host's: %s\n", strerror(errno));
		return false;
	}
	return true;
};

// Root and Rootless: a prefix that was last run in the NonRoot mode has a link where the PID namespace's
// procfs is to be mounted. Put the mount point back, as the user and before anything is mounted on
// the prefix, so that the link cannot be followed by what root does next.
static bool restoreProcMountPoint(int prefixFd, uid_t uid, gid_t gid) {
	return runAsUser(uid, gid, [prefixFd]() {
		struct stat st;
		if (fstatat(prefixFd, "proc", &st, AT_SYMLINK_NOFOLLOW) != 0) {
			return errno == ENOENT;
		}
		if (!S_ISLNK(st.st_mode)) {
			return true;
		}
		if (unlinkat(prefixFd, "proc", 0) != 0 || mkdirat(prefixFd, "proc", 0555) != 0) {
			fprintf(stderr, "Cannot restore the prefix's /proc directory: %s\n", strerror(errno));
			return false;
		}
		return true;
	});
};

#if DSERVER_ASAN
static void handle_leak_check(int signum) {
	__lsan_do_recoverable_leak_check();
};
#endif

int main(int argc, char** argv) {
	const char* prefix = NULL;
	uid_t originalUID = -1;
	gid_t originalGID = -1;
	int pipefd = -1;
	bool fix_permissions = false;
	pid_t launchdGlobalPID = -1;
	struct rlimit default_limit;
	struct rlimit increased_limit;
	FILE* nr_open_file = NULL;
	int childWaitFDs[2];
	struct rlimit core_limit;

	int mergedFd = -1;

	if (argc < 6) {
		fprintf(stderr, "darlingserver is not meant to be started manually\n");
		exit(1);
	}

#if DSERVER_EXTENDED_DEBUG
	if (getenv("DSERVER_WAIT4DEBUGGER")) {
		volatile bool debugged = false;
		while (!debugged);
	}
#endif

	prefix = argv[1];
	static_assert(sizeof(uid_t) == sizeof(unsigned int) && sizeof(gid_t) == sizeof(unsigned int));
	originalUID = parseIdArgument("uid", argv[2]);
	originalGID = parseIdArgument("gid", argv[3]);
	pipefd = parseNumericArgument("pipe fd", argv[4], 0, INT_MAX);

	// before any work on the prefix: Server binds <prefix>/.darlingserver.sock much later
	try {
		DarlingServer::checkSocketPathLength(std::string(prefix) + "/.darlingserver.sock");
	} catch (const std::exception& e) {
		fprintf(stderr, "%s\n", e.what());
		exit(1);
	}

	if (argv[5][0] == '1') {
		fix_permissions = true;
	}

	// What the kernel says this process may do decides the mode. Neither the arguments nor the
	// environment can make it other than what it is, so a process with root's power is always in Root
	// mode, whatever it is told. The user and group given only have to match the namespace's map for
	// Rootless; given wrongly, they lead to Root, which needs root ids and drops to them.
	runMode = DarlingServer::RunMode::detect(originalUID, originalGID);
	const bool composefsSelected = DARLING_COMPOSEFS_INSTALLATION_ROOT[0] != '\0';
#ifdef DSERVER_OBSERVED_USER_COMMAND
	if (!composefsSelected || getenv("DSERVER_INIT")) return EX_CONFIG;
#endif
	const bool protectedStartup = composefsSelected || DarlingServer::ProtectedLegacy::selected;
	const bool enrollmentRequired = (composefsSelected && DARLING_COMPOSEFS_EXEC_SUPERVISOR) ||
		DarlingServer::ProtectedLegacy::enrollSupervisor;
	// An invalid invoking identity cannot become valid by retrying another
	// filesystem mode. Reject it before setupUserHome or prefix assembly.
	if (composefsSelected && !DarlingServer::StartupComposefsRequest::validInvokingIds(originalUID, originalGID))
		exit(EX_OSERR);
	if (protectedStartup && runMode != DarlingServer::RunMode::Mode::Root) {
		fprintf(stderr, "The configured protected installation requires native Root mode\n");
		exit(EX_OSERR);
	}

	if (runningAsRoot() && (getuid() != 0 || getgid() != 0)) {
		fprintf(stderr, "darlingserver needs to start as root\n");
		exit(1);
	}

	// A directory other than the compiled-in one for the system image is taken only from a process
	// that has no privileges of its own. Root mode, which assembles a prefix as root from that
	// directory, always uses the installed one, so a user cannot make it load files of their choosing.
	{
		std::string libexec, libexecError;
		if (!DarlingServer::RunMode::resolveLibexecPath(runMode, getenv("DARLING_LIBEXEC_PATH"), libexec, libexecError)) {
			fprintf(stderr, "darlingserver: %s\n", libexecError.c_str());
			exit(1);
		}
		std::string loader;
#ifdef DSERVER_ANDROID_APP
		char executable[PATH_MAX];
		ssize_t size = readlink("/proc/self/exe", executable, sizeof(executable));
		if (size <= 0 || size >= static_cast<ssize_t>(sizeof(executable))) exit(EX_OSERR);
		loader = DarlingServer::RunMode::packagedLoader(runMode, std::string_view(executable, size));
		if (loader.empty() || access(loader.c_str(), X_OK) != 0) exit(EX_OSERR);
#endif
		DarlingServer::Config::setLibexecPath(std::move(libexec), std::move(loader));
		unsetenv("DARLING_LIBEXEC_PATH");
	}

	// The ids that own the user's files as this process sees them. In a user namespace the launcher
	// maps the user to a single id, and the ids passed on the command line (the user's on the host) mean
	// nothing there; without root the process has the user's own ids.
	const uid_t userUID = runningAsRoot() ? originalUID : getuid();
	const gid_t userGID = runningAsRoot() ? originalGID : getgid();

	DarlingServer::StartupBirthReport birth;
	if (composefsSelected && DARLING_COMPOSEFS_EXEC_SUPERVISOR && argc > 6) {
		if (argc != 7) exit(EX_OSERR);
		const int channel = parseNumericArgument("report fd", argv[6], 3, INT_MAX);
		if (channel == pipefd || birth.inherit(DarlingServer::FD(channel))) exit(EX_OSERR);
	}

	if (DarlingServer::InstalledWritable::observed && !birth.channel) exit(EX_OSERR);

	// A supervised start keeps the launcher waiting through enrollment.
	// Validate the inherited writer before setup can reuse a closed slot.
	if (enrollmentRequired) {
		struct stat info{};
		int flags = fcntl(pipefd, F_GETFL);
		if (flags < 0 || (flags & O_ACCMODE) != O_WRONLY ||
			fstat(pipefd, &info) != 0 || !S_ISFIFO(info.st_mode))
			exit(EX_OSERR);
		// Keep it out of stdio and do not pass it to setup helpers.
		int writer = fcntl(pipefd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
		if (writer < 0) exit(EX_OSERR);
		close(pipefd);
		pipefd = writer;
	}
	sanitizeProcessState(pipefd, birth.channel.fd());

	// the launcher starts us with the user's supplementary groups
	int groupCount = getgroups(0, NULL);
	if (groupCount >= 0) {
		userGroups.resize(groupCount);
		groupCount = getgroups(groupCount, userGroups.data());
	}
	if (groupCount < 0) {
		fprintf(stderr, "Cannot read your supplementary groups: %s\n", strerror(errno));
		exit(1);
	}
	userGroups.resize(groupCount);

	// Set up /Users in the prefix. It needs no privileges and reads the user's own configuration, so
	// it runs in a child that has dropped root for good.
	if (!runAsUser(userUID, userGID, [prefix, originalUID]() { setupUserHome(prefix, originalUID); return true; })) {
		exit(1);
	}
	//setupCoredumpPattern();

	// read the default rlimit so we can restore it for our children
	if (getrlimit(RLIMIT_NOFILE, &default_limit) != 0) {
		fprintf(stderr, "Failed to read default FD rlimit: %s\n", strerror(errno));
		//exit(1);
	} else {
		// ASAN uses a rather obtuse way of closing descriptors for child processes it spawns,
		// and increasing the FD limit screws with it (it tries to close every single descriptor up to the FD limit).
#if !DSERVER_ASAN
		// read the system maximum
		nr_open_file = fopen("/proc/sys/fs/nr_open", "r");
		if (nr_open_file == NULL) {
			fprintf(stderr, "Warning: failed to open /proc/sys/fs/nr_open: %s\n", strerror(errno));
			increased_limit.rlim_cur = increased_limit.rlim_max = default_limit.rlim_max;
			//exit(1);
		} else {
			if (fscanf(nr_open_file, "%lu", &increased_limit.rlim_max) != 1) {
				fprintf(stderr, "Failed to read /proc/sys/fs/nr_open: %s\n", strerror(errno));
				exit(1);
			}
			increased_limit.rlim_cur = increased_limit.rlim_max;
			if (fclose(nr_open_file) != 0) {
				fprintf(stderr, "Failed to close /proc/sys/fs/nr_open: %s\n", strerror(errno));
				exit(1);
			}
		}

		// now set our increased rlimit
		if (setrlimit(RLIMIT_NOFILE, &increased_limit) != 0) {
			// In a rootless user namespace, raising the hard limit can fail.
			// Still raise the soft limit to the inherited hard limit so
			// processes holding numerous descriptors/memfds don't fail with EMFILE.
			increased_limit.rlim_cur = increased_limit.rlim_max = default_limit.rlim_max;
			if (setrlimit(RLIMIT_NOFILE, &increased_limit) != 0) {
				fprintf(stderr, "Warning: failed to increase FD rlimit: %s\n", strerror(errno));
				//exit(1);
			}
		}

#endif
	}

	// the server's core limit is raised to the maximum once we are no longer root (launchd's: guestCoreLimit())
	if (getrlimit(RLIMIT_CORE, &core_limit) != 0) {
		fprintf(stderr, "Failed to read default core rlimit: %s\n", strerror(errno));
		core_limit.rlim_cur = core_limit.rlim_max = 0;
	} else {
		core_limit.rlim_cur = core_limit.rlim_max;
	}

	if (const char* failure = DarlingServer::StartupMounts::prepare(runMode)) {
		fprintf(stderr, "%s: %s\n", failure, strerror(errno));
		exit(1);
	}

	// Pin the prefix only now, inside the new mount namespace. A descriptor opened before unshare()
	// refers to a mount of the host's namespace, and the kernel takes an overlay upper directory and
	// an MS_MOVE target named through /proc/self/fd only from the caller's own namespace. Nothing
	// above follows a path the user controls as root: unshare() and the / and /dev/shm mounts name
	// root-owned host paths only, and /Users is set up with the user's ids.
	PinnedPrefix pinnedPrefix = pinPrefix(prefix, userUID, userGID);
	const int prefixFd = pinnedPrefix.fd;

	// Without a mount namespace there is nothing to overlay the prefix with.
	// An explicitly recorded indexed profile must fail instead of silently
	// changing backends when Root mode is unavailable.
	FsMode fsMode = resolveFsMode(prefix, prefixFd, userUID, userGID);
	const bool indexed = fsMode == FsMode::IndexedOverlayfs;
	using DarlingServer::PrefixSetup::OverlayIndex;
	const auto index = indexed ? OverlayIndex::Required : OverlayIndex::Legacy;
	if (indexed && !runningAsRoot()) {
		fprintf(stderr, "The indexed overlay development profile requires Root mode\n");
		exit(1);
	}
	if (runMode == DarlingServer::RunMode::Mode::NonRoot) fsMode = FsMode::Copy;
	const bool kernelOverlay = fsMode == FsMode::Overlayfs || indexed;
	auto startupDirectories = DarlingServer::Filesystem::StartupDirectories::unregistered(runMode);
	DarlingServer::FD installedLower;
	DarlingServer::Filesystem::OverlaySource imageSource;
	const DarlingServer::Filesystem::OverlaySource* measured = nullptr;
	int lowerBindingError = 0;

	// This is executed once at prefix creation. The directories are created in the prefix itself, which
	// is the upper layer of the overlay modes, before anything is mounted on it.
	// NonRoot always copies as the user. Let that copy create directories
	// and populate them before it installs any read-only lower modes.
	// A prefix made before the system image gained some directories mirrors them again, once per change of
	// the image (see imageIdentity).
	if (runMode != DarlingServer::RunMode::Mode::NonRoot) {
		std::string identity;
		if (runningAsRoot() && kernelOverlay) {
			// Retain a user-opened reference across measurement, mirror and mount.
			// Older systems lacking native mount IDs keep the legacy route.
			DarlingServer::FD source(openAsUser(AT_FDCWD, DarlingServer::Config::libexecPath().c_str(),
				O_RDONLY | O_DIRECTORY, userUID, userGID));
			if (source.fd() >= 0) {
				int error = DarlingServer::Filesystem::OverlaySource::observe(source.fd(), imageSource);
				if (!error) {
					measured = &imageSource;
				} else if (error != -ENOSYS && error != -ENOTSUP) {
					fprintf(stderr, "Cannot retain installation directory: %s\n", strerror(-error));
					exit(1);
				}
			}
		}
		if (indexed) {
			if (!measured || !measured->readOnly ||
				!mirrorDirectoriesIntoPrefix(prefixFd, userUID, userGID, nullptr, measured, index)) {
				fprintf(stderr, "Cannot prepare the indexed overlay profile; use a new prefix and an observed read-only lower\n");
				exit(1);
			}
		} else {
			bool known = imageIdentity(identity, measured);
			bool imageChanged = known && !fix_permissions && !prefixMirrorIsCurrent(prefixFd, identity, userUID, userGID);

			if (imageChanged) {
				fprintf(stderr, "The Darling image has changed: updating the directories of the prefix\n");
			}
			if (fix_permissions || imageChanged) {
				if (!measured && fsMode != FsMode::Copy) showImageDirectoriesInPrefix(prefixFd);
				if (!mirrorDirectoriesIntoPrefix(prefixFd, userUID, userGID, known ? &identity : nullptr, measured)) {
					fprintf(stderr, "Cannot create the prefix's directories\n");
					if (fix_permissions || measured) {
						exit(1);
					}
				}
			}
		}
	}

	if (runMode != DarlingServer::RunMode::Mode::NonRoot && !restoreProcMountPoint(prefixFd, userUID, userGID)) {
		exit(1);
	}

	// Only legacy assembly failure offers a different mode to the client.
	// An indexed prefix must retain its selected backend across retries.
	if (kernelOverlay || fsMode == FsMode::FuseOverlayfs) {
		int workFd = openOverlayWorkDir(pinnedPrefix, userUID, userGID);
		if (workFd < 0) {
			exit(indexed ? 1 : EX_UNAVAILABLE);
		}
		mergedFd = kernelOverlay ?
			mountOverlayfs(prefixFd, workFd, runningAsRoot() ? &installedLower : nullptr,
				runningAsRoot() ? &lowerBindingError : nullptr, measured, index) : mountFuseOverlayfs(prefixFd, workFd);
		close(workFd);
		if (mergedFd < 0) {
			fprintf(stderr, "Cannot mount %s onto %s\n", kernelOverlay ? "an overlay" : "fuse-overlayfs", prefix);
			exit(indexed ? 1 : EX_UNAVAILABLE);
		}
		// Not EX_UNAVAILABLE: this is typically a prefix that has been used, and the other mode the
		// client would then record changes such a prefix for good.
		if (fsMode == FsMode::Overlayfs && !overlayIsUsable(mergedFd)) {
			fprintf(stderr, "Cannot use the overlay on %s. Use this prefix where it last worked, or another DPREFIX here.\n"
				"Writing \"copy\" into %s/.darling-fsmode avoids the overlay, but cannot be undone: files you\n"
				"changed can then be replaced by newer ones of the Darling image.\n", prefix, prefix);
			exit(1);
		}
	} else {
		mergedFd = copyIntoPrefix(prefixFd);
		if (mergedFd < 0) {
			exit(1);
		}
		if (runMode == DarlingServer::RunMode::Mode::NonRoot && !linkHostProc(mergedFd)) {
			exit(1);
		}
	}

	if (runningAsRoot() && kernelOverlay) {
		startupDirectories = installedLower.fd() >= 0 ?
			DarlingServer::Filesystem::StartupDirectories::captureRootKernelOverlay(installedLower.fd(), mergedFd, prefixFd) :
			DarlingServer::Filesystem::StartupDirectories::bindingUnavailable(lowerBindingError);
	}
	if (DarlingServer::ProtectedLegacy::selected &&
		(!startupDirectories.available() || !measured || !measured->readOnly)) {
		fprintf(stderr, "Protected legacy startup requires an observed read-only kernel overlay lower\n");
		exit(EX_UNAVAILABLE);
	}
	installedLower = DarlingServer::FD();
	imageSource = DarlingServer::Filesystem::OverlaySource();

	// temporarily drop privileges and do some prefix work
	temp_drop_privileges(originalUID, originalGID);
	darlingPreInit(mergedFd);
	regain_privileges();

	// Opt in only through a native root-owned, per-prefix mount. An absent
	// registration leaves the existing startup path unchanged.
	if (runningAsRoot() && kernelOverlay && !protectedStartup) {
		namespace Volume = DarlingServer::NativeDataVolume;
		DarlingServer::FD source, destination, actual;
		int error = Volume::select(prefixFd, userUID, userGID, source);
		if (!error && source.fd() >= 0) {
			temp_drop_privileges(userUID, userGID);
			error = Volume::destination(mergedFd, destination);
			regain_privileges();
			if (!error) error = Volume::attach(source.fd(), destination.fd());
			if (!error) {
				temp_drop_privileges(userUID, userGID);
				error = Volume::destination(mergedFd, actual, true);
				regain_privileges();
				if (!error) error = Volume::verify(source.fd(), actual.fd());
			}
		}
		auto lookup = [&](const char* path, int flags, bool mounted, DarlingServer::FD& result) {
			temp_drop_privileges(userUID, userGID);
			int status = Volume::openBeneath(mergedFd, path, flags, mounted, result);
			regain_privileges();
			return status;
		};
		for (auto kind : {Volume::AccountTree::Homes, Volume::AccountTree::Services, Volume::AccountTree::PublicAccounts}) {
			if (!error) error = Volume::attachAccounts(prefixFd, userUID, userGID, kind, lookup);
		}
		if (error) {
			fprintf(stderr, "Cannot attach native guest data volume: %s\n", strerror(-error));
			exit(EX_OSERR);
		}
	}

	// The CLI publishes .init.pid after this byte. A supervised launch
	// must first finish the drop and enroll its waiting child.
	if (!enrollmentRequired) {
		if (!sendReadyByte(pipefd))
			exit(EX_OSERR);
		if (protectedStartup)
			close(pipefd);
		else if (fcntl(pipefd, F_SETFD, FD_CLOEXEC) < 0)
			exit(EX_OSERR);
	}

	setsid();

	// launchd's process reports through [0] that its setup is done; the server gives it the green light through [1].
	// Either side sees end-of-file instead if the other one exits first.
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, childWaitFDs) != 0) {
		std::cerr << "Failed to create the socket pair for launchd's process: " << strerror(errno) << std::endl;
		exit(1);
	}
	if (protectedStartup) {
		if (int error = DarlingServer::enableStartupCredentials(childWaitFDs[1])) {
			fprintf(stderr, "Cannot enable protected launchd readiness credentials: %s\n", strerror(-error));
			exit(EX_OSERR);
		}
	}

	// we have to use `clone` rather than `fork` to create the process in its own PID namespace
	// and still be able to spawn new processes and threads of our own
	// NonRoot cannot create namespaces: launchd's process is then an ordinary child, and shares the host's
	// process table.
	DarlingServer::StartupComposefsChild protectedStartupChild;
	if (protectedStartup) {
		if (DarlingServer::InstalledWritable::observed && protectStartupMemory()) exit(EX_OSERR);
		// The installed AppArmor supervisor must own namespace init from birth,
		// before any executable or credential decision can be made.
#ifdef DSERVER_OBSERVED_APPARMOR
		launchdGlobalPID = protectedStartupChild.cloneInit(childWaitFDs[1],
			DarlingServer::NativeChild::Birth::Observed, &birth);
#else
		launchdGlobalPID = protectedStartupChild.cloneInit(childWaitFDs[1]);
#endif
		if (launchdGlobalPID < 0) errno = -launchdGlobalPID;
	} else if (runMode == DarlingServer::RunMode::Mode::NonRoot) {
		launchdGlobalPID = fork();
	} else {
		launchdGlobalPID = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, NULL, NULL, NULL, 0);
	}

	if (launchdGlobalPID < 0) {
		fprintf(stderr, "Failed to fork to start launchd: %s\n", strerror(errno));
		exit(1);
	} else if (launchdGlobalPID == 0) {
		// this is the child
		birth.channel = {};
		if (enrollmentRequired || !protectedStartup) close(pipefd);
		close(childWaitFDs[1]);

		// Detach launchd into its own session + process group, so that any
		// signals it (or its children) broadcast via kill(0/-1, ...) or
		// killpg(0, ...) do not propagate back up to darlingserver / darling /
		// timeout (which all share the same pgrp by default). On ARM64 we
		// observed launchd's startup broadcasting SIGTRAP, killing the parents.
		if (setsid() == (pid_t)-1) {
			fprintf(stderr, "Warning: setsid() failed before launchd: %s\n", strerror(errno));
			// continue anyway
		}

		// mount procfs for our new PID namespace, on the assembled prefix's /proc (through descriptors);
		// NonRoot has no namespace of its own, and the prefix's /proc is the link to the host's
		if (runMode != DarlingServer::RunMode::Mode::NonRoot)
		{
			int procFd = openat(mergedFd, "proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			if (procFd < 0)
			{
				fprintf(stderr, "Cannot open the prefix's /proc: %s\n", strerror(errno));
				exit(1);
			}
			if (mount("proc", procFdPath(procFd).c_str(), "proc", 0, "") != 0)
			{
				fprintf(stderr, "Cannot mount procfs: %s\n", strerror(errno));
				exit(1);
			}
			close(procFd);
		}
#ifndef DSERVER_OBSERVED_USER_COMMAND
		close(mergedFd);
#endif
		close(prefixFd);
		// clone above does not share the descriptor table (no CLONE_FILES).
		// These references belong only to the server, never to launchd or guests.
		startupDirectories.reset();

		// drop our privileges now
		perma_drop_privileges(originalUID, originalGID);
#ifdef DSERVER_OBSERVED_USER_COMMAND
		// The managed guest cannot open a native prefix path. Use the
		// assembled directory as the invoking user, before loader exec.
		if (fchdir(mergedFd)) _exit(EX_OSERR);
		close(mergedFd);
#endif
#if defined(DSERVER_QUALIFY_PRIVATE_STREAMS) || defined(DSERVER_QUALIFY_HELD_CREDENTIALS)
		// Only the disposable namespace init is single-task. Leave the
		// server and the invoking user's resource limits untouched.
        if (!DarlingServer::InstalledWritable::observed || !getuid() ||
                prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) _exit(EX_OSERR);
#if !defined(DSERVER_QUALIFY_SUDO_COMMAND) && (defined(DSERVER_QUALIFY_UID_OUTPUT) || defined(DSERVER_QUALIFY_HELD_CREDENTIALS))
        const struct rlimit tasks{0, 0};
        if (setrlimit(RLIMIT_NPROC, &tasks)) _exit(EX_OSERR);
#endif
#endif
		if (DarlingServer::InstalledWritable::observed) {
			if (protectStartupMemory()) _exit(EX_OSERR);
		} else {
			prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
		}
		umask(userUmask);
		struct rlimit launchd_core_limit = guestCoreLimit(core_limit);
		if (setrlimit(RLIMIT_CORE, &launchd_core_limit) != 0) {
			fprintf(stderr, "Warning: failed to set the core limit for launchd: %s\n", strerror(errno));
		}

		// decrease the FD limit back to the default
		if (setrlimit(RLIMIT_NOFILE, &default_limit) != 0) {
			fprintf(stderr, "Warning: failed to decrease FD limit back down for launchd: %s\n", strerror(errno));
			//exit(1);
		}

		// launchd is the first process of the container's pid namespace; when it dies, the kernel
		// kills every other process in the container. Tie its life to ours, so that the container
		// does not outlive the server that every process in it talks to.
		// This has to come after the privilege drop above: changing ids clears the parent-death signal.
		// There is no getppid() check for a server that died before this point: our parent is outside
		// the namespace and getppid() returns 0 here. The end-of-file check on the socket pair below
		// covers that case.
		if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) {
			fprintf(stderr, "Warning: failed to tie launchd to the server's life: %s\n", strerror(errno));
		}

#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR)
        if (DarlingServer::StartupWait::prepare()) _exit(EX_OSERR);
#endif
		// tell the parent that our namespace is set up
		if (!sendReadyByte(childWaitFDs[0])) {
			exit(1);
		}

		// wait for the parent to give us the green light; without it, the server is not there
		DarlingServer::FD initialImage;
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
		if (!DarlingServer::InstalledWritable::observed ||
				DarlingServer::StartupComposefsChild::receivePipeStreams(childWaitFDs[0])) _exit(EX_OSERR);
#endif
		if (DarlingServer::InstalledWritable::observed ?
				DarlingServer::StartupComposefsChild::receiveInitialImage(childWaitFDs[0], initialImage) != 0 :
				!readReadyByte(childWaitFDs[0])) {
			fprintf(stderr, "darlingserver did not start; not starting launchd\n");
			exit(1);
		}
#if defined(DSERVER_QUALIFY_SUDO_TERMINAL) && defined(DSERVER_OBSERVED_APPARMOR)
        if (DarlingServer::StartupWait::release()) _exit(EX_OSERR);
#endif
		close(childWaitFDs[0]);

		// Without a PID namespace, daemons that detach from their parents would be adopted by the host's
		// init and escape the container. As the subreaper they stay below launchd in the process tree,
		// which is how the launcher finds the container's processes to end. The setting survives exec.
		if (runMode == DarlingServer::RunMode::Mode::NonRoot && prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
			fprintf(stderr, "Warning: cannot make launchd a subreaper: %s\n", strerror(errno));
		}

		spawnLaunchd(prefix, std::move(initialImage));
		__builtin_unreachable();
	}

	// this is the parent
	close(childWaitFDs[0]);
	close(mergedFd);
	close(prefixFd);

	// without launchd there is nothing to serve: every launcher call would wait for it in vain
	if (!protectedStartup && !readReadyByte(childWaitFDs[1])) {
		fprintf(stderr, "launchd's process failed to set up its namespace\n");
		exit(1);
	}

	// Open protected installation inputs only after clone. The waiting
	// child must never inherit the generation's private descriptors.
	DarlingServer::StartupProtectedGeneration preparedGeneration;
	DarlingServer::StartupComposefsGeneration preparedComposefsGeneration;
	DarlingServer::StartupComposefsRequest composefsRequest;
	DarlingServer::Filesystem::StartupWritableSession writableSession;

	// An empty build-time path retains legacy startup. Once configured, every
	// selection failure is terminal; no environment, caller pathname or absent
	// selection record can redirect this branch into legacy startup.
	int generationError = 0;
	const char* generationStage = "child readiness";
	if (protectedStartup) {
		// cloneInit already owns the exact child on a refused handshake.
		generationError = DarlingServer::receiveStartupReadiness(
			childWaitFDs[1], {launchdGlobalPID, userUID, userGID});
		try {
			// The temporary ID changes above can reset dumpability. Re-establish
			// it before opening any protected input, with the child already owned.
			if (!generationError) generationStage = "native confinement";
			if (!generationError) generationError = protectStartupMemory();
			if (!generationError && !groupsAreUsers()) generationError = -EPERM;
			if (!generationError) {
				auto launcherGroups = userGroups;
				std::sort(launcherGroups.begin(), launcherGroups.end());
				if (composefsSelected) {
					generationStage = "installed selection";
					generationError = DarlingServer::InstalledWritable::prepare(
						DARLING_COMPOSEFS_INSTALLATION_ROOT, originalUID, originalGID, launcherGroups, composefsRequest, writableSession);
				} else {
					DarlingServer::Filesystem::MountDomain reference;
					DarlingServer::Filesystem::LegacyProjectionRoot projection;
					if (indexed) {
						generationStage = "overlay reference";
						generationError = captureOwnerReference(*startupDirectories.installedLower(), reference);
						// The ordinary lower is distinct from the private publisher tree.
						// Capture its mount proof before the permanent native drop. An
						// unavailable proof cannot authorize the separate-projection path.
						if (!generationError) {
							int projectionError = DarlingServer::Filesystem::LegacyProjectionRoot::capture(
								*startupDirectories.installedLower(), projection);
							if (projectionError) fprintf(stderr, "Protected legacy public lower proof unavailable: %s\n",
								strerror(-projectionError));
						}
					}
					if (!generationError) generationStage = "generation capture and drop";
					if (!generationError) generationError = DarlingServer::StartupProtectedGeneration::captureAndDrop(
						DarlingServer::ProtectedLegacy::root, DarlingServer::ProtectedLegacy::selection(),
						originalUID, originalGID, launcherGroups, preparedGeneration);
					if (!generationError) {
						const auto& lower = *startupDirectories.installedLower();
						generationStage = indexed ? "overlay ownership binding" : "lower verification";
						generationError = indexed ? preparedGeneration.bindOverlay(lower,
							*startupDirectories.assembledPrefix(), reference, &projection) : preparedGeneration.verifyLower(lower);
					}
				}
			}
		} catch (const std::bad_alloc&) {
			generationError = -ENOMEM;
		}
		if (composefsSelected && !generationError) generationStage = "Composefs preparation";
		if (composefsSelected && !generationError && !composefsRequest.matchesNativeIdentity(originalUID, originalGID))
			generationError = -EPERM;
		if (composefsSelected && !generationError) generationError = DarlingServer::StartupComposefsCoordinator::prepare(
			std::move(composefsRequest), protectedStartupChild, preparedComposefsGeneration);
		// The production stream repair source belongs to the waiting child.
		// Open it only after the coordinator has permanently dropped native IDs.
		if ((composefsSelected || DarlingServer::ProtectedLegacy::enrollSupervisor) && !generationError) {
			generationStage = "null device preparation";
			generationError = protectedStartupChild.prepareNullDevice();
#ifdef DSERVER_QUALIFY_PRIVATE_STREAMS
			if (!generationError) generationError = protectedStartupChild.prepareObservedStreams();
#endif
		}
#if DARLING_COMPOSEFS_EXEC_SUPERVISOR
		if (composefsSelected && !generationError) {
			generationStage = "supervisor enrollment";
			if (DarlingServer::InstalledWritable::selected)
				generationError = protectedStartupChild.verifyWritableStartup(writableSession);
			if (!generationError)
				generationError = protectedStartupChild.prepareExecutionSupervisor(preparedComposefsGeneration,
					DarlingServer::InstalledWritable::observed ? DarlingServer::SupervisorMemoryMode::IndependentReadWrite :
						DarlingServer::SupervisorMemoryMode::WriteOnly,
					DarlingServer::InstalledWritable::observed, birth.channel ? &birth : nullptr,
					DarlingServer::InstalledWritable::selected ? &writableSession : nullptr);
		}
#endif
		if (DarlingServer::ProtectedLegacy::enrollSupervisor && !generationError) {
			generationStage = "supervisor enrollment";
			generationError = protectedStartupChild.prepareExecutionSupervisor(preparedGeneration);
		}
	} else {
		perma_drop_privileges(originalUID, originalGID);
		prctl(PR_SET_DUMPABLE, 1UL, 0UL, 0UL, 0UL);
	}
#ifdef DSERVER_OBSERVED_USER_COMMAND
	// Installed selection already matched the invoking account. Do not
	// construct a command server with any different real, effective or saved ID.
	if (!generationError && !dropTookEffect(originalUID, originalGID)) generationError = -EPERM;
#endif
	if (generationError) {
		protectedStartupChild.retire();
		// exit() skips local destructors. Drain any unclaimed writer
		// before reporting the original startup failure.
		if (writableSession.pending()) (void)writableSession.cancelPending();
		fprintf(stderr, "Cannot prepare protected generation for server startup (%s): %s\n", generationStage, strerror(-generationError));
		exit(1);
	}
	umask(userUmask);
	if (setrlimit(RLIMIT_CORE, &core_limit) != 0) {
		fprintf(stderr, "Warning: failed to increase core limit: %s\n", strerror(errno));
	}

	// a client can exit while we are writing to one of its pipes or sockets;
	// that must fail with EPIPE instead of killing the server.
	// this is done only here, after launchd's process has been created, because an ignored
	// SIGPIPE survives execve() and launchd (and every process it spawns) must start with the default.
	signal(SIGPIPE, SIG_IGN);

#if DSERVER_ASAN
	// set up a signal handler to print leak info
	struct sigaction leak_info_action;
	leak_info_action.sa_handler = handle_leak_check;
	leak_info_action.sa_flags = SA_RESTART;
	sigemptyset(&leak_info_action.sa_mask);
	sigaction(SIGUSR1, &leak_info_action, NULL);
#endif

	// our IDs no longer change, so the credentials sent with every message can be cached
	DarlingServer::Server* server = nullptr;
	try {
		if (DarlingServer::InstalledWritable::observed) {
			// Require the installed loader selected by the service. The
			// service independently checks the live executable at each stop.
			DarlingServer::FD loader;
			struct stat installed{}, configured{};
			auto path = DarlingServer::Config::defaultMldrPath();
			if (DarlingServer::SupervisorRecord::pinInstalledLoader(loader, installed) ||
					lstat(path.c_str(), &configured) || installed.st_dev != configured.st_dev ||
					installed.st_ino != configured.st_ino ||
					DarlingServer::SystemConfig::sharedInstance().requireSigningAtStartup())
				throw std::runtime_error("Cannot establish observed loader policy");
			DarlingServer::Config::setMldrPath(std::move(path));
		}
		DarlingServer::Message::initializeServerCredentials();
		server = new DarlingServer::Server(prefix, std::move(startupDirectories),
			std::move(preparedGeneration), std::move(preparedComposefsGeneration),
			protectedStartup ? &protectedStartupChild : nullptr,
			DarlingServer::InstalledWritable::selected ? &writableSession : nullptr);

		// Rootless init is PID 1 of a private PID namespace. Once it exits
		// there are no clients left, even if it died before checking in.
		// Pin our direct child while it is still behind the ready pipe.
		if (runMode == DarlingServer::RunMode::Mode::Rootless) {
			using DarlingServer::Monitor;
			auto init = std::make_shared<DarlingServer::FD>(syscall(SYS_pidfd_open, launchdGlobalPID, 0));
			if (init->fd() >= 0) {
				server->addMonitor(std::make_shared<Monitor>(init, Monitor::Event::Readable, false, true,
					[launchdGlobalPID](std::shared_ptr<Monitor>, Monitor::Event) {
						int status;
						pid_t child;
						do {
							child = waitpid(launchdGlobalPID, &status, WNOHANG);
						} while (child < 0 && errno == EINTR);
						if (child == launchdGlobalPID)
							_exit(WIFEXITED(status) ? WEXITSTATUS(status) : EXIT_FAILURE);
					}));
			}
		}
	} catch (...) {
		protectedStartupChild.retire();
		throw;
	}

	// Do not publish readiness until the server has joined and validated
	// any selected writer. The child is still waiting if notification fails.
	if (enrollmentRequired) {
		bool notified = sendReadyByte(pipefd);
		close(pipefd);
		if (!notified) {
			protectedStartupChild.retire();
			exit(EX_OSERR);
		}
	}

	detachStdio();
	leaveEvidence(prefix);

	auto translationSettings = DarlingServer::TranslationJob::settingsFor(prefix, DarlingServer::Config::libexecPath(), geteuid());
	translationSettings.turnedOff = [] {
		return DarlingServer::SystemConfig::sharedInstance().current().disable_shared_cache_translation != 0;
	};
	DarlingServer::TranslationJob::start(std::move(translationSettings));

	// tell the child to go ahead; the socket has been created
	if (protectedStartup) {
		int readyError = server->startupFilesystem().releaseChild(protectedStartupChild, DarlingServer::InstalledWritable::observed);
		if (readyError) {
			protectedStartupChild.retire();
			fprintf(stderr, "Cannot release protected startup child: %s\n", strerror(-readyError));
			exit(EX_OSERR);
		}
	} else {
		sendReadyByte(childWaitFDs[1]);
	}
	close(childWaitFDs[1]);

	// Protected sessions already have a dedicated init reaper.
	if (!protectedStartup) server->monitorInitProcess(launchdGlobalPID, pipefd);

	// start the main loop
	server->start(DarlingServer::Server::AttachedInitReaper::Server);

	// this should never happen
	std::cerr << "Server exited main loop!" << std::endl;
	delete server;

	return 1;
};
