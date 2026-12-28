// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/external-supervisor.hpp>
#include <darlingserver/composefs-image.hpp>
#include <darlingserver/startup-composefs-selection.hpp>
#include <systemd/sd-daemon.h>
#include <systemd/sd-event.h>
#include <memory>
#include <sys/prctl.h>

using namespace DarlingServer;

namespace {
// Only literal components or hex encoded digest bytes, never supplied paths.
enum class RecordUse { Read, Executable, Loader };
int openRecord(std::initializer_list<const char*> parents, const char* leaf, FD& file, struct stat& record,
	RecordUse use = RecordUse::Read) {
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
	// ExternalSupervisor::pinLoader requires an O_PATH reference. Keep
	// requiring readable records for the CLI, server and installation data.
	const int access = use == RecordUse::Loader ? O_PATH : O_RDONLY | O_NONBLOCK | O_NOCTTY;
	FD input(openat(directory.fd(), leaf, access | O_NOFOLLOW | O_CLOEXEC));
	if (input.fd() < 0) return -errno;
	struct stat info{};
	if (fstat(input.fd(), &info)) return -errno;
	if (!S_ISREG(info.st_mode) || info.st_uid || (info.st_mode & 0022)) return -EPERM;
	if (use != RecordUse::Read && (!(info.st_mode & S_IXUSR) || !info.st_size)) return -ENOEXEC;
	file = std::move(input);
	record = info;
	return 0;
}

// Keep independent reference files for the lifetime of the listener. The
// client never chooses the images used for live executable comparisons.
// A pin identifies a file, not the process executing it.
struct InstalledExecutables {
	FD caller, server, loader;

	int load() {
		struct stat cli{}, daemon{}, mldr{};
		constexpr auto executable = RecordUse::Executable;
		if (int error = openRecord({"usr", "bin"}, "darling", caller, cli, executable)) return error;
		if (int error = openRecord({"usr", "bin"}, "darlingserver", server, daemon, executable)) return error;
		// Match Config::defaultMldrPath() for the installed server. The binfmt
		// copy in bin/mldr has the same bytes but a different executable inode.
		if (int error = openRecord({"usr", "libexec", "darling", "usr", "libexec", "darling"},
			"mldr", loader, mldr, RecordUse::Loader))
			return error;
		if (mldr.st_mode & (S_ISUID | S_ISGID)) return -EPERM;
		auto same = [](const struct stat& a, const struct stat& b) {
			return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
		};
		if (same(cli, daemon) || same(cli, mldr) || same(daemon, mldr)) return -ESTALE;
		return 0;
	}
};

// Configuration and image identity alone cannot authorize a launch or
// replace installedSelection's checks of the complete installation.
int loadSelection(StartupComposefsSelection& selection, FD& image) {
	FD input;
	struct stat info{};
	if (int error = openRecord({"run", "credentials", "darling-exec-supervisor.service"},
		"selection.json", input, info)) return error;
	char buffer[StartupComposefsSelection::maxBytes + 1];
	if (info.st_size <= 0 || info.st_size >= static_cast<off_t>(sizeof(buffer))) return -EINVAL;
	size_t used = 0;
	while (used < sizeof(buffer)) {
		ssize_t count = read(input.fd(), buffer + used, sizeof(buffer) - used);
		if (count < 0 && errno == EINTR) continue;
		if (count < 0) return -errno;
		if (!count) break;
		used += count;
	}
	if (used != static_cast<size_t>(info.st_size)) return -ESTALE;
	FD installed;
	if (int error = openRecord({"var", "lib", "darling", "composefs"}, "selection.json",
		installed, info)) return error;
	if (int error = StartupComposefsSelection::readInstalled(installed.fd(), info, selection,
		std::string_view(buffer, used))) return error;
	const auto digest = StartupComposefsSelection::imageDigestText(selection.imageVerityDigest);
	const auto prefix = digest.substr(0, 2);
	if (int error = openRecord({"var", "lib", "darling", "composefs", "repo", "objects", prefix.c_str()},
		digest.c_str() + 2, image, info)) return error;
	Filesystem::DeclarationGeneration measured{};
	if (int error = Filesystem::ComposefsImage::measure(image.fd(), info, measured)) return error;
	return measured == selection.imageVerityDigest ? 0 : -ESTALE;
}

// Only the service owns the listening socket. A connection cannot establish
// a launch record. Close unsolicited requests without receiving any rights.
int unregistered(sd_event_source* source, int listener, uint32_t events, void* userdata) {
	auto& owner = *static_cast<ExternalSupervisor::LaunchAuthority*>(userdata);
	int result = events & (EPOLLERR | EPOLLHUP) ? -EPIPE : owner.rejectUnregistered(listener);
	if (!result || result == -EAGAIN || result == -EINTR) return 0;
	return sd_event_exit(sd_event_source_get_event(source), 1);
}

int serve() {
	if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return -EPERM;
	// The unit assigns a single non-root supplementary group. Never take
	// ownership or group selection from a client or the guest prefix.
	gid_t groups[2];
	int count = getgroups(2, groups);
	if (count < 0) return -errno;
	gid_t group = 0;
	for (int i = 0; i < count; ++i) {
		if (!groups[i]) continue;
		if (group) return -EINVAL;
		group = groups[i];
	}
	if (!group) return -EINVAL;
	StartupComposefsSelection selection;
	FD image;
	if (int error = loadSelection(selection, image)) return error;
	InstalledExecutables executables;
	if (int error = executables.load()) return error;
	FD listener;
	if (int error = SupervisorEndpoint::listenNative(group, listener)) return error;
	// Installation selection supplies fixed expectations only. The socket
	// callback cannot register processes or replace these references.
	ExternalSupervisor::LaunchAuthority owner({std::move(listener), selection.generation.manifestDigest,
		selection.launcherUid, selection.launcherGid, std::move(executables.caller),
		std::move(executables.server), std::move(executables.loader), {}});
	sd_event* event = nullptr;
	int result = sd_event_new(&event);
	if (result < 0) return result;
	std::unique_ptr<sd_event, decltype(&sd_event_unref)> loop(event, sd_event_unref);
	// Let the service manager stop the whole launch group. Return through
	// the event loop so no registered source outlives its native owner.
	result = sd_event_set_signal_exit(event, 1);
	if (result < 0) return result;
	result = sd_event_add_io(event, nullptr, owner.listener(), EPOLLIN, unregistered, &owner);
	if (result < 0) return result;
	result = sd_notify(1, "READY=1");
	if (result <= 0) return -ENOTCONN;
	return sd_event_loop(event);
}
}

int main() {
	return serve() == 0 ? 0 : 1;
}
