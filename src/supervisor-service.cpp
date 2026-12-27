// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-endpoint.hpp>
#include <darlingserver/startup-composefs-selection.hpp>
#include <systemd/sd-daemon.h>
#include <systemd/sd-event.h>
#include <memory>
#include <sys/prctl.h>

using namespace DarlingServer;

namespace {
// The manager supplies a snapshot for the lifetime of this service. Parsing
// it never replaces installedSelection's source and backing checks, nor does
// it supply the identity of a caller or authorize a launch.
int loadSelection(StartupComposefsSelection& selection) {
	FD directory(open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
	if (directory.fd() < 0) return -errno;
	for (const char* name : {"run", "credentials", "darling-exec-supervisor.service"}) {
		FD next(openat(directory.fd(), name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (next.fd() < 0) return -errno;
		struct stat info{};
		if (fstat(next.fd(), &info)) return -errno;
		if (info.st_uid || (info.st_mode & 0022)) return -EPERM;
		directory = std::move(next);
	}
	FD input(openat(directory.fd(), "selection.json", O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
	if (input.fd() < 0) return -errno;
	struct stat info{};
	if (fstat(input.fd(), &info)) return -errno;
	if (!S_ISREG(info.st_mode) || info.st_uid || (info.st_mode & 0022)) return -EPERM;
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
	return StartupComposefsSelection::parse({buffer, used}, selection);
}

// Only the service owns the listening socket. A connection cannot establish
// a launch record. Close unsolicited requests without receiving any rights.
int unregistered(sd_event_source* source, int listener, uint32_t events, void*) {
	FD control;
	int result = events & (EPOLLERR | EPOLLHUP) ? -EPIPE : SupervisorEndpoint::acceptReady(listener, control);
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
	if (int error = loadSelection(selection)) return error;
	FD listener;
	if (int error = SupervisorEndpoint::listenNative(group, listener)) return error;
	sd_event* event = nullptr;
	int result = sd_event_new(&event);
	if (result < 0) return result;
	std::unique_ptr<sd_event, decltype(&sd_event_unref)> loop(event, sd_event_unref);
	result = sd_event_add_io(event, nullptr, listener.fd(), EPOLLIN, unregistered, nullptr);
	if (result < 0) return result;
	result = sd_notify(1, "READY=1");
	if (result <= 0) return -ENOTCONN;
	return sd_event_loop(event);
}
}

int main() {
	return serve() == 0 ? 0 : 1;
}
