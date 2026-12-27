// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/supervisor-endpoint.hpp>
#include <systemd/sd-daemon.h>
#include <systemd/sd-event.h>
#include <memory>
#include <sys/prctl.h>

using namespace DarlingServer;

namespace {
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
