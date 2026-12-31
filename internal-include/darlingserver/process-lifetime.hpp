#ifndef _DARLINGSERVER_PROCESS_LIFETIME_HPP_
#define _DARLINGSERVER_PROCESS_LIFETIME_HPP_

#include <cerrno>
#include <poll.h>

namespace DarlingServer {
// The caller pins the pidfd or legacy lifetime pipe. Observe the same terminal
// events as monitorProcess without waiting or consuming its notification.
// A quiet descriptor says nothing about parentage or installation authority.
enum class MissingLifetime { ProcessExited, InvalidDescriptor };
inline int processLifetimeStatus(int descriptor, MissingLifetime missing = MissingLifetime::ProcessExited) noexcept {
	// poll ignores negative descriptors, which would look like a live process.
	if (descriptor < 0) return missing == MissingLifetime::InvalidDescriptor ? -EBADF : -ESRCH;
	struct pollfd observation{descriptor, POLLIN | POLLHUP, 0};
	int result;
	do { result = poll(&observation, 1, 0); } while (result < 0 && errno == EINTR);
	if (result < 0) return -errno;
	return observation.revents ? -ESRCH : 0;
}

namespace SupervisorTransport {
// A live process can retire a stream with a final packet still queued.
// Observe shutdown without consuming that packet or any attached rights.
inline int channelShutdownStatus(int channel, int other = -1) noexcept {
	if (channel < 0 || other < -1) return -EINVAL;
	pollfd channels[]{{channel, POLLRDHUP, 0}, {other, POLLRDHUP, 0}};
	int ready;
	do { ready = poll(channels, other < 0 ? 1 : 2, 0); } while (ready < 0 && errno == EINTR);
	if (ready < 0) return -errno;
	return ready ? -EPIPE : 0;
}
}
}

#endif
