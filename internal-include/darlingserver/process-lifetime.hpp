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
}

#endif
