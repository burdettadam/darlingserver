#include <darlingserver/selected-fork-channels.hpp>
#include <cassert>
#include <cstdio>
#include <sys/socket.h>

using namespace DarlingServer;

int main() {
#if !DARLING_TEST_SELECTED_FORK_CHANNELS
	setenv("DARLING_TEST_SELECTED_FORK_CHANNELS", "1", 1);
	assert(!SelectedForkChannels::enabled());
	std::array<int, 2> unavailable{-1, -1};
	assert(!SelectedForkChannels::inherited(unavailable));
	puts("selected fork channel transfer disabled: passed");
	return 0;
#else
	int endpoints[2][2], readiness[2];
	for (auto& pair: endpoints) {
		assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
		int enabled = 1;
		assert(setsockopt(pair[0], SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) == 0);
	}
	assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, readiness) == 0);
	std::array<int, 2> originals{endpoints[0][0], endpoints[1][0]};
	for (int fd: originals) assert(fcntl(fd, F_SETFD, 0) == 0);
	setenv("DARLING_TEST_SELECTED_FORK_CHANNELS", "1", 1);
	setenv(SelectedForkChannels::initialName, std::to_string(originals[0]).c_str(), 1);
	setenv(SelectedForkChannels::replacementName, std::to_string(originals[1]).c_str(), 1);
	std::array<int, 2> inherited{-1, -1};
	int alias = dup(originals[0]);
	assert(alias >= 0);
	setenv(SelectedForkChannels::replacementName, std::to_string(alias).c_str(), 1);
	assert(!SelectedForkChannels::inherited(inherited));
	close(alias);
	setenv(SelectedForkChannels::replacementName, std::to_string(originals[1]).c_str(), 1);
	assert(SelectedForkChannels::inherited(inherited) && inherited == originals);
	for (int fd: originals) assert(fcntl(fd, F_GETFD) & FD_CLOEXEC);
	assert(SelectedForkChannels::send(readiness[0], originals));
	std::array<int, 2> received{-1, -1};
	assert(SelectedForkChannels::receive(readiness[1], received));
	assert(received[0] != originals[0] && received[1] != originals[1]);
	assert(SelectedForkChannels::publish(received));
	assert(std::atoi(getenv(SelectedForkChannels::initialName)) == received[0]);
	assert(std::atoi(getenv(SelectedForkChannels::replacementName)) == received[1]);
	assert(!(fcntl(received[0], F_GETFD) & FD_CLOEXEC));
	char byte = 'x', output = 0;
	assert(send(endpoints[0][1], &byte, 1, 0) == 1);
	assert(recv(received[0], &output, 1, 0) == 1 && output == byte);
	assert(send(endpoints[1][1], &byte, 1, 0) == 1);
	assert(recv(received[1], &output, 1, 0) == 1 && output == byte);
	SelectedForkChannels::closeBoth(received);
	SelectedForkChannels::closeBoth(originals);
	for (auto& pair: endpoints) close(pair[1]);
	close(readiness[0]); close(readiness[1]);
	puts("selected fork channel transport: passed");
#endif
}
