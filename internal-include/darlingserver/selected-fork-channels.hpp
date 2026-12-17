#pragma once

#include <array>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>

namespace DarlingServer::SelectedForkChannels {

#ifndef DARLING_TEST_SELECTED_FORK_CHANNELS
#define DARLING_TEST_SELECTED_FORK_CHANNELS 0
#endif

constexpr const char* initialName = "DARLING_SELECTED_FORK_INITIAL_MEMORY_OWNER_FD";
constexpr const char* replacementName = "DARLING_SELECTED_FORK_REPLACEMENT_MEMORY_OWNER_FD";

inline bool enabled() {
	const char* value = getenv("DARLING_TEST_SELECTED_FORK_CHANNELS");
	return DARLING_TEST_SELECTED_FORK_CHANNELS && value && strcmp(value, "1") == 0;
}

inline bool parseDescriptor(const char* value, int& fd) {
	if (!value || !*value || *value == '0' || *value < '1' || *value > '9') return false;
	long result = 0;
	for (const char* p = value; *p; ++p) {
		if (*p < '0' || *p > '9') return false;
		result = result * 10 + (*p - '0');
		if (result > INT_MAX) return false;
	}
	fd = static_cast<int>(result);
	return fd > STDERR_FILENO;
}

inline bool validEndpoint(int fd) {
	int type = 0, passcred = 0;
	socklen_t length = sizeof(type);
	if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) || length != sizeof(type) || type != SOCK_SEQPACKET) return false;
	length = sizeof(passcred);
	if (getsockopt(fd, SOL_SOCKET, SO_PASSCRED, &passcred, &length) || length != sizeof(passcred) || passcred != 1) return false;
	sockaddr_storage address{};
	length = sizeof(address);
	return getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0 && address.ss_family == AF_UNIX;
}

inline bool inherited(std::array<int, 2>& descriptors) {
	if (!enabled()) return false;
	if (!parseDescriptor(getenv(initialName), descriptors[0]) ||
	    !parseDescriptor(getenv(replacementName), descriptors[1]) ||
	    descriptors[0] == descriptors[1]) return false;
	struct stat first{}, second{};
	if (fstat(descriptors[0], &first) || fstat(descriptors[1], &second) ||
	    (first.st_dev == second.st_dev && first.st_ino == second.st_ino)) return false;
	for (int fd: descriptors) {
		int flags = fcntl(fd, F_GETFD);
		if (flags < 0 || !validEndpoint(fd) || fcntl(fd, F_SETFD, flags | FD_CLOEXEC)) return false;
	}
	return true;
}

inline bool send(int socket, const std::array<int, 2>& descriptors) {
	char marker = 'F';
	iovec body{&marker, 1};
	char control[CMSG_SPACE(sizeof(int) * 2)]{};
	msghdr message{};
	message.msg_iov = &body; message.msg_iovlen = 1;
	message.msg_control = control; message.msg_controllen = sizeof(control);
	const auto ancillary = CMSG_FIRSTHDR(&message);
	ancillary->cmsg_level = SOL_SOCKET; ancillary->cmsg_type = SCM_RIGHTS;
	ancillary->cmsg_len = CMSG_LEN(sizeof(int) * 2);
	memcpy(CMSG_DATA(ancillary), descriptors.data(), sizeof(int) * 2);
	ssize_t result;
	do { result = sendmsg(socket, &message, MSG_NOSIGNAL); } while (result < 0 && errno == EINTR);
	return result == 1;
}

inline bool receive(int socket, std::array<int, 2>& descriptors) {
	descriptors = {-1, -1};
	char marker = 0;
	iovec body{&marker, 1};
	char control[CMSG_SPACE(sizeof(int) * 2)]{};
	msghdr message{};
	message.msg_iov = &body; message.msg_iovlen = 1;
	message.msg_control = control; message.msg_controllen = sizeof(control);
	ssize_t result;
	do { result = recvmsg(socket, &message, MSG_CMSG_CLOEXEC); } while (result < 0 && errno == EINTR);
	auto discard = [&] {
		for (auto item = CMSG_FIRSTHDR(&message); item; item = CMSG_NXTHDR(&message, item)) {
			if (item->cmsg_level != SOL_SOCKET || item->cmsg_type != SCM_RIGHTS || item->cmsg_len < CMSG_LEN(0)) continue;
			const size_t count = (item->cmsg_len - CMSG_LEN(0)) / sizeof(int);
			const auto received = reinterpret_cast<const int*>(CMSG_DATA(item));
			for (size_t index = 0; index < count; ++index) close(received[index]);
		}
	};
	if (result != 1 || marker != 'F' || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) { discard(); return false; }
	const auto ancillary = CMSG_FIRSTHDR(&message);
	if (!ancillary || ancillary->cmsg_level != SOL_SOCKET || ancillary->cmsg_type != SCM_RIGHTS ||
	    ancillary->cmsg_len != CMSG_LEN(sizeof(int) * 2) || CMSG_NXTHDR(&message, ancillary)) { discard(); return false; }
	memcpy(descriptors.data(), CMSG_DATA(ancillary), sizeof(int) * 2);
	if (descriptors[0] == descriptors[1] || !validEndpoint(descriptors[0]) || !validEndpoint(descriptors[1])) {
		for (int fd: descriptors) if (fd >= 0) close(fd);
		descriptors = {-1, -1};
		return false;
	}
	return true;
}

inline void closeBoth(std::array<int, 2>& descriptors) {
	for (int& fd: descriptors) { if (fd >= 0) close(fd); fd = -1; }
}

inline bool publish(std::array<int, 2>& descriptors) {
	for (int fd: descriptors) {
		int flags = fcntl(fd, F_GETFD);
		if (flags < 0 || fcntl(fd, F_SETFD, flags & ~FD_CLOEXEC)) return false;
	}
	if (setenv(initialName, std::to_string(descriptors[0]).c_str(), 1) ||
	    setenv(replacementName, std::to_string(descriptors[1]).c_str(), 1)) return false;
	return true;
}
}
