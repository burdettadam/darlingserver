// SPDX-License-Identifier: GPL-3.0-or-later
// Ordinary client for the isolated VM only. See README.md.
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long long milliseconds(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts)) exit(10);
	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static int connect_to(const char* path) {
	struct sockaddr_un address = { .sun_family = AF_UNIX };
	if (strlen(path) >= sizeof(address.sun_path)) exit(11);
	strcpy(address.sun_path, path);
	int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0 || connect(fd, (void*)&address, sizeof(address))) exit(12);
	return fd;
}

static int request(char marker) {
	int fd = connect_to("/run/darling/start.sock");
	if (send(fd, &marker, 1, MSG_NOSIGNAL) != 1) exit(13);
	return fd;
}

static int cold_shell(int join) {
	const char* prefix = "/trial/home/intake";
	if (!access(prefix, F_OK) || errno != ENOENT) return 21;
	long long start = milliseconds();
	pid_t child = fork();
	if (child < 0) return 22;
	if (!child) {
		if (setenv("DARLING_NONROOT", "1", 1) || setenv("DPREFIX", prefix, 1) ||
				setenv("DARLING_JOIN_ONLY", join ? "1" : "0", 1)) _exit(125);
		execl("/usr/bin/darling", "darling", "shell", "/usr/bin/true", (char*)NULL);
		_exit(126);
	}
	int status;
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
			WEXITSTATUS(status) != 1 || !access(prefix, F_OK) || errno != ENOENT) return 23;
	long long elapsed = milliseconds() - start;
	// While polkit is stopped only the cold request should wait. The
	// service deadline must close it before the CLI's four-second limit.
	if (join ? elapsed > 1500 : (elapsed < 2950 || elapsed >= 3950)) return 24;
	return 0;
}

int main(int argc, char** argv) {
	if (argc != 2 || getuid() != 1000 || getgid() != 1000) return 1;
	char c = 0;
	alarm(12);
	if (!strcmp(argv[1], "interactive")) {
		// A disposable VM controller signals only after agent registration,
		// at the first prompt and after observing its cancellation. This
		// client never receives a password or an authorization token.
		alarm(75);
		sigset_t signals;
		sigemptyset(&signals);
		sigaddset(&signals, SIGUSR1);
		sigaddset(&signals, SIGUSR2);
		if (sigprocmask(SIG_BLOCK, &signals, NULL)) return 28;
		int sig;
		if (sigwait(&signals, &sig) || sig != SIGUSR1) return 29;
		int fd = request('I');
		if (sigwait(&signals, &sig) || sig != SIGUSR2 ||
				poll(&(struct pollfd){fd, POLLIN, 0}, 1, 0) != 0) return 30;
		close(fd);
		if (sigwait(&signals, &sig) || sig != SIGUSR1) return 31;
	}
	if (!strcmp(argv[1], "observed")) {
		for (int i = 0; i < 2; ++i) {
			int fd = request('S');
			struct iovec iov = {&c, 1};
			struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
			if (recvmsg(fd, &msg, 0) != 1 || c != 'W' ||
				(msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) return 28;
			if (!i && shutdown(fd, SHUT_WR)) return 29;
			if (recvmsg(fd, &msg, 0) || (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) return 30;
			close(fd);
		}
		return 0;
	}
	if (!strcmp(argv[1], "paused")) {
		int error = cold_shell(1);
		if (error) return error;
		error = cold_shell(0);
		if (error) return error;
		long long start = milliseconds();
		int fd = request('S');
		struct pollfd p = {fd, POLLIN, 0};
		if (poll(&p, 1, 150) != 0) return 14;
		int other = connect_to("/run/darling/exec-supervisor.sock");
		if (recv(other, &c, 1, 0) != 0 || milliseconds() - start > 1200) return 15;
		close(other);
		if (recv(fd, &c, 1, 0) != 0 || milliseconds() - start < 2950 ||
				milliseconds() - start > 4250) return 16;
		close(fd);
		fd = request('S');
		if (poll(&(struct pollfd){fd, POLLIN, 0}, 1, 100) != 0) return 17;
		close(fd);
		return 0;
	}
	// Only the independent preparation observer verifies the outcome.
	// A client must never see a positive reply or receive any rights.
	const int interactive = !strcmp(argv[1], "interactive");
	if (interactive || !strcmp(argv[1], "prepare")) {
		for (int i = 0; !interactive && i < 2; ++i) {
			int fd = request('S');
			if (recv(fd, &c, 1, 0) != 0) return 25;
			close(fd);
		}
		int fd = request(interactive ? 'I' : 'S');
		struct iovec iov = {&c, 1};
		struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
		if (recvmsg(fd, &msg, 0) != 1 || c != 'E' ||
				(msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) return 26;
		if (recvmsg(fd, &msg, 0) || (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) return 27;
		close(fd);
		return 0;
	}
	if (strcmp(argv[1], "retry")) return 2;
	int fd = request('R');
	if (recv(fd, &c, 1, 0) != 0) return 18;
	close(fd);
	fd = request('S');
	if (recv(fd, &c, 1, 0) != 1 || c != 'D') return 19;
	if (recv(fd, &c, 1, 0) != 0) return 20;
	close(fd);
	return 0;
}
