// SPDX-License-Identifier: GPL-3.0-or-later
// Static process/protocol fixture only. It does not mount or represent the
// protected Composefs helper; the Linux VM runs that actual Rust executable.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

extern char** environ;

int main(int argc, char** argv) {
	if (argc != 2 || strlen(argv[1]) != 64) return 101;
	for (const char* at = argv[1]; *at; ++at)
		if (!(*at >= '0' && *at <= '9') && !(*at >= 'a' && *at <= 'f')) return 102;
	if (!environ[0] || !environ[1] || environ[2] || strcmp(environ[0], "LC_ALL=C") ||
		strcmp(environ[1], "OPENSSL_CONF=/dev/null")) return 103;
	struct stat repository, target;
	if (fstat(3, &repository) || fstat(4, &target) || !S_ISDIR(repository.st_mode) || !S_ISDIR(target.st_mode)) return 104;
	for (int fd = 5; fd < 1024; ++fd) {
		errno = 0;
		if (fcntl(fd, F_GETFD) >= 0 || errno != EBADF) return 105;
	}
	char cwd[8]; int death = 0; struct rlimit core;
	if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/") || prctl(PR_GET_PDEATHSIG, &death) ||
		death != SIGKILL || getrlimit(RLIMIT_CORE, &core) || core.rlim_cur || core.rlim_max) return 106;
	char mode = argv[1][0];
	if (mode == '5') for (;;) pause();
	if (mode == '4' || mode == '7') {
		char bytes[512]; memset(bytes, 'x', sizeof(bytes));
		for (unsigned count = 0; count < 12; ++count) {
			ssize_t result = write(mode == '4' ? 1 : 2, bytes, sizeof(bytes));
			if (result < 0 && errno != EAGAIN) return 107;
		}
	}
	if (mode == '2') { puts("DSCM1 ERR 5"); return 2; }
	if (mode == '3') { puts("DSCM1 OK wrong"); return 0; }
	printf("DSCM1 OK %s\n", argv[1]);
	return 0;
}
