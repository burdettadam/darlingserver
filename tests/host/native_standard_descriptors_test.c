// SPDX-License-Identifier: GPL-3.0-or-later
// Real native fixed-slot mechanics only. These controls do not establish a
// selected Process, supervisor-issued slot authority or restricted startup.
#define _GNU_SOURCE
#include <darlingserver/native-standard-descriptors.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>

#define REQUIRE(value) do { if (!(value)) return (__LINE__ % 254) + 1; } while (0)

struct observation { struct stat object; int descriptor_flags, status_flags; };
static int observe(int descriptor, struct observation* output) {
	return fstat(descriptor, &output->object) == 0 &&
		(output->descriptor_flags = fcntl(descriptor, F_GETFD)) >= 0 &&
		(output->status_flags = fcntl(descriptor, F_GETFL)) >= 0;
}
static int same(int descriptor, const struct observation* expected) {
	struct observation current;
	return observe(descriptor, &current) &&
		current.object.st_dev == expected->object.st_dev && current.object.st_ino == expected->object.st_ino &&
		current.object.st_mode == expected->object.st_mode && current.object.st_rdev == expected->object.st_rdev &&
		current.descriptor_flags == expected->descriptor_flags && current.status_flags == expected->status_flags;
}
static int descriptor_count(void) {
	int count = 0;
	for (int descriptor = 0; descriptor < 256; ++descriptor)
		if (fcntl(descriptor, F_GETFD) >= 0) ++count;
	return count;
}
static int predecessors(struct observation original[3]) {
	for (int slot = 0; slot < 3; ++slot) {
		int pipe[2];
		if (pipe2(pipe, O_CLOEXEC)) return 0;
		int retained = fcntl(pipe[slot == 0 ? 0 : 1], F_DUPFD_CLOEXEC, 16);
		close(pipe[0]); close(pipe[1]);
		if (retained < 0) return 0;
		int result = dup2(retained, slot);
		close(retained);
		if (result < 0 || fcntl(slot, F_SETFD, FD_CLOEXEC) || !observe(slot, &original[slot])) return 0;
	}
	return 1;
}
static int unchanged(const struct observation original[3]) {
	return same(0, &original[0]) && same(1, &original[1]) && same(2, &original[2]);
}
static int consumed(const int owned[3]) { return owned[0] == -1 && owned[1] == -1 && owned[2] == -1; }
static int null_inputs(int owned[3], unsigned mask) {
	for (unsigned slot = 0; slot < 3; ++slot) {
		owned[slot] = mask & (1U << slot) ? open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW) : -1;
		if ((mask & (1U << slot)) && owned[slot] < 0) return 0;
	}
	return 1;
}
static int null_validator(int descriptor, unsigned slot, void* context) {
	(void)slot;
	if (context) ++*(unsigned*)context;
	struct observation value;
	if (!observe(descriptor, &value)) return -errno;
	return descriptor >= 3 && (value.descriptor_flags & FD_CLOEXEC) && S_ISCHR(value.object.st_mode) &&
		major(value.object.st_rdev) == 1 && minor(value.object.st_rdev) == 3 &&
		!(value.status_flags & O_PATH) && (value.status_flags & O_ACCMODE) == O_RDWR ? 0 : -EINVAL;
}
static int pipe_validator(int descriptor, unsigned slot, void* context) {
	(void)context;
	struct observation value;
	if (!observe(descriptor, &value)) return -errno;
	return descriptor >= 3 && (value.descriptor_flags & FD_CLOEXEC) && S_ISFIFO(value.object.st_mode) &&
		!(value.status_flags & (O_PATH | O_NONBLOCK)) &&
		(value.status_flags & O_ACCMODE) == (slot == 0 ? O_RDONLY : O_WRONLY) ? 0 : -EINVAL;
}
static int installed_null(int descriptor) {
	struct observation value;
	return observe(descriptor, &value) && value.descriptor_flags == 0 && S_ISCHR(value.object.st_mode) &&
		major(value.object.st_rdev) == 1 && minor(value.object.st_rdev) == 3 &&
		(value.status_flags & O_ACCMODE) == O_RDWR;
}
static int reject_last(int descriptor, unsigned slot, void* context) {
	int error = null_validator(descriptor, slot, context);
	return error ? error : slot == 2 ? -EACCES : 0;
}
static int positive_refusal(int descriptor, unsigned slot, void* context) {
	(void)descriptor; (void)slot; (void)context; return EINVAL;
}

static int install_all(void) {
	struct observation original[3]; REQUIRE(predecessors(original));
	const int before = descriptor_count();
	int owned[3]; REQUIRE(null_inputs(owned, 7));
	unsigned calls = 0;
	REQUIRE(dserver_native_standard_install_owned(owned, 7, null_validator, &calls) == 0 && calls == 3);
	REQUIRE(consumed(owned) && descriptor_count() == before);
	REQUIRE(installed_null(0) && installed_null(1) && installed_null(2));
	char value;
	REQUIRE(read(0, &value, 1) == 0 && write(1, "o", 1) == 1 && write(2, "e", 1) == 1);
	return 0;
}
static int install_mask(void) {
	struct observation original[3]; REQUIRE(predecessors(original));
	const int before = descriptor_count();
	int owned[3]; REQUIRE(null_inputs(owned, 5));
	unsigned calls = 0;
	REQUIRE(dserver_native_standard_install_owned(owned, 5, null_validator, &calls) == 0 && calls == 2);
	REQUIRE(consumed(owned) && descriptor_count() == before && same(1, &original[1]));
	REQUIRE(installed_null(0) && installed_null(2));
	return 0;
}
static int empty_plan(void) {
	struct observation original[3]; REQUIRE(predecessors(original));
	int owned[3] = { -1, -1, -1 };
	REQUIRE(dserver_native_standard_install_owned(owned, 0, NULL, NULL) == 0);
	REQUIRE(consumed(owned) && unchanged(original));
	return 0;
}
static int malformed_plan(unsigned input_mask, unsigned mask, int repeated, int absent_validator) {
	struct observation original[3]; REQUIRE(predecessors(original));
	const int before = descriptor_count();
	int owned[3]; REQUIRE(null_inputs(owned, input_mask));
	if (repeated) { close(owned[1]); owned[1] = owned[0]; }
	REQUIRE(dserver_native_standard_install_owned(owned, mask,
		absent_validator ? NULL : null_validator, NULL) == -EINVAL);
	REQUIRE(consumed(owned) && descriptor_count() == before && unchanged(original));
	return 0;
}
static int invalid_mask(void) { return malformed_plan(7, 8, 0, 0); }
static int missing_input(void) { return malformed_plan(5, 7, 0, 0); }
static int extra_input(void) { return malformed_plan(7, 5, 0, 0); }
static int repeated_owner(void) { return malformed_plan(3, 3, 1, 0); }
static int missing_validator(void) { return malformed_plan(7, 7, 0, 1); }
static int invalid_later_input(void) {
	struct observation original[3]; REQUIRE(predecessors(original));
	const int before = descriptor_count();
	int owned[3]; REQUIRE(null_inputs(owned, 7));
	close(owned[2]); // Keep the stale number: a prior duplicate must not revive it.
	REQUIRE(dserver_native_standard_install_owned(owned, 7, null_validator, NULL) == -EBADF);
	REQUIRE(consumed(owned) && descriptor_count() == before && unchanged(original));
	return 0;
}
static int complete_validation(void) {
	struct observation original[3]; REQUIRE(predecessors(original));
	const int before = descriptor_count();
	int owned[3]; REQUIRE(null_inputs(owned, 7));
	unsigned calls = 0;
	REQUIRE(dserver_native_standard_install_owned(owned, 7, reject_last, &calls) == -EACCES && calls == 3);
	REQUIRE(consumed(owned) && descriptor_count() == before && unchanged(original));
	REQUIRE(null_inputs(owned, 7));
	REQUIRE(dserver_native_standard_install_owned(owned, 7, positive_refusal, NULL) == -EINVAL);
	REQUIRE(consumed(owned) && descriptor_count() == before && unchanged(original));
	return 0;
}
static int allocation_refusal(void) {
	struct observation original[3]; REQUIRE(predecessors(original));
	const int before = descriptor_count();
	int owned[3]; REQUIRE(null_inputs(owned, 7));
	int highest = 0;
	for (int descriptor = 0; descriptor < 256; ++descriptor)
		if (fcntl(descriptor, F_GETFD) >= 0) highest = descriptor;
	struct rlimit limit; REQUIRE(getrlimit(RLIMIT_NOFILE, &limit) == 0);
	limit.rlim_cur = (rlim_t)highest + 2; // Exactly one temporary duplication fits.
	REQUIRE(setrlimit(RLIMIT_NOFILE, &limit) == 0);
	REQUIRE(dserver_native_standard_install_owned(owned, 7, null_validator, NULL) == -EMFILE);
	REQUIRE(consumed(owned) && descriptor_count() == before && unchanged(original));
	return 0;
}
static int collision_cycle(void) {
	int owned[3], peer[3];
	for (unsigned slot = 0; slot < 3; ++slot) {
		int pipe[2]; REQUIRE(pipe2(pipe, O_CLOEXEC) == 0);
		owned[slot] = fcntl(pipe[slot == 0 ? 0 : 1], F_DUPFD_CLOEXEC, 16);
		peer[slot] = fcntl(pipe[slot == 0 ? 1 : 0], F_DUPFD_CLOEXEC, 16);
		close(pipe[0]); close(pipe[1]);
		REQUIRE(owned[slot] >= 16 && peer[slot] >= 16);
	}
	for (int slot = 0; slot < 3; ++slot) close(slot);
	const int incoming[3] = { 2, 0, 1 };
	for (unsigned slot = 0; slot < 3; ++slot) {
		REQUIRE(dup2(owned[slot], incoming[slot]) == incoming[slot]);
		close(owned[slot]); owned[slot] = incoming[slot];
	}
	REQUIRE(dserver_native_standard_install_owned(owned, 7, pipe_validator, NULL) == 0 && consumed(owned));
	for (int slot = 0; slot < 3; ++slot) REQUIRE(fcntl(slot, F_GETFD) == 0);
	char byte;
	REQUIRE(write(peer[0], "i", 1) == 1 && read(0, &byte, 1) == 1 && byte == 'i');
	close(peer[0]); REQUIRE(read(0, &byte, 1) == 0); close(0);
	REQUIRE(write(1, "o", 1) == 1 && read(peer[1], &byte, 1) == 1 && byte == 'o');
	REQUIRE(write(2, "e", 1) == 1 && read(peer[2], &byte, 1) == 1 && byte == 'e');
	close(1); close(2);
	REQUIRE(read(peer[1], &byte, 1) == 0 && read(peer[2], &byte, 1) == 0);
	close(peer[1]); close(peer[2]);
	REQUIRE(descriptor_count() == 0);
	return 0;
}
static int restore_closed_on_refusal(void) {
	for (int slot = 0; slot < 3; ++slot) close(slot);
	int owned[3]; REQUIRE(null_inputs(owned, 7));
	REQUIRE(owned[0] == 0 && owned[1] == 1 && owned[2] == 2);
	REQUIRE(dserver_native_standard_install_owned(owned, 7, reject_last, NULL) == -EACCES);
	REQUIRE(consumed(owned) && descriptor_count() == 0);
	return 0;
}
static int reduce_limit_after_validation(int descriptor, unsigned slot, void* context) {
	int error = null_validator(descriptor, slot, context);
	if (error || slot != 2) return error;
	struct rlimit limit;
	if (getrlimit(RLIMIT_NOFILE, &limit)) return -errno;
	limit.rlim_cur = 2;
	return setrlimit(RLIMIT_NOFILE, &limit) ? -errno : 0;
}
static int terminal_install_failure(void) {
	struct observation original[3]; REQUIRE(predecessors(original));
	const int before = descriptor_count();
	int owned[3]; REQUIRE(null_inputs(owned, 7));
	// Native dup2 onto slot2 now fails, after slots0/1 have changed. This
	// isolated child exits immediately; it never resumes a predecessor image.
	REQUIRE(dserver_native_standard_install_owned(owned, 7, reduce_limit_after_validation, NULL) == -EBADF);
	REQUIRE(consumed(owned) && descriptor_count() == before);
	REQUIRE(installed_null(0) && installed_null(1) && same(2, &original[2]));
	return 0;
}

int main(void) {
	const struct { const char* name; int (*run)(void); } cases[] = {
		{ "all slots install checked native null and clear CLOEXEC", install_all },
		{ "explicit partial mask preserves the unselected predecessor alias", install_mask },
		{ "empty plan leaves every predecessor alias unchanged", empty_plan },
		{ "unknown mask consumes inputs without slot mutation", invalid_mask },
		{ "missing selected owner refuses before slot mutation", missing_input },
		{ "unselected extra owner refuses before slot mutation", extra_input },
		{ "duplicate numeric ownership closes exactly once", repeated_owner },
		{ "nonempty plan requires its fixed validator", missing_validator },
		{ "invalid later descriptor cannot be revived by a temporary duplicate", invalid_later_input },
		{ "complete validation precedes every destination mutation", complete_validation },
		{ "partial preparation allocation failure preserves all predecessor slots", allocation_refusal },
		{ "cyclic incoming low slots retain direction, bytes and final pipe EOF", collision_cycle },
		{ "failed preparation restores originally closed standard slots", restore_closed_on_refusal },
		{ "native installation failure is terminal with no rollback claim", terminal_install_failure },
	};
	for (unsigned index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
		fflush(NULL);
		pid_t child = fork();
		if (child < 0) { perror("fork"); return 1; }
		if (!child) { alarm(5); signal(SIGPIPE, SIG_IGN); _exit(cases[index].run() % 256); }
		int status = 0;
		pid_t waited;
		do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
		if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status)) {
			fprintf(stderr, "FAIL: %s (status=%d)\n", cases[index].name, status); return 1;
		}
		printf("PASS: %s\n", cases[index].name);
	}
	printf("%zu native standard-descriptor controls passed\n", sizeof(cases) / sizeof(cases[0]));
	return 0;
}
