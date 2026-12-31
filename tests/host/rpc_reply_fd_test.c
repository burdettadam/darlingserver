// Drives the generated dserver_rpc_console_open() (a reply with one descriptor) and
// dserver_rpc_mach_sq_attach() (two) against a fake server on a socketpair. The reply body carries
// an index into the descriptors that came with it; an index the message does not back, or one that
// two fields share, must be rejected, not used to index the local array.
// A declined shared-queue attachment has two absent descriptors and must leave
// the transport usable for ordinary Mach messages, without a client env toggle.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rpc_hooks.h"
static long receiveCloexec(int socket, struct msghdr* message) {
	long result = recvmsg(socket, message, MSG_CMSG_CLOEXEC);
	return result < 0 ? -errno : result;
}
#define dserver_rpc_hooks_receive_message_cloexec receiveCloexec
#include RPC_GENERATED_SOURCE

int hook_socket = -1;

static int failures = 0;
static int checks = 0;
static void check(bool ok, const char* what);

static void testSelectedForkEnvelope(void) {
	dserver_rpc_call_fork_checkin_selected_t request;
	memset(&request, 0, sizeof(request));
	request.header.number = dserver_callnum_fork_checkin_selected;
	request.body.parent_pid = 101;
	request.body.operation = 17;
	request.body.reservation_fd = 0;
	request.body.lifetime_listener_pipe = -1;
	check(dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request), 1),
		"selected check-in accepts one canonical reservation descriptor");
	request.body.reservation_fd = 1;
	check(!dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request), 1),
		"selected check-in rejects an unbacked reservation slot");
	request.body.reservation_fd = 0;
	request.body.lifetime_listener_pipe = 1;
	check(dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request), 2),
		"selected check-in accepts separate reservation and lifetime descriptors");
	check(!dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request), 1),
		"selected check-in rejects a missing lifetime descriptor");
}

static void check(bool ok, const char* what) {
	checks++;
	if (!ok) {
		failures++;
		printf("FAIL: %s\n", what);
	}
}

static int openFDCount() {
	int n = 0;
	DIR* d = opendir("/proc/self/fd");
	while (readdir(d))
		n++;
	closedir(d);
	return n;
}

static void queueRaw(int serverEnd, void* replyBytes, size_t replySize, int attached, int cmsgType);

// Queues one console_open reply on the client's end of the socketpair, as the server would:
// `index` in the body, `attached` descriptors (all the read end of a fresh pipe) in the message.
static void queueReply(int serverEnd, int32_t index, int attached, int cmsgType) {
	dserver_rpc_reply_console_open_t reply;
	memset(&reply, 0, sizeof(reply));
	reply.header.number = dserver_callnum_console_open;
	reply.header.code = 0;
	reply.body.console = index;
	queueRaw(serverEnd, &reply, sizeof(reply), attached, cmsgType);
}

static void queueRaw(int serverEnd, void* replyBytes, size_t replySize, int attached, int cmsgType) {
	int pipefds[2];
	if (pipe(pipefds) != 0)
		abort();

	char control[CMSG_SPACE(sizeof(int) * 2) + CMSG_SPACE(sizeof(struct ucred))];
	memset(control, 0, sizeof(control));
	struct iovec iov = { replyBytes, replySize };
	struct msghdr msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	if (attached > 0) {
		bool creds = cmsgType != SCM_RIGHTS;
		bool rights = cmsgType == SCM_RIGHTS;
		msg.msg_control = control;
		msg.msg_controllen = (creds ? CMSG_SPACE(sizeof(struct ucred)) : 0) + (rights ? CMSG_SPACE(sizeof(int) * attached) : 0);
		struct cmsghdr* c = CMSG_FIRSTHDR(&msg);
		if (creds) {
			struct ucred cred = { getpid(), getuid(), getgid() };
			c->cmsg_level = SOL_SOCKET;
			c->cmsg_type = SCM_CREDENTIALS;
			c->cmsg_len = CMSG_LEN(sizeof(cred));
			memcpy(CMSG_DATA(c), &cred, sizeof(cred));
		}
		if (rights) {
			c->cmsg_level = SOL_SOCKET;
			c->cmsg_type = SCM_RIGHTS;
			c->cmsg_len = CMSG_LEN(sizeof(int) * attached);
			int fds[2] = { pipefds[0], pipefds[0] };
			memcpy(CMSG_DATA(c), fds, sizeof(int) * attached);
		}
	}
	if (sendmsg(serverEnd, &msg, 0) != (ssize_t)replySize)
		abort();
	close(pipefds[0]);
	close(pipefds[1]);
}

static void drain(int serverEnd) {
	char buf[512];
	recv(serverEnd, buf, sizeof(buf), MSG_DONTWAIT);
}

typedef struct {
	int status;
	int out;
	int fdDelta;
} Result;

static Result runWithType(int32_t index, int attached, int cmsgType) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
		abort();
	hook_socket = sv[0];
	if (cmsgType != SCM_RIGHTS) {
		int on = 1;
		setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
	}
	queueReply(sv[1], index, attached, cmsgType);
	int before = openFDCount();
	Result r;
	r.out = -77;
	r.status = dserver_rpc_console_open(&r.out);
	r.fdDelta = openFDCount() - before;
	if (r.out >= 0)
		close(r.out);
	drain(sv[1]);
	close(sv[0]);
	close(sv[1]);
	return r;
}

static void drainNumber(int serverEnd, dserver_callnum_t number) {
	char buffer[512];
	ssize_t size = recv(serverEnd, buffer, sizeof(buffer), MSG_DONTWAIT);
	dserver_rpc_callhdr_t header;
	if (size < (ssize_t)sizeof(header)) abort();
	memcpy(&header, buffer, sizeof(header));
	check(header.number == number, "the transport sends the expected RPC request");
}

static void testSupervisedFork(void) {
	dserver_rpc_call_fork_prepare_supervised_t request;
	memset(&request, 0, sizeof(request));
	request.header.number = dserver_callnum_fork_prepare_supervised;
	check(dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request), 0),
		"supervised fork preparation accepts its fixed request without descriptors");
	check(!dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request), 1),
		"supervised fork preparation rejects guest descriptor input");
	check(!dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request) - 1, 0),
		"supervised fork preparation rejects a truncated request");
	for (int variant = 0; variant < 5; ++variant) {
		int sv[2];
		if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) abort();
		hook_socket = sv[0];
		dserver_rpc_reply_fork_prepare_supervised_t reply;
		memset(&reply, 0, sizeof(reply));
		reply.header.number = dserver_callnum_fork_prepare_supervised;
		reply.body.operation = UINT64_C(0x8000000000000001);
		reply.body.reservation_fd = 0;
		if (variant == 3) {
			reply.header.code = -EACCES;
			reply.body.operation = 0;
			reply.body.reservation_fd = -1;
		}
		queueRaw(sv[1], &reply, sizeof(reply), variant == 1 || variant == 3 ? 0 : variant == 2 ? 2 : 1, SCM_RIGHTS);
		int before = openFDCount();
		uint64_t operation = 77;
		int reservation = -77;
		int status = dserver_rpc_fork_prepare_supervised(&operation, variant == 4 ? NULL : &reservation);
		if (variant == 0) {
			check(status == 0 && operation == reply.body.operation && reservation >= 0,
				"supervised fork preparation returns the operation and reservation descriptor");
			check(openFDCount() == before + 1, "supervised fork preparation transfers exactly one descriptor");
			check(reservation >= 0 && (fcntl(reservation, F_GETFD) & FD_CLOEXEC),
				"supervised fork preparation receives the reservation with atomic close-on-exec");
			if (reservation >= 0) close(reservation);
		} else if (variant == 4) {
			check(status == 0 && operation == reply.body.operation && reservation == -77,
				"supervised fork preparation permits an unused reservation output");
		} else {
			check(status == (variant == 3 ? -EACCES : HOOK_BAD_MESSAGE) && operation == 77 && reservation == -77,
				"supervised fork preparation preserves outputs on refusal or malformed reply");
		}
		check(openFDCount() == before, "supervised fork preparation closes every untransferred descriptor");
		drainNumber(sv[1], dserver_callnum_fork_prepare_supervised);
		close(sv[0]); close(sv[1]);
	}
}

static void queueRefusal() {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) abort();
	hook_socket = sv[0];
	int before = openFDCount();
	const int errors[] = {-EOPNOTSUPP, -ENOMEM, -EEXIST};
	for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
		dserver_rpc_reply_mach_sq_attach_t reply = {0};
		reply.header.number = dserver_callnum_mach_sq_attach;
		reply.header.code = errors[i];
		reply.body.s_object = -1;
		reply.body.q_object = -1;
		if (send(sv[1], &reply, sizeof(reply), 0) != (ssize_t)sizeof(reply)) abort();
		int serverFD = 77, sharedFD = 88;
		check(dserver_rpc_mach_sq_attach(&serverFD, &sharedFD) == errors[i],
			"a refused attachment preserves the server error code");
		check(serverFD == -1 && sharedFD == -1 && openFDCount() == before,
			"two absent descriptor indices require no ancillary message and leak no fd");
		drainNumber(sv[1], dserver_callnum_mach_sq_attach);
	}

	dserver_rpc_reply_mach_msg_overwrite_t reply = {0};
	reply.header.number = dserver_callnum_mach_msg_overwrite;
	if (send(sv[1], &reply, sizeof(reply), 0) != (ssize_t)sizeof(reply)) abort();
	check(dserver_rpc_mach_msg_overwrite(NULL, 0, 0, 0, 0, 0, 0, NULL) == 0,
		"ordinary Mach RPC transport remains usable after an attachment refusal");
	drainNumber(sv[1], dserver_callnum_mach_msg_overwrite);
	check(openFDCount() == before, "the ordinary Mach RPC leaves no descriptor leak");
	close(sv[0]);
	close(sv[1]);
}


// Ownership observations are made at the native receive boundary. This keeps
// cleanup assertions independent of the generated parser's expected FD count.
struct ReceivedFD { int fd; unsigned int closes; };
static struct ReceivedFD received[64];
static size_t received_count;
static int unexpected_closes, closes_outside_atomic, receive_calls, push_calls, push_socket;
static void (*mutate_control)(struct msghdr*, size_t);
static int control_fault;
static int injected_receive_status, stale_fd;
static bool fail_after_push;
static int reused_fd;

static void observeClose(int fd) {
	if (rpc_test_atomic_depth != 1) ++closes_outside_atomic;
	for (size_t i = received_count; i > 0; --i) {
		if (received[i - 1].fd == fd && received[i - 1].closes == 0) {
			++received[i - 1].closes;
			return;
		}
	}
	++unexpected_closes;
}

static long observeReceive(int socket, struct msghdr* message) {
	++receive_calls;
	if (fail_after_push && receive_calls == 2) {
		// A forwarded descriptor was closed by the wrapper. Reuse its number
		// before a later hook error leaves the old control bytes untouched.
		reused_fd = open("/dev/null", O_RDONLY);
		if (reused_fd < 0) abort();
		if (received_count && received[0].closes == 1 && reused_fd != received[0].fd) {
			if (dup2(reused_fd, received[0].fd) < 0) abort();
			close(reused_fd);
			reused_fd = received[0].fd;
		}
		return -EIO;
	}
	if (injected_receive_status) {
		int status = injected_receive_status;
		injected_receive_status = 0;
		if (stale_fd >= 0) {
			// Model a receive hook which consumed an S2C descriptor, closed it,
			// and then failed. Its stale bytes can name a newly reused live FD.
			struct cmsghdr header = { .cmsg_len = CMSG_LEN(sizeof(int)),
				.cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS };
			memcpy(message->msg_control, &header, sizeof(header));
			memcpy((char*)message->msg_control + CMSG_LEN(0), &stale_fd, sizeof(stale_fd));
			message->msg_controllen = CMSG_LEN(sizeof(int));
		}
		return status;
	}
	size_t capacity = message->msg_controllen;
	long result = recvmsg(socket, message, 0);
	if (result < 0) return -errno;
	for (struct cmsghdr* c = CMSG_FIRSTHDR(message); c; c = CMSG_NXTHDR(message, c)) {
		if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
		for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); ++i) {
			if (received_count == sizeof(received) / sizeof(received[0])) abort();
			memcpy(&received[received_count].fd, (char*)CMSG_DATA(c) + i * sizeof(int), sizeof(int));
			received[received_count++].closes = 0;
		}
	}
	if (mutate_control) mutate_control(message, capacity);
	return result;
}

static void forwardBorrowedReply(int socket, const struct msghdr* message, size_t size) {
	(void)socket;
	++push_calls;
	bool all_open = true;
	for (size_t i = 0; i < received_count; ++i) {
		if (received[i].closes == 0 && fcntl(received[i].fd, F_GETFD) < 0) all_open = false;
	}
	check(all_open, "push-back borrows live received descriptors until the hook returns");
	struct iovec data = {message->msg_iov[0].iov_base, size};
	struct msghdr forwarded = *message;
	forwarded.msg_name = NULL;
	forwarded.msg_namelen = 0;
	forwarded.msg_iov = &data;
	forwarded.msg_iovlen = 1;
	if (sendmsg(push_socket, &forwarded, 0) != (ssize_t)size) abort();
}

static void beginOwnershipCase(int sockets[2]) {
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets) != 0) abort();
	hook_socket = sockets[0];
	received_count = 0;
	unexpected_closes = closes_outside_atomic = receive_calls = push_calls = 0;
	mutate_control = NULL;
	injected_receive_status = 0;
	stale_fd = reused_fd = push_socket = -1;
	fail_after_push = false;
	rpc_test_receive = observeReceive;
	rpc_test_close = observeClose;
}

static void endOwnershipCase(int sockets[2]) {
	check(rpc_test_atomic_depth == 0, "every wrapper outcome restores its existing atomic scope");
	// Retain failures, then recover leaked originals so later assertions are
	// independent even when this fixture runs against the older generator.
	for (size_t i = 0; i < received_count; ++i) {
		if (received[i].closes == 0 && fcntl(received[i].fd, F_GETFD) >= 0) close(received[i].fd);
	}
	rpc_test_send = NULL;
	rpc_test_receive = NULL;
	rpc_test_close = NULL;
	rpc_test_push = NULL;
	drain(sockets[1]);
	close(sockets[0]);
	close(sockets[1]);
}

static void queueBytes(int socket, const void* bytes, size_t size, int attached) {
	if (attached < 0 || attached > 8) abort();
	int ends[2];
	if (pipe(ends) != 0) abort();
	char control[CMSG_SPACE(8 * sizeof(int))] = {0};
	struct iovec data = {(void*)bytes, size};
	struct msghdr message = {.msg_iov = &data, .msg_iovlen = 1};
	if (attached) {
		message.msg_control = control;
		message.msg_controllen = CMSG_SPACE(attached * sizeof(int));
		struct cmsghdr* c = CMSG_FIRSTHDR(&message);
		c->cmsg_level = SOL_SOCKET;
		c->cmsg_type = SCM_RIGHTS;
		c->cmsg_len = CMSG_LEN(attached * sizeof(int));
		for (int i = 0; i < attached; ++i) memcpy((char*)CMSG_DATA(c) + i * sizeof(int), &ends[0], sizeof(int));
	}
	if (sendmsg(socket, &message, 0) != (ssize_t)size) abort();
	close(ends[0]);
	close(ends[1]);
}

static void checkClosedOnce(const char* name) {
	bool closed = unexpected_closes == 0 && closes_outside_atomic == 0;
	for (size_t i = 0; i < received_count; ++i) {
		if (received[i].closes != 1 || fcntl(received[i].fd, F_GETFD) >= 0) closed = false;
	}
	check(closed, name);
}

static void rejectedConsole(const char* name, size_t size, dserver_callnum_t number,
	int index, int attached, int expected_status) {
	int sockets[2];
	beginOwnershipCase(sockets);
	unsigned char bytes[1024] = {0};
	dserver_rpc_reply_console_open_t reply = {.header = {.number = number}, .body = {.console = index}};
	memcpy(bytes, &reply, sizeof(reply));
	queueBytes(sockets[1], bytes, size, attached);
	int output = -77;
	int status = dserver_rpc_console_open(&output);
	char description[160];
	snprintf(description, sizeof(description), "%s: rejects before changing outputs", name);
	check(status == expected_status && output == -77, description);
	snprintf(description, sizeof(description), "%s: closes every actually received descriptor once", name);
	checkClosedOnce(description);
	endOwnershipCase(sockets);
}

static void testRejectedOwnership(void) {
	rejectedConsole("empty reply", 0, dserver_callnum_console_open, 0, 1, HOOK_COMM_ERROR);
	rejectedConsole("short reply header", sizeof(dserver_rpc_replyhdr_t) - 1, dserver_callnum_console_open, 0, 1, HOOK_COMM_ERROR);
	rejectedConsole("short reply body", sizeof(dserver_rpc_replyhdr_t), dserver_callnum_console_open, 0, 1, HOOK_COMM_ERROR);
	rejectedConsole("wrong reply number", sizeof(dserver_rpc_reply_console_open_t), dserver_callnum_get_tracer, 0, 1, HOOK_COMM_ERROR);
	rejectedConsole("extra reply byte", sizeof(dserver_rpc_reply_console_open_t) + 1, dserver_callnum_console_open, 0, 1, HOOK_COMM_ERROR);
	rejectedConsole("truncated reply data", 1024, dserver_callnum_console_open, 0, 1, HOOK_BAD_MESSAGE);
	rejectedConsole("extra rights inside ancillary padding", sizeof(dserver_rpc_reply_console_open_t), dserver_callnum_console_open, 0, 2, HOOK_BAD_MESSAGE);
	rejectedConsole("truncated rights", sizeof(dserver_rpc_reply_console_open_t), dserver_callnum_console_open, 0, 8, HOOK_BAD_MESSAGE);
	rejectedConsole("rights with absent output", sizeof(dserver_rpc_reply_console_open_t), dserver_callnum_console_open, -1, 1, HOOK_BAD_MESSAGE);
	rejectedConsole("rights with negative absent index", sizeof(dserver_rpc_reply_console_open_t), dserver_callnum_console_open, -2, 1, HOOK_BAD_MESSAGE);
	rejectedConsole("missing rights", sizeof(dserver_rpc_reply_console_open_t), dserver_callnum_console_open, 0, 0, HOOK_BAD_MESSAGE);

	int sockets[2];
	beginOwnershipCase(sockets);
	dserver_rpc_reply_get_tracer_t reply = {.header = {.number = dserver_callnum_get_tracer}};
	queueBytes(sockets[1], &reply, sizeof(reply), 1);
	int tracer = -77;
	check(dserver_rpc_get_tracer(&tracer) == HOOK_BAD_MESSAGE && tracer == -77,
		"a reply without FD parameters rejects unexpected rights before outputs");
	checkClosedOnce("a reply without FD parameters closes unexpected rights once");
	endOwnershipCase(sockets);
}

static void corruptControl(struct msghdr* message, size_t capacity) {
	if (control_fault == 4) {
		message->msg_controllen = capacity + 1;
		return;
	}
	// No rights were installed in these cases. Impossible provider metadata
	// must not make the walker scan an unrelated live descriptor as an FD.
	memset(message->msg_control, 0xa5, capacity);
	struct cmsghdr header = {.cmsg_len = CMSG_LEN(sizeof(int)), .cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS};
	if (control_fault == 0) header.cmsg_len = (size_t)-1;
	if (control_fault == 1) header.cmsg_len = CMSG_LEN(0) - 1;
	if (control_fault == 2) header.cmsg_type = SCM_RIGHTS + 1;
	memcpy(message->msg_control, &header, sizeof(header));
	memcpy((char*)message->msg_control + CMSG_LEN(0), &stale_fd, sizeof(stale_fd));
	message->msg_controllen = control_fault == 3 ? sizeof(header) - 1 : CMSG_LEN(sizeof(int));
}

static void testControlBounds(void) {
	for (control_fault = 0; control_fault < 5; ++control_fault) {
		int sockets[2];
		beginOwnershipCase(sockets);
		stale_fd = open("/dev/null", O_RDONLY);
		if (stale_fd < 0) abort();
		mutate_control = corruptControl;
		queueReply(sockets[1], control_fault == 4 ? 0 : -1, control_fault == 4 ? 1 : 0, SCM_RIGHTS);
		int output = -77;
		check(dserver_rpc_console_open(&output) == HOOK_BAD_MESSAGE && output == -77,
			"malformed or overreported control is rejected before output transfer");
		check(fcntl(stale_fd, F_GETFD) >= 0 && unexpected_closes == 0,
			"bounded control parsing never interprets unreachable or non-rights bytes as owned FDs");
		checkClosedOnce("bounded control parsing closes only actually delivered reachable rights before unmasking");
		close(stale_fd);
		endOwnershipCase(sockets);
	}
}

static void testValidAndDuplicateOwnership(void) {
	int sockets[2];
	beginOwnershipCase(sockets);
	queueReply(sockets[1], 0, 1, SCM_RIGHTS);
	check(dserver_rpc_console_open(NULL) == 0, "a NULL descriptor output still accepts a valid reply");
	checkClosedOnce("a NULL descriptor output closes its descriptor once");
	endOwnershipCase(sockets);

	beginOwnershipCase(sockets);
	queueReply(sockets[1], -2, 0, SCM_RIGHTS);
	int negative_absent = 77;
	check(dserver_rpc_console_open(&negative_absent) == 0 && negative_absent == -1,
		"historical negative-as-absent indices remain accepted when no descriptor is received");
	checkClosedOnce("an absent negative descriptor needs no cleanup");
	endOwnershipCase(sockets);

	beginOwnershipCase(sockets);
	dserver_rpc_reply_console_open_t error = {.header = {.number = dserver_callnum_console_open, .code = -EPERM}, .body = {.console = 0}};
	queueBytes(sockets[1], &error, sizeof(error), 1);
	int output = -77;
	check(dserver_rpc_console_open(&output) == -EPERM && output >= 0 && fcntl(output, F_GETFD) >= 0,
		"a valid error reply preserves its status and transfers its descriptor to the caller");
	check(received_count == 1 && received[0].closes == 0 && unexpected_closes == 0,
		"the wrapper does not close a descriptor transferred with a valid error reply");
	check((fcntl(output, F_GETFD) & FD_CLOEXEC) == 0,
		"ordinary public descriptor receipt retains flags-zero behavior");
	if (output >= 0) close(output);
	endOwnershipCase(sockets);

	for (int first_is_null = 0; first_is_null < 2; ++first_is_null) {
		beginOwnershipCase(sockets);
		dserver_rpc_reply_mach_sq_attach_t reply = {.header = {.number = dserver_callnum_mach_sq_attach}, .body = {.s_object = 0, .q_object = 0}};
		queueBytes(sockets[1], &reply, sizeof(reply), 2);
		int first = -77, second = -88;
		check(dserver_rpc_mach_sq_attach(first_is_null ? NULL : &first, &second) == HOOK_BAD_MESSAGE && first == -77 && second == -88,
			"duplicate FD mappings are rejected before any transfer or NULL-output close");
		checkClosedOnce("duplicate mappings close both actual received descriptors exactly once");
		endOwnershipCase(sockets);
	}

	beginOwnershipCase(sockets);
	dserver_rpc_reply_mach_sq_attach_t reversed = {.header = {.number = dserver_callnum_mach_sq_attach}, .body = {.s_object = 1, .q_object = 0}};
	queueBytes(sockets[1], &reversed, sizeof(reversed), 2);
	int kept = -77;
	check(dserver_rpc_mach_sq_attach(NULL, &kept) == 0 && received_count == 2 && kept == received[0].fd && fcntl(kept, F_GETFD) >= 0,
		"a unique reversed mapping transfers the requested descriptor");
	check(received_count == 2 && received[0].closes == 0 && received[1].closes == 1 && unexpected_closes == 0,
		"a unique reversed mapping closes only the NULL output's descriptor");
	if (kept >= 0) close(kept);
	endOwnershipCase(sockets);

	beginOwnershipCase(sockets);
	dserver_rpc_reply_mach_sq_attach_t optional = {.header = {.number = dserver_callnum_mach_sq_attach}, .body = {.s_object = -1, .q_object = 0}};
	queueBytes(sockets[1], &optional, sizeof(optional), 1);
	int absent = 77; kept = -77;
	check(dserver_rpc_mach_sq_attach(&absent, &kept) == 0 && absent == -1 && kept >= 0 && fcntl(kept, F_GETFD) >= 0,
		"packed optional mapping minus-one/zero preserves absence and transfers its one descriptor");
	check(received_count == 1 && received[0].closes == 0 && unexpected_closes == 0,
		"a valid optional mapping leaves the transferred descriptor with its caller");
	if (kept >= 0) close(kept);
	endOwnershipCase(sockets);

	beginOwnershipCase(sockets);
	optional.body.s_object = 0; optional.body.q_object = 1;
	queueBytes(sockets[1], &optional, sizeof(optional), 1);
	absent = 77; kept = -77;
	check(dserver_rpc_mach_sq_attach(&absent, &kept) == HOOK_BAD_MESSAGE && absent == 77 && kept == -77,
		"two present reply fields require two actual descriptors before any output changes");
	checkClosedOnce("a short ancillary descriptor array is closed once before unmasking");
	endOwnershipCase(sockets);
}

static long failSend(int socket, const struct msghdr* message) { (void)socket; (void)message; return -EIO; }

static void testUnownedControl(void) {
	for (int phase = 0; phase < 3; ++phase) {
		int sockets[2], ends[2];
		beginOwnershipCase(sockets);
		if (pipe(ends) != 0) abort();
		if (phase == 0) rpc_test_send = failSend;
		else injected_receive_status = phase == 1 ? -EIO : -EINTR;
		if (phase == 2) {
			dserver_rpc_reply_fileport_makeport_t reply = {.header = {.number = dserver_callnum_fileport_makeport}};
			queueBytes(sockets[1], &reply, sizeof(reply), 0);
		}
		uint32_t port = 77;
		int status = dserver_rpc_fileport_makeport(ends[0], &port);
		check(status == (phase == 2 ? 0 : -EIO) && (phase == 2 || port == 77),
			"send failure, receive failure and EINTR preserve their status/output behavior");
		check(fcntl(ends[0], F_GETFD) >= 0 && unexpected_closes == 0 && received_count == 0,
			"failure and EINTR never close caller-owned outgoing descriptors");
		close(ends[0]); close(ends[1]);
		endOwnershipCase(sockets);
	}
	for (int interruption = 0; interruption < 2; ++interruption) {
		int sockets[2];
		beginOwnershipCase(sockets);
		stale_fd = open("/dev/null", O_RDONLY);
		if (stale_fd < 0) abort();
		injected_receive_status = interruption ? -EINTR : -EIO;
		if (interruption) queueReply(sockets[1], -1, 0, SCM_RIGHTS);
		int output = -77;
		check(dserver_rpc_console_open(&output) == (interruption ? 0 : -EIO),
			"a hook error with stale S2C control preserves error or retry behavior");
		check(fcntl(stale_fd, F_GETFD) >= 0 && unexpected_closes == 0,
			"negative receive and EINTR never close a reused descriptor named by stale control");
		close(stale_fd);
		endOwnershipCase(sockets);
	}
}

static void testPushOwnership(void) {
	for (int mode = 0; mode < 5; ++mode) {
		int sockets[2], forwarded[2];
		beginOwnershipCase(sockets);
		if (socketpair(AF_UNIX, SOCK_DGRAM, 0, forwarded) != 0) abort();
		push_socket = forwarded[0];
		rpc_test_push = forwardBorrowedReply;
		if (mode == 0) {
			dserver_rpc_reply_get_tracer_t no_fd = {.header = {.number = dserver_callnum_get_tracer}};
			queueBytes(sockets[1], &no_fd, sizeof(no_fd), 0);
		}
		dserver_rpc_reply_console_open_t reply = {.header = {.number = dserver_callnum_console_open}, .body = {.console = 0}};
		queueBytes(sockets[1], &reply, mode == 1 ? sizeof(reply.header) : sizeof(reply), mode == 2 ? 8 : 1);
		if (mode == 3) fail_after_push = true;
		if (mode == 4) {
			// A second valid reply with duplicate mapping must also stay out of
			// the borrowing hook; the first valid reply has already been forwarded.
			dserver_rpc_reply_mach_sq_attach_t duplicate = {.header = {.number = dserver_callnum_mach_sq_attach}, .body = {.s_object = 0, .q_object = 0}};
			queueBytes(sockets[1], &duplicate, sizeof(duplicate), 2);
		}
		dserver_rpc_reply_interrupt_enter_t complete = {.header = {.number = dserver_callnum_interrupt_enter}};
		queueBytes(sockets[1], &complete, sizeof(complete), 0);
		int result = dserver_rpc_interrupt_enter(true);
		int expected = mode == 0 ? 0 : (mode == 3 ? -EIO : HOOK_BAD_MESSAGE);
		check(result == expected, "push-back validates complete replies and preserves later receive errors");
		check(push_calls == (mode == 0 ? 2 : (mode == 3 || mode == 4 ? 1 : 0)),
			"invalid, truncated and duplicate-mapped replies never reach the borrowing push hook");
		if (mode == 3) {
			check(received_count == 1 && received[0].closes == 1 && reused_fd >= 0 && fcntl(reused_fd, F_GETFD) >= 0 && unexpected_closes == 0,
				"a later receive error never recloses a forwarded FD number reused by another owner");
			if (reused_fd >= 0) close(reused_fd);
		} else checkClosedOnce("push-back releases every original received descriptor exactly once");
		if (mode == 0) {
			// No userspace duplicate exists: the queued SCM_RIGHTS reference must
			// keep the forwarded pipe alive after the original has been closed.
			char data[128], control[CMSG_SPACE(sizeof(int))];
			struct iovec vector = {data, sizeof(data)};
			struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1};
			if (recvmsg(forwarded[1], &message, 0) < 0) abort();
			message.msg_control = control;
			message.msg_controllen = sizeof(control);
			if (recvmsg(forwarded[1], &message, 0) < 0) abort();
			struct cmsghdr* c = CMSG_FIRSTHDR(&message);
			int fd = -1;
			if (c && c->cmsg_type == SCM_RIGHTS) memcpy(&fd, CMSG_DATA(c), sizeof(fd));
			check(fd >= 0 && fcntl(fd, F_GETFD) >= 0, "kernel-held forwarded rights survive closure of the borrowed originals");
			if (fd >= 0) close(fd);
		}
		close(forwarded[0]); close(forwarded[1]);
		endOwnershipCase(sockets);
	}
}

static Result run(int32_t index, int attached) {
	return runWithType(index, attached, SCM_RIGHTS);
}

// mach_sq_attach replies with two descriptor indices; `attached` descriptors come with the reply.
static Result runSqAttach(int32_t sIndex, int32_t qIndex, int attached) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
		abort();
	hook_socket = sv[0];
	dserver_rpc_reply_mach_sq_attach_t reply;
	memset(&reply, 0, sizeof(reply));
	reply.header.number = dserver_callnum_mach_sq_attach;
	reply.body.s_object = sIndex;
	reply.body.q_object = qIndex;
	queueRaw(sv[1], &reply, sizeof(reply), attached, SCM_RIGHTS);
	int before = openFDCount();
	int q = -77;
	Result r;
	r.out = -77;
	r.status = dserver_rpc_mach_sq_attach(&r.out, &q);
	r.fdDelta = openFDCount() - before;
	if (r.out >= 0)
		close(r.out);
	if (q >= 0)
		close(q);
	drain(sv[1]);
	close(sv[0]);
	close(sv[1]);
	return r;
}

// Sends `bytes` of a get_tracer reply (a call whose reply has no descriptor fields) with `attached`
// descriptors; `number` is the call number put in the reply header.
static Result runGetTracer(size_t bytes, int attached, int cmsgType, int number) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
		abort();
	hook_socket = sv[0];
	if (cmsgType != SCM_RIGHTS) {
		int on = 1;
		setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on));
	}
	dserver_rpc_reply_get_tracer_t reply;
	memset(&reply, 0, sizeof(reply));
	reply.header.number = number;
	reply.body.tracer = 7;
	queueRaw(sv[1], &reply, bytes, attached, cmsgType);
	int before = openFDCount();
	int32_t tracer = -77;
	Result r;
	r.out = -77;
	r.status = dserver_rpc_get_tracer(&tracer);
	r.out = tracer;
	r.fdDelta = openFDCount() - before;
	drain(sv[1]);
	close(sv[0]);
	close(sv[1]);
	return r;
}

// Compile-only: callers pass state addresses as pointers. An integer parameter would sign-extend a 32-bit
// (ppc) address, and fails the build here through -Werror=int-conversion.
__attribute__((unused)) static void passStateAddresses(void* state, int32_t* signal) {
	dserver_rpc_sigprocess(0, 0, 0, 0, state, state, state, 0, 0, 0, false, signal);
	dserver_rpc_thread_suspended(state, state);
}

__attribute__((unused)) static void passPsynchAddresses(void* object, void* mutex, uint32_t* retval) {
	dserver_rpc_psynch_cvbroad(object, 0, 0, 0, mutex, 0, 0, retval);
	dserver_rpc_psynch_cvclrprepost(object, 0, 0, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_cvsignal(object, 0, 0, 0, mutex, 0, 0, 0, retval);
	dserver_rpc_psynch_cvwait(object, 0, 0, mutex, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_mutexdrop(mutex, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_mutexwait(mutex, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_rw_rdlock(object, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_rw_unlock(object, 0, 0, 0, 0, retval);
	dserver_rpc_psynch_rw_wrlock(object, 0, 0, 0, 0, retval);
}

int main() {
	Result r;

	r = run(0, 1);
	check(r.status == 0, "index 0 of 1 descriptor: call succeeds");
	check(r.out >= 0, "index 0 of 1 descriptor: descriptor returned");

	r = run(-1, 0);
	check(r.status == 0 && r.out == -1, "index -1: no descriptor, out is -1");

	const int32_t bad[] = { 1, 2, 1000000, 2147483647 };
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		int32_t index = bad[i];
		char msg[96];
		r = run(index, 1);
		snprintf(msg, sizeof(msg), "index %d of 1 descriptor: rejected as a bad message", index);
		check(r.status == HOOK_BAD_MESSAGE, msg);
		snprintf(msg, sizeof(msg), "index %d of 1 descriptor: out parameter untouched", index);
		check(r.out == -77, msg);
		snprintf(msg, sizeof(msg), "index %d of 1 descriptor: the received descriptor is closed", index);
		check(r.fdDelta == 0, msg);
	}

	queueRefusal();
	testSelectedForkEnvelope();
	testSupervisedFork();
	testRejectedOwnership();
	testControlBounds();
	testValidAndDuplicateOwnership();
	testUnownedControl();
	testPushOwnership();
	// a control message that does not carry exactly the descriptors the indices need
	// (console_open has a single index field, so one descriptor is expected; the reply attaches two)
	r = run(0, 2);
	check(r.status == HOOK_BAD_MESSAGE, "2 descriptors attached for 1: rejected as a bad message");
	check(r.out == -77, "2 descriptors attached for 1: out parameter untouched");
	check(r.fdDelta == 0, "2 descriptors attached for 1: all received descriptors are closed");

	r = runSqAttach(0, 1, 2);
	check(r.status == 0 && r.out >= 0 && r.fdDelta == 2, "mach_sq_attach, 2 of 2 descriptors: succeeds");
	r = runSqAttach(0, 1, 1);
	check(r.status == HOOK_BAD_MESSAGE, "2 indices but 1 descriptor attached: rejected as a bad message");
	check(r.out == -77 && r.fdDelta == 0, "2 indices but 1 descriptor attached: the attached descriptor is closed");

	r = run(0, 0);
	check(r.status == HOOK_BAD_MESSAGE, "no control message: rejected as a bad message");
	check(r.out == -77 && r.fdDelta == 0, "no control message: out untouched, nothing leaked");

	r = runWithType(0, 1, SCM_CREDENTIALS);
	check(r.status == HOOK_BAD_MESSAGE, "wrong control message type: rejected as a bad message");
	check(r.out == -77 && r.fdDelta == 0, "wrong control message type: out untouched, nothing leaked");

	r = run(-1, 1);
	check(r.status == HOOK_BAD_MESSAGE && r.out == -77 && r.fdDelta == 0, "negative index with a descriptor attached: rejected, output untouched, descriptor closed");

	r = runGetTracer(sizeof(dserver_rpc_reply_get_tracer_t), 0, SCM_RIGHTS, dserver_callnum_get_tracer);
	check(r.status == 0 && r.out == 7 && r.fdDelta == 0, "reply without descriptor fields, none attached: succeeds");
	r = runGetTracer(sizeof(dserver_rpc_reply_get_tracer_t), 1, SCM_RIGHTS, dserver_callnum_get_tracer);
	check(r.status == HOOK_BAD_MESSAGE && r.out == -77 && r.fdDelta == 0, "reply without descriptor fields, one attached: rejected, output untouched, descriptor closed");
	r = runGetTracer(sizeof(dserver_rpc_replyhdr_t) - 1, 1, SCM_RIGHTS, dserver_callnum_get_tracer);
	check(r.status == HOOK_COMM_ERROR && r.out == -77 && r.fdDelta == 0, "reply shorter than a header with a descriptor: rejected, the descriptor is closed");
	r = runGetTracer(sizeof(dserver_rpc_replyhdr_t), 1, SCM_RIGHTS, dserver_callnum_get_tracer);
	check(r.status == HOOK_COMM_ERROR && r.out == -77 && r.fdDelta == 0, "reply of the wrong size with a descriptor: rejected, the descriptor is closed");
	r = runGetTracer(sizeof(dserver_rpc_reply_get_tracer_t), 1, SCM_RIGHTS, dserver_callnum_get_tracer + 1);
	check(r.status == HOOK_COMM_ERROR && r.out == -77 && r.fdDelta == 0, "reply for another call with a descriptor: rejected, the descriptor is closed");

	r = runSqAttach(1, 0, 2);
	check(r.status == 0 && r.out >= 0 && r.fdDelta == 2, "mach_sq_attach swapped indices 1,0: succeeds");
	r = runSqAttach(0, -1, 1);
	check(r.status == 0 && r.out >= 0 && r.fdDelta == 1, "mach_sq_attach indices 0,-1 of 1: one returned");
	r = runSqAttach(-1, -1, 0);
	check(r.status == 0 && r.out == -1 && r.fdDelta == 0, "mach_sq_attach -1,-1: none returned");
	r = runSqAttach(0, 0, 2);
	check(r.status == HOOK_BAD_MESSAGE && r.out == -77, "mach_sq_attach duplicate index 0,0: rejected, output untouched");
	check(r.fdDelta == 0, "mach_sq_attach duplicate index 0,0: the received descriptors are closed");
	r = runSqAttach(1, 1, 2);
	check(r.status == HOOK_BAD_MESSAGE && r.out == -77, "mach_sq_attach duplicate index 1,1: rejected, output untouched");
	check(r.fdDelta == 0, "mach_sq_attach duplicate index 1,1: the received descriptors are closed");
	r = runSqAttach(0, 2, 2);
	check(r.status == HOOK_BAD_MESSAGE && r.fdDelta == 0, "mach_sq_attach index 2 of 2: rejected, the received descriptors are closed");

	printf("%d of %d checks passed\n", checks - failures, checks);
	return failures ? 1 : 0;
}
