// Hooks for the generated client code (rpc.c), backed by plain Linux sockets, for the host test.
// The names and macros are the ones the generator requires (scripts/generate-rpc-wrappers.py).
#ifndef RPC_HOOKS_H
#define RPC_HOOKS_H

#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <errno.h>

#include <darlingserver/rpc.h>
#include <darlingserver/rpc.internal.h>

#define DSERVER_RPC_HOOKS_ATTRIBUTE static
#define dserver_rpc_hooks_msghdr_t struct msghdr
#define dserver_rpc_hooks_iovec_t struct iovec
#define dserver_rpc_hooks_cmsghdr_t struct cmsghdr
#define DSERVER_RPC_HOOKS_CMSG_SPACE CMSG_SPACE
#define DSERVER_RPC_HOOKS_CMSG_FIRSTHDR CMSG_FIRSTHDR
#define DSERVER_RPC_HOOKS_CMSG_LEN CMSG_LEN
#define DSERVER_RPC_HOOKS_CMSG_DATA CMSG_DATA
#define DSERVER_RPC_HOOKS_SOL_SOCKET SOL_SOCKET
#define DSERVER_RPC_HOOKS_SCM_RIGHTS SCM_RIGHTS
#define DSERVER_RPC_HOOKS_MSG_TRUNC MSG_TRUNC
#define DSERVER_RPC_HOOKS_MSG_CTRUNC MSG_CTRUNC
#define dserver_rpc_hooks_atomic_save_t int

#define HOOK_BAD_MESSAGE (-4242)
#define HOOK_COMM_ERROR (-4243)

extern int hook_socket;

// Optional instrumentation for the real generated wrapper. The default hooks
// keep using ordinary flags-zero Linux socket operations.
static long (*rpc_test_send)(int, const struct msghdr*);
static long (*rpc_test_receive)(int, struct msghdr*);
static void (*rpc_test_close)(int);
static void (*rpc_test_push)(int, const struct msghdr*, size_t);
static void (*rpc_test_print)(const char*, va_list);
static int rpc_test_atomic_depth;

static pid_t dserver_rpc_hooks_get_pid(void) { return getpid(); }
static pid_t dserver_rpc_hooks_get_tid(void) { return getpid(); }
static dserver_rpc_architecture_t dserver_rpc_hooks_get_architecture(void) { return dserver_rpc_architecture_invalid; }
static void* dserver_rpc_hooks_get_server_address(void) { return NULL; }
static size_t dserver_rpc_hooks_get_server_address_length(void) { return 0; }
static void* dserver_rpc_hooks_memcpy(void* d, const void* s, size_t n) { return memcpy(d, s, n); }
static long int dserver_rpc_hooks_send_message(int socket, const struct msghdr* m) {
	if (rpc_test_send) return rpc_test_send(socket, m);
	long result = sendmsg(socket, m, 0);
	return result < 0 ? -errno : result;
}
static long int dserver_rpc_hooks_receive_message(int socket, struct msghdr* m) {
	if (rpc_test_receive) return rpc_test_receive(socket, m);
	long result = recvmsg(socket, m, 0);
	return result < 0 ? -errno : result;
}
static int dserver_rpc_hooks_get_bad_message_status(void) { return HOOK_BAD_MESSAGE; }
static int dserver_rpc_hooks_get_communication_error_status(void) { return HOOK_COMM_ERROR; }
static int dserver_rpc_hooks_get_broken_pipe_status(void) { return -32; }
static int dserver_rpc_hooks_get_bad_descriptor_status(void) { return -EBADF; }
static void dserver_rpc_hooks_close_fd(int fd) { if (rpc_test_close) rpc_test_close(fd); close(fd); }
static int dserver_rpc_hooks_get_socket(void) { return hook_socket; }
static void dserver_rpc_hooks_printf(const char* f, ...) {
	if (rpc_test_print) {
		va_list arguments;
		va_start(arguments, f);
		rpc_test_print(f, arguments);
		va_end(arguments);
	}
}
static void dserver_rpc_hooks_atomic_begin(int* s) { (void)s; ++rpc_test_atomic_depth; }
static void dserver_rpc_hooks_atomic_end(int* s) { (void)s; --rpc_test_atomic_depth; }
static int dserver_rpc_hooks_get_interrupt_status(void) { return -4; }
static void dserver_rpc_hooks_push_reply(int socket, const struct msghdr* m, size_t size) {
	if (rpc_test_push) rpc_test_push(socket, m, size);
}

#endif
