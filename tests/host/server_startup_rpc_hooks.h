// Native Linux provider for the actual generated RPC wrapper implementation.
// This single-threaded client has no signal-driven RPC or server-to-client
// operations. Authentication is supplied by the kernel on the server's
// SO_PASSCRED socket, not by a fixture Message or a manufactured credential.
#ifndef DARLINGSERVER_STARTUP_RPC_HOOKS_H
#define DARLINGSERVER_STARTUP_RPC_HOOKS_H
#include <darlingserver/rpc.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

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
extern int server_startup_rpc_socket;

static pid_t dserver_rpc_hooks_get_pid(void) { return getpid(); }
static pid_t dserver_rpc_hooks_get_tid(void) { return (pid_t)syscall(SYS_gettid); }
static dserver_rpc_architecture_t dserver_rpc_hooks_get_architecture(void) { return dserver_rpc_architecture_x86_64; }
static void* dserver_rpc_hooks_get_server_address(void) { return NULL; }
static size_t dserver_rpc_hooks_get_server_address_length(void) { return 0; }
static void* dserver_rpc_hooks_memcpy(void* d, const void* s, size_t n) { return memcpy(d, s, n); }
static long dserver_rpc_hooks_send_message(int socket, const struct msghdr* message) {
    long result = sendmsg(socket, message, MSG_NOSIGNAL);
    return result < 0 ? -errno : result;
}
static long dserver_rpc_hooks_receive_message(int socket, struct msghdr* message) {
    long result = recvmsg(socket, message, MSG_CMSG_CLOEXEC);
    return result < 0 ? -errno : result;
}
#define dserver_rpc_hooks_receive_message_cloexec dserver_rpc_hooks_receive_message
static int dserver_rpc_hooks_get_bad_message_status(void) { return -EBADMSG; }
static int dserver_rpc_hooks_get_communication_error_status(void) { return -ECOMM; }
static int dserver_rpc_hooks_get_broken_pipe_status(void) { return -EPIPE; }
static int dserver_rpc_hooks_get_bad_descriptor_status(void) { return -EBADF; }
static void dserver_rpc_hooks_close_fd(int fd) { close(fd); }
static int dserver_rpc_hooks_get_socket(void) { return server_startup_rpc_socket; }
static void dserver_rpc_hooks_printf(const char* format, ...) { (void)format; }
static void dserver_rpc_hooks_atomic_begin(int* saved) { *saved = 0; }
static void dserver_rpc_hooks_atomic_end(int* saved) { (void)saved; }
static int dserver_rpc_hooks_get_interrupt_status(void) { return -EINTR; }
static void dserver_rpc_hooks_push_reply(int socket, const struct msghdr* message, size_t size) {
    (void)socket; (void)message; (void)size;
    abort(); // No interrupt-enter operation is part of this fixture.
}
#endif
