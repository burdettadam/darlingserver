/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Actual generated client transport on native datagram sockets, plus the
 * production private carrier parser. No server or guest credential claim. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

/* Existing generated declarations have an always_inline annotation without
 * inline, and FD-less procedures retain unused FD bookkeeping. Keep these
 * two compatibility suppressions within the actual generated code. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "rpc_hooks.h"
#include RPC_GENERATED_SOURCE
#pragma GCC diagnostic pop
#if EXEC_PROTOCOL_V1
#include <darlingserver/exec-transition.h>
typedef dserver_rpc_reply_mldr_path_t MldrReply;
typedef dserver_rpc_reply_checkout_t CheckoutReply;
#else
/* Only the expected wire shape is adapted for the historical generator.
 * Its actual generated wrappers still receive these native datagrams. */
typedef struct {
    dserver_rpc_replyhdr_t header;
    struct { uint64_t length; uint32_t exec_protocol_version; } body;
} MldrReply;
typedef struct {
    dserver_rpc_replyhdr_t header;
    struct { uint64_t exec_attempt, process_identity; } body;
} CheckoutReply;
#endif

int hook_socket = -1;
static unsigned checks, failures;
#define CHECK(condition, message) do { \
    ++checks; bool ok = (condition); failures += !ok; \
    printf("%s: %s\n", ok ? "PASS" : "FAIL", message); \
} while (0)

static int fdCount(void) {
    DIR* directory = opendir("/proc/self/fd");
    if (!directory) abort();
    int count = 0;
    while (readdir(directory)) ++count;
    closedir(directory);
    return count;
}

static void queueBytes(int socket, const void* bytes, size_t length, bool descriptor) {
    int pipefds[2] = {-1, -1};
    char control[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec vector = {(void*)bytes, length};
    struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1};
    if (descriptor) {
        if (pipe2(pipefds, O_CLOEXEC)) abort();
        message.msg_control = control;
        message.msg_controllen = sizeof(control);
        struct cmsghdr* header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(header), &pipefds[0], sizeof(int));
    }
    if (sendmsg(socket, &message, 0) != (ssize_t)length) abort();
    if (descriptor) { close(pipefds[0]); close(pipefds[1]); }
}

static void drainRequest(int socket, dserver_callnum_t expected, bool descriptor) {
    unsigned char bytes[sizeof(dserver_rpc_call_mldr_path_t) + sizeof(dserver_rpc_call_checkout_t)];
    char control[CMSG_SPACE(sizeof(int) * 4)] = {0};
    struct iovec vector = {bytes, sizeof(bytes)};
    struct msghdr message = {.msg_iov = &vector, .msg_iovlen = 1,
        .msg_control = control, .msg_controllen = sizeof(control)};
    ssize_t length = recvmsg(socket, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (length < (ssize_t)sizeof(dserver_rpc_callhdr_t)) abort();
    dserver_rpc_callhdr_t header;
    memcpy(&header, bytes, sizeof(header));
    CHECK(header.number == expected && header.pid == getpid() && header.tid == getpid(),
        "the real wrapper sends its normal call number and caller identity");
    unsigned attached = 0;
    for (struct cmsghdr* item = CMSG_FIRSTHDR(&message); item;
            item = CMSG_NXTHDR(&message, item)) {
        if (item->cmsg_level != SOL_SOCKET || item->cmsg_type != SCM_RIGHTS) abort();
        size_t count = (item->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t j = 0; j < count; ++j) {
            int fd;
            memcpy(&fd, (char*)CMSG_DATA(item) + j * sizeof(fd), sizeof(fd));
            close(fd);
            ++attached;
        }
    }
    CHECK(attached == (descriptor ? 1U : 0U),
        "the request transfers exactly its intended descriptor references");
    if (descriptor) {
        dserver_rpc_call_checkout_t call;
        if (length != (ssize_t)sizeof(call)) abort();
        memcpy(&call, bytes, sizeof(call));
        CHECK(call.body.exec_listener_pipe == 0 && call.body.executing_macho,
            "checkout retains its existing request schema and ancillary index");
    } else {
        CHECK(length == (ssize_t)sizeof(dserver_rpc_call_mldr_path_t),
            "loader protocol discovery retains the known mldr_path request schema");
    }
}

static int callMldr(uint64_t* length, uint32_t* version) {
    char path[64];
#if EXEC_PROTOCOL_V1
    return dserver_rpc_mldr_path(path, sizeof(path), length, version);
#else
    (void)version;
    return dserver_rpc_mldr_path(path, sizeof(path), length);
#endif
}

static int callCheckout(int fd, uint64_t* attempt, uint64_t* identity) {
#if EXEC_PROTOCOL_V1
    return dserver_rpc_checkout(fd, true, attempt, identity);
#else
    (void)attempt; (void)identity;
    return dserver_rpc_checkout(fd, true);
#endif
}

static void loaderReplies(void) {
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets)) abort();
    hook_socket = sockets[0];
    MldrReply reply = {0};
    reply.header.number = dserver_callnum_mldr_path;
    reply.body.length = 23;
    reply.body.exec_protocol_version = 1;
    const size_t legacySize = offsetof(MldrReply, body.exec_protocol_version);
    uint64_t length = 77;
    uint32_t version = 88;
    queueBytes(sockets[1], &reply, sizeof(reply), false);
    int status = callMldr(&length, &version);
    CHECK(status == 0 && length == 23 && version == 1,
        "the matched loader query returns the named exec protocol version");
    drainRequest(sockets[1], dserver_callnum_mldr_path, false);

    length = 77; version = 88;
    queueBytes(sockets[1], &reply, legacySize, false);
    status = callMldr(&length, &version);
    CHECK(status == HOOK_COMM_ERROR && length == 77 && version == 88,
        "a legacy short loader reply fails before publishing protocol outputs");
    drainRequest(sockets[1], dserver_callnum_mldr_path, false);

    unsigned char oversized[sizeof(reply) + 1];
    memset(oversized, 0, sizeof(oversized));
    memcpy(oversized, &reply, sizeof(reply));
    queueBytes(sockets[1], oversized, sizeof(oversized), false);
    length = 77; version = 88;
    status = callMldr(&length, &version);
    CHECK(status == HOOK_COMM_ERROR && length == 77 && version == 88,
        "an oversized loader reply is not accepted as a supported version");
    drainRequest(sockets[1], dserver_callnum_mldr_path, false);

    int before = fdCount();
    queueBytes(sockets[1], &reply, sizeof(reply), true);
    length = 77; version = 88;
    status = callMldr(&length, &version);
    CHECK(status == HOOK_BAD_MESSAGE && length == 77 && version == 88 && fdCount() == before,
        "an unexpected loader-reply descriptor is closed without publishing outputs");
    drainRequest(sockets[1], dserver_callnum_mldr_path, false);
    CHECK(rpc_test_atomic_depth == 0, "loader reply rejection restores the transport atomic scope");
    close(sockets[0]); close(sockets[1]);
}

static void checkoutReplies(void) {
    int sockets[2], pipefds[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets) ||
            pipe2(pipefds, O_CLOEXEC)) abort();
    hook_socket = sockets[0];
    CheckoutReply reply = {0};
    reply.header.number = dserver_callnum_checkout;
    reply.body.exec_attempt = UINT64_MAX;
    reply.body.process_identity = UINT64_MAX - 1;
    uint64_t attempt = 77, identity = 88;
    int before = fdCount();
    queueBytes(sockets[1], &reply, sizeof(reply), false);
    int status = callCheckout(pipefds[0], &attempt, &identity);
    CHECK(status == 0 && attempt == UINT64_MAX && identity == UINT64_MAX - 1,
        "checkout carries both full-width operation and Process identities");
    drainRequest(sockets[1], dserver_callnum_checkout, true);
    CHECK(fdCount() == before && fcntl(pipefds[0], F_GETFD) == FD_CLOEXEC,
        "checkout borrows its caller descriptor without closing or changing it");

    queueBytes(sockets[1], &reply, sizeof(dserver_rpc_replyhdr_t), false);
    attempt = 77; identity = 88;
    status = callCheckout(pipefds[0], &attempt, &identity);
    CHECK(status == HOOK_COMM_ERROR && attempt == 77 && identity == 88,
        "a legacy empty checkout reply cannot manufacture an attempt identity");
    drainRequest(sockets[1], dserver_callnum_checkout, true);

    unsigned char oversized[sizeof(reply) + 1];
    memset(oversized, 0, sizeof(oversized));
    memcpy(oversized, &reply, sizeof(reply));
    queueBytes(sockets[1], oversized, sizeof(oversized), false);
    attempt = 77; identity = 88;
    status = callCheckout(pipefds[0], &attempt, &identity);
    CHECK(status == HOOK_COMM_ERROR && attempt == 77 && identity == 88,
        "an oversized checkout reply preserves both caller outputs");
    drainRequest(sockets[1], dserver_callnum_checkout, true);

    reply.header.code = -EPROTO;
    reply.body.exec_attempt = reply.body.process_identity = 0;
    queueBytes(sockets[1], &reply, sizeof(reply), false);
    status = callCheckout(pipefds[0], &attempt, &identity);
    CHECK(status == -EPROTO && attempt == 0 && identity == 0,
        "a matched checkout refusal preserves the server error and zero identities");
    drainRequest(sockets[1], dserver_callnum_checkout, true);
    CHECK(fdCount() == before && rpc_test_atomic_depth == 0,
        "checkout success and refusal leave no installed descriptor or atomic-scope leak");
    close(pipefds[0]); close(pipefds[1]); close(sockets[0]); close(sockets[1]);
}

static void privateCarrier(void) {
#if EXEC_PROTOCOL_V1
    dserver_exec_transition_t value = {UINT64_MAX, UINT64_MAX - 1}, parsed = {9, 10};
    char text[DSERVER_EXEC_TRANSITION_TEXT_SIZE];
    memset(text, 'x', sizeof(text));
    CHECK(dserver_exec_transition_format(text, sizeof(text), &value) &&
            strcmp(text, "1:18446744073709551615:18446744073709551614") == 0 &&
            dserver_exec_transition_parse(text, &parsed) &&
            parsed.process_identity == value.process_identity && parsed.attempt == value.attempt,
        "the actual private carrier round-trips maximum-width identities canonically");
    size_t length = strlen(text);
    char untouched[sizeof(text)];
    memset(text, 'q', sizeof(text)); memcpy(untouched, text, sizeof(text));
    CHECK(!dserver_exec_transition_format(text, length, &value) &&
            memcmp(text, untouched, sizeof(text)) == 0,
        "a short carrier destination is completely unchanged");
    CHECK(dserver_exec_transition_format(text, length + 1, &value) &&
            text[length] == '\0' && text[length + 1] == 'q',
        "exact carrier capacity writes one terminator and preserves the following byte");
    value.process_identity = 0;
    memcpy(untouched, text, sizeof(text));
    CHECK(!dserver_exec_transition_format(text, sizeof(text), &value) &&
            memcmp(text, untouched, sizeof(text)) == 0,
        "zero identity formatting fails without touching the destination");

    const char* invalid[] = {NULL, "", "1", "1:1", "1:1:", "0:1:1", "2:1:1",
        "1:0:1", "1:1:0", "01:1:1", "1:01:1", "1:+1:1", "1:-1:1",
        "1:1:1x", "1:1:1:2", "1:18446744073709551616:1",
        "1:1:18446744073709551616", " 1:1:1", "1:1:1\n"};
    bool allRejected = true;
    for (size_t j = 0; j < sizeof(invalid) / sizeof(invalid[0]); ++j) {
        parsed = (dserver_exec_transition_t){9, 10};
        if (dserver_exec_transition_parse(invalid[j], &parsed) ||
                parsed.process_identity != 9 || parsed.attempt != 10) allRejected = false;
    }
    CHECK(allRejected, "missing, wrong-version, zero, noncanonical, overflowing and trailing carrier fields fail unchanged");
    CHECK(!dserver_exec_transition_parse("1:1:1", NULL) &&
            !dserver_exec_transition_format(NULL, sizeof(text), &value) &&
            !dserver_exec_transition_format(text, sizeof(text), NULL),
        "null carrier arguments are rejected");
    CHECK(dserver_exec_transition_is_env("__mldr_exec=1:2:3") &&
            !dserver_exec_transition_is_env("__mldr_execx=1:2:3") &&
            !dserver_exec_transition_is_env("__mldr_exec") &&
            !dserver_exec_transition_is_env(NULL),
        "carrier recognition matches the exact private environment name");

    bool present = true;
    parsed = (dserver_exec_transition_t){9, 10};
    CHECK(dserver_exec_transition_from_env(NULL, &parsed, &present) && !present &&
            parsed.process_identity == 0 && parsed.attempt == 0,
        "an absent environment explicitly identifies initial launch");
    const char* valid[] = {"OTHER=1", "__mldr_execx=ignore", "__mldr_exec=1:2:3", NULL};
    CHECK(dserver_exec_transition_from_env(valid, &parsed, &present) && present &&
            parsed.process_identity == 2 && parsed.attempt == 3,
        "the actual environment parser selects one exact valid carrier");
    const char* duplicate[] = {"__mldr_exec=1:2:3", "__mldr_exec=1:2:3", NULL};
    const char* malformed[] = {"__mldr_exec=1:0:3", NULL};
    const char* empty[] = {"__mldr_exec=", NULL};
    const char* const* rejected[] = {duplicate, malformed, empty};
    bool unchanged = true;
    for (size_t j = 0; j < sizeof(rejected) / sizeof(rejected[0]); ++j) {
        parsed = (dserver_exec_transition_t){9, 10}; present = true;
        if (dserver_exec_transition_from_env(rejected[j], &parsed, &present) ||
                parsed.process_identity != 9 || parsed.attempt != 10 || !present) unchanged = false;
    }
    CHECK(unchanged, "duplicate or malformed environment carriers never fall back to initial launch");
#else
    CHECK(false, "the selected historical source has no matched exec carrier contract");
#endif
}

int main(void) {
    alarm(15);
    int before = fdCount();
    privateCarrier();
    loaderReplies();
    checkoutReplies();
    CHECK(fdCount() == before, "the complete wire control restores its original descriptor count");
    printf("exec protocol transport controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
