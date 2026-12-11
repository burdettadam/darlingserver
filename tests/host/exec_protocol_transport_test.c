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
#include <sys/stat.h>
#include <unistd.h>

/* Existing generated declarations have an always_inline annotation without
 * inline, and FD-less procedures retain unused FD bookkeeping. Keep these
 * two compatibility suppressions within the actual generated code. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "rpc_hooks.h"
static long exec_receive_cloexec(int socket, struct msghdr* message) {
    long result = recvmsg(socket, message, MSG_CMSG_CLOEXEC);
    return result < 0 ? -errno : result;
}
#define dserver_rpc_hooks_receive_message_cloexec exec_receive_cloexec
#include RPC_GENERATED_SOURCE
#pragma GCC diagnostic pop
#if EXEC_PROTOCOL_V1
#include <darlingserver/exec-transition.h>
#define EXPECTED_EXEC_VERSION DSERVER_EXEC_PROTOCOL_VERSION
typedef dserver_rpc_reply_mldr_path_t MldrReply;
typedef dserver_rpc_reply_checkout_t CheckoutReply;
#else
#define EXPECTED_EXEC_VERSION 2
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
#if EXEC_STARTUP_PROTOCOL
#include <darlingserver/exec-startup.h>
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

static unsigned startupStandardMask = 7;

static void drainRequestWithPhase(int socket, dserver_callnum_t expected, unsigned descriptors,
    uint32_t startupPhase) {
    unsigned char bytes[sizeof(dserver_rpc_call_mldr_path_t) + sizeof(dserver_rpc_call_checkout_t)
#if EXEC_STARTUP_PROTOCOL
        + sizeof(dserver_rpc_call_exec_startup_t)
#endif
    ];
    char control[CMSG_SPACE(sizeof(int) * 5)] = {0};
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
    CHECK(attached == descriptors,
        "the request transfers exactly its intended descriptor references");
#if EXEC_STARTUP_PROTOCOL
    if (expected == dserver_callnum_exec_startup) {
        dserver_rpc_call_exec_startup_t call;
        if (length != (ssize_t)sizeof(call)) abort();
        memcpy(&call, bytes, sizeof(call));
        int next = 2;
        int expected_input = startupStandardMask & 1 ? next++ : -1;
        int expected_output = startupStandardMask & 2 ? next++ : -1;
        int expected_error = startupStandardMask & 4 ? next++ : -1;
        CHECK(descriptors == (unsigned)next && call.body.process_identity == UINT64_MAX - 1 &&
            call.body.exec_attempt == UINT64_MAX && call.body.image_fd == 0 &&
            call.body.environment_fd == 1 &&
            call.body.standard_input == expected_input && call.body.standard_output == expected_output &&
            call.body.standard_error == expected_error &&
            call.body.input_flags == (startupStandardMask & 1 ? DSERVER_EXEC_STANDARD_CLOEXEC : 0) &&
            call.body.output_flags == 0 &&
            call.body.error_flags == (startupStandardMask & 4 ? DSERVER_EXEC_STANDARD_CLOEXEC : 0) &&
            call.body.phase == startupPhase &&
            call.body.runtime_root_capacity == 32,
            "startup preserves fixed slots, flags and dense optional descriptor indices");
        CHECK(dserver_rpc_bounded_request_valid(expected, &call, sizeof(call), descriptors) &&
            !dserver_rpc_bounded_request_valid(expected, &call, sizeof(call) - 1, descriptors) &&
            !dserver_rpc_bounded_request_valid(expected, &call, sizeof(call), descriptors + 1),
            "the generated request validator binds exact envelope size and actual rights count");
        dserver_rpc_call_exec_startup_t invalid = call;
        invalid.body.standard_input = -2;
        CHECK(!dserver_rpc_bounded_request_valid(expected, &invalid, sizeof(invalid), descriptors),
            "optional input accepts only the canonical absent value");
        invalid = call; invalid.body.standard_error = 0;
        CHECK(!dserver_rpc_bounded_request_valid(expected, &invalid, sizeof(invalid), descriptors),
            "optional standard rights cannot reuse the image ancillary index");
        invalid = call; invalid.body.environment_fd = -1;
        CHECK(!dserver_rpc_bounded_request_valid(expected, &invalid, sizeof(invalid), descriptors),
            "optional standard slots do not make the environment descriptor optional");
        return;
    }
#else
    (void)startupPhase;
#endif
#if EXEC_CANCEL_PROTOCOL
    if (expected == dserver_callnum_exec_cancel) {
        dserver_rpc_call_exec_cancel_t call;
        if (length != (ssize_t)sizeof(call)) abort();
        memcpy(&call, bytes, sizeof(call));
        CHECK(descriptors == 0 && call.body.process_identity == UINT64_MAX - 1 &&
            call.body.exec_attempt == UINT64_MAX,
            "the cancellation request preserves both full-width identities without descriptors");
        return;
    }
#endif
    if (descriptors) {
#if EXEC_IMAGE_PROTOCOL
        if (expected == dserver_callnum_exec_checkin) {
            dserver_rpc_call_exec_checkin_t call;
            if (length != (ssize_t)sizeof(call)) abort();
            memcpy(&call, bytes, sizeof(call));
            CHECK(call.body.process_identity == 17 && call.body.exec_attempt == 19 &&
                call.body.stack_hint == UINT64_C(0x12345000) && call.body.image_fd == 0,
                "exec check-in preserves its tuple, stack hint and actual image ancillary index");
            return;
        }
#endif
        dserver_rpc_call_checkout_t call;
        if (length != (ssize_t)sizeof(call)) abort();
        memcpy(&call, bytes, sizeof(call));
        bool indices = call.body.exec_listener_pipe == 0 && call.body.executing_macho;
#if EXEC_IMAGE_PROTOCOL
        indices &= call.body.image_fd == (descriptors == 2 ? 1 : -1);
#endif
        CHECK(indices, "checkout preserves its declared request schema and ancillary indices");
    } else {
        CHECK(length == (ssize_t)sizeof(dserver_rpc_call_mldr_path_t),
            "loader protocol discovery retains the known mldr_path request schema");
    }
}

static void drainRequest(int socket, dserver_callnum_t expected, unsigned descriptors) {
    drainRequestWithPhase(socket, expected, descriptors, 0);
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
#if EXEC_IMAGE_PROTOCOL
    return dserver_rpc_checkout(fd, true, -1, attempt, identity);
#elif EXEC_PROTOCOL_V1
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
    reply.body.exec_protocol_version = EXPECTED_EXEC_VERSION;
    const size_t legacySize = offsetof(MldrReply, body.exec_protocol_version);
    uint64_t length = 77;
    uint32_t version = 88;
    queueBytes(sockets[1], &reply, sizeof(reply), false);
    int status = callMldr(&length, &version);
    CHECK(status == 0 && length == 23 && version == EXPECTED_EXEC_VERSION,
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
    char canonical[DSERVER_EXEC_TRANSITION_TEXT_SIZE];
    snprintf(canonical, sizeof(canonical), "%u:18446744073709551615:18446744073709551614", EXPECTED_EXEC_VERSION);
    memset(text, 'x', sizeof(text));
    CHECK(dserver_exec_transition_format(text, sizeof(text), &value) &&
            strcmp(text, canonical) == 0 &&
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

    char wrongVersion[64];
    snprintf(wrongVersion, sizeof(wrongVersion), "%u:1:1", EXPECTED_EXEC_VERSION == 1 ? 2 : 1);
    const char* invalid[] = {NULL, "", "1", "1:1", "1:1:", "0:1:1", wrongVersion,
        "1:0:1", "1:1:0", "01:1:1", "1:01:1", "1:+1:1", "1:-1:1",
        "1:1:1x", "1:1:1:2", "1:18446744073709551616:1",
        "1:1:18446744073709551616", " 1:1:1", "1:1:1\n"};
    bool allRejected = true;
    for (size_t j = 0; j < sizeof(invalid) / sizeof(invalid[0]); ++j) {
        parsed = (dserver_exec_transition_t){9, 10};
        const char* input = invalid[j];
        char adjusted[128];
        if (input && input != wrongVersion && input[0] == '1' && (input[1] == ':' || !input[1])) {
            snprintf(adjusted, sizeof(adjusted), "%u%s", EXPECTED_EXEC_VERSION, input + 1);
            input = adjusted;
        }
        if (dserver_exec_transition_parse(input, &parsed) ||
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
    char validEntry[96], malformedEntry[96];
    snprintf(validEntry, sizeof(validEntry), "__mldr_exec=%u:2:3", EXPECTED_EXEC_VERSION);
    snprintf(malformedEntry, sizeof(malformedEntry), "__mldr_exec=%u:0:3", EXPECTED_EXEC_VERSION);
    const char* valid[] = {"OTHER=1", "__mldr_execx=ignore", validEntry, NULL};
    CHECK(dserver_exec_transition_from_env(valid, &parsed, &present) && present &&
            parsed.process_identity == 2 && parsed.attempt == 3,
        "the actual environment parser selects one exact valid carrier");
    const char* duplicate[] = {validEntry, validEntry, NULL};
    const char* malformed[] = {malformedEntry, NULL};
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

static void privateImageCarrier(void) {
#if EXEC_IMAGE_PROTOCOL
    CHECK(DSERVER_EXEC_PROTOCOL_VERSION == 6,
        "descriptor handoff, cancellation and confirmed standard plans use matched protocol six");
    int descriptor = -1;
    char maximum[32];
    snprintf(maximum, sizeof(maximum), "%d", INT_MAX);
    CHECK(dserver_exec_image_parse("0", &descriptor) && descriptor == 0 &&
        dserver_exec_image_parse(maximum, &descriptor) && descriptor == INT_MAX,
        "the actual image parser accepts canonical FD zero and INT_MAX");
    char overflow[32];
    snprintf(overflow, sizeof(overflow), "%llu", (unsigned long long)INT_MAX + 1);
    const char* invalid[] = {NULL, "", "-1", "+1", "00", "01", " 1", "1 ", "1x", "1:2", overflow,
        "18446744073709551616"};
    bool unchanged = true;
    for (size_t index = 0; index < sizeof(invalid) / sizeof(invalid[0]); ++index) {
        descriptor = 71;
        if (dserver_exec_image_parse(invalid[index], &descriptor) || descriptor != 71) unchanged = false;
    }
    CHECK(unchanged && !dserver_exec_image_parse("1", NULL),
        "invalid or overflowing image numbers leave the caller descriptor untouched");
    char text[DSERVER_EXEC_IMAGE_TEXT_SIZE], before[sizeof(text)];
    memset(text, 'q', sizeof(text)); memcpy(before, text, sizeof(text));
    CHECK(!dserver_exec_image_format(text, strlen(maximum), INT_MAX) && !memcmp(text, before, sizeof(text)),
        "a short image-carrier buffer remains completely unchanged");
    CHECK(dserver_exec_image_format(text, strlen(maximum) + 1, INT_MAX) && !strcmp(text, maximum) &&
        text[strlen(maximum) + 1] == 'q', "the image formatter respects exact capacity and its following byte");
    memcpy(before, text, sizeof(text));
    CHECK(!dserver_exec_image_format(text, sizeof(text), -1) && !memcmp(text, before, sizeof(text)) &&
        !dserver_exec_image_format(NULL, sizeof(text), 0),
        "negative descriptors and null image destinations are rejected without publication");
    CHECK(dserver_exec_image_format(text, sizeof(text), 0) && !strcmp(text, "0"),
        "the image formatter emits a literal canonical zero");
    CHECK(dserver_exec_image_is_env("__mldr_exec_fd=0") &&
        !dserver_exec_image_is_env("__mldr_exec_fd_extra=0") &&
        !dserver_exec_image_is_env("__mldr_exec=2:1:1") &&
        !dserver_exec_image_is_env("__mldr_exec_fd") && !dserver_exec_image_is_env(NULL),
        "image environment matching cannot consume the tuple or a similarly named entry");
    bool present = true;
    descriptor = 71;
    CHECK(dserver_exec_image_from_env(NULL, &descriptor, &present) && descriptor == -1 && !present,
        "an absent image carrier is explicitly unbound");
    const char* valid[] = {"OTHER=x", "__mldr_exec_fd=0", NULL};
    CHECK(dserver_exec_image_from_env(valid, &descriptor, &present) && descriptor == 0 && present,
        "the actual image environment parser preserves descriptor zero");
    const char* duplicate[] = {"__mldr_exec_fd=0", "__mldr_exec_fd=0", NULL};
    const char* malformed[] = {"__mldr_exec_fd=-1", NULL};
    const char* empty[] = {"__mldr_exec_fd=", NULL};
    const char* const* rejected[] = {duplicate, malformed, empty};
    unchanged = true;
    for (size_t index = 0; index < sizeof(rejected) / sizeof(rejected[0]); ++index) {
        descriptor = 71; present = true;
        if (dserver_exec_image_from_env(rejected[index], &descriptor, &present) || descriptor != 71 || !present)
            unchanged = false;
    }
    CHECK(unchanged, "duplicate or malformed image carriers preserve both output fields");
#else
    CHECK(false, "the selected historical protocol has no descriptor carrier contract");
#endif
}

static void imageRequestTransfers(void) {
#if EXEC_IMAGE_PROTOCOL
    int sockets[2], listener[2], image[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets) ||
        pipe2(listener, O_CLOEXEC) || pipe2(image, O_CLOEXEC)) abort();
    hook_socket = sockets[0];
    const int before = fdCount();
    CheckoutReply reply = {0};
    reply.header.number = dserver_callnum_checkout;
    reply.body.exec_attempt = 19; reply.body.process_identity = 17;
    queueBytes(sockets[1], &reply, sizeof(reply), false);
    uint64_t attempt = 0, identity = 0;
    CHECK(dserver_rpc_checkout(listener[0], true, image[0], &attempt, &identity) == 0 &&
        attempt == 19 && identity == 17, "the actual checkout wrapper carries its two input descriptors");
    drainRequest(sockets[1], dserver_callnum_checkout, 2);
    CHECK(fdCount() == before && fcntl(listener[0], F_GETFD) == FD_CLOEXEC &&
        fcntl(image[0], F_GETFD) == FD_CLOEXEC,
        "two-descriptor checkout keeps both caller descriptions and flags unchanged");
    dserver_rpc_reply_exec_checkin_t checked = {0};
    checked.header.number = dserver_callnum_exec_checkin;
    queueBytes(sockets[1], &checked, sizeof(checked), false);
    CHECK(dserver_rpc_exec_checkin(17, 19, (void*)(uintptr_t)UINT64_C(0x12345000), image[0]) == 0,
        "the actual exec-checkin wrapper transfers the loaded source descriptor");
    drainRequest(sockets[1], dserver_callnum_exec_checkin, 1);
    CHECK(fdCount() == before && rpc_test_atomic_depth == 0 && fcntl(image[0], F_GETFD) == FD_CLOEXEC,
        "image handoff restores its native descriptors and transport atomic scope");
    for (size_t index = 0; index < 2; ++index) {
        close(listener[index]); close(image[index]); close(sockets[index]);
    }
#else
    CHECK(false, "the selected historical wrappers have no actual image-FD transfer");
#endif
}

static long failedCancellationReceive(int socket, struct msghdr* message) {
    (void)socket; (void)message;
    return -EIO;
}

static void cancellationReplies(void) {
#if EXEC_CANCEL_PROTOCOL
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets)) abort();
    hook_socket = sockets[0];
    const int before = fdCount();
    dserver_rpc_reply_exec_cancel_t reply = {0};
    reply.header.number = dserver_callnum_exec_cancel;
    for (int codeIndex = 0; codeIndex < 3; ++codeIndex) {
        const int codes[] = {0, -EBUSY, -ESTALE};
        reply.header.code = codes[codeIndex];
        queueBytes(sockets[1], &reply, sizeof(reply), false);
        CHECK(dserver_rpc_exec_cancel(UINT64_MAX - 1, UINT64_MAX) == codes[codeIndex],
            "the actual cancellation wrapper preserves acknowledgement and server refusal results");
        drainRequest(sockets[1], dserver_callnum_exec_cancel, 0);
    }
    reply.header.code = 0;
    queueBytes(sockets[1], &reply, sizeof(reply) - 1, false);
    CHECK(dserver_rpc_exec_cancel(UINT64_MAX - 1, UINT64_MAX) == HOOK_COMM_ERROR,
        "a truncated cancellation reply cannot acknowledge retirement");
    drainRequest(sockets[1], dserver_callnum_exec_cancel, 0);
    unsigned char oversized[sizeof(reply) + 1] = {0};
    memcpy(oversized, &reply, sizeof(reply));
    queueBytes(sockets[1], oversized, sizeof(oversized), false);
    CHECK(dserver_rpc_exec_cancel(UINT64_MAX - 1, UINT64_MAX) == HOOK_COMM_ERROR,
        "an oversized cancellation reply cannot acknowledge retirement");
    drainRequest(sockets[1], dserver_callnum_exec_cancel, 0);
    queueBytes(sockets[1], &reply, sizeof(reply), true);
    CHECK(dserver_rpc_exec_cancel(UINT64_MAX - 1, UINT64_MAX) == HOOK_BAD_MESSAGE && fdCount() == before,
        "an unexpected cancellation-reply descriptor is rejected and closed");
    drainRequest(sockets[1], dserver_callnum_exec_cancel, 0);
    rpc_test_receive = failedCancellationReceive;
    int result = dserver_rpc_exec_cancel(UINT64_MAX - 1, UINT64_MAX);
    rpc_test_receive = NULL;
    CHECK(result == -EIO, "a lost cancellation reply retains the transport failure instead of claiming acknowledgement");
    drainRequest(sockets[1], dserver_callnum_exec_cancel, 0);
    CHECK(fdCount() == before && rpc_test_atomic_depth == 0,
        "every cancellation reply path restores descriptors and the transport atomic scope");
    close(sockets[0]); close(sockets[1]);
#else
    CHECK(false, "the selected historical wrappers lack acknowledged exact-attempt cancellation");
#endif
}

static void environmentFraming(void) {
#if EXEC_STARTUP_PROTOCOL
    /* Independent literal bytes pin the specified little-endian ENV1 framing,
     * including one empty entry between two ordinary environment strings. */
    const uint8_t blob[] = {'E', 'N', 'V', '1', 1, 0, 0, 0, 3, 0, 0, 0, 9, 0, 0, 0,
        'A', '=', '1', 0, 0, 'B', '=', '2', 0};
    dserver_exec_environment_layout_t layout = {0};
    CHECK(dserver_exec_environment_validate(blob, sizeof(blob), &layout) &&
        layout.count == 3 && layout.string_bytes == 9 && layout.blob_size == 25 &&
        layout.storage_size == 57,
        "ENV1 validates literal little-endian framing, empty entries and x86_64 pointer accounting");
    uint8_t encoded[DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE + 1];
    memset(encoded, 0xa5, sizeof(encoded));
    CHECK(dserver_exec_environment_encode(encoded, sizeof(encoded) - 1, 3, 9) &&
        !memcmp(encoded, blob, sizeof(encoded) - 1) && encoded[sizeof(encoded) - 1] == 0xa5,
        "the environment header encoder matches the literal framing without touching its next byte");
    uint8_t before[sizeof(encoded)];
    memcpy(before, encoded, sizeof(encoded));
    CHECK(!dserver_exec_environment_encode(encoded, DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE - 1, 3, 9) &&
        !memcmp(encoded, before, sizeof(encoded)), "a short environment header output remains untouched");

    bool rejected = true;
    for (unsigned variant = 0; variant < 7; ++variant) {
        uint8_t malformed[sizeof(blob) + 1];
        memcpy(malformed, blob, sizeof(blob));
        malformed[sizeof(blob)] = 0;
        size_t size = sizeof(blob);
        switch (variant) {
            case 0: malformed[0] = 'X'; break;
            case 1: malformed[4] = 2; break;
            case 2: malformed[8] = 2; break;
            case 3: malformed[12] = 8; break;
            case 4: malformed[sizeof(blob) - 1] = 'x'; break;
            case 5: --size; break;
            case 6: ++size; break;
        }
        layout = (dserver_exec_environment_layout_t){7, 11, 13, 17};
        if (dserver_exec_environment_validate(malformed, size, &layout) ||
            layout.count != 7 || layout.string_bytes != 11 || layout.blob_size != 13 ||
            layout.storage_size != 17) rejected = false;
    }
    CHECK(rejected, "malformed, truncated, unterminated and non-exhaustive ENV1 inputs preserve layout outputs");
    CHECK(dserver_exec_environment_measure(1, DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT - 32, &layout) &&
        layout.storage_size == DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT &&
        !dserver_exec_environment_measure(1, DSERVER_EXEC_ENVIRONMENT_STORAGE_LIMIT - 31, &layout) &&
        !dserver_exec_environment_measure(DSERVER_EXEC_ENVIRONMENT_COUNT_LIMIT + 1,
            DSERVER_EXEC_ENVIRONMENT_COUNT_LIMIT + 1, &layout) &&
        !dserver_exec_environment_measure(1, UINT32_MAX, &layout),
        "environment storage includes the header and terminating pointer and rejects every oversized boundary");
    CHECK(dserver_exec_environment_measure(DSERVER_EXEC_ENVIRONMENT_COUNT_LIMIT,
        DSERVER_EXEC_ENVIRONMENT_COUNT_LIMIT, &layout) &&
        !dserver_exec_environment_measure(0, 1, &layout) &&
        dserver_exec_environment_encode(encoded, sizeof(encoded), 0, 0) &&
        dserver_exec_environment_validate(encoded, DSERVER_EXEC_ENVIRONMENT_HEADER_SIZE, &layout) &&
        layout.count == 0 && layout.storage_size == 24,
        "the entry-count boundary and empty environment retain exact count and pointer semantics");

    const char* environment[] = {"A=1", DSERVER_EXEC_ENVIRONMENT_ENV_PREFIX "17", NULL};
    const char* duplicate[] = {environment[1], environment[1], NULL};
    int descriptor = -1;
    bool present = false;
    CHECK(dserver_exec_environment_from_env(environment, &descriptor, &present) &&
        present && descriptor == 17 &&
        !dserver_exec_environment_from_env(duplicate, &descriptor, &present) &&
        present && descriptor == 17,
        "the environment descriptor carrier is canonical and duplicate rejection preserves outputs");
    CHECK(dserver_exec_startup_root_valid((const uint8_t*)"/", 1) &&
        dserver_exec_startup_root_valid((const uint8_t*)"/native/runtime", 15),
        "startup roots admit the native root and canonical absolute component paths");
    const char* invalid[] = {"", "relative", "//native", "/native/", "/./native", "/a/../native"};
    rejected = true;
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        if (dserver_exec_startup_root_valid((const uint8_t*)invalid[i], strlen(invalid[i]))) rejected = false;
    const uint8_t embedded[] = {'/', 'a', 0, 'b'};
    CHECK(rejected && !dserver_exec_startup_root_valid(embedded, sizeof(embedded)) &&
        !dserver_exec_startup_root_valid((const uint8_t*)"/", DSERVER_EXEC_STARTUP_ROOT_CAPACITY),
        "startup roots reject ambiguous components, embedded terminators and over-capacity lengths");
#else
    CHECK(false, "the selected historical source lacks the bounded ENV1 startup contract");
#endif
}

static void startupReplies(void) {
#if EXEC_STARTUP_PROTOCOL
    int sockets[2], image[2], environment[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets) ||
        pipe2(image, O_CLOEXEC) || pipe2(environment, O_CLOEXEC)) abort();
    hook_socket = sockets[0];
    const int before = fdCount();
    dserver_rpc_reply_exec_startup_t reply = {0};
    reply.header.number = dserver_callnum_exec_startup;
    reply.body.contract_version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION;
    reply.body.disposition = dserver_exec_startup_ordinary_restore;
    reply.body.runtime_root_length = 15;
    memcpy(reply.body.runtime_root, "/native/runtime", 15);
    reply.body.plan_input = reply.body.plan_output = reply.body.plan_error = -1;
    uint8_t root[32];
    uint32_t version, disposition, length, planKind = 0, planMask = 0;
    int plan[3] = {-1, -1, -1};
    for (startupStandardMask = 0; startupStandardMask < 8; ++startupStandardMask)
    for (uint32_t phase = dserver_exec_startup_bind; phase <= dserver_exec_startup_confirm; ++phase) {
        memset(root, 0xa5, sizeof(root));
        version = disposition = length = 77;
        queueBytes(sockets[1], &reply, sizeof(reply), false);
        int code = dserver_rpc_exec_startup(UINT64_MAX - 1, UINT64_MAX, image[0], environment[0],
            (startupStandardMask & 1) ? image[1] : -1,
            (startupStandardMask & 2) ? environment[1] : -1,
            (startupStandardMask & 4) ? image[1] : -1,
            (startupStandardMask & 1) ? DSERVER_EXEC_STANDARD_CLOEXEC : 0, 0,
            (startupStandardMask & 4) ? DSERVER_EXEC_STANDARD_CLOEXEC : 0,
            phase, sizeof(root), &version, &disposition, &length, root, &planKind, &planMask, &plan[0], &plan[1], &plan[2]);
        CHECK(code == 0 && version == DSERVER_EXEC_STARTUP_CONTRACT_VERSION && disposition == dserver_exec_startup_ordinary_restore &&
            length == 15 && !memcmp(root, "/native/runtime", length) && root[length] == 0xa5 &&
            planKind == 0 && planMask == 0 && plan[0] == -1 && plan[1] == -1 && plan[2] == -1,
            "all startup phases carry the counted root and canonical absent optional plan");
        drainRequestWithPhase(sockets[1], dserver_callnum_exec_startup,
            2 + !!(startupStandardMask & 1) + !!(startupStandardMask & 2) + !!(startupStandardMask & 4), phase);
    }

    startupStandardMask = 5;
    for (unsigned variant = 0; variant < 6; ++variant) {
        dserver_rpc_reply_exec_startup_t invalid = reply;
        /* Exceed both possible receive-union members, including alignment
         * padding, to exercise native datagram truncation deterministically. */
        uint8_t oversized[sizeof(reply) + sizeof(dserver_s2c_call_t) + 1];
        const void* bytes = &invalid;
        size_t size = sizeof(invalid);
        int expected = HOOK_BAD_MESSAGE;
        bool attached = false;
        switch (variant) {
            case 0: --size; expected = HOOK_COMM_ERROR; break;
            case 1:
                memset(oversized, 0, sizeof(oversized));
                memcpy(oversized, &reply, sizeof(reply));
                bytes = oversized; size = sizeof(oversized); break;
            case 2: invalid.body.runtime_root_length = sizeof(root) + 1; break;
            case 3: attached = true; break;
            case 4:
                invalid.header.code = -ESTALE;
                memset(&invalid.body, 0, sizeof(invalid.body));
                invalid.body.plan_input = invalid.body.plan_output = invalid.body.plan_error = -1;
                expected = -ESTALE; break;
            case 5: invalid.body.runtime_root_length = DSERVER_EXEC_STARTUP_ROOT_CAPACITY + 1; break;
        }
        memset(root, 0xa5, sizeof(root));
        uint8_t original[sizeof(root)];
        memcpy(original, root, sizeof(root));
        version = 71; disposition = 72; length = 73;
        queueBytes(sockets[1], bytes, size, attached);
        int code = dserver_rpc_exec_startup(UINT64_MAX - 1, UINT64_MAX, image[0], environment[0],
            (startupStandardMask & 1) ? image[1] : -1,
            (startupStandardMask & 2) ? environment[1] : -1,
            (startupStandardMask & 4) ? image[1] : -1,
            (startupStandardMask & 1) ? DSERVER_EXEC_STANDARD_CLOEXEC : 0, 0,
            (startupStandardMask & 4) ? DSERVER_EXEC_STANDARD_CLOEXEC : 0,
            dserver_exec_startup_admit, sizeof(root), &version, &disposition, &length, root, &planKind, &planMask, &plan[0], &plan[1], &plan[2]);
        CHECK(code == expected && version == 71 && disposition == 72 && length == 73 &&
            !memcmp(root, original, sizeof(root)) && fdCount() == before,
            "startup reply refusal preserves every output and retires unexpected received descriptors");
        drainRequestWithPhase(sockets[1], dserver_callnum_exec_startup, 4, dserver_exec_startup_admit);
    }
    CHECK(dserver_rpc_exec_startup(1, 2, -1, environment[0], -1, -1, -1, 0, 0, 0, dserver_exec_startup_bind,
            sizeof(root), &version, &disposition, &length, root, &planKind, &planMask, &plan[0], &plan[1], &plan[2]) == HOOK_BAD_MESSAGE &&
        dserver_rpc_exec_startup(1, 2, image[0], -1, -1, -1, -1, 0, 0, 0, dserver_exec_startup_bind,
            sizeof(root), &version, &disposition, &length, root, &planKind, &planMask, &plan[0], &plan[1], &plan[2]) == HOOK_BAD_MESSAGE &&
        dserver_rpc_exec_startup(1, 2, image[0], environment[0], -1, -1, -1, 0, 0, 0, dserver_exec_startup_bind,
            DSERVER_EXEC_STARTUP_ROOT_CAPACITY + 1, &version, &disposition, &length, root, &planKind, &planMask, &plan[0], &plan[1], &plan[2]) == HOOK_BAD_MESSAGE &&
        dserver_rpc_exec_startup(1, 2, image[0], environment[0], -1, -1, -1, 0, 0, 0, dserver_exec_startup_bind,
            sizeof(root), &version, &disposition, &length, NULL, &planKind, &planMask, &plan[0], &plan[1], &plan[2]) == HOOK_BAD_MESSAGE,
        "invalid startup input descriptors and reply capacities are refused before sending");
    CHECK(dserver_rpc_exec_startup(1, 2, image[0], environment[0], -2, -1, -1, 0, 0, 0,
            dserver_exec_startup_bind, sizeof(root), &version, &disposition, &length, root, &planKind, &planMask, &plan[0], &plan[1], &plan[2]) == HOOK_BAD_MESSAGE,
        "a negative optional value other than minus one refuses before transport");
    CHECK(dserver_exec_standard_descriptor_valid(-1, 0) &&
        dserver_exec_standard_descriptor_valid(0, DSERVER_EXEC_STANDARD_CLOEXEC) &&
        !dserver_exec_standard_descriptor_valid(-2, 0) &&
        !dserver_exec_standard_descriptor_valid(-1, DSERVER_EXEC_STANDARD_CLOEXEC) &&
        !dserver_exec_standard_descriptor_valid(0, 2),
        "standard-slot shapes distinguish absent objects and portable close-on-exec flags");
    uint8_t untouched;
    CHECK(recv(sockets[1], &untouched, sizeof(untouched), MSG_DONTWAIT) < 0 && errno == EAGAIN &&
        fdCount() == before && rpc_test_atomic_depth == 0 &&
        fcntl(image[0], F_GETFD) == FD_CLOEXEC && fcntl(environment[0], F_GETFD) == FD_CLOEXEC,
        "startup transfers borrow both descriptors and restore native flags, counts and transport scope");
    for (size_t i = 0; i < 2; ++i) { close(image[i]); close(environment[i]); close(sockets[i]); }
#else
    CHECK(false, "the selected historical wrappers lack the two-phase startup RPC");
#endif
}

#if EXEC_STARTUP_PROTOCOL
static void queuePlan(int socket, const dserver_rpc_reply_exec_startup_t* reply,
    const int* rights, size_t count) {
    if (count > 4) abort();
    char control[CMSG_SPACE(sizeof(int) * 4)] = {0};
    struct iovec payload = {(void*)reply, sizeof(*reply)};
    struct msghdr message = {.msg_iov = &payload, .msg_iovlen = 1};
    if (count) {
        message.msg_control = control;
        message.msg_controllen = CMSG_SPACE(sizeof(int) * count);
        struct cmsghdr* header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int) * count);
        memcpy(CMSG_DATA(header), rights, sizeof(int) * count);
    }
    if (sendmsg(socket, &message, 0) != (ssize_t)sizeof(*reply)) abort();
}

static int callStartupPlan(int image, int environment, uint8_t* root,
    uint32_t* version, uint32_t* disposition, uint32_t* length,
    uint32_t* kind, uint32_t* mask, int* input, int* output, int* error) {
    return dserver_rpc_exec_startup(UINT64_MAX - 1, UINT64_MAX, image, environment,
        -1, -1, -1, 0, 0, 0, dserver_exec_startup_admit, 32,
        version, disposition, length, root, kind, mask, input, output, error);
}

static void startupPlanReplies(void) {
    int sockets[2], pipes[6];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets)) abort();
    for (unsigned index = 0; index < 3; ++index) if (pipe2(pipes + index * 2, O_CLOEXEC)) abort();
    hook_socket = sockets[0]; startupStandardMask = 0;
    const int before = fdCount();
    dserver_rpc_reply_exec_startup_t reply = {0};
    reply.header.number = dserver_callnum_exec_startup;
    reply.body.contract_version = DSERVER_EXEC_STARTUP_CONTRACT_VERSION;
    reply.body.disposition = dserver_exec_startup_ordinary_restore;
    reply.body.runtime_root_length = 1; reply.body.runtime_root[0] = '/';
    reply.body.standard_plan_kind = dserver_exec_standard_plan_preserve;
    uint8_t root[32]; uint32_t version = 0, disposition = 0, length = 0, kind = 0, mask = 0;
    int plan[3];
    for (unsigned selected = 0; selected < 8; ++selected) {
        reply.body.standard_plan_mask = selected;
        int rights[3], indices[3], count = 0;
        for (unsigned index = 0; index < 3; ++index) {
            indices[index] = (selected & (1U << index)) ? count++ : -1;
            if (indices[index] >= 0) rights[indices[index]] = pipes[index * 2];
            plan[index] = -77;
        }
        reply.body.plan_input = indices[0]; reply.body.plan_output = indices[1]; reply.body.plan_error = indices[2];
        queuePlan(sockets[1], &reply, rights, count);
        int code = callStartupPlan(pipes[0], pipes[2], root, &version, &disposition, &length,
            &kind, &mask, &plan[0], &plan[1], &plan[2]);
        bool valid = !code && kind == dserver_exec_standard_plan_preserve && mask == selected;
        for (unsigned index = 0; index < 3; ++index) {
            if (!(selected & (1U << index))) { valid &= plan[index] == -1; continue; }
            struct stat expected, actual;
            valid &= plan[index] >= 0 && !fstat(pipes[index * 2], &expected) && !fstat(plan[index], &actual) &&
                expected.st_dev == actual.st_dev && expected.st_ino == actual.st_ino &&
                fcntl(plan[index], F_GETFD) == FD_CLOEXEC;
            if (plan[index] >= 0) close(plan[index]);
        }
        CHECK(valid && fdCount() == before, "all optional reply masks preserve fixed slots and atomically CLOEXEC-owned rights");
        drainRequestWithPhase(sockets[1], dserver_callnum_exec_startup, 2, dserver_exec_startup_admit);
    }
    for (unsigned variant = 0; variant < 6; ++variant) {
        dserver_rpc_reply_exec_startup_t invalid = reply;
        invalid.body.plan_input = invalid.body.plan_output = invalid.body.plan_error = -1;
        int rights[4] = {pipes[0], pipes[2], pipes[4], pipes[0]}; size_t count = 0;
        switch (variant) {
            case 0: invalid.body.plan_input = 0; break;
            case 1: count = 1; break;
            case 2: invalid.body.plan_input = invalid.body.plan_output = 0; count = 2; break;
            case 3: invalid.body.plan_input = 1; invalid.body.plan_output = 0; count = 2; break;
            case 4: invalid.body.plan_input = -2; break;
            case 5: invalid.header.code = -ESTALE; count = 1; break;
        }
        version = disposition = length = kind = mask = 77;
        plan[0] = plan[1] = plan[2] = -77; memset(root, 0xa5, sizeof(root));
        queuePlan(sockets[1], &invalid, rights, count);
        int code = callStartupPlan(pipes[0], pipes[2], root, &version, &disposition, &length,
            &kind, &mask, &plan[0], &plan[1], &plan[2]);
        bool unchanged = true; for (unsigned i = 0; i < sizeof(root); ++i) unchanged &= root[i] == 0xa5;
        CHECK(code == HOOK_BAD_MESSAGE && version == 77 && disposition == 77 && length == 77 && kind == 77 && mask == 77 &&
            plan[0] == -77 && plan[1] == -77 && plan[2] == -77 && unchanged && fdCount() == before,
            "noncanonical optional reply indices/counts refuse atomically and retire all received owners");
        drainRequestWithPhase(sockets[1], dserver_callnum_exec_startup, 2, dserver_exec_startup_admit);
    }
    CHECK(callStartupPlan(pipes[0], pipes[2], root, &version, &disposition, &length,
        &kind, &mask, &plan[0], &plan[0], &plan[2]) == HOOK_BAD_MESSAGE,
        "aliased plan output storage refuses before transmitting an ownership-losing reply");
    uint8_t byte;
    CHECK(recv(sockets[1], &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN && fdCount() == before,
        "optional plan controls leave no queued request or leaked descriptor");
    for (unsigned i = 0; i < 6; ++i) close(pipes[i]);
    close(sockets[0]); close(sockets[1]);
}
#endif

int main(void) {
    alarm(15);
    int before = fdCount();
    privateCarrier();
    privateImageCarrier();
    loaderReplies();
    checkoutReplies();
    imageRequestTransfers();
    cancellationReplies();
    environmentFraming();
    startupReplies();
#if EXEC_STARTUP_PROTOCOL
    startupPlanReplies();
#endif
    CHECK(fdCount() == before, "the complete wire control restores its original descriptor count");
    printf("exec protocol transport controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
