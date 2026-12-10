/* Actual generated client wrappers and validators, using Linux datagrams and
 * SCM_RIGHTS. The reply peer is a transport fixture, not a Darling Server. */
#define _GNU_SOURCE 1
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <darlingserver/readonly-filesystem-protocol.h>
#include <darlingserver/recorded-regular-stat.h>
#include <darlingserver/recorded-statfs.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "rpc_hooks.h"
#ifndef READONLY_TEST_NO_CLOEXEC
static long readonly_test_receive_cloexec(int socket, struct msghdr* message) {
    if (rpc_test_receive) return rpc_test_receive(socket, message);
    long result = recvmsg(socket, message, MSG_CMSG_CLOEXEC);
    return result < 0 ? -errno : result;
}
#define dserver_rpc_hooks_receive_message_cloexec readonly_test_receive_cloexec
#endif
#include RPC_GENERATED_SOURCE
#pragma GCC diagnostic pop

int hook_socket = -1;
static unsigned checks, failures, sent_calls, pushed_replies;
#define CHECK(condition, label) do { ++checks; int okay = !!(condition); failures += !okay; \
    printf("%s: %s\n", okay ? "PASS" : "FAIL", label); } while (0)
static void require(int condition, const char* label) {
    if (!condition) { fprintf(stderr, "BLOCKED: %s: %s\n", label, strerror(errno)); exit(2); }
}
static unsigned fd_count(void) {
    DIR* directory = opendir("/proc/self/fd");
    require(directory != NULL, "open fd inventory");
    unsigned count = 0;
    while (readdir(directory)) ++count;
    closedir(directory);
    return count;
}
static int same_object(int first, int second) {
    struct stat left, right;
    return first >= 0 && second >= 0 && !fstat(first, &left) && !fstat(second, &right) &&
        left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}
struct peer { int sockets[2], pipe[2]; };
static struct peer peer_create(void) {
    struct peer peer;
    require(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, peer.sockets) &&
        !pipe2(peer.pipe, O_CLOEXEC | O_NONBLOCK), "create native transport objects");
    hook_socket = peer.sockets[0];
    return peer;
}
static void peer_close(struct peer* peer) {
    close(peer->sockets[0]); close(peer->sockets[1]);
    close(peer->pipe[0]); close(peer->pipe[1]); hook_socket = -1;
}
static void queue_bytes(struct peer* peer, const void* bytes, size_t size,
        const int* descriptors, unsigned count) {
    unsigned char control[CMSG_SPACE(4 * sizeof(int))] = {0};
    struct iovec vector = {(void*)bytes, size};
    struct msghdr message = {0};
    message.msg_iov = &vector; message.msg_iovlen = 1;
    if (count) {
        require(count <= 4, "bounded fixture ancillary count");
        message.msg_control = control; message.msg_controllen = CMSG_SPACE(count * sizeof(int));
        struct cmsghdr* ancillary = CMSG_FIRSTHDR(&message);
        ancillary->cmsg_level = SOL_SOCKET; ancillary->cmsg_type = SCM_RIGHTS;
        ancillary->cmsg_len = CMSG_LEN(count * sizeof(int));
        memcpy(CMSG_DATA(ancillary), descriptors, count * sizeof(int));
    }
    require(sendmsg(peer->sockets[1], &message, 0) == (ssize_t)size, "queue exact native reply");
}
static void drain_request(struct peer* peer, dserver_callnum_t number,
        uint64_t offset, uint64_t requested) {
    unsigned char bytes[DSERVER_RPC_CALL_MAX_LENGTH];
    unsigned char control[CMSG_SPACE(2 * sizeof(int))];
    struct iovec vector = {bytes, sizeof(bytes)};
    struct msghdr message = {0};
    message.msg_iov = &vector; message.msg_iovlen = 1;
    message.msg_control = control; message.msg_controllen = sizeof(control);
    ssize_t size = recvmsg(peer->sockets[1], &message, MSG_CMSG_CLOEXEC);
    require(size >= (ssize_t)sizeof(dserver_rpc_callhdr_t), "receive generated native request");
    int descriptors[sizeof(control) / sizeof(int)]; size_t count;
    require(dserver_rpc_collect_received_fds(&message, sizeof(control), descriptors, &count),
        "decode generated native request ancillary data");
    dserver_rpc_callhdr_t header;
    memcpy(&header, bytes, sizeof(header));
    CHECK(header.number == number && header.pid == getpid() && header.tid == getpid() &&
        dserver_rpc_bounded_request_valid(number, bytes, (size_t)size, count),
        "generated request has exact identity fields, envelope, indices and initialized padding");
    if (number == dserver_callnum_readonly_filesystem_open) {
        dserver_rpc_call_readonly_filesystem_open_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.path_length == 2 && !memcmp(request.body.path, "/x", 2) && count == 0,
            "open carries only its bounded inline path and no native descriptor");
    } else if (number == dserver_callnum_readonly_filesystem_open_policy) {
        dserver_rpc_call_readonly_filesystem_open_policy_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.path_length == 2 && !memcmp(request.body.path, "/x", 2) && count == 0 &&
            request.body.final_symlink == requested,
            "policy open carries a bounded path and explicit final-component policy without descriptor import");
    } else if (number == dserver_callnum_readonly_filesystem_regular_path_stat) {
        dserver_rpc_call_readonly_filesystem_regular_path_stat_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.path_length == 2 && !memcmp(request.body.path, "/x", 2) && count == 0,
            "path stat carries bounded inline text and no descriptor rights");
    } else if (number == dserver_callnum_readonly_filesystem_path_stat) {
        dserver_rpc_call_readonly_filesystem_path_stat_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.path_length == 2 && !memcmp(request.body.path, "/x", 2) && count == 0 &&
            request.body.final_symlink == requested, "typed stat carries inline path and policy without descriptor rights");
    } else if (number == dserver_callnum_readonly_filesystem_path_stat_dispatch) {
        dserver_rpc_call_readonly_filesystem_path_stat_dispatch_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.path_length == 2 && !memcmp(request.body.path, "/x", 2) && count == 0 &&
            request.body.final_symlink == requested, "namespace dispatch carries one inline path and policy without rights");
    } else if (number == dserver_callnum_readonly_filesystem_path_stat_cwd) {
        dserver_rpc_call_readonly_filesystem_path_stat_cwd_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.path_length == 2 && !memcmp(request.body.path, "x/", 2) && count == 0 &&
            request.body.final_symlink == requested, "cwd stat retains relative text and policy without rights");
    } else if (number == dserver_callnum_readonly_filesystem_cwd) {
        dserver_rpc_call_readonly_filesystem_cwd_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.operation == requested && count == 0 &&
            (requested == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR ? request.body.path_length == 0 :
             request.body.path_length == 2 && !memcmp(request.body.path, "/x", 2)),
            "cwd request carries operation and bounded text without descriptor rights");
    } else if (number == dserver_callnum_readonly_filesystem_read_at) {
        dserver_rpc_call_readonly_filesystem_read_at_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.offset == offset && request.body.requested_count == requested && count == 1 &&
            same_object(descriptors[0], peer->pipe[1]) &&
            (fcntl(descriptors[0], F_GETFL) & O_ACCMODE) == O_WRONLY,
            "read transfers the actual borrowed writer and preserves its explicit offset and count");
        CHECK(fcntl(peer->pipe[1], F_GETFD) >= 0,
            "the generated client retains ownership of its borrowed input writer");
    } else if (number == dserver_callnum_readonly_filesystem_read_guest) {
        dserver_rpc_call_readonly_filesystem_read_guest_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.destination == UINT64_C(0x1234000001) && request.body.requested == requested &&
            request.body.operation == DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL && request.body.offset == (int64_t)offset &&
            count == 1 && same_object(descriptors[0], peer->pipe[1]),
            "guest delivery transports wide destination count and offset with one owned descriptor capture");
    } else if (number == dserver_callnum_readonly_filesystem_readv_guest) {
        dserver_rpc_call_readonly_filesystem_readv_guest_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.vector_count == 1024 && request.body.slice0_length == 4096 &&
            request.body.slice1_length == 4096 && request.body.slice2_length == 4096 && request.body.slice3_length == 4096 &&
            count == 1 && same_object(descriptors[0], peer->pipe[1]),
            "one native request carries the complete 1024-vector snapshot through four bounded slices");
    } else if (number == dserver_callnum_readonly_filesystem_directory_read) {
        dserver_rpc_call_readonly_filesystem_directory_read_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(request.body.destination == UINT64_C(0x1234000001) &&
            request.body.base_address == UINT64_C(0x2345000003) && request.body.requested == requested &&
            request.body.layout == offset && count == 1 && same_object(descriptors[0], peer->pipe[1]) &&
            fcntl(peer->pipe[1], F_GETFD) >= 0,
            "directory read packs two wide guest addresses, requested bytes and ABI with one borrowed descriptor capture");
    } else if (number == dserver_callnum_readonly_filesystem_directory_seek) {
        dserver_rpc_call_readonly_filesystem_directory_seek_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK((uint64_t)request.body.offset == offset && request.body.origin == requested &&
            count == 1 && same_object(descriptors[0], peer->pipe[1]) && fcntl(peer->pipe[1], F_GETFD) >= 0,
            "directory seek transports an opaque wide cookie and explicit origin without replacing its captured object");
    } else if (number == dserver_callnum_readonly_filesystem_statfs_path) {
        dserver_rpc_call_readonly_filesystem_statfs_path_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(count == 0 && request.body.path_length == 2 && !memcmp(request.body.path, "x/", 2) &&
            request.body.type_capacity == requested && request.body.mount_capacity == 1024 && request.body.source_capacity == 1024,
            "statfs path transports relative text and three distinct output capacities without descriptor rights");
    } else if (number == dserver_callnum_readonly_filesystem_statfs_descriptor) {
        dserver_rpc_call_readonly_filesystem_statfs_descriptor_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(count == 1 && same_object(descriptors[0], peer->pipe[1]) && fcntl(peer->pipe[1], F_GETFD) >= 0 &&
            request.body.type_capacity == requested && request.body.mount_capacity == 1024 && request.body.source_capacity == 1024,
            "statfs descriptor transports one captured object and independently bounded logical-name capacities");
    } else if (number == dserver_callnum_readonly_filesystem_open_path) {
        dserver_rpc_call_readonly_filesystem_open_path_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(count == 0 && request.body.path_length == 2 && !memcmp(request.body.path, "/x", 2) &&
            request.body.final_symlink == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT &&
            request.body.open_options == requested,
            "typed path open packs its options and final policy without a descriptor import");
    } else if (number == dserver_callnum_readonly_filesystem_open_at) {
        dserver_rpc_call_readonly_filesystem_open_at_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(count == 1 && same_object(descriptors[0], peer->pipe[1]) &&
            request.body.directory == 0 && request.body.path_length == 2 && !memcmp(request.body.path, "x/", 2) &&
            request.body.final_symlink == DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT &&
            request.body.open_options == requested && fcntl(peer->pipe[1], F_GETFD) >= 0,
            "typed relative open borrows one real anchor and preserves options without closing the caller slot");
    } else if (number == dserver_callnum_readonly_filesystem_stat_at) {
        dserver_rpc_call_readonly_filesystem_stat_at_t request;
        memcpy(&request, bytes, sizeof(request));
        CHECK(count == 1 && same_object(descriptors[0], peer->pipe[1]) &&
            request.body.path_length == 2 && !memcmp(request.body.path, "x/", 2) &&
            request.body.final_symlink == requested && fcntl(peer->pipe[1], F_GETFD) >= 0,
            "typed relative stat packs one captured anchor bounded name and final policy");
    } else if (number == dserver_callnum_native_pipe_create) {
        CHECK(count == 0 && size == sizeof(dserver_rpc_call_native_pipe_create_t),
            "native pipe creation carries no descriptor import or claimed pipe identity");
    } else if (number == dserver_callnum_readonly_filesystem_readlink_path ||
            number == dserver_callnum_readonly_filesystem_readlink_at) {
        uint32_t length, wanted; const uint8_t* path;
        dserver_rpc_call_readonly_filesystem_readlink_path_t plain;
        dserver_rpc_call_readonly_filesystem_readlink_at_t relative;
        const int at = number == dserver_callnum_readonly_filesystem_readlink_at;
        if (at) { memcpy(&relative, bytes, sizeof(relative)); length = relative.body.path_length;
            path = relative.body.path; wanted = relative.body.requested_count; }
        else { memcpy(&plain, bytes, sizeof(plain)); length = plain.body.path_length;
            path = plain.body.path; wanted = plain.body.requested_count; }
        CHECK(length == 2 && !memcmp(path, "/x", 2) && wanted == requested && count == (unsigned)at &&
            (!at || same_object(descriptors[0], peer->pipe[1])),
            "readlink carries exact count/text and only its optional captured directory");
    } else if (number == dserver_callnum_readonly_filesystem_access_path ||
            number == dserver_callnum_readonly_filesystem_access_at) {
        uint32_t length, mode, basis, policy; const uint8_t* path;
        dserver_rpc_call_readonly_filesystem_access_path_t plain;
        dserver_rpc_call_readonly_filesystem_access_at_t relative;
        const int at = number == dserver_callnum_readonly_filesystem_access_at;
        if (at) { memcpy(&relative, bytes, sizeof(relative)); length = relative.body.path_length;
            path = relative.body.path; mode = relative.body.mode; basis = relative.body.credential_basis; policy = relative.body.final_symlink; }
        else { memcpy(&plain, bytes, sizeof(plain)); length = plain.body.path_length;
            path = plain.body.path; mode = plain.body.mode; basis = plain.body.credential_basis; policy = plain.body.final_symlink; }
        CHECK(length == 2 && !memcmp(path, "/x", 2) && mode == 4 && basis == 1 && policy == 2 &&
            count == (unsigned)at && (!at || same_object(descriptors[0], peer->pipe[1])),
            "access carries explicit basis/final policy and only its optional captured directory");
    } else if (number != dserver_callnum_readonly_filesystem_status) {
        CHECK(count == 1 && same_object(descriptors[0], peer->pipe[1]) &&
            fcntl(peer->pipe[1], F_GETFD) >= 0,
            "the next-slice request borrows the same captured object without closing the input alias");
        if (number == dserver_callnum_readonly_filesystem_read) {
            dserver_rpc_call_readonly_filesystem_read_t request;
            memcpy(&request, bytes, sizeof(request));
            CHECK(request.body.requested_count == requested,
                "sequential read carries a bounded count without a client-owned cursor");
        } else if (number == dserver_callnum_readonly_filesystem_seek) {
            dserver_rpc_call_readonly_filesystem_seek_t request;
            memcpy(&request, bytes, sizeof(request));
            CHECK((uint64_t)request.body.offset == offset && request.body.origin == requested,
                "seek preserves its signed displacement and explicit origin");
        } else if (number == dserver_callnum_readonly_filesystem_set_flags) {
            dserver_rpc_call_readonly_filesystem_set_flags_t request;
            memcpy(&request, bytes, sizeof(request));
            CHECK(request.body.flags == requested, "set-flags carries its private status mask unchanged");
        } else if (number == dserver_callnum_readonly_filesystem_descriptor_cwd) {
            dserver_rpc_call_readonly_filesystem_descriptor_cwd_t request;
            memcpy(&request, bytes, sizeof(request));
            CHECK(request.body.operation == requested, "descriptor cwd preserves its process or thread operation");
        } else if (number == dserver_callnum_readonly_filesystem_descriptor_path) {
            dserver_rpc_call_readonly_filesystem_descriptor_path_t request;
            memcpy(&request, bytes, sizeof(request));
            CHECK(request.body.capacity == requested, "descriptor path sends the explicit bounded output capacity");
        } else if (number == dserver_callnum_readonly_filesystem_descriptor_flags) {
            dserver_rpc_call_readonly_filesystem_descriptor_flags_t request;
            memcpy(&request, bytes, sizeof(request));
            CHECK(request.body.operation == offset && request.body.flags == requested,
                "typed flags preserve operation and shared status input independently");
        }
    }
    dserver_rpc_close_received_fds(descriptors, count);
    CHECK(rpc_test_atomic_depth == 0, "every completed wrapper restores its atomic scope");
}
static int open_call(int* writer, uint32_t* kind, uint64_t* size) {
    return dserver_rpc_readonly_filesystem_open(2, (const uint8_t*)"/x", writer,
        kind, NULL, NULL, NULL, size, NULL, NULL);
}
static int open_policy_call(uint32_t policy, int* writer, uint32_t* kind, uint64_t* size) {
    return dserver_rpc_readonly_filesystem_open_policy(2, (const uint8_t*)"/x", policy, writer,
        kind, NULL, NULL, NULL, size, NULL, NULL);
}
static dserver_rpc_reply_readonly_filesystem_open_t open_reply(int code) {
    dserver_rpc_reply_readonly_filesystem_open_t reply;
    memset(&reply, 0, sizeof(reply));
    reply.header.number = dserver_callnum_readonly_filesystem_open;
    reply.header.code = code; reply.body.writer = code ? -1 : 0;
    if (!code) {
        reply.body.kind = DSERVER_READONLY_FILESYSTEM_KIND_REGULAR;
        reply.body.uid = 31; reply.body.gid = 47; reply.body.mode = 04750;
        reply.body.size = 77; reply.body.links = 3; reply.body.content_revision = 99;
    }
    return reply;
}
static dserver_rpc_reply_readonly_filesystem_read_at_t read_reply(int code, uint32_t count) {
    dserver_rpc_reply_readonly_filesystem_read_at_t reply;
    memset(&reply, 0, sizeof(reply));
    reply.header.number = dserver_callnum_readonly_filesystem_read_at;
    reply.header.code = code; reply.body.actual_count = count;
    for (uint32_t index = 0; index < count && index < sizeof(reply.body.data); ++index)
        reply.body.data[index] = (uint8_t)(index * 29U + 7U);
    return reply;
}
static void status_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_status_t reply = {0};
    reply.header.number = dserver_callnum_readonly_filesystem_status;
    reply.body.protocol_version = DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION;
    reply.body.path_capacity = DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY;
    reply.body.read_limit = DSERVER_READONLY_FILESYSTEM_READ_LIMIT;
    reply.body.capabilities = DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    uint32_t version = 91, path = 92, read = 93, capabilities = 94;
    CHECK(dserver_rpc_readonly_filesystem_status(&version, &path, &read, &capabilities) == 0 &&
        version == 1 && path == 4096 && read == 4096 && capabilities == 131071,
        "status publishes the version and bounded transport capabilities");
    drain_request(&peer, dserver_callnum_readonly_filesystem_status, 0, 0);
    memset(&reply.body, 0, sizeof(reply.body)); reply.header.code = -ENXIO;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_status(&version, &path, &read, &capabilities) == -ENXIO &&
        version == 1 && path == 4096 && read == 4096 && capabilities == 131071,
        "an operation refusal preserves all status output fields");
    drain_request(&peer, dserver_callnum_readonly_filesystem_status, 0, 0);
    reply.body.capabilities = 1;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_status(&version, &path, &read, &capabilities) == HOOK_BAD_MESSAGE && capabilities == 131071,
        "a status error carrying nonzero capability data is malformed and unpublished");
    drain_request(&peer, dserver_callnum_readonly_filesystem_status, 0, 0);
    CHECK(DSERVER_READONLY_FILESYSTEM_CAPABILITIES == 131071 &&
        DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_ENUMERATION == 524288 &&
        (DSERVER_READONLY_FILESYSTEM_DELIVERY_CAPABILITIES | DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS |
         DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_ENUMERATION) == 1048575 &&
        DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT == 65536,
        "enumeration adds a separate capability and bounded batch without changing the historical base mask");
    peer_close(&peer);
}
static void open_controls(void) {
    struct peer peer = peer_create();
    const unsigned before = fd_count();
    dserver_rpc_reply_readonly_filesystem_open_t reply = open_reply(0);
    queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
    int writer = -71; uint32_t kind = 72, uid = 73, gid = 74, mode = 75;
    uint64_t size = 76, links = 77, revision = 78;
    CHECK(dserver_rpc_readonly_filesystem_open(2, (const uint8_t*)"/x", &writer,
        &kind, &uid, &gid, &mode, &size, &links, &revision) == 0 &&
        same_object(writer, peer.pipe[1]) && (fcntl(writer, F_GETFL) & O_ACCMODE) == O_WRONLY &&
        (fcntl(writer, F_GETFD) & FD_CLOEXEC) != 0 &&
        kind == 1 && uid == 31 && gid == 47 && mode == 04750 && size == 77 && links == 3 && revision == 99,
        "a successful open publishes one atomically CLOEXEC inert writer and exact recorded metadata");
    drain_request(&peer, dserver_callnum_readonly_filesystem_open, 0, 0);
    close(writer);
    queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
    CHECK(open_call(NULL, &kind, &size) == 0 && fd_count() == before,
        "an ignored output writer is closed rather than leaked");
    drain_request(&peer, dserver_callnum_readonly_filesystem_open, 0, 0);
    reply = open_reply(-EACCES);
    writer = -71; kind = 72; size = 76;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(open_call(&writer, &kind, &size) == -EACCES && writer == -71 && kind == 72 && size == 76,
        "a canonical open error leaves the caller writer and metadata unchanged");
    drain_request(&peer, dserver_callnum_readonly_filesystem_open, 0, 0);
    peer_close(&peer);
}
static void malformed_open_controls(void) {
    for (unsigned scenario = 0; scenario < 11; ++scenario) {
        struct peer peer = peer_create(); const unsigned before = fd_count();
        dserver_rpc_reply_readonly_filesystem_open_t reply = open_reply(0);
        unsigned descriptors = 1; size_t bytes = sizeof(reply);
        switch (scenario) {
        case 0: descriptors = 0; break;
        case 1: reply.body.writer = -1; break;
        case 2: reply.body.writer = -2; break;
        case 3: reply.body.writer = 1; break;
        case 4: descriptors = 2; break;
        case 5: reply.header.code = -EPERM; break;
        case 6: reply.header.code = 1; break;
        case 7: --bytes; break;
        case 8: reply.header.number = dserver_callnum_readonly_filesystem_status; break;
        case 9:
            ((unsigned char*)&reply.body)[offsetof(dserver_reply_readonly_filesystem_open_t, size) - 1] = 1;
            break;
        case 10: reply = open_reply(-EPERM); reply.body.kind = 1; descriptors = 0; break;
        }
        const int input[] = {peer.pipe[1], peer.pipe[0]};
        queue_bytes(&peer, &reply, bytes, input, descriptors);
        int writer = -71; uint32_t kind = 72; uint64_t size = 76;
        const int code = open_call(&writer, &kind, &size);
        CHECK((code == HOOK_BAD_MESSAGE || code == HOOK_COMM_ERROR) &&
            writer == -71 && kind == 72 && size == 76 && fd_count() == before,
            "malformed open shape, padding, status or rights closes every received FD without publishing outputs");
        drain_request(&peer, dserver_callnum_readonly_filesystem_open, 0, 0);
        peer_close(&peer);
    }
}
static void open_policy_controls(void) {
    /* The appended call deliberately reuses the complete owned reply tuple. */
    _Static_assert(sizeof(dserver_rpc_reply_readonly_filesystem_open_policy_t) ==
        sizeof(dserver_rpc_reply_readonly_filesystem_open_t), "open reply layout");
    struct peer peer = peer_create(); const unsigned before = fd_count();
    for (uint32_t policy = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
            policy <= DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT; ++policy) {
        dserver_rpc_reply_readonly_filesystem_open_t reply = open_reply(0);
        reply.header.number = dserver_callnum_readonly_filesystem_open_policy;
        queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
        int writer = -71; uint32_t kind = 72; uint64_t size = 76;
        CHECK(open_policy_call(policy, &writer, &kind, &size) == 0 && kind == 1 && size == 77 &&
            same_object(writer, peer.pipe[1]) && (fcntl(writer, F_GETFD) & FD_CLOEXEC),
            "each policy open adopts one atomically CLOEXEC writer and the validated recorded tuple");
        drain_request(&peer, dserver_callnum_readonly_filesystem_open_policy, 0, policy);
        close(writer);
    }
    dserver_rpc_reply_readonly_filesystem_open_t reply = open_reply(-ELOOP);
    reply.header.number = dserver_callnum_readonly_filesystem_open_policy;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    int writer = -71; uint32_t kind = 72; uint64_t size = 76;
    CHECK(open_policy_call(DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &writer, &kind, &size) == -ELOOP &&
        writer == -71 && kind == 72 && size == 76 && fd_count() == before,
        "a final-link refusal preserves every caller output and owns no received descriptor");
    drain_request(&peer, dserver_callnum_readonly_filesystem_open_policy, 0, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT);
    reply = open_reply(0); reply.header.number = dserver_callnum_readonly_filesystem_open_policy;
    reply.body.writer = 1;
    queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
    CHECK(open_policy_call(DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &writer, &kind, &size) == HOOK_BAD_MESSAGE &&
        writer == -71 && kind == 72 && size == 76 && fd_count() == before,
        "a malformed policy reply closes its received writer without publishing metadata or ownership");
    drain_request(&peer, dserver_callnum_readonly_filesystem_open_policy, 0, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT);
    peer_close(&peer);
}
static dserver_rpc_reply_native_pipe_create_t pipe_reply(int code) {
    dserver_rpc_reply_native_pipe_create_t reply = {0};
    reply.header.number = dserver_callnum_native_pipe_create; reply.header.code = code;
    reply.body.reader = code ? -1 : 0; reply.body.writer = code ? -1 : 1;
    return reply;
}
static void native_pipe_controls(void) {
    struct peer peer = peer_create(); const unsigned before = fd_count();
    dserver_rpc_reply_native_pipe_create_t reply = pipe_reply(0);
    queue_bytes(&peer, &reply, sizeof(reply), peer.pipe, 2);
    int reader = -71, writer = -72;
    CHECK(dserver_rpc_native_pipe_create(&reader, &writer) == 0 && reader != writer &&
        same_object(reader, peer.pipe[0]) && same_object(writer, peer.pipe[1]) &&
        (fcntl(reader, F_GETFD) & FD_CLOEXEC) && (fcntl(writer, F_GETFD) & FD_CLOEXEC) &&
        (fcntl(reader, F_GETFL) & O_ACCMODE) == O_RDONLY && (fcntl(writer, F_GETFL) & O_ACCMODE) == O_WRONLY,
        "pipe creation publishes both validated atomically CLOEXEC endpoint owners together");
    drain_request(&peer, dserver_callnum_native_pipe_create, 0, 0); close(reader); close(writer);
    for (unsigned keep = 0; keep < 3; ++keep) {
        queue_bytes(&peer, &reply, sizeof(reply), peer.pipe, 2); reader = writer = -71;
        CHECK(dserver_rpc_native_pipe_create(keep == 1 ? &reader : NULL, keep == 2 ? &writer : NULL) == 0 &&
            fd_count() == before + (keep != 0), "ignored pipe endpoint outputs close their received owners");
        drain_request(&peer, dserver_callnum_native_pipe_create, 0, 0);
        if (keep == 1) close(reader);
        if (keep == 2) close(writer);
    }
    reply = pipe_reply(-EMFILE); queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    reader = -71; writer = -72;
    CHECK(dserver_rpc_native_pipe_create(&reader, &writer) == -EMFILE && reader == -71 && writer == -72 && fd_count() == before,
        "capacity refusal publishes neither endpoint and preserves both existing output values");
    drain_request(&peer, dserver_callnum_native_pipe_create, 0, 0);
    CHECK(dserver_rpc_native_pipe_create(&reader, &reader) == HOOK_BAD_MESSAGE && reader == -71 && fd_count() == before,
        "overlapping descriptor outputs are refused locally without losing an owner");
    char byte;
    CHECK(recv(peer.sockets[1], &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN,
        "overlapping descriptor output refusal sends no request");
    peer_close(&peer);
}
static void malformed_native_pipe_controls(void) {
    for (unsigned scenario = 0; scenario < 12; ++scenario) {
        struct peer peer = peer_create(); const unsigned before = fd_count();
        dserver_rpc_reply_native_pipe_create_t reply = pipe_reply(0);
        unsigned count = 2; size_t length = sizeof(reply);
        switch (scenario) {
        case 0: count = 0; break;
        case 1: count = 1; break;
        case 2: count = 3; break;
        case 3: reply.body.writer = 0; break;
        case 4: reply.body.reader = -1; break;
        case 5: reply.body.writer = 2; break;
        case 6: reply.body.reader = 1; reply.body.writer = 0; break;
        case 7: reply.header.code = -EPERM; break;
        case 8: reply.header.code = 1; break;
        case 9: --length; break;
        case 10: reply.header.number = dserver_callnum_readonly_filesystem_status; break;
        case 11: reply = pipe_reply(-EMFILE); reply.body.reader = 0; count = 0; break;
        }
        const int inputs[] = {peer.pipe[0], peer.pipe[1], peer.pipe[1]};
        queue_bytes(&peer, &reply, length, inputs, count);
        int reader = -71, writer = -72;
        int code = dserver_rpc_native_pipe_create(&reader, &writer);
        CHECK((code == HOOK_BAD_MESSAGE || code == HOOK_COMM_ERROR) && reader == -71 && writer == -72 && fd_count() == before,
            "missing extra duplicate-index malformed or refused rights preserve both pipe outputs and close all received FDs");
        drain_request(&peer, dserver_callnum_native_pipe_create, 0, 0);
        peer_close(&peer);
    }
}
static void read_controls(void) {
    struct peer peer = peer_create();
    const unsigned before = fd_count();
    const uint64_t offset = UINT64_C(0x1122334455667788);
    dserver_rpc_reply_readonly_filesystem_read_at_t reply = read_reply(0, 3);
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    uint8_t output[20]; memset(output, 0xa5, sizeof(output)); uint32_t count = 71;
    CHECK(dserver_rpc_readonly_filesystem_read_at(peer.pipe[1], offset, 7, &count, output + 4) == 0 &&
        count == 3 && !memcmp(output + 4, reply.body.data, 3) &&
        output[3] == 0xa5 && output[7] == 0xa5 && output[10] == 0xa5,
        "read-at copies only its validated byte count and preserves the caller's surrounding storage");
    drain_request(&peer, dserver_callnum_readonly_filesystem_read_at, offset, 7);
    reply = read_reply(0, 0); queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_read_at(peer.pipe[1], UINT64_MAX, 0, &count, NULL) == 0 && count == 0,
        "zero-byte read permits a null byte destination without changing the explicit offset");
    drain_request(&peer, dserver_callnum_readonly_filesystem_read_at, UINT64_MAX, 0);
    reply = read_reply(0, 4096); queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    uint8_t full[4098]; memset(full, 0xa5, sizeof(full));
    CHECK(dserver_rpc_readonly_filesystem_read_at(peer.pipe[1], 0, 4096, &count, full + 1) == 0 &&
        count == 4096 && !memcmp(full + 1, reply.body.data, 4096) && full[0] == 0xa5 && full[4097] == 0xa5,
        "the full 4096-byte reply fits its declared caller capacity exactly");
    drain_request(&peer, dserver_callnum_readonly_filesystem_read_at, 0, 4096);
    reply = read_reply(-EBADF, 0); queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    count = 71; memset(output, 0xa5, sizeof(output));
    CHECK(dserver_rpc_readonly_filesystem_read_at(peer.pipe[1], 8, 7, &count, output) == -EBADF &&
        count == 71 && output[0] == 0xa5 && output[19] == 0xa5,
        "a canonical read refusal preserves its output count and bytes");
    drain_request(&peer, dserver_callnum_readonly_filesystem_read_at, 8, 7);
    CHECK(fd_count() == before, "read wrappers and the native peer retire all received duplicates");
    peer_close(&peer);
}
static void malformed_read_controls(void) {
    for (unsigned scenario = 0; scenario < 9; ++scenario) {
        struct peer peer = peer_create(); const unsigned before = fd_count();
        dserver_rpc_reply_readonly_filesystem_read_at_t reply = read_reply(0, 3);
        unsigned descriptors = 0; size_t bytes = sizeof(reply);
        switch (scenario) {
        case 0: reply.body.actual_count = 4097; break;
        case 1: reply = read_reply(0, 8); break;
        case 2: reply.body.data[3] = 1; break;
        case 3: reply.header.code = -EPERM; break;
        case 4: reply = read_reply(-EPERM, 0); reply.body.data[4095] = 1; break;
        case 5: reply.header.code = 1; break;
        case 6: descriptors = 1; break;
        case 7: --bytes; break;
        case 8: reply.header.number = dserver_callnum_readonly_filesystem_open; break;
        }
        queue_bytes(&peer, &reply, bytes, &peer.pipe[1], descriptors);
        uint8_t output[9]; memset(output, 0xa5, sizeof(output)); uint32_t count = 71;
        const int code = dserver_rpc_readonly_filesystem_read_at(peer.pipe[1], 8, 7, &count, output + 1);
        unsigned unchanged = count == 71;
        for (unsigned index = 0; index < sizeof(output); ++index) unchanged &= output[index] == 0xa5;
        CHECK((code == HOOK_BAD_MESSAGE || code == HOOK_COMM_ERROR) && unchanged,
            "malformed read length, tail, status, envelope or ancillary rights cannot modify any caller output");
        drain_request(&peer, dserver_callnum_readonly_filesystem_read_at, 8, 7);
        CHECK(fd_count() == before && fcntl(peer.pipe[1], F_GETFD) >= 0,
            "malformed read cleanup closes received rights and keeps the caller's borrowed writer");
        peer_close(&peer);
    }
}
static void sequential_read_controls(void) {
    struct peer peer = peer_create();
    const unsigned before = fd_count();
    for (unsigned scenario = 0; scenario < 9; ++scenario) {
        dserver_rpc_reply_readonly_filesystem_read_t reply = {0};
        reply.header.number = dserver_callnum_readonly_filesystem_read;
        reply.body.actual_count = 3; memcpy(reply.body.data, "abc", 3);
        unsigned descriptors = 0; size_t bytes = sizeof(reply);
        int expected = HOOK_BAD_MESSAGE;
        switch (scenario) {
        case 0: expected = 0; break;
        case 1: reply.body.actual_count = 0; memset(reply.body.data, 0, sizeof(reply.body.data)); expected = 0; break;
        case 2: reply.header.code = -EBADF; memset(&reply.body, 0, sizeof(reply.body)); expected = -EBADF; break;
        case 3: reply.body.actual_count = 8; break;
        case 4: reply.body.data[3] = 1; break;
        case 5: reply.header.code = -EIO; break;
        case 6: descriptors = 1; break;
        case 7: --bytes; expected = HOOK_COMM_ERROR; break;
        case 8: reply.header.number = dserver_callnum_readonly_filesystem_read_at; expected = HOOK_COMM_ERROR; break;
        }
        queue_bytes(&peer, &reply, bytes, &peer.pipe[1], descriptors);
        uint8_t output[9]; memset(output, 0xa5, sizeof(output)); uint32_t count = 71;
        int code = dserver_rpc_readonly_filesystem_read(peer.pipe[1], 7, &count, output + 1);
        CHECK(code == expected && (code ? count == 71 : count == reply.body.actual_count),
            "sequential-read replies validate shape and operation status before publishing the count");
        unsigned preserved = output[0] == 0xa5 && output[8] == 0xa5;
        for (unsigned index = 1; index <= 7; ++index)
            preserved &= output[index] == ((!code && index <= reply.body.actual_count) ? reply.body.data[index - 1] : 0xa5);
        CHECK(preserved, "sequential-read delivery touches only fully validated returned bytes");
        drain_request(&peer, dserver_callnum_readonly_filesystem_read, 0, 7);
        CHECK(fd_count() == before, "sequential reply errors retire all unexpected received descriptors");
    }
    peer_close(&peer);
}
static void owned_pipe_route_controls(void) {
    struct peer peer = peer_create();
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
        dserver_rpc_reply_readonly_filesystem_classify_owned_pipe_t reply = {0};
        reply.header.number = dserver_callnum_readonly_filesystem_classify_owned_pipe;
        reply.header.code = scenario == 2 ? -EBADF : 0;
        if (scenario != 2) {
            reply.body.route = DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE;
            reply.body.access = scenario == 0 ? DSERVER_READONLY_FILESYSTEM_ACCESS_READ : DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE;
        }
        queue_bytes(&peer, &reply, sizeof(reply), scenario == 3 ? peer.pipe : NULL, scenario == 3 ? 1 : 0);
        uint32_t route = 71, access = 72;
        const unsigned before = fd_count();
        const int code = dserver_rpc_readonly_filesystem_classify_owned_pipe(peer.pipe[1], &route, &access);
        const int expected = scenario == 3 ? HOOK_BAD_MESSAGE : reply.header.code;
        CHECK(code == expected && route == (code ? 71 : reply.body.route) && access == (code ? 72 : reply.body.access),
            "typed pipe route and direction publish together only after complete successful reply validation");
        drain_request(&peer, dserver_callnum_readonly_filesystem_classify_owned_pipe, 0, 0);
        CHECK(fd_count() == before, "typed pipe reply does not retain unexpected descriptor rights");
    }
    peer_close(&peer);
}

static void route_and_seek_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_classify_t classification = {0};
    classification.header.number = dserver_callnum_readonly_filesystem_classify;
    for (unsigned scenario = 0; scenario < 3; ++scenario) {
        classification.header.code = scenario == 2 ? -EBADF : 0;
        classification.body.route = scenario == 1 ? DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED : DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
        queue_bytes(&peer, &classification, sizeof(classification), NULL, 0);
        uint32_t route = 73;
        int code = dserver_rpc_readonly_filesystem_classify(peer.pipe[1], &route);
        CHECK(code == classification.header.code && route == (code ? 73 : classification.body.route),
            "native routing is an explicit successful result; a classification error leaves the route unpublished");
        drain_request(&peer, dserver_callnum_readonly_filesystem_classify, 0, 0);
    }
    classification.header.code = -EBADF; classification.body.route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    queue_bytes(&peer, &classification, sizeof(classification), NULL, 0);
    uint32_t route = 73;
    CHECK(dserver_rpc_readonly_filesystem_classify(peer.pipe[1], &route) == HOOK_BAD_MESSAGE && route == 73,
        "a classification refusal cannot carry a contradictory successful route");
    drain_request(&peer, dserver_callnum_readonly_filesystem_classify, 0, 0);
    dserver_rpc_reply_readonly_filesystem_seek_t seek = {0};
    seek.header.number = dserver_callnum_readonly_filesystem_seek;
    seek.body.new_offset = UINT64_C(0x123456789);
    queue_bytes(&peer, &seek, sizeof(seek), NULL, 0);
    uint64_t offset = 71;
    CHECK(dserver_rpc_readonly_filesystem_seek(peer.pipe[1], -23, DSERVER_READONLY_FILESYSTEM_SEEK_END, &offset) == 0 &&
        offset == seek.body.new_offset, "seek returns the server's committed shared offset without client arithmetic");
    drain_request(&peer, dserver_callnum_readonly_filesystem_seek, (uint64_t)-23, DSERVER_READONLY_FILESYSTEM_SEEK_END);
    seek.header.code = -EINVAL; seek.body.new_offset = 0;
    queue_bytes(&peer, &seek, sizeof(seek), NULL, 0);
    offset = 71;
    CHECK(dserver_rpc_readonly_filesystem_seek(peer.pipe[1], INT64_MIN, UINT32_MAX, &offset) == -EINVAL && offset == 71,
        "a seek operation refusal preserves the previous caller offset");
    drain_request(&peer, dserver_callnum_readonly_filesystem_seek, (uint64_t)INT64_MIN, UINT32_MAX);
    seek.body.new_offset = 19;
    queue_bytes(&peer, &seek, sizeof(seek), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_seek(peer.pipe[1], 0, DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT, &offset) == HOOK_BAD_MESSAGE && offset == 71,
        "a malformed seek error cannot publish an uncommitted offset");
    drain_request(&peer, dserver_callnum_readonly_filesystem_seek, 0, DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT);
    peer_close(&peer);
}
static void description_and_flags_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_describe_t reply = {0};
    reply.header.number = dserver_callnum_readonly_filesystem_describe;
    reply.body.kind = 1; reply.body.uid = 31; reply.body.gid = 47; reply.body.mode = 04750;
    reply.body.size = 77; reply.body.links = 3; reply.body.content_revision = 99;
    reply.body.offset = 12; reply.body.access = DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
    reply.body.flags = DSERVER_READONLY_FILESYSTEM_FLAG_APPEND;
    uint32_t kind = 71, uid = 72, gid = 73, mode = 74, access = 75, flags = 76;
    uint64_t size = 81, links = 82, revision = 83, offset = 84;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_describe(peer.pipe[1], &kind, &uid, &gid, &mode,
        &size, &links, &revision, &offset, &access, &flags) == 0 && kind == 1 && uid == 31 && gid == 47 &&
        mode == 04750 && size == 77 && links == 3 && revision == 99 && offset == 12 && access == 1 && flags == 1,
        "description status publishes the recorded tuple, shared cursor and private access/flag values together");
    drain_request(&peer, dserver_callnum_readonly_filesystem_describe, 0, 0);
    reply.header.code = -ESTALE; memset(&reply.body, 0, sizeof(reply.body));
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_describe(peer.pipe[1], &kind, &uid, &gid, &mode,
        &size, &links, &revision, &offset, &access, &flags) == -ESTALE && kind == 1 && uid == 31 && gid == 47 &&
        mode == 04750 && size == 77 && links == 3 && revision == 99 && offset == 12 && access == 1 && flags == 1,
        "a description refusal preserves the entire prior caller tuple");
    drain_request(&peer, dserver_callnum_readonly_filesystem_describe, 0, 0);
    reply.body.flags = 1; queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_describe(peer.pipe[1], NULL, NULL, NULL, NULL,
        NULL, NULL, NULL, NULL, NULL, &flags) == HOOK_BAD_MESSAGE && flags == 1,
        "nonzero description data in an error is rejected before output publication");
    drain_request(&peer, dserver_callnum_readonly_filesystem_describe, 0, 0);
    dserver_rpc_reply_readonly_filesystem_set_flags_t set = {0};
    set.header.number = dserver_callnum_readonly_filesystem_set_flags;
    queue_bytes(&peer, &set, sizeof(set), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_set_flags(peer.pipe[1], DSERVER_READONLY_FILESYSTEM_FLAG_APPEND) == 0,
        "set-flags confirms one server operation without reporting per-descriptor CLOEXEC");
    drain_request(&peer, dserver_callnum_readonly_filesystem_set_flags, 0, DSERVER_READONLY_FILESYSTEM_FLAG_APPEND);
    set.header.code = -EINVAL; queue_bytes(&peer, &set, sizeof(set), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_set_flags(peer.pipe[1], UINT32_MAX) == -EINVAL,
        "unimplemented shared flag masks retain their terminal operation error");
    drain_request(&peer, dserver_callnum_readonly_filesystem_set_flags, 0, UINT32_MAX);
    peer_close(&peer);
}
static int stat_call(int writer, struct darling_recorded_regular_stat* values) {
    return dserver_rpc_readonly_filesystem_regular_stat(writer, &values->present, &values->device, &values->inode,
        &values->links, &values->size, &values->blocks512,
        &values->block_size, &values->uid, &values->gid,
        &values->permissions, &values->flags, &values->generation,
        &values->access.seconds, &values->access.nanoseconds, &values->modification.seconds,
        &values->modification.nanoseconds, &values->change.seconds, &values->change.nanoseconds,
        &values->birth.seconds, &values->birth.nanoseconds);
}

static int path_stat_call(struct darling_recorded_regular_stat* values) {
    return dserver_rpc_readonly_filesystem_regular_path_stat(2, (const uint8_t*)"/x", &values->present, &values->device, &values->inode,
        &values->links, &values->size, &values->blocks512,
        &values->block_size, &values->uid, &values->gid,
        &values->permissions, &values->flags, &values->generation,
        &values->access.seconds, &values->access.nanoseconds,
        &values->modification.seconds, &values->modification.nanoseconds,
        &values->change.seconds, &values->change.nanoseconds,
        &values->birth.seconds, &values->birth.nanoseconds);
}

static int typed_path_stat_call(uint32_t policy, struct darling_recorded_path_stat* result) {
    struct darling_recorded_regular_stat* values = &result->fields;
    return dserver_rpc_readonly_filesystem_path_stat(2, (const uint8_t*)"/x", policy,
        &result->kind, &values->present, &values->device, &values->inode,
        &values->links, &values->size, &values->blocks512, &values->block_size,
        &values->uid, &values->gid, &values->permissions, &values->flags, &values->generation,
        &values->access.seconds, &values->access.nanoseconds, &values->modification.seconds,
        &values->modification.nanoseconds, &values->change.seconds, &values->change.nanoseconds,
        &values->birth.seconds, &values->birth.nanoseconds);
}

static int dispatched_path_stat_call(uint32_t policy, uint32_t* route, struct darling_recorded_path_stat* result) {
    struct darling_recorded_regular_stat* values = &result->fields;
    return dserver_rpc_readonly_filesystem_path_stat_dispatch(2, (const uint8_t*)"/x", policy,
        route, &result->kind, &values->present, &values->device, &values->inode,
        &values->links, &values->size, &values->blocks512, &values->block_size,
        &values->uid, &values->gid, &values->permissions, &values->flags, &values->generation,
        &values->access.seconds, &values->access.nanoseconds, &values->modification.seconds,
        &values->modification.nanoseconds, &values->change.seconds, &values->change.nanoseconds,
        &values->birth.seconds, &values->birth.nanoseconds);
}

static void typed_path_stat_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_path_stat_t reply = {0};
    reply.header.number = dserver_callnum_readonly_filesystem_path_stat;
    reply.body.present = DARLING_RECORDED_STAT_BASE;
    reply.body.device = 301; reply.body.inode = 99; reply.body.links = 2;
    reply.body.uid = 999; reply.body.gid = 888; reply.body.block_size = 4096;
    struct darling_recorded_path_stat result = {0};
    const uint32_t policy = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
    for (uint32_t kind = DARLING_RECORDED_KIND_REGULAR; kind <= DARLING_RECORDED_KIND_SYMLINK; ++kind) {
        reply.body.kind = kind;
        queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
        CHECK(typed_path_stat_call(policy, &result) == 0 && result.kind == kind &&
            result.fields.inode == 99 && darling_recorded_path_stat_valid_transport(&result),
            "typed path stat preserves explicit kind and common fields");
        drain_request(&peer, dserver_callnum_readonly_filesystem_path_stat, 0, policy);
    }
    unsigned char prior[sizeof(result)]; memcpy(prior, &result, sizeof(result));
    dserver_rpc_reply_readonly_filesystem_path_stat_t error = {0};
    error.header.number = dserver_callnum_readonly_filesystem_path_stat;
    error.header.code = -ELOOP;
    queue_bytes(&peer, &error, sizeof(error), NULL, 0);
    CHECK(typed_path_stat_call(policy, &result) == -ELOOP && !memcmp(&result, prior, sizeof(result)),
        "typed path stat failure preserves caller output");
    drain_request(&peer, dserver_callnum_readonly_filesystem_path_stat, 0, policy);
    peer_close(&peer);
}

static void dispatched_path_stat_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_path_stat_dispatch_t reply = {0};
    reply.header.number = dserver_callnum_readonly_filesystem_path_stat_dispatch;
    struct darling_recorded_path_stat result = {0};
    uint32_t route = 99;
    const uint32_t policy = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dispatched_path_stat_call(policy, &route, &result) == 0 &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE && result.kind == 0 && result.fields.present == 0,
        "positive native dispatch transports an explicit route and empty metadata");
    drain_request(&peer, dserver_callnum_readonly_filesystem_path_stat_dispatch, 0, policy);
    reply.body.route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    reply.body.kind = DARLING_RECORDED_KIND_SYMLINK; reply.body.present = DARLING_RECORDED_STAT_BASE;
    reply.body.device = 301; reply.body.inode = 99; reply.body.links = 1; reply.body.block_size = 4096;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dispatched_path_stat_call(policy, &route, &result) == 0 &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED && result.kind == DARLING_RECORDED_KIND_SYMLINK &&
        result.fields.inode == 99, "managed route and typed metadata publish together");
    drain_request(&peer, dserver_callnum_readonly_filesystem_path_stat_dispatch, 0, policy);
    unsigned char prior[sizeof(result)]; memcpy(prior, &result, sizeof(result));
    dserver_rpc_reply_readonly_filesystem_path_stat_dispatch_t error = {0};
    error.header.number = dserver_callnum_readonly_filesystem_path_stat_dispatch; error.header.code = -ENOENT;
    queue_bytes(&peer, &error, sizeof(error), NULL, 0);
    CHECK(dispatched_path_stat_call(policy, &route, &result) == -ENOENT &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED && !memcmp(&result, prior, sizeof(result)),
        "managed missing path cannot publish a fallback route or replacement metadata");
    drain_request(&peer, dserver_callnum_readonly_filesystem_path_stat_dispatch, 0, policy);
    queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
    CHECK(dispatched_path_stat_call(policy, &route, &result) == HOOK_BAD_MESSAGE &&
        route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED && !memcmp(&result, prior, sizeof(result)),
        "unexpected descriptor rights preserve both route and metadata");
    drain_request(&peer, dserver_callnum_readonly_filesystem_path_stat_dispatch, 0, policy);
    peer_close(&peer);
}

static int cwd_path_stat_call(uint32_t* route, struct darling_recorded_path_stat* result) {
    struct darling_recorded_regular_stat* values = &result->fields;
    return dserver_rpc_readonly_filesystem_path_stat_cwd(2, (const uint8_t*)"x/",
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, route, &result->kind,
        &values->present, &values->device, &values->inode, &values->links, &values->size,
        &values->blocks512, &values->block_size, &values->uid, &values->gid,
        &values->permissions, &values->flags, &values->generation,
        &values->access.seconds, &values->access.nanoseconds, &values->modification.seconds,
        &values->modification.nanoseconds, &values->change.seconds, &values->change.nanoseconds,
        &values->birth.seconds, &values->birth.nanoseconds);
}
static void cwd_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_cwd_t reply = {0};
    reply.header.number = dserver_callnum_readonly_filesystem_cwd;
    reply.body.route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    uint32_t route = 97;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_cwd(DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR,
        2, (const uint8_t*)"/x", &route) == 0 && route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED,
        "cwd transport returns the explicit managed route");
    drain_request(&peer, dserver_callnum_readonly_filesystem_cwd, 0, DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR);
    reply.body.route = DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_cwd(DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR,
        0, NULL, &route) == 0 && route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE,
        "thread-clear transport accepts an empty inline path and explicit native route");
    drain_request(&peer, dserver_callnum_readonly_filesystem_cwd, 0, DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR);
    reply.header.code = -EACCES; reply.body.route = 0; route = 97;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_cwd(DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR,
        2, (const uint8_t*)"/x", &route) == -EACCES && route == 97,
        "cwd refusal preserves the caller route and never manufactures native success");
    drain_request(&peer, dserver_callnum_readonly_filesystem_cwd, 0, DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR);
    reply.header.code = 0; reply.body.route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    queue_bytes(&peer, &reply, offsetof(dserver_rpc_reply_readonly_filesystem_cwd_t, body) + sizeof(reply.body) - 1, NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_cwd(DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR,
        0, NULL, &route) == HOOK_COMM_ERROR && route == 97,
        "short cwd reply is terminal and leaves the route unchanged");
    drain_request(&peer, dserver_callnum_readonly_filesystem_cwd, 0, DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR);

    dserver_rpc_reply_readonly_filesystem_path_stat_cwd_t stat = {0};
    stat.header.number = dserver_callnum_readonly_filesystem_path_stat_cwd;
    stat.body.route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    stat.body.kind = DARLING_RECORDED_KIND_DIRECTORY; stat.body.inode = 99;
    struct darling_recorded_path_stat values = {0};
    queue_bytes(&peer, &stat, sizeof(stat), NULL, 0);
    CHECK(cwd_path_stat_call(&route, &values) == 0 && route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        values.kind == DARLING_RECORDED_KIND_DIRECTORY && values.fields.inode == 99,
        "cwd-aware stat has its own call number and publishes route with the typed tuple");
    drain_request(&peer, dserver_callnum_readonly_filesystem_path_stat_cwd, 0,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW);
    stat.header.code = -ENOENT; memset(&stat.body, 0, sizeof(stat.body));
    queue_bytes(&peer, &stat, sizeof(stat), NULL, 0);
    CHECK(cwd_path_stat_call(&route, &values) == -ENOENT && route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        values.kind == DARLING_RECORDED_KIND_DIRECTORY && values.fields.inode == 99,
        "cwd-aware stat error preserves all prior outputs");
    drain_request(&peer, dserver_callnum_readonly_filesystem_path_stat_cwd, 0,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW);
    peer_close(&peer);
}

static void regular_path_stat_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_regular_path_stat_t reply = {0};
    reply.header.number = dserver_callnum_readonly_filesystem_regular_path_stat;
    reply.body.present = DARLING_RECORDED_STAT_BASE;
    reply.body.device = 301; reply.body.inode = 99; reply.body.links = 1;
    reply.body.uid = 999; reply.body.gid = 888; reply.body.block_size = 4096;
    struct darling_recorded_regular_stat result = {0};
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(path_stat_call(&result) == 0 && result.device == 301 && result.inode == 99 &&
        result.uid == 999 && result.gid == 888 && result.permissions == 0 &&
        darling_recorded_regular_stat_valid_transport(&result), "path stat publishes the same scalar tuple without opening a lease");
    drain_request(&peer, dserver_callnum_readonly_filesystem_regular_path_stat, 0, 0);
    unsigned char prior[sizeof(result)]; memcpy(prior, &result, sizeof(result));
    dserver_rpc_reply_readonly_filesystem_regular_path_stat_t error = {0};
    error.header.number = dserver_callnum_readonly_filesystem_regular_path_stat;
    error.header.code = -EACCES;
    queue_bytes(&peer, &error, sizeof(error), NULL, 0);
    CHECK(path_stat_call(&result) == -EACCES && !memcmp(&result, prior, sizeof(result)),
        "path traversal refusal preserves all caller outputs");
    drain_request(&peer, dserver_callnum_readonly_filesystem_regular_path_stat, 0, 0);
    queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
    CHECK(path_stat_call(&result) == HOOK_BAD_MESSAGE && !memcmp(&result, prior, sizeof(result)),
        "unexpected rights never become a successful path stat");
    drain_request(&peer, dserver_callnum_readonly_filesystem_regular_path_stat, 0, 0);
    peer_close(&peer);
}

static void regular_stat_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_regular_stat_t reply = {0};
    reply.header.number = dserver_callnum_readonly_filesystem_regular_stat;
    reply.body.present = DARLING_RECORDED_STAT_ALL;
    reply.body.device = -301;
    reply.body.inode = 77;
    reply.body.links = 3;
    reply.body.size = 99;
    reply.body.blocks512 = 8;
    reply.body.block_size = 4096;
    reply.body.uid = 31;
    reply.body.gid = 47;
    reply.body.permissions = 04750;
    reply.body.flags = 0;
    reply.body.generation = 57;
    reply.body.access_seconds = -7;
    reply.body.access_nanoseconds = 123;
    reply.body.modification_seconds = 15;
    reply.body.modification_nanoseconds = 456;
    reply.body.change_seconds = 20;
    reply.body.change_nanoseconds = 789;
    reply.body.birth_seconds = -8;
    reply.body.birth_nanoseconds = 999;
    struct darling_recorded_regular_stat result = {0};
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(stat_call(peer.pipe[1], &result) == 0 &&
        result.present == reply.body.present &&
        result.device == reply.body.device &&
        result.inode == reply.body.inode &&
        result.links == reply.body.links &&
        result.size == reply.body.size &&
        result.blocks512 == reply.body.blocks512 &&
        result.block_size == reply.body.block_size &&
        result.uid == reply.body.uid &&
        result.gid == reply.body.gid &&
        result.permissions == reply.body.permissions &&
        result.flags == reply.body.flags &&
        result.generation == reply.body.generation &&
        result.access.seconds == reply.body.access_seconds &&
        result.access.nanoseconds == reply.body.access_nanoseconds &&
        result.modification.seconds == reply.body.modification_seconds &&
        result.modification.nanoseconds == reply.body.modification_nanoseconds &&
        result.change.seconds == reply.body.change_seconds &&
        result.change.nanoseconds == reply.body.change_nanoseconds &&
        result.birth.seconds == reply.body.birth_seconds &&
        result.birth.nanoseconds == reply.body.birth_nanoseconds &&
        darling_recorded_regular_stat_valid_transport(&result),
        "generated stat RPC preserves the complete explicit scalar tuple");
    drain_request(&peer, dserver_callnum_readonly_filesystem_regular_stat, 0, 0);
    unsigned char prior[sizeof(result)];
    memcpy(prior, &result, sizeof(result));
    dserver_rpc_reply_readonly_filesystem_regular_stat_t error = {0};
    error.header.number = dserver_callnum_readonly_filesystem_regular_stat;
    error.header.code = -ENODATA;
    queue_bytes(&peer, &error, sizeof(error), NULL, 0);
    CHECK(stat_call(peer.pipe[1], &result) == -ENODATA && !memcmp(&result, prior, sizeof(result)),
        "unbound stat policy returns no metadata and preserves caller outputs");
    drain_request(&peer, dserver_callnum_readonly_filesystem_regular_stat, 0, 0);
    error.body.inode = 9;
    queue_bytes(&peer, &error, sizeof(error), NULL, 0);
    CHECK(stat_call(peer.pipe[1], &result) == HOOK_BAD_MESSAGE && !memcmp(&result, prior, sizeof(result)),
        "nonzero error tuple is rejected before publication");
    drain_request(&peer, dserver_callnum_readonly_filesystem_regular_stat, 0, 0);
    queue_bytes(&peer, &reply, sizeof(reply) - 1, NULL, 0);
    CHECK(stat_call(peer.pipe[1], &result) == HOOK_COMM_ERROR && !memcmp(&result, prior, sizeof(result)),
        "truncated stat reply cannot publish partial metadata");
    drain_request(&peer, dserver_callnum_readonly_filesystem_regular_stat, 0, 0);
    queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
    CHECK(stat_call(peer.pipe[1], &result) == HOOK_BAD_MESSAGE && !memcmp(&result, prior, sizeof(result)),
        "stat reply never carries descriptor rights");
    drain_request(&peer, dserver_callnum_readonly_filesystem_regular_stat, 0, 0);
    peer_close(&peer);
}

static long rejected_send(int socket, const struct msghdr* message) {
    (void)socket; (void)message; ++sent_calls; return -EPIPE;
}
static unsigned failed_receives;
static long rejected_receive(int socket, struct msghdr* message) {
    (void)socket; (void)message; ++failed_receives; return -EIO;
}
static void native_pipe_transport_failures(void) {
    struct peer peer = peer_create(); const unsigned before = fd_count();
    int reader = -71, writer = -72;
    rpc_test_send = rejected_send; sent_calls = 0;
    CHECK(dserver_rpc_native_pipe_create(&reader, &writer) == -EPIPE && sent_calls == 1 &&
        reader == -71 && writer == -72 && fd_count() == before && rpc_test_atomic_depth == 0,
        "a failed pipe request send preserves both outputs and is not retried");
    rpc_test_send = NULL; rpc_test_receive = rejected_receive; failed_receives = 0;
    CHECK(dserver_rpc_native_pipe_create(&reader, &writer) == -EIO && failed_receives == 1 &&
        reader == -71 && writer == -72 && fd_count() == before && rpc_test_atomic_depth == 0,
        "an uncertain pipe reply preserves caller ownership without resending creation");
    rpc_test_receive = NULL; drain_request(&peer, dserver_callnum_native_pipe_create, 0, 0);
    char byte;
    CHECK(recv(peer.sockets[1], &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN,
        "lost-reply handling issues exactly one native pipe creation request");
    peer_close(&peer);
}
static void local_bounds(void) {
    struct peer peer = peer_create(); rpc_test_send = rejected_send; sent_calls = 0;
    uint8_t data = 7; uint32_t count = 71; int writer = -71;
    CHECK(dserver_rpc_readonly_filesystem_open(UINT32_MAX, &data, &writer,
        NULL, NULL, NULL, NULL, NULL, NULL, NULL) == HOOK_BAD_MESSAGE && writer == -71,
        "an oversized path length is rejected before copying its pointer");
    CHECK(dserver_rpc_readonly_filesystem_open(1, NULL, &writer,
        NULL, NULL, NULL, NULL, NULL, NULL, NULL) == HOOK_BAD_MESSAGE,
        "a nonempty null path is rejected before sending");
    CHECK(dserver_rpc_readonly_filesystem_read_at(peer.pipe[1], 0, UINT32_MAX, &count, &data) == HOOK_BAD_MESSAGE,
        "an oversized read capacity is rejected before sending");
    CHECK(dserver_rpc_readonly_filesystem_read_at(peer.pipe[1], 0, 1, &count, NULL) == HOOK_BAD_MESSAGE,
        "a nonzero read capacity requires a local byte destination");
    CHECK(dserver_rpc_readonly_filesystem_read_at(-1, 0, 1, &count, &data) == HOOK_BAD_MESSAGE,
        "a missing mandatory writer is rejected locally");
    CHECK(dserver_rpc_readonly_filesystem_read(peer.pipe[1], UINT32_MAX, &count, &data) == HOOK_BAD_MESSAGE &&
        dserver_rpc_readonly_filesystem_read(peer.pipe[1], 1, &count, NULL) == HOOK_BAD_MESSAGE,
        "sequential read applies the same local bounded-output contract");
    CHECK(dserver_rpc_readonly_filesystem_classify(-1, &count) == HOOK_BAD_MESSAGE &&
        dserver_rpc_readonly_filesystem_seek(-1, 0, 0, NULL) == HOOK_BAD_MESSAGE &&
        dserver_rpc_readonly_filesystem_describe(-1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == HOOK_BAD_MESSAGE &&
        dserver_rpc_readonly_filesystem_set_flags(-1, 0) == HOOK_BAD_MESSAGE,
        "every captured-descriptor operation rejects a missing local operand before send");
    CHECK(sent_calls == 0 && rpc_test_atomic_depth == 0 && data == 7 && count == 71 && writer == -71,
        "local shape failures perform no send or atomic transition and preserve caller outputs");
    rpc_test_send = NULL; peer_close(&peer);
}
static void guest_delivery_controls(void) {
    struct peer peer = peer_create();
    const uint64_t requested = UINT64_C(0x100000005), offset = UINT64_C(0x100000007);
    dserver_rpc_reply_readonly_filesystem_read_guest_t scalar = {0};
    scalar.header.number = dserver_callnum_readonly_filesystem_read_guest;
    scalar.body.actual = 131089;
    uint64_t actual = 71;
    queue_bytes(&peer, &scalar, sizeof(scalar), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_read_guest(peer.pipe[1], UINT64_C(0x1234000001), requested,
        DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL, offset, &actual) == 0 && actual == 131089,
        "counted scalar transport preserves wide inputs and a delivered count above the private byte limit");
    drain_request(&peer, dserver_callnum_readonly_filesystem_read_guest, offset, requested);
    scalar.header.code = -EFAULT; scalar.body.actual = 0;
    queue_bytes(&peer, &scalar, sizeof(scalar), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_read_guest(peer.pipe[1], UINT64_C(0x1234000001), requested,
        DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL, offset, &actual) == -EFAULT && actual == 131089,
        "a zero-progress delivery refusal preserves the caller output");
    drain_request(&peer, dserver_callnum_readonly_filesystem_read_guest, offset, requested);
    scalar.body.actual = 1;
    queue_bytes(&peer, &scalar, sizeof(scalar), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_read_guest(peer.pipe[1], UINT64_C(0x1234000001), requested,
        DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL, offset, &actual) == HOOK_BAD_MESSAGE && actual == 131089,
        "an error cannot publish a contradictory delivered count");
    drain_request(&peer, dserver_callnum_readonly_filesystem_read_guest, offset, requested);
    scalar.header.code = 0; scalar.body.actual = 3;
    queue_bytes(&peer, &scalar, sizeof(scalar), &peer.pipe[1], 1);
    CHECK(dserver_rpc_readonly_filesystem_read_guest(peer.pipe[1], UINT64_C(0x1234000001), requested,
        DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL, offset, &actual) == HOOK_BAD_MESSAGE && actual == 131089,
        "a scalar delivery reply carries only a count and refuses unexpected descriptor rights");
    drain_request(&peer, dserver_callnum_readonly_filesystem_read_guest, offset, requested);

    uint8_t slices[4][4096] = {{0}};
    for (unsigned slice = 0; slice < 4; ++slice)
        for (unsigned index = 0; index < 4096; ++index) slices[slice][index] = (uint8_t)(slice + index);
    dserver_rpc_reply_readonly_filesystem_readv_guest_t vector = {0};
    vector.header.number = dserver_callnum_readonly_filesystem_readv_guest;
    vector.body.actual = 131089;
    queue_bytes(&peer, &vector, sizeof(vector), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_readv_guest(peer.pipe[1], DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL,
        0, 1024, 4096, slices[0], 4096, slices[1], 4096, slices[2], 4096, slices[3], &actual) == 0 &&
        actual == 131089, "the generated vector client sends all 1024 entries in one owned request");
    drain_request(&peer, dserver_callnum_readonly_filesystem_readv_guest, 0, 0);
    rpc_test_send = rejected_send; sent_calls = 0;
    CHECK(dserver_rpc_readonly_filesystem_readv_guest(peer.pipe[1], 0, 0, 1024,
        4097, (const uint8_t*)1, 4096, slices[1], 4096, slices[2], 4096, slices[3], &actual) == HOOK_BAD_MESSAGE &&
        dserver_rpc_readonly_filesystem_readv_guest(peer.pipe[1], 0, 0, 1024,
        4096, NULL, 4096, slices[1], 4096, slices[2], 4096, slices[3], &actual) == HOOK_BAD_MESSAGE &&
        actual == 131089 && sent_calls == 0,
        "vector slice bounds and null input refuse before any metadata copy or request send");
    rpc_test_send = NULL; peer_close(&peer);
}
static void request_validation(void) {
    dserver_rpc_call_readonly_filesystem_open_t open;
    memset(&open, 0, sizeof(open)); open.header.number = dserver_callnum_readonly_filesystem_open;
    open.body.path_length = 2; memcpy(open.body.path, "/x", 2);
    CHECK(dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open), 0),
        "the generated server gate accepts a complete initialized inline path envelope");
    CHECK(!dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open) - 1, 0) &&
        !dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open) + 1, 0) &&
        !dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open), 1),
        "the server gate rejects short, surplus and unexpected-descriptor open envelopes");
    open.body.path[2] = 1;
    CHECK(!dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open), 0),
        "the server gate rejects a nonzero unused inline path byte");
    open.body.path[2] = 0; open.body.path_length = UINT32_MAX;
    CHECK(!dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open), 0),
        "the server gate rejects an oversized path count before iterating its array");
    dserver_rpc_call_readonly_filesystem_read_at_t read;
    memset(&read, 0, sizeof(read)); read.header.number = dserver_callnum_readonly_filesystem_read_at;
    read.body.writer = 0; read.body.offset = UINT64_MAX; read.body.requested_count = 4096;
    CHECK(dserver_rpc_bounded_request_valid(read.header.number, &read, sizeof(read), 1),
        "the server gate accepts one mandatory writer and the maximum bounded read");
    CHECK(!dserver_rpc_bounded_request_valid(read.header.number, &read, sizeof(read), 0) &&
        !dserver_rpc_bounded_request_valid(read.header.number, &read, sizeof(read), 2),
        "the server gate refuses missing and surplus read descriptors");
    read.body.writer = -1;
    CHECK(!dserver_rpc_bounded_request_valid(read.header.number, &read, sizeof(read), 1),
        "a missing wire index cannot claim a supplied ancillary descriptor");
    read.body.writer = 1;
    CHECK(!dserver_rpc_bounded_request_valid(read.header.number, &read, sizeof(read), 1),
        "a nonexistent wire index is rejected before extraction");
    read.body.writer = 0; read.body.requested_count = 4097;
    CHECK(!dserver_rpc_bounded_request_valid(read.header.number, &read, sizeof(read), 1),
        "the read request bound is checked before Process registration");
    read.body.requested_count = 1;
    ((unsigned char*)&read.body)[offsetof(dserver_call_readonly_filesystem_read_at_t, offset) - 1] = 1;
    CHECK(!dserver_rpc_bounded_request_valid(read.header.number, &read, sizeof(read), 1),
        "noncanonical alignment padding in a read request is refused");
    ((unsigned char*)&read.body)[offsetof(dserver_call_readonly_filesystem_read_at_t, offset) - 1] = 0;
    unsigned char unaligned[sizeof(read) + 1]; memcpy(unaligned + 1, &read, sizeof(read));
    CHECK(dserver_rpc_bounded_request_valid(read.header.number, unaligned + 1, sizeof(read), 1),
        "bounded request validation safely decodes an unaligned byte envelope");
    dserver_rpc_call_readonly_filesystem_read_t sequential = {0};
    sequential.header.number = dserver_callnum_readonly_filesystem_read;
    sequential.body.writer = 0; sequential.body.requested_count = 4096;
    CHECK(dserver_rpc_bounded_request_valid(sequential.header.number, &sequential, sizeof(sequential), 1),
        "sequential read has its own exact initialized envelope");
    sequential.body.requested_count = 4097;
    CHECK(!dserver_rpc_bounded_request_valid(sequential.header.number, &sequential, sizeof(sequential), 1),
        "sequential read count is bounded before Process selection");
    dserver_rpc_call_readonly_filesystem_seek_t seek = {0};
    seek.header.number = dserver_callnum_readonly_filesystem_seek;
    seek.body.offset = INT64_MIN;
    CHECK(dserver_rpc_bounded_request_valid(seek.header.number, &seek, sizeof(seek), 1) &&
        !dserver_rpc_bounded_request_valid(seek.header.number, &seek, sizeof(seek) - 1, 1) &&
        !dserver_rpc_bounded_request_valid(seek.header.number, &seek, sizeof(seek), 0),
        "seek framing preserves signed values and requires exactly one captured descriptor");
    ((unsigned char*)&seek.body)[offsetof(dserver_call_readonly_filesystem_seek_t, offset) - 1] = 1;
    CHECK(!dserver_rpc_bounded_request_valid(seek.header.number, &seek, sizeof(seek), 1),
        "seek alignment padding must remain canonical");
    dserver_rpc_call_readonly_filesystem_readv_guest_t vector = {0};
    vector.header.number = dserver_callnum_readonly_filesystem_readv_guest;
    vector.body.vector_count = 1; vector.body.slice0_length = 16;
    CHECK(dserver_rpc_bounded_request_valid(vector.header.number, &vector, sizeof(vector), 1),
        "the vector envelope retains one captured descriptor and exact bounded slice storage");
    vector.body.slice0[16] = 1;
    CHECK(!dserver_rpc_bounded_request_valid(vector.header.number, &vector, sizeof(vector), 1),
        "unused vector slice bytes must remain zero before Process registration");
    vector.body.slice0[16] = 0; vector.body.slice3_length = 4097;
    CHECK(!dserver_rpc_bounded_request_valid(vector.header.number, &vector, sizeof(vector), 1),
        "all four vector slices have independent framing bounds");
}
static int node_open_call(struct peer* peer, int at, int* writer, uint32_t* kind, uint64_t* size) {
    const uint32_t options = DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY | DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK;
    if (at) return dserver_rpc_readonly_filesystem_open_at(peer->pipe[1], 2, (const uint8_t*)"x/",
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, options,
        writer, kind, NULL, NULL, NULL, size, NULL, NULL);
    return dserver_rpc_readonly_filesystem_open_path(2, (const uint8_t*)"/x",
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, options,
        writer, kind, NULL, NULL, NULL, size, NULL, NULL);
}
static void node_open_controls(void) {
    _Static_assert(sizeof(dserver_rpc_reply_readonly_filesystem_open_path_t) ==
        sizeof(dserver_rpc_reply_readonly_filesystem_open_t), "typed path open retains the open reply layout");
    _Static_assert(sizeof(dserver_rpc_reply_readonly_filesystem_open_at_t) ==
        sizeof(dserver_rpc_reply_readonly_filesystem_open_t), "typed relative open retains the open reply layout");
    for (int at = 0; at < 2; ++at) {
        struct peer peer = peer_create(); const unsigned before = fd_count();
        dserver_rpc_reply_readonly_filesystem_open_t reply = open_reply(0);
        reply.header.number = at ? dserver_callnum_readonly_filesystem_open_at : dserver_callnum_readonly_filesystem_open_path;
        reply.body.kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
        int writer = -71; uint32_t kind = 72; uint64_t size = 73;
        queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
        CHECK(node_open_call(&peer, at, &writer, &kind, &size) == 0 && same_object(writer, peer.pipe[1]) &&
            (fcntl(writer, F_GETFD) & FD_CLOEXEC) && kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY && size == 77,
            "both appended open wrappers receive a CLOEXEC owned writer and typed directory metadata");
        drain_request(&peer, reply.header.number, 0, 3); close(writer);
        queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
        CHECK(node_open_call(&peer, at, NULL, &kind, &size) == 0,
            "ignoring a typed-open output does not require publishing a writer slot");
        drain_request(&peer, reply.header.number, 0, 3);
        CHECK(fd_count() == before, "ignored typed-open writer and captured request rights are all closed");
        reply.body.writer = -1;
        queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
        writer = -71; kind = 72; size = 73;
        CHECK(node_open_call(&peer, at, &writer, &kind, &size) == HOOK_BAD_MESSAGE &&
            writer == -71 && kind == 72 && size == 73,
            "a malformed typed-open descriptor index cannot publish any output");
        drain_request(&peer, reply.header.number, 0, 3);
        CHECK(fd_count() == before, "malformed typed-open replies retire received rights exactly once");
        memset(&reply.body, 0, sizeof(reply.body)); reply.body.writer = -1; reply.header.code = -EACCES;
        queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
        CHECK(node_open_call(&peer, at, &writer, &kind, &size) == -EACCES &&
            writer == -71 && kind == 72 && size == 73, "typed-open operation errors preserve every caller output");
        drain_request(&peer, reply.header.number, 0, 3);
        peer_close(&peer);
    }
}

static int node_stat_call(int descriptor, int at, struct darling_recorded_path_stat* result) {
    struct darling_recorded_regular_stat* values = &result->fields;
#define NODE_STAT_OUTPUTS &result->kind, &values->present, &values->device, &values->inode, \
    &values->links, &values->size, &values->blocks512, &values->block_size, &values->uid, &values->gid, \
    &values->permissions, &values->flags, &values->generation, &values->access.seconds, &values->access.nanoseconds, \
    &values->modification.seconds, &values->modification.nanoseconds, &values->change.seconds, \
    &values->change.nanoseconds, &values->birth.seconds, &values->birth.nanoseconds
    if (at) return dserver_rpc_readonly_filesystem_stat_at(descriptor, 2, (const uint8_t*)"x/",
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN, NODE_STAT_OUTPUTS);
    return dserver_rpc_readonly_filesystem_descriptor_stat(descriptor, NODE_STAT_OUTPUTS);
#undef NODE_STAT_OUTPUTS
}
static void node_stat_controls(void) {
    _Static_assert(sizeof(dserver_rpc_reply_readonly_filesystem_stat_at_t) ==
        sizeof(dserver_rpc_reply_readonly_filesystem_descriptor_stat_t), "both new stat replies use the typed scalar layout");
    for (int at = 0; at < 2; ++at) {
        struct peer peer = peer_create(); const unsigned before = fd_count();
        dserver_rpc_reply_readonly_filesystem_descriptor_stat_t reply = {0};
        reply.header.number = at ? dserver_callnum_readonly_filesystem_stat_at : dserver_callnum_readonly_filesystem_descriptor_stat;
        reply.body.kind = at ? DARLING_RECORDED_KIND_SYMLINK : DARLING_RECORDED_KIND_DIRECTORY;
        reply.body.present = DARLING_RECORDED_STAT_BASE;
        reply.body.device = 301; reply.body.inode = UINT64_C(0x100000077); reply.body.links = 2;
        reply.body.uid = 999; reply.body.gid = 888; reply.body.permissions = 0755; reply.body.block_size = 4096;
        struct darling_recorded_path_stat result = {0};
        queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
        CHECK(node_stat_call(peer.pipe[1], at, &result) == 0 && result.kind == reply.body.kind &&
            result.fields.inode == UINT64_C(0x100000077) && result.fields.device == 301 &&
            darling_recorded_path_stat_valid_transport(&result),
            "new descriptor and relative stat wrappers preserve kind and wide recorded identity");
        drain_request(&peer, reply.header.number, 0, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN);
        struct darling_recorded_path_stat prior = result;
        queue_bytes(&peer, &reply, sizeof(reply), &peer.pipe[1], 1);
        CHECK(node_stat_call(peer.pipe[1], at, &result) == HOOK_BAD_MESSAGE && !memcmp(&prior, &result, sizeof(result)),
            "new typed-stat replies cannot add descriptor rights or partially replace output");
        drain_request(&peer, reply.header.number, 0, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN);
        CHECK(fd_count() == before, "typed-stat rejection closes unexpected reply rights");
        memset(&reply.body, 0, sizeof(reply.body)); reply.header.code = -ENOTDIR;
        queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
        CHECK(node_stat_call(peer.pipe[1], at, &result) == -ENOTDIR && !memcmp(&prior, &result, sizeof(result)),
            "new typed-stat operation failures preserve the complete prior result");
        drain_request(&peer, reply.header.number, 0, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN);
        peer_close(&peer);
    }
}

static void descriptor_path_controls(void) {
    struct peer peer = peer_create(); const unsigned before = fd_count();
    dserver_rpc_reply_readonly_filesystem_descriptor_path_t reply = {0};
    reply.header.number = dserver_callnum_readonly_filesystem_descriptor_path;
    reply.body.actual_count = 9; memcpy(reply.body.path, "/private", 9);
    uint8_t path[1026], prior[1026]; memset(path, 0x6d, sizeof(path));
    uint32_t count = 777;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_descriptor_path(peer.pipe[1], 16, &count, path + 1) == 0 &&
        count == 9 && !memcmp(path + 1, "/private", 9) && path[0] == 0x6d && path[10] == 0x6d,
        "descriptor pathname copies only the actual NUL-terminated count inside caller guards");
    drain_request(&peer, reply.header.number, 0, 16);
    memcpy(prior, path, sizeof(path)); reply.body.actual_count = 17;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_descriptor_path(peer.pipe[1], 16, &count, path + 1) == HOOK_BAD_MESSAGE &&
        count == 9 && !memcmp(path, prior, sizeof(path)), "oversized descriptor path reply cannot touch caller output");
    drain_request(&peer, reply.header.number, 0, 16);
    memset(&reply.body, 0, sizeof(reply.body)); reply.header.code = -ERANGE;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_descriptor_path(peer.pipe[1], 8, &count, path + 1) == -ERANGE &&
        count == 9 && !memcmp(path, prior, sizeof(path)), "descriptor path errors preserve count and complete caller storage");
    drain_request(&peer, reply.header.number, 0, 8);
    reply.header.code = 0; reply.body.actual_count = 1024;
    memset(reply.body.path, 'x', sizeof(reply.body.path)); reply.body.path[0] = '/'; reply.body.path[1023] = 0;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_descriptor_path(peer.pipe[1], 1024, &count, path + 1) == 0 &&
        count == 1024 && !memcmp(path + 1, reply.body.path, 1024) && path[0] == 0x6d && path[1025] == 0x6d,
        "maximum bounded pathname round-trips through the generated wrapper without overrunning guards");
    drain_request(&peer, reply.header.number, 0, 1024);
    CHECK(fd_count() == before && fcntl(peer.pipe[1], F_GETFD) >= 0,
        "descriptor path requests preserve the caller anchor and release received request duplicates");
    peer_close(&peer);
}

static void descriptor_state_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_descriptor_cwd_t cwd = {0};
    cwd.header.number = dserver_callnum_readonly_filesystem_descriptor_cwd;
    for (uint32_t operation = 1; operation <= 2; ++operation) {
        queue_bytes(&peer, &cwd, sizeof(cwd), NULL, 0);
        CHECK(dserver_rpc_readonly_filesystem_descriptor_cwd(peer.pipe[1], operation) == 0,
            "descriptor cwd wrapper accepts each empty successful process or thread reply");
        drain_request(&peer, cwd.header.number, 0, operation);
    }
    cwd.header.code = -ENOTDIR; queue_bytes(&peer, &cwd, sizeof(cwd), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_descriptor_cwd(peer.pipe[1], 1) == -ENOTDIR,
        "descriptor cwd transports its exact nondirectory operation error");
    drain_request(&peer, cwd.header.number, 0, 1);
    dserver_rpc_reply_readonly_filesystem_classify_node_t classified = {0};
    classified.header.number = dserver_callnum_readonly_filesystem_classify_node;
    classified.body.route = DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED;
    classified.body.kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
    classified.body.access = DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
    uint32_t route = 71, kind = 72, access = 73, flags = 74;
    queue_bytes(&peer, &classified, sizeof(classified), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_classify_node(peer.pipe[1], &route, &kind, &access) == 0 &&
        route == 1 && kind == 2 && access == 1, "new classifier publishes route kind and access together");
    drain_request(&peer, classified.header.number, 0, 0);
    memset(&classified.body, 0, sizeof(classified.body)); classified.header.code = -EBADF;
    queue_bytes(&peer, &classified, sizeof(classified), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_classify_node(peer.pipe[1], &route, &kind, &access) == -EBADF &&
        route == 1 && kind == 2 && access == 1, "new classifier errors preserve the prior route and kind");
    drain_request(&peer, classified.header.number, 0, 0);
    dserver_rpc_reply_readonly_filesystem_descriptor_flags_t state = {0};
    state.header.number = dserver_callnum_readonly_filesystem_descriptor_flags;
    state.body.kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
    state.body.access = DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
    state.body.flags = DSERVER_READONLY_FILESYSTEM_FLAG_APPEND | DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK;
    queue_bytes(&peer, &state, sizeof(state), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_descriptor_flags(peer.pipe[1], DSERVER_READONLY_FILESYSTEM_FLAGS_SET,
        3, &kind, &access, &flags) == 0 && kind == 2 && access == 1 && flags == 3,
        "typed status flags wrapper packs SET and publishes the complete shared state");
    drain_request(&peer, state.header.number, DSERVER_READONLY_FILESYSTEM_FLAGS_SET, 3);
    queue_bytes(&peer, &state, sizeof(state), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_descriptor_flags(peer.pipe[1], DSERVER_READONLY_FILESYSTEM_FLAGS_GET,
        0, &kind, &access, &flags) == 0 && flags == 3, "typed status flags GET uses zero input flags");
    drain_request(&peer, state.header.number, DSERVER_READONLY_FILESYSTEM_FLAGS_GET, 0);
    memset(&state.body, 0, sizeof(state.body)); state.header.code = -EOPNOTSUPP;
    queue_bytes(&peer, &state, sizeof(state), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_descriptor_flags(peer.pipe[1], 0, 0, &kind, &access, &flags) == -EOPNOTSUPP &&
        kind == 2 && access == 1 && flags == 3, "typed status errors leave all caller fields unchanged");
    drain_request(&peer, state.header.number, 0, 0);
    peer_close(&peer);
}

static void directory_delivery_controls(void) {
    struct peer peer = peer_create(); const unsigned before = fd_count();
    const uint64_t requested = UINT64_C(0x100000005);
    for (uint32_t layout = 1; layout <= 2; ++layout) {
        dserver_rpc_reply_readonly_filesystem_directory_read_t reply = {0};
        reply.header.number = dserver_callnum_readonly_filesystem_directory_read;
        reply.body.actual = 65536;
        uint64_t actual = 71;
        queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
        CHECK(dserver_rpc_readonly_filesystem_directory_read(peer.pipe[1], UINT64_C(0x1234000001), requested,
            UINT64_C(0x2345000003), layout, &actual) == 0 && actual == 65536,
            "directory read preserves a wide request and the actual bounded whole-batch count for either ABI");
        drain_request(&peer, reply.header.number, layout, requested);
        reply.header.code = -EFAULT; reply.body.actual = 0;
        queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
        CHECK(dserver_rpc_readonly_filesystem_directory_read(peer.pipe[1], UINT64_C(0x1234000001), requested,
            UINT64_C(0x2345000003), layout, &actual) == -EFAULT && actual == 65536,
            "directory data or base-output failure preserves the caller count rather than reporting partial progress");
        drain_request(&peer, reply.header.number, layout, requested);
        for (unsigned malformed = 0; malformed < 4; ++malformed) {
            reply.header.code = malformed == 0 ? -EFAULT : malformed == 1 ? 1 : 0; reply.body.actual = 32;
            queue_bytes(&peer, &reply, sizeof(reply) - (malformed == 3), &peer.pipe[1], malformed == 2);
            const int code = dserver_rpc_readonly_filesystem_directory_read(peer.pipe[1], UINT64_C(0x1234000001), requested,
                UINT64_C(0x2345000003), layout, &actual);
            CHECK((code == HOOK_BAD_MESSAGE || code == HOOK_COMM_ERROR) && actual == 65536,
                "malformed directory read errors, positive status, extra rights and short envelopes preserve output");
            drain_request(&peer, reply.header.number, layout, requested);
            CHECK(fd_count() == before, "directory reply rejection releases any unexpected descriptor rights");
        }
        reply.header.code = 0; reply.body.actual = 0;
        queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
        CHECK(dserver_rpc_readonly_filesystem_directory_read(peer.pipe[1], UINT64_C(0x1234000001), requested,
            UINT64_C(0x2345000003), layout, &actual) == 0 && actual == 0,
            "directory EOF is an actual successful zero result on the unchanged transport");
        drain_request(&peer, reply.header.number, layout, requested);
    }
    dserver_rpc_reply_readonly_filesystem_directory_seek_t seek = {0};
    seek.header.number = dserver_callnum_readonly_filesystem_directory_seek;
    seek.body.position = UINT64_C(0x100000007);
    uint64_t position = 77;
    queue_bytes(&peer, &seek, sizeof(seek), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_directory_seek(peer.pipe[1], INT64_C(0x100000007), 0, &position) == 0 &&
        position == seek.body.position, "directory seek preserves a wide opaque cookie in both directions");
    drain_request(&peer, seek.header.number, UINT64_C(0x100000007), 0);
    seek.header.code = -EINVAL; seek.body.position = 0;
    queue_bytes(&peer, &seek, sizeof(seek), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_directory_seek(peer.pipe[1], -1, 0, &position) == -EINVAL &&
        position == UINT64_C(0x100000007), "directory seek forwards signed invalid-cookie input and preserves output on refusal");
    drain_request(&peer, seek.header.number, UINT64_MAX, 0);
    seek.body.position = 1;
    queue_bytes(&peer, &seek, sizeof(seek), NULL, 0);
    CHECK(dserver_rpc_readonly_filesystem_directory_seek(peer.pipe[1], 0, 1, &position) == HOOK_BAD_MESSAGE &&
        position == UINT64_C(0x100000007), "a failed seek cannot publish a contradictory cursor");
    drain_request(&peer, seek.header.number, 0, 1);
    CHECK(fd_count() == before && fcntl(peer.pipe[1], F_GETFD) >= 0,
        "directory read and seek keep the caller descriptor and restore captured-right inventory");
    peer_close(&peer);
}

#define STATFS_OUTPUTS(value) \
    &(value)->present, &(value)->block_size, &(value)->io_size, &(value)->blocks, \
    &(value)->free_blocks, &(value)->available_blocks, &(value)->files, &(value)->free_files, \
    &(value)->fsid0, &(value)->fsid1, &(value)->owner, &(value)->filesystem_type, &(value)->flags, &(value)->subtype, \
    &(value)->type_name_length, (value)->type_name, &(value)->mount_name_length, (value)->mount_name, \
    &(value)->source_name_length, (value)->source_name
static int statfs_call(int descriptor, int by_descriptor, uint32_t type, uint32_t mount, uint32_t source,
        struct darling_recorded_statfs* value) {
    return by_descriptor ?
        dserver_rpc_readonly_filesystem_statfs_descriptor(descriptor, type, mount, source, STATFS_OUTPUTS(value)) :
        dserver_rpc_readonly_filesystem_statfs_path(2, (const uint8_t*)"x/", type, mount, source, STATFS_OUTPUTS(value));
}
#undef STATFS_OUTPUTS
static dserver_rpc_reply_readonly_filesystem_statfs_path_t statfs_reply(dserver_callnum_t number) {
    dserver_rpc_reply_readonly_filesystem_statfs_path_t reply = {0};
    reply.header.number = number;
    reply.body.present = DARLING_RECORDED_STATFS_REQUIRED | DARLING_RECORDED_STATFS_FILES;
    reply.body.fsid0 = -301; reply.body.files = 117; reply.body.flags = DARLING_RECORDED_STATFS_READONLY;
    reply.body.type_name_length = 9; memcpy(reply.body.type_name, "recorded", 9);
    reply.body.mount_name_length = 2; memcpy(reply.body.mount_name, "/", 2);
    reply.body.source_name_length = 42; memcpy(reply.body.source_name, "recorded:0123456789abcdef0123456789abcdef", 42);
    return reply;
}
static void statfs_controls(void) {
    _Static_assert(sizeof(dserver_rpc_reply_readonly_filesystem_statfs_path_t) ==
        sizeof(dserver_rpc_reply_readonly_filesystem_statfs_descriptor_t), "both generated statfs replies have the same frozen field order");
    for (int descriptor = 0; descriptor < 2; ++descriptor) {
        struct peer peer = peer_create(); const unsigned before = fd_count();
        const dserver_callnum_t number = descriptor ? dserver_callnum_readonly_filesystem_statfs_descriptor :
            dserver_callnum_readonly_filesystem_statfs_path;
        dserver_rpc_reply_readonly_filesystem_statfs_path_t reply = statfs_reply(number);
        struct { uint64_t left; struct darling_recorded_statfs value; uint64_t right; } guarded;
        memset(&guarded, 0x6d, sizeof(guarded));
        queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
        CHECK(statfs_call(peer.pipe[1], descriptor, 16, 1024, 1024, &guarded.value) == 0 &&
            guarded.value.present == reply.body.present && guarded.value.files == 117 &&
            guarded.value.fsid0 == -301 && guarded.value.fsid1 == 0 && guarded.value.block_size == 0 &&
            guarded.value.flags == DARLING_RECORDED_STATFS_READONLY &&
            guarded.value.type_name_length == 9 && !memcmp(guarded.value.type_name, "recorded", 9) &&
            guarded.value.mount_name_length == 2 && !memcmp(guarded.value.mount_name, "/", 2) &&
            guarded.value.source_name_length == 42 && !memcmp(guarded.value.source_name, reply.body.source_name, 42),
            "both statfs wrappers preserve presence groups, signed filesystem ID and actual lengths of all logical names");
        CHECK(guarded.left == UINT64_C(0x6d6d6d6d6d6d6d6d) && guarded.right == guarded.left &&
            guarded.value.type_name[9] == 0x6d && guarded.value.mount_name[2] == 0x6d && guarded.value.source_name[42] == 0x6d,
            "statfs copies only each actual name and leaves guards and unused caller buffer bytes intact");
        drain_request(&peer, number, 0, 16);
        struct darling_recorded_statfs prior;
        memcpy(&prior, &guarded.value, sizeof(prior));
        for (unsigned malformed = 0; malformed < 9; ++malformed) {
            reply = statfs_reply(number); unsigned rights = 0; size_t length = sizeof(reply);
            uint32_t capacity = 16;
            switch (malformed) {
                case 0: reply.body.type_name_length = 17; break;
                case 1: reply.body.mount_name_length = 1025; break;
                case 2: reply.body.source_name_length = 1025; break;
                case 3: reply.body.source_name[42] = 1; break;
                case 4: capacity = 8; break;
                case 5: reply.header.code = -EIO; break;
                case 6: reply.header.code = 1; break;
                case 7: rights = 1; break;
                case 8: --length; break;
            }
            queue_bytes(&peer, &reply, length, &peer.pipe[1], rights);
            const int code = statfs_call(peer.pipe[1], descriptor, capacity, 1024, 1024, &guarded.value);
            CHECK((code == HOOK_BAD_MESSAGE || code == HOOK_COMM_ERROR) &&
                !memcmp(&guarded.value, &prior, sizeof(prior)) && guarded.left == guarded.right,
                "statfs rejects oversized names, nonzero tails, insufficient output, malformed status and unexpected rights before any output");
            drain_request(&peer, number, 0, capacity);
            CHECK(fd_count() == before, "rejected statfs replies release received ancillary rights without losing the input descriptor");
        }
        reply = statfs_reply(number); memset(&reply.body, 0, sizeof(reply.body)); reply.header.code = -ENOENT;
        queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
        CHECK(statfs_call(peer.pipe[1], descriptor, 16, 1024, 1024, &guarded.value) == -ENOENT &&
            !memcmp(&guarded.value, &prior, sizeof(prior)), "ordinary statfs refusal preserves every scalar, length and name buffer");
        drain_request(&peer, number, 0, 16);
        rpc_test_send = rejected_send; sent_calls = 0;
        CHECK(statfs_call(peer.pipe[1], descriptor, 17, 1024, 1024, &guarded.value) == HOOK_BAD_MESSAGE &&
            statfs_call(peer.pipe[1], descriptor, 16, 1025, 1024, &guarded.value) == HOOK_BAD_MESSAGE &&
            statfs_call(peer.pipe[1], descriptor, 16, 1024, 1025, &guarded.value) == HOOK_BAD_MESSAGE &&
            !memcmp(&guarded.value, &prior, sizeof(prior)) && sent_calls == 0 && rpc_test_atomic_depth == 0,
            "all statfs name-capacity overruns refuse locally before sending or modifying any output");
        rpc_test_send = NULL;
        CHECK(fd_count() == before && fcntl(peer.pipe[1], F_GETFD) >= 0,
            "statfs transport controls restore descriptor ownership and leave the original borrowed object live");
        peer_close(&peer);
    }
}

struct caller_fd_outputs {
    int writer;
    uint32_t kind, uid, gid, mode, route, access;
    uint64_t size, links, revision;
    struct darling_recorded_path_stat metadata;
    struct darling_recorded_statfs filesystem;
    uint64_t actual, position;
};
static int caller_fd_call(dserver_callnum_t number, int descriptor, struct caller_fd_outputs* output) {
    switch (number) {
        case dserver_callnum_readonly_filesystem_open_at:
            return dserver_rpc_readonly_filesystem_open_at(descriptor, 2, (const uint8_t*)"x/", 0, 0,
                &output->writer, &output->kind, &output->uid, &output->gid, &output->mode,
                &output->size, &output->links, &output->revision);
        case dserver_callnum_readonly_filesystem_stat_at:
            return node_stat_call(descriptor, 1, &output->metadata);
        case dserver_callnum_readonly_filesystem_descriptor_cwd:
            return dserver_rpc_readonly_filesystem_descriptor_cwd(descriptor, DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR);
        case dserver_callnum_readonly_filesystem_classify_node:
            return dserver_rpc_readonly_filesystem_classify_node(descriptor, &output->route, &output->kind, &output->access);
        case dserver_callnum_readonly_filesystem_directory_read:
            return dserver_rpc_readonly_filesystem_directory_read(descriptor, UINT64_C(0x1234000001), 8192,
                UINT64_C(0x2345000003), DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE, &output->actual);
        case dserver_callnum_readonly_filesystem_directory_seek:
            return dserver_rpc_readonly_filesystem_directory_seek(descriptor, 0, DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT, &output->position);
        case dserver_callnum_readonly_filesystem_statfs_descriptor:
            return statfs_call(descriptor, 1, 16, 1024, 1024, &output->filesystem);
        default: abort();
    }
}
static unsigned captured_diagnostics;
static char captured_diagnostic[512];
static long forced_send_status;
static void capture_diagnostic(const char* format, va_list arguments) {
    ++captured_diagnostics;
    vsnprintf(captured_diagnostic, sizeof(captured_diagnostic), format, arguments);
}
static long observed_native_send(int socket, const struct msghdr* message) {
    ++sent_calls;
    const long result = sendmsg(socket, message, 0);
    return result < 0 ? -errno : result;
}
static long forced_send(int socket, const struct msghdr* message) {
    (void)socket; (void)message; ++sent_calls;
    return forced_send_status;
}
static int no_queued_request(struct peer* peer) {
    unsigned char byte;
    return recv(peer->sockets[1], &byte, sizeof(byte), MSG_DONTWAIT) < 0 &&
        (errno == EAGAIN || errno == EWOULDBLOCK);
}
static void caller_fd_send_controls(void) {
    const dserver_callnum_t calls[] = {
        dserver_callnum_readonly_filesystem_open_at, dserver_callnum_readonly_filesystem_stat_at,
        dserver_callnum_readonly_filesystem_descriptor_cwd, dserver_callnum_readonly_filesystem_classify_node,
        dserver_callnum_readonly_filesystem_directory_read, dserver_callnum_readonly_filesystem_directory_seek,
        dserver_callnum_readonly_filesystem_statfs_descriptor,
    };
    struct peer peer = peer_create();
    const int closed = fcntl(peer.pipe[1], F_DUPFD_CLOEXEC, 64);
    require(closed >= 64 && !close(closed), "prepare a closed positive caller descriptor");
    const unsigned before = fd_count();
    rpc_test_print = capture_diagnostic;
    struct caller_fd_outputs prior, output;
    memset(&prior, 0x5c, sizeof(prior));
    for (size_t index = 0; index < sizeof(calls) / sizeof(calls[0]); ++index) {
        memcpy(&output, &prior, sizeof(output));
        captured_diagnostics = 0; captured_diagnostic[0] = 0; sent_calls = 0;
        rpc_test_send = observed_native_send;
        CHECK(caller_fd_call(calls[index], closed, &output) == -EBADF && sent_calls == 1,
            "a closed positive caller slot reaches one actual SCM_RIGHTS send and returns EBADF");
        CHECK(!memcmp(&prior, &output, sizeof(output)) && rpc_test_atomic_depth == 0,
            "closed caller descriptors preserve all outputs and restore the atomic scope");
        CHECK(captured_diagnostics == 0 && captured_diagnostic[0] == 0,
            "ordinary closed caller descriptors produce no transport diagnostic output");
        CHECK(no_queued_request(&peer) && fd_count() == before,
            "failed caller descriptor capture queues no request and leaves no received rights");
        dserver_rpc_reply_readonly_filesystem_descriptor_cwd_t ready = {0};
        ready.header.number = dserver_callnum_readonly_filesystem_descriptor_cwd;
        queue_bytes(&peer, &ready, sizeof(ready), NULL, 0);
        CHECK(dserver_rpc_readonly_filesystem_descriptor_cwd(peer.pipe[1], DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR) == 0,
            "the same transport remains reusable after a closed caller descriptor");
        drain_request(&peer, ready.header.number, 0, DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR);

        for (int short_send = 0; short_send < 2; ++short_send) {
            memcpy(&output, &prior, sizeof(output));
            captured_diagnostics = 0; captured_diagnostic[0] = 0; sent_calls = 0;
            rpc_test_send = forced_send; forced_send_status = short_send ? 0 : -EIO;
            CHECK(caller_fd_call(calls[index], peer.pipe[1], &output) == (short_send ? HOOK_COMM_ERROR : -EIO) &&
                captured_diagnostics == 1 && strstr(captured_diagnostic, short_send ? "BAD SEND LENGTH" : "BAD SEND STATUS"),
                "other negative sends and incorrect send lengths retain their transport diagnostics and errors");
            CHECK(sent_calls == 1 && !memcmp(&prior, &output, sizeof(output)) && rpc_test_atomic_depth == 0 &&
                no_queued_request(&peer) && fd_count() == before,
                "other send failures preserve outputs, descriptor ownership and atomic cleanup");
        }
    }
    rpc_test_send = observed_native_send;
    captured_diagnostics = 0; captured_diagnostic[0] = 0; sent_calls = 0;
    uint32_t route = 77;
    CHECK(dserver_rpc_readonly_filesystem_classify(closed, &route) == -EBADF && route == 77 &&
        captured_diagnostics == 1 && strstr(captured_diagnostic, "BAD SEND STATUS") &&
        sent_calls == 1 && rpc_test_atomic_depth == 0 && no_queued_request(&peer),
        "an older unannotated input-descriptor call keeps its existing EBADF diagnostic");
    memcpy(&output, &prior, sizeof(output));
    captured_diagnostics = 0; captured_diagnostic[0] = 0; sent_calls = 0;
    hook_socket = closed;
    CHECK(caller_fd_call(dserver_callnum_readonly_filesystem_classify_node, peer.pipe[1], &output) == -EBADF &&
        !memcmp(&prior, &output, sizeof(output)) && captured_diagnostics == 0 && sent_calls == 1 &&
        rpc_test_atomic_depth == 0 && no_queued_request(&peer),
        "an invalid transport descriptor still fails unchanged when its EBADF diagnostic is suppressed");
    hook_socket = peer.sockets[0];
    CHECK(fd_count() == before, "caller descriptor send controls preserve the complete native descriptor inventory");
    rpc_test_send = NULL; rpc_test_print = NULL; peer_close(&peer);
}

static void directory_request_validation(void) {
    dserver_rpc_call_readonly_filesystem_open_at_t open = {0};
    open.header.number = dserver_callnum_readonly_filesystem_open_at;
    open.body.path_length = 2; memcpy(open.body.path, "x/", 2);
    CHECK(dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open), 1),
        "relative typed open accepts exactly one mandatory descriptor index and bounded path");
    CHECK(!dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open), 0),
        "relative typed open cannot replace its captured anchor with a numeric-only claim");
    open.body.directory = -1;
    CHECK(!dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open), 1),
        "relative typed open does not admit an absent mandatory descriptor");
    open.body.directory = 0; open.body.path[2] = 1;
    CHECK(!dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open), 1),
        "relative typed open requires a zero unused inline tail");
    open.body.path[2] = 0; open.body.path_length = 4097;
    CHECK(!dserver_rpc_bounded_request_valid(open.header.number, &open, sizeof(open), 1),
        "relative typed open refuses an over-capacity path before dispatch");
}

static void enumeration_request_rights(dserver_callnum_t number, void* bytes, size_t length, int* descriptor) {
    CHECK(dserver_rpc_bounded_request_valid(number, bytes, length, 1),
        "each enumeration descriptor request accepts exactly its one initialized mandatory right");
    CHECK(!dserver_rpc_bounded_request_valid(number, bytes, length, 0) &&
        !dserver_rpc_bounded_request_valid(number, bytes, length, 2) &&
        !dserver_rpc_bounded_request_valid(number, bytes, length - 1, 1) &&
        !dserver_rpc_bounded_request_valid(number, bytes, length + 1, 1),
        "enumeration requests reject missing or surplus rights and nonexact envelope lengths");
    *descriptor = -1;
    CHECK(!dserver_rpc_bounded_request_valid(number, bytes, length, 1),
        "an enumeration object cannot be replaced by an absent mandatory descriptor index");
    *descriptor = 1;
    CHECK(!dserver_rpc_bounded_request_valid(number, bytes, length, 1),
        "an enumeration object cannot name a nonexistent captured descriptor index");
    *descriptor = 0;
}
static void enumeration_request_validation(void) {
    dserver_rpc_call_readonly_filesystem_directory_read_t read = {0};
    read.header.number = dserver_callnum_readonly_filesystem_directory_read;
    read.body.destination = UINT64_C(0x1234000001); read.body.base_address = UINT64_C(0x2345000003);
    read.body.requested = 8192; read.body.layout = DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE;
    enumeration_request_rights(read.header.number, &read, sizeof(read), &read.body.descriptor);
    ((unsigned char*)&read.body)[offsetof(dserver_call_readonly_filesystem_directory_read_t, destination) - 1] = 1;
    CHECK(!dserver_rpc_bounded_request_valid(read.header.number, &read, sizeof(read), 1),
        "directory read descriptor-to-address alignment padding must remain canonical");
    dserver_rpc_call_readonly_filesystem_directory_seek_t seek = {0};
    seek.header.number = dserver_callnum_readonly_filesystem_directory_seek;
    seek.body.offset = INT64_C(0x100000007);
    enumeration_request_rights(seek.header.number, &seek, sizeof(seek), &seek.body.descriptor);
    dserver_rpc_call_readonly_filesystem_statfs_descriptor_t descriptor = {0};
    descriptor.header.number = dserver_callnum_readonly_filesystem_statfs_descriptor;
    descriptor.body.type_capacity = 16; descriptor.body.mount_capacity = descriptor.body.source_capacity = 1024;
    enumeration_request_rights(descriptor.header.number, &descriptor, sizeof(descriptor), &descriptor.body.descriptor);
    dserver_rpc_call_readonly_filesystem_statfs_path_t path = {0};
    path.header.number = dserver_callnum_readonly_filesystem_statfs_path;
    path.body.path_length = 2; memcpy(path.body.path, "x/", 2);
    path.body.type_capacity = 16; path.body.mount_capacity = path.body.source_capacity = 1024;
    CHECK(dserver_rpc_bounded_request_valid(path.header.number, &path, sizeof(path), 0) &&
        !dserver_rpc_bounded_request_valid(path.header.number, &path, sizeof(path), 1),
        "statfs path requires its initialized inline request without descriptor imports");
    path.body.path[2] = 1;
    CHECK(!dserver_rpc_bounded_request_valid(path.header.number, &path, sizeof(path), 0),
        "statfs path rejects nonzero unused bytes before resolving a pathname");
    path.body.path[2] = 0; path.body.path_length = 4097;
    CHECK(!dserver_rpc_bounded_request_valid(path.header.number, &path, sizeof(path), 0),
        "statfs path rejects an over-capacity input before reading its inline array");
}

static void path_query_controls(void) {
    struct peer peer = peer_create();
    for (int at = 0; at != 2; ++at) {
        for (uint32_t requested = 0; requested <= 3; requested += 3) {
            dserver_rpc_reply_readonly_filesystem_readlink_path_t reply = {0};
            reply.header.number = at ? dserver_callnum_readonly_filesystem_readlink_at : dserver_callnum_readonly_filesystem_readlink_path;
            reply.body.actual_count = requested;
            if (requested) memcpy(reply.body.target, "abc", requested);
            queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
            uint32_t actual = 99; uint8_t target[8]; memset(target, 0xa5, sizeof(target));
            int code = at ? dserver_rpc_readonly_filesystem_readlink_at(peer.pipe[1], 2, (const uint8_t*)"/x", requested, &actual, target) :
                dserver_rpc_readonly_filesystem_readlink_path(2, (const uint8_t*)"/x", requested, &actual, target);
            CHECK(code == 0 && actual == requested && (!requested || !memcmp(target, "abc", requested)) && target[requested] == 0xa5,
                "link reply copies exactly its bounded count without a terminator, including zero");
            drain_request(&peer, reply.header.number, 0, requested);
        }
        for (unsigned bad = 0; bad != 5; ++bad) {
            dserver_rpc_reply_readonly_filesystem_readlink_path_t reply = {0};
            reply.header.number = at ? dserver_callnum_readonly_filesystem_readlink_at : dserver_callnum_readonly_filesystem_readlink_path;
            reply.body.actual_count = bad == 0 ? 4 : bad == 1 ? 4097 : 3;
            memcpy(reply.body.target, "abc", 3);
            if (bad == 2) reply.body.target[3] = 1;
            if (bad == 3) reply.header.code = -EIO;
            if (bad == 4) reply.header.code = 1;
            queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
            uint32_t actual = 99; uint8_t target[8]; memset(target, 0xa5, sizeof(target));
            int code = at ? dserver_rpc_readonly_filesystem_readlink_at(peer.pipe[1], 2, (const uint8_t*)"/x", 3, &actual, target) :
                dserver_rpc_readonly_filesystem_readlink_path(2, (const uint8_t*)"/x", 3, &actual, target);
            CHECK(code == HOOK_BAD_MESSAGE && actual == 99 && target[0] == 0xa5 && target[7] == 0xa5,
                "oversized, uninitialized-tail and noncanonical error replies preserve link outputs");
            drain_request(&peer, reply.header.number, 0, 3);
        }
        for (int error = 0; error >= -EACCES; error -= EACCES) {
            dserver_rpc_reply_readonly_filesystem_access_path_t reply = {0};
            reply.header.number = at ? dserver_callnum_readonly_filesystem_access_at : dserver_callnum_readonly_filesystem_access_path;
            reply.header.code = error;
            queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
            const int code = at ? dserver_rpc_readonly_filesystem_access_at(peer.pipe[1], 2, (const uint8_t*)"/x", 4,
                DSERVER_READONLY_FILESYSTEM_CREDENTIAL_EFFECTIVE, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN) :
                dserver_rpc_readonly_filesystem_access_path(2, (const uint8_t*)"/x", 4,
                DSERVER_READONLY_FILESYSTEM_CREDENTIAL_EFFECTIVE, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN);
            CHECK(code == error, "access status propagates its exact success or permission refusal");
            drain_request(&peer, reply.header.number, 0, 0);
        }
    }
    int closed = dup(peer.pipe[1]); require(closed >= 0, "duplicate caller query anchor"); close(closed);
    uint32_t actual = 99; uint8_t target[4] = {1, 2, 3, 4};
    CHECK(dserver_rpc_readonly_filesystem_readlink_at(closed, 2, (const uint8_t*)"/x", 3, &actual, target) == -EBADF &&
        actual == 99 && target[0] == 1, "closed readlink anchor reports ordinary EBADF without output change");
    CHECK(dserver_rpc_readonly_filesystem_access_at(closed, 2, (const uint8_t*)"/x", 0, 0, 0) == -EBADF,
        "closed access anchor reports ordinary EBADF without fallback");
    dserver_rpc_call_readonly_filesystem_readlink_at_t request = {0};
    request.header.number = dserver_callnum_readonly_filesystem_readlink_at;
    request.body.directory = 0; request.body.path_length = 2; memcpy(request.body.path, "/x", 2); request.body.requested_count = 3;
    CHECK(dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request), 1) &&
        !dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request), 0),
        "query at request requires one exact captured descriptor");
    request.body.path[2] = 1;
    CHECK(!dserver_rpc_bounded_request_valid(request.header.number, &request, sizeof(request), 1),
        "query envelope rejects nonzero unused path bytes");
    peer_close(&peer);
}

static void push_reply(int socket, const struct msghdr* message, size_t size) {
    (void)socket;
    ++pushed_replies;
    CHECK(size == sizeof(dserver_rpc_reply_readonly_filesystem_read_at_t) && message->msg_controllen == 0,
        "the interrupted-reply hook borrows the entire bounded inline read envelope");
}
static void interrupted_reply_controls(void) {
    struct peer peer = peer_create();
    dserver_rpc_reply_readonly_filesystem_read_at_t reply = read_reply(0, 4096);
    dserver_rpc_reply_interrupt_enter_t ready = {0}; ready.header.number = dserver_callnum_interrupt_enter;
    queue_bytes(&peer, &reply, sizeof(reply), NULL, 0);
    queue_bytes(&peer, &ready, sizeof(ready), NULL, 0);
    rpc_test_push = push_reply; pushed_replies = 0;
    CHECK(dserver_rpc_interrupt_enter(true) == 0 && pushed_replies == 1 && rpc_test_atomic_depth == 0,
        "the existing interrupt wrapper can forward one complete validated maximum read reply");
    unsigned char discarded[128];
    require(recv(peer.sockets[1], discarded, sizeof(discarded), 0) > 0, "retire interrupt request");
    rpc_test_push = NULL; peer_close(&peer);
}
int main(void) {
    alarm(30);
    const unsigned before = fd_count();
#if defined(READONLY_TEST_PATH_QUERIES_ONLY)
    path_query_controls();
#elif defined(READONLY_TEST_NO_CLOEXEC)
    struct peer peer = peer_create();
    const unsigned opened = fd_count();
    rpc_test_send = rejected_send; sent_calls = 0;
    int writer = -71; uint32_t kind = 72; uint64_t size = 73;
    CHECK(open_call(&writer, &kind, &size) == HOOK_BAD_MESSAGE && writer == -71 && kind == 72 && size == 73,
        "a provider without atomic CLOEXEC receive refuses open and preserves every output");
    CHECK(dserver_rpc_readonly_filesystem_open(UINT32_MAX, (const uint8_t*)1, &writer,
        NULL, NULL, NULL, NULL, NULL, NULL, NULL) == HOOK_BAD_MESSAGE,
        "a missing atomic receive provider refuses before reading any pathname bytes");
    CHECK(sent_calls == 0 && rpc_test_atomic_depth == 0 && fd_count() == opened,
        "unsupported open performs no send, descriptor transfer or atomic transition");
    CHECK(dserver_rpc_readonly_filesystem_open_policy(UINT32_MAX, (const uint8_t*)1,
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, &writer, &kind, NULL, NULL, NULL, &size, NULL, NULL) == HOOK_BAD_MESSAGE &&
        writer == -71 && kind == 72 && size == 73 && sent_calls == 0,
        "policy open without atomic receive refuses before reading the path or transferring ownership");
    int reader = -74;
    CHECK(dserver_rpc_native_pipe_create(&reader, &writer) == HOOK_BAD_MESSAGE && reader == -74 && writer == -71,
        "a provider without atomic CLOEXEC receive refuses pipe creation and preserves both outputs");
    CHECK(sent_calls == 0 && rpc_test_atomic_depth == 0 && fd_count() == opened,
        "unsupported pipe creation performs no send or descriptor transfer");
    CHECK(dserver_rpc_readonly_filesystem_open_path(UINT32_MAX, (const uint8_t*)1, 0, 0,
        &writer, &kind, NULL, NULL, NULL, &size, NULL, NULL) == HOOK_BAD_MESSAGE &&
        writer == -71 && kind == 72 && size == 73 && sent_calls == 0,
        "typed path open without atomic receive refuses before reading any path bytes");
    CHECK(dserver_rpc_readonly_filesystem_open_at(peer.pipe[1], UINT32_MAX, (const uint8_t*)1, 0, 0,
        &writer, &kind, NULL, NULL, NULL, &size, NULL, NULL) == HOOK_BAD_MESSAGE &&
        writer == -71 && kind == 72 && size == 73 && sent_calls == 0 && fd_count() == opened,
        "typed relative open without atomic receive does not transfer its borrowed anchor");
    rpc_test_send = NULL; peer_close(&peer);
#else
    status_controls(); open_controls(); malformed_open_controls(); open_policy_controls(); read_controls();
    malformed_read_controls(); local_bounds(); request_validation(); interrupted_reply_controls();
    sequential_read_controls(); route_and_seek_controls(); owned_pipe_route_controls(); description_and_flags_controls(); regular_stat_controls(); regular_path_stat_controls(); typed_path_stat_controls(); dispatched_path_stat_controls(); cwd_controls();
    guest_delivery_controls();
    native_pipe_controls(); malformed_native_pipe_controls();
    native_pipe_transport_failures();
    node_open_controls(); node_stat_controls(); descriptor_path_controls(); descriptor_state_controls();
    directory_delivery_controls(); statfs_controls(); path_query_controls();
    caller_fd_send_controls();
    directory_request_validation(); enumeration_request_validation();
#endif
    CHECK(fd_count() == before, "all bounded generated transport controls restore their original descriptor count");
    printf("readonly filesystem protocol controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
