// The production MessageQueue receives complete generated envelopes through
// native datagrams with SCM_CREDENTIALS and SCM_RIGHTS. No Server is modeled.
#include <darlingserver/message.hpp>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wunused-function"
#include <darlingserver/rpc.h>
#pragma GCC diagnostic pop
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace DarlingServer;
static unsigned checks, failures;
#define CHECK(condition, label) do { ++checks; bool okay = (condition); failures += !okay; \
    std::printf("%s: %s\n", okay ? "PASS" : "FAIL", label); } while (0)
static void require(bool condition, const char* label) {
    if (!condition) { std::fprintf(stderr, "BLOCKED: %s: %s\n", label, std::strerror(errno)); std::exit(2); }
}
static unsigned fdCount() {
    DIR* directory = opendir("/proc/self/fd"); require(directory, "open descriptor inventory");
    unsigned count = 0; while (readdir(directory)) ++count; closedir(directory); return count;
}
static void sendEnvelope(int socket, const void* bytes, size_t length, const std::vector<int>& descriptors = {}) {
    iovec body{const_cast<void*>(bytes), length};
    alignas(cmsghdr) unsigned char control[CMSG_SPACE(8 * sizeof(int))]{};
    msghdr message{}; message.msg_iov = &body; message.msg_iovlen = 1;
    if (!descriptors.empty()) {
        require(descriptors.size() <= 8, "bounded queue test rights count");
        message.msg_control = control; message.msg_controllen = CMSG_SPACE(descriptors.size() * sizeof(int));
        auto header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(descriptors.size() * sizeof(int));
        std::memcpy(CMSG_DATA(header), descriptors.data(), descriptors.size() * sizeof(int));
    }
    require(sendmsg(socket, &message, 0) == static_cast<ssize_t>(length), "send actual queue input");
}
static void completeEnvelopes(int sender, int receiver) {
    MessageQueue inbox(DSERVER_RPC_CALL_MAX_LENGTH, DSERVER_RPC_CALL_MAX_FD_COUNT);
    dserver_rpc_call_readonly_filesystem_open_t open{};
    open.header.number = dserver_callnum_readonly_filesystem_open;
    open.header.pid = open.header.tid = getpid();
    open.body.path_length = 4095; open.body.path[0] = '/';
    std::memset(open.body.path + 1, 'x', 4094);
    CHECK(sizeof(open) > 4096 && DSERVER_RPC_CALL_MAX_LENGTH >= sizeof(open),
        "the generated maximum covers the complete open body plus its RPC header");
    sendEnvelope(sender, &open, sizeof(open));
    inbox.receiveMany(receiver); auto received = inbox.pop();
    CHECK(received && received->data().size() == sizeof(open) &&
        !std::memcmp(received->data().data(), &open, sizeof(open)),
        "the production queue preserves every byte of a complete greater-than-4KiB open envelope");
    require(received.has_value(), "receive full generated open envelope");
    CHECK(received->pid() == getpid() && received->uid() == getuid() && received->descriptors().empty() &&
        dserver_rpc_bounded_request_valid(open.header.number, received->data().data(), received->data().size(), 0),
        "the full inline request retains actual SCM credentials and validates without a data descriptor");
    received.reset();

    int pipe[2]; require(!pipe2(pipe, O_CLOEXEC | O_NONBLOCK), "create received writer");
    struct stat expected{}; require(!fstat(pipe[1], &expected), "record actual writer identity");
    dserver_rpc_call_readonly_filesystem_read_at_t read{};
    read.header.number = dserver_callnum_readonly_filesystem_read_at;
    read.header.pid = read.header.tid = getpid(); read.body.writer = 0;
    read.body.offset = 17; read.body.requested_count = 9;
    sendEnvelope(sender, &read, sizeof(read), {pipe[1]}); close(pipe[1]);
    inbox.receiveMany(receiver); received = inbox.pop();
    require(received.has_value(), "receive queued writer request");
    auto rights = received->descriptors(); struct stat actual{};
    CHECK(received->pid() == getpid() && received->uid() == getuid() && rights.size() == 1 &&
        !fstat(rights[0], &actual) && actual.st_dev == expected.st_dev && actual.st_ino == expected.st_ino &&
        (fcntl(rights[0], F_GETFL) & O_ACCMODE) == O_WRONLY &&
        (fcntl(rights[0], F_GETFD) & FD_CLOEXEC) &&
        dserver_rpc_bounded_request_valid(read.header.number, received->data().data(), received->data().size(), rights.size()),
        "the production queue owns the exact received close-on-exec writer with actual sender credentials");
    char byte; CHECK(::read(pipe[0], &byte, 1) < 0 && errno == EAGAIN,
        "a queued request keeps its inert writer alive after the sender closes its alias");
    received.reset();
    CHECK(::read(pipe[0], &byte, 1) == 0 && inbox.empty(),
        "retiring the actual queued Message closes the last received writer");
    close(pipe[0]);
}
static void refusedEnvelopes(int sender, int receiver) {
    MessageQueue inbox(DSERVER_RPC_CALL_MAX_LENGTH, DSERVER_RPC_CALL_MAX_FD_COUNT);
    for (unsigned scenario = 0; scenario < 3; ++scenario) {
        int pipe[2]; require(!pipe2(pipe, O_CLOEXEC | O_NONBLOCK), "create refusal marker");
        std::vector<uint8_t> bytes(DSERVER_RPC_CALL_MAX_LENGTH + (scenario == 0 ? 1 : 0), 0);
        dserver_rpc_callhdr_t header{}; header.number = dserver_callnum_readonly_filesystem_open;
        header.pid = header.tid = getpid(); std::memcpy(bytes.data(), &header, sizeof(header));
        if (scenario == 2) bytes.resize(sizeof(dserver_rpc_call_readonly_filesystem_open_t) - 1);
        std::vector<int> writers(scenario == 1 ? DSERVER_RPC_CALL_MAX_FD_COUNT + 1 : 1, pipe[1]);
        sendEnvelope(sender, bytes.data(), bytes.size(), writers); close(pipe[1]);
        inbox.receiveMany(receiver); auto received = inbox.pop();
        if (scenario < 2) {
            CHECK(!received && inbox.empty(), "the production queue refuses truncated body and ancillary envelopes");
        } else {
            CHECK(received && !dserver_rpc_bounded_request_valid(header.number, received->data().data(),
                received->data().size(), received->descriptors().size()),
                "a complete but short bounded body is refused by the generated gate after queue receipt");
        }
        received.reset(); char byte;
        CHECK(::read(pipe[0], &byte, 1) == 0,
            "every refused native envelope releases all installed SCM_RIGHTS duplicates");
        close(pipe[0]);
    }
}
static void vectorEnvelope(int sender, int receiver) {
    MessageQueue inbox(DSERVER_RPC_CALL_MAX_LENGTH, DSERVER_RPC_CALL_MAX_FD_COUNT);
    int pipe[2]; require(!pipe2(pipe, O_CLOEXEC | O_NONBLOCK), "create full-vector queue operand");
    dserver_rpc_call_readonly_filesystem_readv_guest_t wire{};
    wire.header.number = dserver_callnum_readonly_filesystem_readv_guest;
    wire.header.pid = wire.header.tid = getpid();
    wire.body.vector_count = 1024;
    wire.body.slice0_length = wire.body.slice1_length = wire.body.slice2_length = wire.body.slice3_length = 4096;
    std::memset(wire.body.slice0, 1, 4096); std::memset(wire.body.slice1, 2, 4096);
    std::memset(wire.body.slice2, 3, 4096); std::memset(wire.body.slice3, 4, 4096);
    CHECK(sizeof(wire) > 16384 && DSERVER_RPC_CALL_MAX_LENGTH >= sizeof(wire),
        "the generated inbox maximum includes the entire four-slice vector envelope");
    sendEnvelope(sender, &wire, sizeof(wire), {pipe[1]}); close(pipe[1]);
    inbox.receiveMany(receiver); auto message = inbox.pop();
    CHECK(message && message->data().size() == sizeof(wire) &&
        !std::memcmp(message->data().data(), &wire, sizeof(wire)) &&
        message->pid() == getpid() && message->uid() == getuid() && message->descriptors().size() == 1 &&
        dserver_rpc_bounded_request_valid(wire.header.number, message->data().data(), message->data().size(), 1),
        "the production queue receives every vector byte with exact credentials and one retained endpoint");
    char byte;
    CHECK(::read(pipe[0], &byte, 1) < 0 && errno == EAGAIN,
        "the complete vector request owns its descriptor while queued");
    message.reset();
    CHECK(::read(pipe[0], &byte, 1) == 0 && inbox.empty(),
        "retiring the vector Message closes its retained endpoint");
    close(pipe[0]);
}
static void nextOperationEnvelopes(int sender, int receiver) {
    MessageQueue inbox(DSERVER_RPC_CALL_MAX_LENGTH, DSERVER_RPC_CALL_MAX_FD_COUNT);
    int pipe[2]; require(!pipe2(pipe, O_CLOEXEC | O_NONBLOCK), "create shared queued operation operand");
    struct stat expected{}; require(!fstat(pipe[1], &expected), "record shared queued object");
    auto enqueue = [&](auto& wire, dserver_callnum_t number) {
        wire.header.number = number; wire.header.pid = wire.header.tid = getpid();
        sendEnvelope(sender, &wire, sizeof(wire), {pipe[1]});
    };
    dserver_rpc_call_readonly_filesystem_classify_t classify{};
    dserver_rpc_call_readonly_filesystem_read_t read{};
    dserver_rpc_call_readonly_filesystem_seek_t seek{};
    dserver_rpc_call_readonly_filesystem_describe_t describe{};
    dserver_rpc_call_readonly_filesystem_set_flags_t flags{};
    enqueue(classify, dserver_callnum_readonly_filesystem_classify);
    enqueue(read, dserver_callnum_readonly_filesystem_read);
    enqueue(seek, dserver_callnum_readonly_filesystem_seek);
    enqueue(describe, dserver_callnum_readonly_filesystem_describe);
    enqueue(flags, dserver_callnum_readonly_filesystem_set_flags);
    close(pipe[1]);
    inbox.receiveMany(receiver);
    const dserver_callnum_t numbers[] = {dserver_callnum_readonly_filesystem_classify, dserver_callnum_readonly_filesystem_read,
        dserver_callnum_readonly_filesystem_seek, dserver_callnum_readonly_filesystem_describe, dserver_callnum_readonly_filesystem_set_flags};
    for (size_t index = 0; index < 5; ++index) {
        auto message = inbox.pop(); require(message.has_value(), "receive next-slice envelope batch");
        dserver_rpc_callhdr_t header{}; std::memcpy(&header, message->data().data(), sizeof(header));
        auto descriptors = message->descriptors(); struct stat actual{};
        CHECK(header.number == numbers[index] && message->pid() == getpid() && message->uid() == getuid() &&
            descriptors.size() == 1 && !fstat(descriptors[0], &actual) && actual.st_dev == expected.st_dev && actual.st_ino == expected.st_ino &&
            (fcntl(descriptors[0], F_GETFD) & FD_CLOEXEC) &&
            dserver_rpc_bounded_request_valid(header.number, message->data().data(), message->data().size(), 1),
            "each next-slice queued envelope preserves exact framing, sender credentials and captured object ownership");
        message.reset(); char byte;
        ssize_t result = ::read(pipe[0], &byte, 1);
        CHECK(index == 4 ? result == 0 : result < 0 && errno == EAGAIN,
            "queued operations independently retain the object until the last Message releases it");
    }
    CHECK(inbox.empty(), "the full next-slice batch retires without a leftover message");
    close(pipe[0]);
}
int main() {
    alarm(30); const unsigned before = fdCount();
    int sockets[2]; require(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sockets),
        "create native queue sockets");
    int pass = 1; require(!setsockopt(sockets[1], SOL_SOCKET, SO_PASSCRED, &pass, sizeof(pass)),
        "require actual SCM credentials");
    completeEnvelopes(sockets[0], sockets[1]); refusedEnvelopes(sockets[0], sockets[1]);
    vectorEnvelope(sockets[0], sockets[1]);
    nextOperationEnvelopes(sockets[0], sockets[1]);
    close(sockets[0]); close(sockets[1]);
    CHECK(fdCount() == before, "all production queue controls retire their sockets, slots and descriptor references");
    std::printf("readonly filesystem queue controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
