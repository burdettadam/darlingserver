// Actual generated Checkout constructor/destructor with real Message ownership
// and native SCM_RIGHTS. The small Call base supplies no credential authority.
#include <darlingserver/message.hpp>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wunused-function"
#include <darlingserver/rpc.h>
#pragma GCC diagnostic pop
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <new>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

static std::atomic<bool> denyAllocations{false};
static std::atomic<unsigned> deniedAllocationAttempts{0};
__attribute__((noinline)) void* operator new(std::size_t size) {
    if (denyAllocations.load()) {
        ++deniedAllocationAttempts;
        throw std::bad_alloc();
    }
    if (void* pointer = std::malloc(size ? size : 1)) return pointer;
    throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* pointer) noexcept { std::free(pointer); }
__attribute__((noinline)) void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }
struct AllocationDenial {
    AllocationDenial() { deniedAllocationAttempts = 0; denyAllocations = true; }
    ~AllocationDenial() { denyAllocations = false; }
};
static std::array<int, 2> watched{{-1, -1}};
static std::array<unsigned, 2> closed{{0, 0}};
extern "C" int __real_close(int);
extern "C" int __wrap_close(int descriptor) {
    for (size_t index = 0; index < watched.size(); ++index)
        if (descriptor >= 0 && descriptor == watched[index]) ++closed[index];
    return __real_close(descriptor);
}

namespace DarlingServer {
struct Thread {};
struct Call {
    Call(std::shared_ptr<Thread>, Address, dserver_rpc_callhdr_t*) {}
    class Checkout;
};
class Call::Checkout : public Call {
    dserver_call_checkout_t _body;
public:
#include EXEC_CHECKOUT_CONSTRUCTOR_INC
    int listener() const { return _body.exec_listener_pipe; }
    int image() const {
#if EXEC_IMAGE_PROTOCOL
        return _body.image_fd;
#else
        return -1;
#endif
    }
};
}

using namespace DarlingServer;
static unsigned checks, failures;
#define CHECK(condition, label) do { ++checks; bool ok = (condition); failures += !ok; \
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", label); } while (0)
static void require(bool condition, const char* label) {
    if (!condition) {
        std::fprintf(stderr, "BLOCKED: %s: %s\n", label, std::strerror(errno));
        std::exit(2);
    }
}
static unsigned fdCount() {
    DIR* directory = opendir("/proc/self/fd");
    require(directory != nullptr, "count descriptors");
    unsigned count = 0;
    while (readdir(directory)) ++count;
    closedir(directory);
    return count;
}
static bool samePipe(int first, int second) {
    struct stat left{}, right{};
    return first >= 0 && second >= 0 && fstat(first, &left) == 0 && fstat(second, &right) == 0 &&
        left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

struct Transfer {
    int sockets[2]{-1, -1}, first[2]{-1, -1}, second[2]{-1, -1};
    std::unique_ptr<Message> message;
    std::vector<int> received;
    Transfer(int listenerIndex, int imageIndex, unsigned descriptors = 2) {
        require(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets) == 0 &&
            pipe2(first, O_CLOEXEC | O_NONBLOCK) == 0 && pipe2(second, O_CLOEXEC | O_NONBLOCK) == 0,
            "create native sockets and pipe descriptions");
        dserver_rpc_call_checkout_t request{};
        request.header.number = dserver_callnum_checkout;
        request.header.pid = request.header.tid = getpid();
        request.body.exec_listener_pipe = listenerIndex;
        request.body.executing_macho = true;
#if EXEC_IMAGE_PROTOCOL
        request.body.image_fd = imageIndex;
#else
        (void)imageIndex;
#endif
        alignas(cmsghdr) unsigned char ancillary[CMSG_SPACE(2 * sizeof(int))]{};
        iovec bytes{&request, sizeof(request)};
        msghdr outgoing{};
        outgoing.msg_iov = &bytes;
        outgoing.msg_iovlen = 1;
        outgoing.msg_control = ancillary;
        outgoing.msg_controllen = CMSG_SPACE(descriptors * sizeof(int));
        auto header = CMSG_FIRSTHDR(&outgoing);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(descriptors * sizeof(int));
        const int inputs[] = {first[0], second[0]};
        std::memcpy(CMSG_DATA(header), inputs, descriptors * sizeof(int));
        require(sendmsg(sockets[0], &outgoing, 0) == static_cast<ssize_t>(sizeof(request)), "send native descriptors");
        message = std::make_unique<Message>(sizeof(request), 2);
        require(recvmsg(sockets[1], &message->rawHeader(), MSG_CMSG_CLOEXEC) == static_cast<ssize_t>(sizeof(request)),
            "receive into actual Message buffers");
        received = message->descriptors();
        require(received.size() == descriptors, "observe received native descriptor count");
        watched = {{received[0], descriptors == 2 ? received[1] : -1}};
        closed = {{0, 0}};
    }
    ~Transfer() {
        message.reset();
        watched = {{-1, -1}};
        for (int fd : {sockets[0], sockets[1], first[0], first[1], second[0], second[1]}) close(fd);
    }
    dserver_rpc_call_checkout_t* body() {
        return reinterpret_cast<dserver_rpc_call_checkout_t*>(message->data().data());
    }
};

static void orderedAndMalformed() {
    const struct { int listener, image; unsigned descriptors; } cases[] = {
        {0, 1, 2}, {1, 0, 2}, {0, 0, 2}, {1, 1, 2}, {0, 9, 2},
        {9, 0, 2}, {-1, 1, 2}, {0, -1, 2}, {0, 1, 1}
    };
    for (const auto& test : cases) {
        const unsigned before = fdCount();
        {
            Transfer transfer(test.listener, test.image, test.descriptors);
            auto valid = [&](int index) { return index >= 0 && static_cast<unsigned>(index) < test.descriptors; };
            int expectedListener = valid(test.listener) ? transfer.received[test.listener] : -1;
            int expectedImage = valid(test.image) && test.image != test.listener ? transfer.received[test.image] : -1;
            {
                Call::Checkout call({}, transfer.body(), std::move(*transfer.message));
                CHECK(call.listener() == expectedListener && call.image() == expectedImage,
                    "the generated constructor resolves both fields against their original ancillary indices");
                bool descriptions = (expectedListener < 0 || samePipe(call.listener(),
                    test.listener == 0 ? transfer.first[0] : transfer.second[0])) &&
                    (expectedImage < 0 || samePipe(call.image(), test.image == 0 ? transfer.first[0] : transfer.second[0]));
                CHECK(descriptions, "selected fields own the exact native pipe descriptions transferred by SCM_RIGHTS");
                const unsigned owned = (expectedListener >= 0) + (expectedImage >= 0);
                CHECK(transfer.message->descriptors().size() == test.descriptors - owned,
                    "duplicate, absent and missing indices do not transfer a descriptor twice");
            }
            transfer.message.reset();
            CHECK(closed[0] == 1 && closed[1] == (test.descriptors == 2 ? 1U : 0U) &&
                fcntl(transfer.received[0], F_GETFD) < 0 && errno == EBADF,
                "generated and Message destructors close each received descriptor exactly once");
            CHECK(fcntl(transfer.first[0], F_GETFD) >= 0 && fcntl(transfer.second[0], F_GETFD) >= 0,
                "server-side ownership leaves both sender descriptors open");
        }
        CHECK(fdCount() == before, "constructor order and malformed-index controls restore their descriptor count");
    }
}

static void allocationFreeTransfer() {
    Transfer transfer(0, 1);
    bool completed = false, exactOwners = false, liveOwners = false;
    {
        // The generated body takes stable ancillary slots directly. Denial
        // stays active through destruction; no snapshot allocation is needed.
        AllocationDenial denial;
        try {
            Call::Checkout call({}, transfer.body(), std::move(*transfer.message));
            exactOwners = call.listener() == transfer.received[0] && call.image() == transfer.received[1] &&
                samePipe(call.listener(), transfer.first[0]) && samePipe(call.image(), transfer.second[0]);
            liveOwners = closed[0] == 0 && closed[1] == 0 &&
                fcntl(transfer.received[0], F_GETFD) >= 0 && fcntl(transfer.received[1], F_GETFD) >= 0;
            completed = true;
        } catch (const std::bad_alloc&) {}
    }
    CHECK(completed && deniedAllocationAttempts == 0,
        "prepared generated construction and destruction make no C++ allocation attempts");
    CHECK(exactOwners && liveOwners,
        "the generated call holds both exact native pipe descriptions until destruction");
    CHECK(transfer.message->descriptors().empty() && closed[0] == 1 && closed[1] == 1 &&
        fcntl(transfer.received[0], F_GETFD) < 0 && errno == EBADF &&
        fcntl(transfer.received[1], F_GETFD) < 0 && errno == EBADF,
        "generated destruction retires both transferred descriptors exactly once");
    transfer.message.reset();
    CHECK(closed[0] == 1 && closed[1] == 1 &&
        fcntl(transfer.first[0], F_GETFD) >= 0 && fcntl(transfer.second[0], F_GETFD) >= 0,
        "Message cleanup does not close transferred descriptors again or affect sender ownership");
}

static void storageFailureBeforeTransfer() {
    Transfer transfer(0, 1);
    bool threw = false;
    {
        // Call::callFromMessage allocates with make_shared before entering the
        // generated body. This controls that allocation/constructor boundary,
        // not the factory's thread lookup, admission or registration.
        AllocationDenial denial;
        try { auto call = std::make_shared<Call::Checkout>(std::shared_ptr<Thread>{},
            transfer.body(), std::move(*transfer.message)); }
        catch (const std::bad_alloc&) { threw = true; }
    }
    CHECK(threw && deniedAllocationAttempts != 0 && transfer.message->descriptors() == transfer.received &&
        closed[0] == 0 && closed[1] == 0,
        "call storage allocation failure leaves both native descriptors owned by Message");
    transfer.message.reset();
    CHECK(closed[0] == 1 && closed[1] == 1,
        "an unconstructed call leaves both native descriptors for Message cleanup");
}

int main() {
    alarm(15);
    const unsigned before = fdCount();
    orderedAndMalformed();
    allocationFreeTransfer();
    storageFailureBeforeTransfer();
    CHECK(fdCount() == before, "all generated-constructor controls restore their original FD count");
    std::printf("exec request constructor controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
