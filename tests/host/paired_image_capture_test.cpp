// SPDX-License-Identifier: GPL-3.0-or-later
// Controlled child and already acquired rights. No production issuer.
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <cassert>
#include <thread>
#include <atomic>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <grp.h>
#include <dirent.h>

static thread_local unsigned failAllocation = 0;
extern "C" void* __real__Znwm(size_t);
extern "C" void* __wrap__Znwm(size_t size) {
    if (failAllocation && --failAllocation == 0) throw std::bad_alloc();
    return __real__Znwm(size);
}
static unsigned descriptorCount() {
    DIR* directory = opendir("/proc/self/fd"); assert(directory);
    unsigned count = 0;
    while (auto* entry = readdir(directory))
        if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9') ++count;
    assert(closedir(directory) == 0);
    return count;
}

namespace DarlingServer {
class RetainedImageMemoryFixture {
public:
    using Image = std::shared_ptr<const RetainedImageMemory>;
    using State = RetainedImageMemory::CaptureState;
    static NativeWorkOutcome capture(State& state, FD& channel, ucred peer,
            SupervisorCaptureBinding binding, int lifetime, Image& output,
            SupervisorMemoryMode mode, const NativeWorkContext& context = {}) {
        return state.capture(context, channel, peer, binding, lifetime, output, mode);
    }
    static std::shared_ptr<const RetainedImageReadMemory> reader(const Image& image) { return image->_read; }
    static int write(const Image& image, uintptr_t address, const void* bytes, size_t size) {
        auto result = image->deliver(address, static_cast<const uint8_t*>(bytes), size);
        return result.error ? result.error : result.transferred == size ? 0 : -EFAULT;
    }
};
}
using namespace DarlingServer;
using Fixture = RetainedImageMemoryFixture;
static FD pin(pid_t pid) { return FD(static_cast<int>(syscall(SYS_pidfd_open, pid, 0))); }
static char bytes[32] = "paired image";
enum class Reply { Pair, Legacy, Reversed, Missing, Extra, Access, Binding, ReadWrite, OtherTarget };
static void exercise(pid_t target, Reply shape, bool legacy = false, bool cancelAfterSend = false,
        unsigned allocationFailure = 0) {
    int pair[2]; assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
    FD channel(pair[0]), service(pair[1]);
    ucred peer{getpid(), getuid(), getgid()};
    assert(SupervisorTransport::prepareChannel(channel.fd(), peer) == 0);
    assert(SupervisorTransport::prepareChannel(service.fd(), peer) == 0);
    char path[64]; assert(snprintf(path, sizeof(path), "/proc/%d/mem", target) > 0);
    FD write(open(path, O_WRONLY | O_CLOEXEC)), read(open(shape == Reply::OtherTarget ? "/proc/self/mem" : path,
        (shape == Reply::ReadWrite ? O_RDWR : O_RDONLY) | O_CLOEXEC));
    assert(write.fd() > 2 && read.fd() > 2);
    SupervisorCaptureBinding binding{2, target, 42, 1};
    std::thread sender([&] {
        FD first, second;
        SupervisorMemoryProtocol::Pair request;
        SupervisorCaptureBinding single{};
        void* body = legacy ? static_cast<void*>(&single) : &request;
        const size_t size = legacy ? sizeof(single) : sizeof(request);
        int error;
        do {
            error = receiveSupervisorPacket(service.fd(), peer, body, size, 0, first, second);
            if (error == -EAGAIN || error == -EWOULDBLOCK) {
                pollfd event{service.fd(), POLLIN, 0}; assert(poll(&event, 1, 1000) == 1);
            }
        } while (error == -EAGAIN || error == -EWOULDBLOCK);
        assert(error == 0);
        assert(legacy ? !memcmp(&single, &binding, sizeof(binding)) :
            request.format == 5 && request.access == 3 && !memcmp(&request.image, &binding, sizeof(binding)));
        int rights[2]{write.fd(), read.fd()};
        unsigned count = legacy || shape == Reply::Missing ? 1 : 2;
        if (shape == Reply::Reversed) std::swap(rights[0], rights[1]);
        if (shape == Reply::Access) request.access = 1;
        if (shape == Reply::Binding) ++request.image.processIdentity;
        if (shape == Reply::Extra) {
            int extra[3]{write.fd(), read.fd(), read.fd()};
            iovec data{body, size};
            alignas(cmsghdr) char control[CMSG_SPACE(sizeof(extra))]{};
            msghdr message{}; message.msg_iov = &data; message.msg_iovlen = 1;
            message.msg_control = control; message.msg_controllen = sizeof(control);
            auto* header = CMSG_FIRSTHDR(&message);
            header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
            header->cmsg_len = CMSG_LEN(sizeof(extra));
            memcpy(CMSG_DATA(header), extra, sizeof(extra));
            assert(sendmsg(service.fd(), &message, MSG_NOSIGNAL) == static_cast<ssize_t>(size));
        } else if (shape == Reply::Legacy) {
            assert(sendSupervisorPacket(service.fd(), &binding, sizeof(binding), rights, count) == 0);
        } else {
            assert(sendSupervisorPacket(service.fd(), body, size, rights, count) == 0);
        }
    });
    Fixture::State state;
    Fixture::Image image;
    FD lifetime = pin(target);
    const auto mode = legacy ? SupervisorMemoryMode::WriteOnly : SupervisorMemoryMode::IndependentReadWrite;
    const unsigned before = descriptorCount();
    failAllocation = allocationFailure;
    auto result = Fixture::capture(state, channel, peer, binding, lifetime.fd(), image, mode);
    const unsigned remaining = failAllocation;
    failAllocation = 0;
    sender.join();
    if (allocationFailure) {
        assert(remaining == 0 && result.error == -ENOMEM && !image && channel.fd() == -1);
        assert(descriptorCount() + 1 == before);
        return;
    }
    const bool valid = shape == Reply::Pair;
    if (!valid) {
        const int expected = (shape == Reply::Binding || shape == Reply::OtherTarget) ? -ESTALE :
            (shape == Reply::Reversed || shape == Reply::ReadWrite) ? -EINVAL : -EPROTO;
        assert(result.error == expected && !image);
        return;
    }
    assert(result.succeeded() && image);
    auto reader = Fixture::reader(image);
    assert(bool(reader) == !legacy);
    if (reader) {
        char actual[sizeof(bytes)]{};
        assert(reader->matches(binding));
        assert(reader->read(reinterpret_cast<uintptr_t>(bytes), actual, sizeof(actual)) == 0);
        assert(!memcmp(actual, "paired image", sizeof("paired image")));
        assert(Fixture::write(image, reinterpret_cast<uintptr_t>(bytes), "X", 1) == 0);
        assert(reader->read(reinterpret_cast<uintptr_t>(bytes), actual, 1) == 0 && actual[0] == 'X');
        assert(Fixture::write(image, reinterpret_cast<uintptr_t>(bytes), "p", 1) == 0);
        reader.reset();
    }
    Fixture::Image replay;
    assert(Fixture::capture(state, channel, peer, binding, lifetime.fd(), replay, mode).succeeded());
    assert(replay == image && (legacy || Fixture::reader(replay)));
    auto next = binding; ++next.imageSequence;
    assert(Fixture::capture(state, channel, peer, next, lifetime.fd(), replay,
        legacy ? SupervisorMemoryMode::IndependentReadWrite : SupervisorMemoryMode::WriteOnly).error == -ESTALE);
    auto stopped = Fixture::capture(state, channel, peer, next, lifetime.fd(), replay, mode,
        NativeWorkContext([] { return true; }));
    assert(stopped.stop == NativeWorkStop::Cancelled && replay == image);
    assert(Fixture::capture(state, channel, peer, binding, lifetime.fd(), replay, mode).succeeded());
    if (!legacy && cancelAfterSend) {
        std::atomic<bool> cancelled{false};
        std::thread late([&] {
            SupervisorMemoryProtocol::Pair request;
            FD first, second;
            int error;
            do {
                error = receiveSupervisorPacket(service.fd(), peer, &request, sizeof(request), 0, first, second);
                if (error == -EAGAIN || error == -EWOULDBLOCK) {
                    pollfd event{service.fd(), POLLIN, 0}; assert(poll(&event, 1, 1000) == 1);
                }
            } while (error == -EAGAIN || error == -EWOULDBLOCK);
            assert(error == 0 && !memcmp(&request.image, &next, sizeof(next)));
            cancelled.store(true);
            int rights[2]{write.fd(), read.fd()};
            error = sendSupervisorPacket(service.fd(), &request, sizeof(request), rights, 2);
            assert(error == 0 || error == -EPIPE || error == -ECONNRESET);
        });
        auto uncertain = Fixture::capture(state, channel, peer, next, lifetime.fd(), replay, mode,
            NativeWorkContext([&] { return cancelled.load(); }));
        late.join();
        assert(uncertain.stop == NativeWorkStop::Cancelled && replay == image && channel.fd() == -1);
        char actual;
        assert(Fixture::reader(image)->read(reinterpret_cast<uintptr_t>(bytes), &actual, 1) == 0 && actual == 'p');
        return;
    }
    replay.reset(); image.reset();
    assert(Fixture::capture(state, channel, peer, binding, lifetime.fd(), replay, mode).error == -ESTALE);
}
int main() {
    alarm(20);
    int gate[2], ready[2];
    assert(pipe2(gate, O_CLOEXEC) == 0 && pipe2(ready, O_CLOEXEC) == 0);
    pid_t target = fork(); assert(target >= 0);
    if (!target) {
        close(gate[1]); close(ready[0]); char byte;
        if (geteuid() == 0) {
            assert(setgroups(0, nullptr) == 0 && setresgid(1001, 1001, 1001) == 0 &&
                setresuid(1001, 1001, 1001) == 0 && prctl(PR_SET_DUMPABLE, 1) == 0);
        }
        assert(write(ready[1], "R", 1) == 1); close(ready[1]);
        assert(read(gate[0], &byte, 1) == 0); _exit(0);
    }
    close(gate[0]); close(ready[1]); char byte;
    assert(read(ready[0], &byte, 1) == 1); close(ready[0]);
    exercise(target, Reply::Pair, true);
    exercise(target, Reply::Pair);
    exercise(target, Reply::Pair, false, true);
    for (unsigned allocation = 1; allocation <= 4; ++allocation)
        exercise(target, Reply::Pair, false, false, allocation);
    for (auto shape : {Reply::Legacy, Reply::Reversed, Reply::Missing, Reply::Extra, Reply::Access,
                      Reply::Binding, Reply::ReadWrite, Reply::OtherTarget})
        exercise(target, shape);
    close(gate[1]); int status;
    assert(waitpid(target, &status, 0) == target && status == 0);
}
