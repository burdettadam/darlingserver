// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/retained-image-read-memory.hpp>
#include <cassert>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <vector>

namespace DarlingServer {
class RetainedImageReadMemoryFixture {
public:
    using Image = std::shared_ptr<const RetainedImageReadMemory>;
    static int prepare(FD memory, FD peer, SupervisorCaptureBinding binding, Image& image) {
        return RetainedImageReadMemory::prepare(std::move(memory), std::move(peer), binding, image);
    }
};
}
using namespace DarlingServer;
static FD pin(pid_t pid) { return FD(static_cast<int>(syscall(SYS_pidfd_open, pid, 0))); }
static FD memory() { return FD(open("/proc/self/mem", O_RDONLY | O_CLOEXEC)); }
int main(int argc, char** argv) {
    assert(argc == 1 || argc == 2);
    const bool native = argc == 2 && !strcmp(argv[1], "--native");
    assert(argc == 1 || native || !strcmp(argv[1], "--structural"));
    if (native) {
        std::ifstream source("/proc/cmdline");
        std::string line((std::istreambuf_iterator<char>(source)), {});
        assert(nonforcingCaptureStatus(line) == 0);
    }
    SupervisorCaptureBinding binding{1, getpid(), 42, 0};
    RetainedImageReadMemoryFixture::Image image;
    int owned;
    {
        FD source = memory();
        owned = source.fd();
        assert(owned > 2);
        assert(RetainedImageReadMemoryFixture::prepare(std::move(source), pin(getpid()), binding, image) == 0);
    }
    assert(image && image->matches(binding));
    auto stale = binding;
    ++stale.processIdentity;
    assert(!image->matches(stale));
    stale = binding; ++stale.imageSequence;
    assert(!image->matches(stale));
    const char expected[] = "retained image read";
    char result[sizeof(expected)]{};
    assert(image->read(reinterpret_cast<uintptr_t>(expected), result, sizeof(result)) == 0);
    assert(!memcmp(expected, result, sizeof(result)));
    assert(image->read(UINTPTR_MAX, nullptr, 0) == 0);
    assert(image->read(UINTPTR_MAX, result, 1) == -EOVERFLOW);
    assert(image->read(static_cast<uintptr_t>(std::numeric_limits<off_t>::max()), result, 1) == -EOVERFLOW);
    assert(image->read(0, result, SIZE_MAX) == -EOVERFLOW);
    assert(image->read(reinterpret_cast<uintptr_t>(expected), reinterpret_cast<void*>(1), sizeof(expected)) == -EFAULT);
    assert(image->read(0, result, 1) == -EFAULT);
    auto original = image;
    for (int flags : {O_RDWR | O_CLOEXEC, O_WRONLY | O_CLOEXEC, O_RDONLY, O_PATH | O_CLOEXEC,
                      O_RDONLY | O_CLOEXEC | O_NONBLOCK, O_RDONLY | O_CLOEXEC | O_APPEND}) {
        FD wrong(open("/proc/self/mem", flags));
        assert(wrong.fd() >= 0);
        assert(RetainedImageReadMemoryFixture::prepare(std::move(wrong), pin(getpid()), binding, image) == -EINVAL);
        assert(image == original);
    }
    FD regular(memfd_create("not-proc-memory", MFD_CLOEXEC));
    assert(RetainedImageReadMemoryFixture::prepare(std::move(regular), pin(getpid()), binding, image) == -EINVAL);
    stale = binding; stale.processIdentity = 0;
    assert(RetainedImageReadMemoryFixture::prepare(memory(), pin(getpid()), stale, image) == -EINVAL);
    if (native) {
        const size_t page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
        auto* mapping = static_cast<char*>(mmap(nullptr, page * 2, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        assert(mapping != MAP_FAILED);
        memset(mapping, 'a', page * 2);
        assert(mprotect(mapping + page, page, PROT_NONE) == 0);
        std::vector<char> buffer(page + 1);
        assert(image->read(reinterpret_cast<uintptr_t>(mapping + page), buffer.data(), 1) == -EFAULT);
        assert(image->read(reinterpret_cast<uintptr_t>(mapping), buffer.data(), buffer.size()) == -EFAULT);
        assert(buffer[0] == 'a' && buffer[page - 1] == 'a');
        assert(munmap(mapping + page, page) == 0);
        memset(buffer.data(), 0, buffer.size());
        assert(image->read(reinterpret_cast<uintptr_t>(mapping), buffer.data(), buffer.size()) == -EFAULT);
        assert(buffer[0] == 'a' && buffer[page - 1] == 'a');
        assert(munmap(mapping, page) == 0);
        int exitGate[2];
        assert(pipe2(exitGate, O_CLOEXEC) == 0);
        pid_t target = fork();
        assert(target >= 0);
        if (!target) {
            close(exitGate[1]); char byte;
            assert(read(exitGate[0], &byte, 1) == 0);
            _exit(0);
        }
        close(exitGate[0]);
        char path[64];
        assert(snprintf(path, sizeof(path), "/proc/%d/mem", target) > 0);
        FD childMemory(open(path, O_RDONLY | O_CLOEXEC));
        assert(childMemory.fd() > 2);
        RetainedImageReadMemoryFixture::Image exhausted;
        auto childBinding = binding; childBinding.nativeProcess = target;
        assert(RetainedImageReadMemoryFixture::prepare(std::move(childMemory), pin(getpid()), childBinding, exhausted) == 0);
        assert(exhausted->read(reinterpret_cast<uintptr_t>(expected), result, sizeof(result)) == 0);
        close(exitGate[1]); int targetStatus;
        assert(waitpid(target, &targetStatus, 0) == target && targetStatus == 0);
        assert(exhausted->matches(childBinding));
        assert(exhausted->read(reinterpret_cast<uintptr_t>(expected), result, sizeof(result)) == -ESRCH);
    }
    int gate[2];
    assert(pipe2(gate, O_CLOEXEC) == 0);
    pid_t peer = fork();
    assert(peer >= 0);
    if (!peer) {
        close(gate[1]); char byte;
        assert(read(gate[0], &byte, 1) == 0);
        _exit(0);
    }
    close(gate[0]);
    RetainedImageReadMemoryFixture::Image retiring;
    assert(RetainedImageReadMemoryFixture::prepare(memory(), pin(peer), binding, retiring) == 0);
    close(gate[1]); int status;
    assert(waitpid(peer, &status, 0) == peer && status == 0);
    assert(!retiring->matches(binding));
    assert(retiring->read(reinterpret_cast<uintptr_t>(expected), result, sizeof(result)) == -EPIPE);
    original.reset(); image.reset();
    errno = 0;
    assert(fcntl(owned, F_GETFD) == -1 && errno == EBADF);
}
