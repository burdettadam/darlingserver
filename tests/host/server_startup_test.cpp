// Actual native Server/Process/Thread integration, with generated RPC wrappers.
// The client is ELF, not launchd or a Darwin program. Filesystem observations
// retain the existing internal observer and exercise the real private read-only
// descriptor transport. No Darwin wrapper or substitute runtime object exists.
#include <darlingserver/server.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/filesystem-authority.hpp>
#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/recorded-regular-stat.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/readonly_descriptor.h>
#include "retained-image-memory-fixture.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <exception>
#include <fcntl.h>
#include <grp.h>
#include <iterator>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/memfd.h>
#include <memory>
#include <mutex>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/fsuid.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

extern "C" { int server_startup_rpc_socket = -1; }
static struct darling_recorded_regular_stat selectedRegularStat{};
// Bridge only the actual dormant adapter's raw Linux primitives. Its source
// and generated RPC implementation are compiled unchanged into this client.
extern "C" long linux_syscall(long a, long b, long c, long d, long e, long f, int number) {
    long result = syscall(number, a, b, c, d, e, f);
    return result < 0 ? -errno : result;
}
using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

namespace {
constexpr const char* configurationBytes = "explicitly declared private configuration\n";
struct ReadonlyStatEvidence {
    uint32_t format = 0;
    uint32_t bytes = 0;
    struct darling_recorded_regular_stat value{};
};
std::atomic<unsigned> checks{0};

void require(bool condition, const char* label) {
    if (!condition) throw std::runtime_error(label);
    ++checks;
}
void okay(int error, const char* label) {
    if (error) throw std::runtime_error(std::string(label) + ": " + std::to_string(error));
    ++checks;
}
std::vector<uint8_t> bytes(const std::string& text) { return {text.begin(), text.end()}; }
std::vector<int> directoryNumbers(const char* path, bool descriptors = false) {
    DIR* directory = opendir(path);
    require(directory != nullptr, "open native inventory");
    const int own = dirfd(directory);
    std::vector<int> result;
    for (;;) {
        errno = 0;
        dirent* entry = readdir(directory);
        if (!entry) { int error = errno; closedir(directory); require(!error, "complete native inventory"); break; }
        if (entry->d_name[0] == '.') continue;
        char* end = nullptr;
        long value = strtol(entry->d_name, &end, 10);
        require(end && !*end && value >= 0 && value <= INT32_MAX, "native inventory entry");
        if (!descriptors || value != own) result.push_back(static_cast<int>(value));
    }
    std::sort(result.begin(), result.end());
    return result;
}
std::vector<int> descriptors() { return directoryNumbers("/proc/self/fd", true); }
std::vector<int> added(const std::vector<int>& after, const std::vector<int>& before) {
    std::vector<int> result;
    std::set_difference(after.begin(), after.end(), before.begin(), before.end(), std::back_inserter(result));
    return result;
}
std::string fdTarget(int descriptor) {
    const std::string path = "/proc/self/fd/" + std::to_string(descriptor);
    char value[4096];
    ssize_t count = readlink(path.c_str(), value, sizeof(value));
    require(count > 0 && count < static_cast<ssize_t>(sizeof(value)), "observe retained descriptor type");
    return {value, static_cast<size_t>(count)};
}
bool namespaceReservationHeld() {
    FD probe(open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC));
    if (probe.fd() < 0) return false;
    errno = 0;
    if (flock(probe.fd(), LOCK_EX | LOCK_NB) == 0) {
        (void)flock(probe.fd(), LOCK_UN);
        return false;
    }
    return errno == EWOULDBLOCK || errno == EAGAIN;
}
std::string jsonNumbers(const std::vector<int>& values) {
    std::string output = "[";
    for (int value : values) { if (output.size() > 1) output += ','; output += std::to_string(value); }
    return output + ']';
}
uint32_t ordinaryId(const char* text) {
    char* end = nullptr; errno = 0;
    const unsigned long value = strtoul(text, &end, 10);
    require(!errno && end != text && end && !*end && value > 0 && value < UINT32_MAX,
        "nonzero ordinary native identity");
    return static_cast<uint32_t>(value);
}
DeclarationGeneration digest(const char* text) {
    DeclarationGeneration output{};
    require(strlen(text) == output.size() * 2, "exact digest length");
    auto nibble = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
    for (size_t index = 0; index < output.size(); ++index) {
        int a = nibble(text[index * 2]), b = nibble(text[index * 2 + 1]);
        require(a >= 0 && b >= 0, "lowercase digest syntax");
        output[index] = static_cast<uint8_t>((a << 4) | b);
    }
    return output;
}
void expectByte(int descriptor, char expected, int timeout = 15000) {
    pollfd pending{descriptor, POLLIN, 0};
    require(poll(&pending, 1, timeout) == 1 && (pending.revents & POLLIN), "bounded protocol phase wait");
    char value = 0;
    require(read(descriptor, &value, 1) == 1 && value == expected, "exact protocol phase");
}
void sendByte(int descriptor, char value) {
    require(send(descriptor, &value, 1, MSG_NOSIGNAL) == 1, "send native client phase");
}
void sendDescriptor(int socket, char tag, int descriptor) {
    iovec payload{&tag, 1};
    alignas(cmsghdr) char ancillary[CMSG_SPACE(sizeof(int))]{};
    msghdr message{};
    message.msg_iov = &payload; message.msg_iovlen = 1;
    message.msg_control = ancillary; message.msg_controllen = sizeof(ancillary);
    auto* header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(header), &descriptor, sizeof(descriptor));
    require(sendmsg(socket, &message, MSG_NOSIGNAL) == 1, "queue actual native descriptor alias");
}
FD receiveDescriptor(int socket, char expected) {
    pollfd pending{socket, POLLIN, 0};
    require(poll(&pending, 1, 5000) == 1 && (pending.revents & POLLIN), "bounded descriptor handoff");
    char tag = 0; iovec payload{&tag, 1};
    alignas(cmsghdr) char ancillary[CMSG_SPACE(sizeof(int))]{};
    msghdr message{};
    message.msg_iov = &payload; message.msg_iovlen = 1;
    message.msg_control = ancillary; message.msg_controllen = sizeof(ancillary);
    require(recvmsg(socket, &message, MSG_CMSG_CLOEXEC) == 1 && tag == expected &&
        !(message.msg_flags & (MSG_CTRUNC | MSG_TRUNC)), "exact native descriptor handoff");
    auto* header = CMSG_FIRSTHDR(&message);
    require(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS &&
        header->cmsg_len == CMSG_LEN(sizeof(int)) && !CMSG_NXTHDR(&message, header),
        "one explicitly handed-off native descriptor");
    int descriptor = -1; memcpy(&descriptor, CMSG_DATA(header), sizeof(descriptor));
    require(descriptor >= 0 && (fcntl(descriptor, F_GETFD) & FD_CLOEXEC), "handoff owns close-on-exec alias");
    return FD(descriptor);
}
void sendExact(int descriptor, const void* source, size_t size) {
    auto* cursor = static_cast<const uint8_t*>(source);
    while (size) {
        ssize_t count = send(descriptor, cursor, size, MSG_NOSIGNAL);
        if (count < 0 && errno == EINTR) continue;
        require(count > 0, "send exact selected stat evidence");
        cursor += count;
        size -= static_cast<size_t>(count);
    }
}
void receiveExact(int descriptor, void* destination, size_t size) {
    auto* cursor = static_cast<uint8_t*>(destination);
    while (size) {
        pollfd pending{descriptor, POLLIN, 0};
        require(poll(&pending, 1, 5000) == 1 && (pending.revents & POLLIN),
            "bounded selected stat evidence handoff");
        ssize_t count = recv(descriptor, cursor, size, 0);
        if (count < 0 && errno == EINTR) continue;
        require(count > 0, "receive exact selected stat evidence");
        cursor += count;
        size -= static_cast<size_t>(count);
    }
}
void sendReadonlyStatEvidence(int control) {
    ReadonlyStatEvidence evidence{};
    evidence.format = 1;
    evidence.bytes = static_cast<uint32_t>(sizeof(evidence.value));
    evidence.value = selectedRegularStat;
    sendByte(control, 'S');
    sendExact(control, &evidence, sizeof(evidence));
}
void receiveReadonlyStatEvidence(int control) {
    expectByte(control, 'S');
    ReadonlyStatEvidence evidence{};
    receiveExact(control, &evidence, sizeof(evidence));
    require(evidence.format == 1 && evidence.bytes == sizeof(evidence.value),
        "selected stat evidence envelope is exact");
    require(darling_recorded_regular_stat_valid_transport(&evidence.value),
        "parent receives the validated authenticated regular-stat tuple");
    selectedRegularStat = evidence.value;
}

struct ClientMetadata {
    uint32_t kind = 0, uid = 0, gid = 0, mode = 0;
    uint64_t size = 0, links = 0, revision = 0;
};
int readonlyOpen(const std::string& path, int& writer, ClientMetadata& metadata) {
    return dserver_rpc_readonly_filesystem_open(static_cast<uint32_t>(path.size()),
        reinterpret_cast<const uint8_t*>(path.data()), &writer, &metadata.kind, &metadata.uid,
        &metadata.gid, &metadata.mode, &metadata.size, &metadata.links, &metadata.revision);
}
int readonlyOpenPolicy(const std::string& path, uint32_t finalSymlink, int& writer, ClientMetadata& metadata) {
    return dserver_rpc_readonly_filesystem_open_policy(static_cast<uint32_t>(path.size()),
        reinterpret_cast<const uint8_t*>(path.data()), finalSymlink, &writer, &metadata.kind, &metadata.uid,
        &metadata.gid, &metadata.mode, &metadata.size, &metadata.links, &metadata.revision);
}
FD readonlyOpenConfiguration() {
    int writer = -1; ClientMetadata metadata;
    okay(readonlyOpen("/private/config", writer, metadata), "actual generated read-only open RPC");
    FD result(writer);
    require(writer >= 0 && metadata.kind == 1 && metadata.uid == 999 && metadata.gid == 888 &&
        metadata.mode == 0 && metadata.size == strlen(configurationBytes) && metadata.links == 1 &&
        metadata.revision == 1, "RPC returns explicit authored metadata and immutable size");
    struct stat native{};
    require(fstat(writer, &native) == 0 && S_ISFIFO(native.st_mode) &&
        (fcntl(writer, F_GETFL) & O_ACCMODE) == O_WRONLY && (fcntl(writer, F_GETFD) & FD_CLOEXEC),
        "read-only RPC exports only an inert close-on-exec pipe writer");
    char inaccessible = 0; errno = 0;
    require(read(writer, &inaccessible, 1) == -1 && errno == EBADF,
        "native lease cannot read private backing bytes");
    return result;
}
void readonlyRead(int writer, uint64_t offset, uint32_t requested, const std::string& expected) {
    std::array<uint8_t, 4096> output; output.fill(0xa7);
    uint32_t actual = 0x6f6f6f6f;
    okay(dserver_rpc_readonly_filesystem_read_at(writer, offset, requested, &actual, output.data()),
        "actual generated bounded read-at RPC");
    require(actual == expected.size() && actual <= requested &&
        std::equal(expected.begin(), expected.end(), output.begin()) &&
        std::all_of(output.begin() + actual, output.end(), [](uint8_t value) { return value == 0xa7; }),
        "read-at returns exact bytes and leaves unused output unchanged");
}
void readonlyReadRefused(int writer, uint64_t offset, uint32_t requested, int expected) {
    std::array<uint8_t, 4096> output; output.fill(0xa7);
    uint32_t actual = 0x6f6f6f6f;
    const int result = dserver_rpc_readonly_filesystem_read_at(writer, offset, requested, &actual, output.data());
    require(result == -expected, ("read-at refusal: received " + std::to_string(result) +
        ", expected " + std::to_string(-expected)).c_str());
    require(actual == 0x6f6f6f6f && std::all_of(output.begin(), output.end(), [](uint8_t value) { return value == 0xa7; }),
        "refused read-at preserves caller outputs");
}
void readonlyOpenRefused(const std::string& path, int expected) {
    int writer = 7123;
    ClientMetadata metadata{41, 42, 43, 44, 45, 46, 47};
    const int result = readonlyOpen(path, writer, metadata);
    require(result == -expected, ("open refusal: received " + std::to_string(result) +
        ", expected " + std::to_string(-expected)).c_str());
    require(writer == 7123 &&
        metadata.kind == 41 && metadata.uid == 42 && metadata.gid == 43 && metadata.mode == 44 &&
        metadata.size == 45 && metadata.links == 46 && metadata.revision == 47,
        "refused open preserves every caller output");
}
void readonlyOpenPolicyRefused(const std::string& path, uint32_t finalSymlink, int expected) {
    int writer = 7123;
    ClientMetadata metadata{41, 42, 43, 44, 45, 46, 47};
    require(readonlyOpenPolicy(path, finalSymlink, writer, metadata) == -expected,
        "explicit open policy returns its terminal refusal");
    require(writer == 7123 &&
        metadata.kind == 41 && metadata.uid == 42 && metadata.gid == 43 && metadata.mode == 44 &&
        metadata.size == 45 && metadata.links == 46 && metadata.revision == 47,
        "refused explicit open policy preserves every caller output");
}
struct ClientDescription {
    ClientMetadata metadata;
    uint64_t offset = 0;
    uint32_t access = 0, flags = 0;
};
int readonlyDescribe(int writer, ClientDescription& result) {
    return dserver_rpc_readonly_filesystem_describe(writer, &result.metadata.kind, &result.metadata.uid,
        &result.metadata.gid, &result.metadata.mode, &result.metadata.size, &result.metadata.links,
        &result.metadata.revision, &result.offset, &result.access, &result.flags);
}
void readonlyDescription(int writer, uint64_t offset, uint32_t flags) {
    ClientDescription result;
    okay(readonlyDescribe(writer, result), "actual generated description RPC");
    require(result.metadata.kind == 1 && result.metadata.uid == 999 && result.metadata.gid == 888 &&
        result.metadata.mode == 0 && result.metadata.size == strlen(configurationBytes) &&
        result.metadata.links == 1 && result.metadata.revision == 1 &&
        result.offset == offset && result.access == DSERVER_READONLY_FILESYSTEM_ACCESS_READ && result.flags == flags,
        "description returns recorded guest metadata and the shared cursor/access/flags");
}
void readonlySequential(int writer, uint32_t requested, const std::string& expected) {
    std::array<uint8_t, 4096> output; output.fill(0xa7);
    uint32_t actual = 0x6f6f6f6f;
    okay(dserver_rpc_readonly_filesystem_read(writer, requested, &actual, output.data()),
        "actual generated sequential read RPC");
    require(actual == expected.size() && actual <= requested &&
        std::equal(expected.begin(), expected.end(), output.begin()) &&
        std::all_of(output.begin() + actual, output.end(), [](uint8_t value) { return value == 0xa7; }),
        "sequential read returns exact bytes and preserves unused output");
}
void readonlySequentialRefused(int writer, uint32_t requested, int expected) {
    std::array<uint8_t, 4096> output; output.fill(0xa7);
    uint32_t actual = 0x6f6f6f6f;
    require(dserver_rpc_readonly_filesystem_read(writer, requested, &actual, output.data()) == -expected &&
        actual == 0x6f6f6f6f && std::all_of(output.begin(), output.end(), [](uint8_t value) { return value == 0xa7; }),
        "refused sequential read preserves every caller output");
}
void readonlySeek(int writer, int64_t displacement, uint32_t origin, uint64_t expected) {
    uint64_t output = UINT64_MAX;
    okay(dserver_rpc_readonly_filesystem_seek(writer, displacement, origin, &output), "actual generated seek RPC");
    require(output == expected, "seek returns the committed shared cursor");
}
void readonlySeekRefused(int writer, int64_t displacement, uint32_t origin, int expected) {
    uint64_t output = UINT64_MAX;
    require(dserver_rpc_readonly_filesystem_seek(writer, displacement, origin, &output) == -expected &&
        output == UINT64_MAX, "refused seek preserves caller output");
}
void readonlyClassify(int descriptor, uint32_t expected) {
    uint32_t route = UINT32_MAX;
    okay(dserver_rpc_readonly_filesystem_classify(descriptor, &route), "actual generated descriptor classification");
    require(route == expected, "native and managed routes are explicit successful results");
}
void readonlyClassifyRefused(int descriptor, int expected) {
    uint32_t route = UINT32_MAX;
    require(dserver_rpc_readonly_filesystem_classify(descriptor, &route) == -expected && route == UINT32_MAX,
        "descriptor classification refusal never publishes a native fallback");
}

struct AdapterOperand {
    darling_readonly_operand value = DARLING_READONLY_OPERAND_INITIALIZER;
    ~AdapterOperand() { darling_readonly_release(&value); }
};
void readonlyOpenPolicyControls() {
    struct Case { const char* path; uint32_t policy; };
    const Case cases[] = {
        {"/config-link", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW},
        {"/private/config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT},
        {"/private-link/config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT},
    };
    for (const auto& test : cases) {
        int writer = -1; ClientMetadata metadata;
        okay(readonlyOpenPolicy(test.path, test.policy, writer, metadata),
            "actual generated explicit open policy resolves the selected object");
        FD opened(writer);
        require(metadata.kind == 1 && metadata.uid == 999 && metadata.gid == 888 && metadata.mode == 0 &&
            metadata.size == strlen(configurationBytes) && metadata.links == 1 && metadata.revision == 1,
            "explicit policy publishes the resolved target's recorded guest metadata");
        struct stat native{};
        require(fstat(writer, &native) == 0 && S_ISFIFO(native.st_mode) &&
            (fcntl(writer, F_GETFL) & O_ACCMODE) == O_WRONLY && (fcntl(writer, F_GETFD) & FD_CLOEXEC),
            "explicit policy preserves inert owned-writer publication");
        readonlyRead(writer, 0, 4096, configurationBytes);

        AdapterOperand operand;
        darling_readonly_metadata adapterMetadata{};
        okay(darling_readonly_open_absolute_policy(test.path, strlen(test.path), test.policy,
            &operand.value, &adapterMetadata), "actual dormant adapter forwards explicit final-symlink policy");
        require(operand.value.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
            (fcntl(operand.value.fd, F_GETFD) & FD_CLOEXEC) && adapterMetadata.kind == 1 &&
            adapterMetadata.uid == 999 && adapterMetadata.gid == 888 && adapterMetadata.mode == 0 &&
            adapterMetadata.size == strlen(configurationBytes) && adapterMetadata.links == 1 &&
            adapterMetadata.content_revision == 1, "policy adapter adopts only the authenticated target description");
        std::array<char, 64> output{};
        require(darling_readonly_read_at(&operand.value, output.data(), output.size(), 0) ==
            static_cast<long>(strlen(configurationBytes)) && std::equal(configurationBytes,
            configurationBytes + strlen(configurationBytes), output.begin()),
            "policy adapter reads the same selected bytes after final-follow or prefix traversal");
    }
    // The legacy RPC remains a distinct, final-follow operation.
    int writer = -1; ClientMetadata metadata;
    okay(readonlyOpen("/config-link", writer, metadata), "legacy generated open retains final-follow behavior");
    FD legacy(writer);
    readonlyRead(writer, 0, 4096, configurationBytes);
    for (const char* path : {"/config-link", "/link", "/absolute-link", "/bin/up-link"})
        readonlyOpenPolicyRefused(path, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, ELOOP);
    readonlyOpenPolicyRefused("/private/config", UINT32_MAX, EINVAL);
    readonlyOpenPolicyRefused("/private/missing", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, ENOENT);

    for (const auto& test : {Case{"/config-link", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT},
                             Case{"/private/config", UINT32_MAX}}) {
        AdapterOperand refused;
        darling_readonly_metadata output{41, 42, 43, 44, 45, 46, 47};
        const int expected = test.policy == UINT32_MAX ? EINVAL : ELOOP;
        require(darling_readonly_open_absolute_policy(test.path, strlen(test.path), test.policy,
            &refused.value, &output) == -expected && refused.value.fd == -1 && refused.value.route == UINT32_MAX &&
            output.kind == 41 && output.uid == 42 && output.gid == 43 && output.mode == 44 &&
            output.size == 45 && output.links == 46 && output.content_revision == 47,
            "policy adapter preserves every refused output and never takes native fallback");
    }
}
struct MappedOutput {
    void* address;
    size_t length;
    ~MappedOutput() { if (address != MAP_FAILED) munmap(address, length); }
};
void readonlyGuestMemoryControls(const darling_readonly_operand& operand) {
    const long pageSize = sysconf(_SC_PAGESIZE);
    require(pageSize > 0 && pageSize <= 1024 * 1024, "bounded native page size for counted delivery");
    const auto page = static_cast<size_t>(pageSize);
    MappedOutput mapping{mmap(nullptr, page * 2, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), page * 2};
    require(mapping.address != MAP_FAILED, "actual native guest-output mapping");
    auto* memory = static_cast<uint8_t*>(mapping.address);
    require(mprotect(memory + page, page, PROT_NONE) == 0, "actual inaccessible output guard page");

    std::fill(memory, memory + page, 0xa7);
    require(darling_readonly_read_at_guest(&operand, memory, 9, 1) == 9 &&
        std::equal(configurationBytes + 1, configurationBytes + 10, memory) &&
        std::all_of(memory + 9, memory + page, [](uint8_t value) { return value == 0xa7; }),
        "actual adapter delivers only returned positional bytes through counted copyout");

    std::fill(memory, memory + page, 0xa7);
    require(darling_readonly_read_at_guest(&operand, memory + page - 7, 12, 0) == 7 &&
        std::equal(configurationBytes, configurationBytes + 7, memory + page - 7) &&
        std::all_of(memory, memory + page - 7, [](uint8_t value) { return value == 0xa7; }),
        "guard-page short copy reports the exact delivered prefix without retry");
    require(darling_readonly_read_at_guest(&operand, memory + page, 1, 0) == -EFAULT,
        "inaccessible guest output returns a native fault instead of touching trusted memory");

    std::fill(memory, memory + page, 0xa7);
    require(mprotect(memory, page, PROT_READ) == 0, "make actual output page read-only");
    require(darling_readonly_read_at_guest(&operand, memory, 5, 1) == -EFAULT &&
        std::all_of(memory, memory + page, [](uint8_t value) { return value == 0xa7; }),
        "read-only output refuses without changing destination bytes");
    require(mprotect(memory, page, PROT_READ | PROT_WRITE) == 0, "restore output page for refusal controls");
    require(darling_readonly_read_at_guest(&operand, memory, 1, -1) == -EINVAL &&
        darling_readonly_read_at_guest(&operand, memory, 4097, 0) == -EINVAL &&
        std::all_of(memory, memory + page, [](uint8_t value) { return value == 0xa7; }),
        "invalid positional delivery requests preserve output before transport");
    require(darling_readonly_read_at_guest(&operand, nullptr, 0, 0) == 0 &&
        darling_readonly_read_at_guest(&operand, memory + page, 1, strlen(configurationBytes)) == 0,
        "zero-length and EOF results do not access the guest destination");
    darling_readonly_description description{};
    okay(darling_readonly_describe(&operand, &description), "description after counted positional delivery");
    require(description.offset == 12 && description.flags == 0,
        "successful, partial and refused guest delivery leave the shared positional-read cursor unchanged");
}
void readonlyAdapterControls() {
    AdapterOperand opened, alias;
    darling_readonly_metadata metadata{};
    okay(darling_readonly_open_absolute("/private/config", strlen("/private/config"), &opened.value, &metadata),
        "actual dormant adapter opens through generated RPC and real Server");
    require(opened.value.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        (fcntl(opened.value.fd, F_GETFD) & FD_CLOEXEC) && metadata.uid == 999 && metadata.gid == 888 &&
        metadata.mode == 0 && metadata.size == strlen(configurationBytes), "adapter adopts recorded metadata and CLOEXEC lease");
    okay(darling_readonly_acquire(opened.value.fd, &alias.value), "adapter captures and classifies a real managed alias");
    require(alias.value.fd != opened.value.fd && alias.value.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        (fcntl(alias.value.fd, F_GETFD) & FD_CLOEXEC), "adapter alias has independent native ownership");
    std::array<uint8_t, 32> output; output.fill(0xa7);
    require(darling_readonly_read(&opened.value, output.data(), 7) == 7 &&
        std::equal(configurationBytes, configurationBytes + 7, output.begin()), "actual adapter sequential bytes");
    require(darling_readonly_read(&alias.value, output.data(), 5) == 5 &&
        std::equal(configurationBytes + 7, configurationBytes + 12, output.begin()), "adapter aliases use one server cursor");
    require(darling_readonly_read_at(&opened.value, output.data(), 3, 1) == 3 &&
        std::equal(configurationBytes + 1, configurationBytes + 4, output.begin()), "actual adapter positional bytes");
    darling_readonly_description description{};
    okay(darling_readonly_describe(&alias.value, &description), "actual adapter recorded description");
    require(description.offset == 12 && description.access == DSERVER_READONLY_FILESYSTEM_ACCESS_READ &&
        description.flags == 0 && description.metadata.uid == 999 && description.metadata.content_revision == 1,
        "adapter positional read preserves shared offset and recorded policy");
    readonlyGuestMemoryControls(alias.value);
    uint64_t next = UINT64_MAX;
    okay(darling_readonly_seek(&opened.value, -5, DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT, &next),
        "actual adapter shared seek");
    require(next == 7, "adapter seek uses server description");
    int flags = -1;
    okay(darling_readonly_get_status_flags(&alias.value, &flags), "adapter converts recorded read flags");
    require(flags == 0, "adapter does not expose native writer flags");
    okay(darling_readonly_set_status_flags(&opened.value, 8), "adapter sets BSD append through shared description");
    okay(darling_readonly_get_status_flags(&alias.value, &flags), "adapter alias observes shared append");
    require(flags == 8 && darling_readonly_set_status_flags(&opened.value, 4) == -EOPNOTSUPP,
        "adapter accepts only its declared BSD status flag set");
    output.fill(0xa7);
    require(darling_readonly_read_at(&opened.value, output.data(), 1, -1) == -EINVAL &&
        darling_readonly_read(&opened.value, output.data(), 4097) == -EINVAL &&
        std::all_of(output.begin(), output.end(), [](uint8_t value) { return value == 0xa7; }),
        "adapter rejects unrepresentable read requests without changing memory");
    darling_readonly_release(&opened.value);
    require(opened.value.fd == -1 && opened.value.route == UINT32_MAX &&
        darling_readonly_read(&alias.value, output.data(), 5) == 5 &&
        std::equal(configurationBytes + 7, configurationBytes + 12, output.begin()),
        "adapter release retires one owner while retained alias remains usable");

    FD native(static_cast<int>(syscall(SYS_memfd_create, "adapter-native-route", MFD_CLOEXEC)));
    FD replacement(static_cast<int>(syscall(SYS_memfd_create, "adapter-replacement", MFD_CLOEXEC)));
    require(native.fd() >= 0 && replacement.fd() >= 0 && write(native.fd(), "native", 6) == 6 &&
        write(replacement.fd(), "other!", 6) == 6, "distinct real native descriptor contents");
    AdapterOperand retained;
    okay(darling_readonly_acquire(native.fd(), &retained.value), "adapter positively classifies a native operand");
    require(retained.value.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE &&
        dup2(replacement.fd(), native.fd()) == native.fd(), "reuse original descriptor number after adapter capture");
    output.fill(0xa7);
    require(pread(retained.value.fd, output.data(), 6, 0) == 6 &&
        std::equal(output.begin(), output.begin() + 6, "native"), "explicit native fallback uses the pinned original kernel object");
    require(darling_readonly_read(&retained.value, output.data(), 1) == -EOPNOTSUPP,
        "managed adapter method does not silently dispatch a native operand");
    int ordinary[2]; require(pipe2(ordinary, O_CLOEXEC) == 0, "adapter unknown writer control");
    FD reader(ordinary[0]), writer(ordinary[1]); AdapterOperand refused;
    require(darling_readonly_acquire(writer.fd(), &refused.value) == -EBADF &&
        darling_readonly_acquire(reader.fd(), &refused.value) == -EBADF &&
        refused.value.fd == -1 && refused.value.route == UINT32_MAX && fcntl(writer.fd(), F_GETFD) >= 0,
        "adapter propagates terminal classifier refusal and preserves caller descriptor ownership");
}
struct NativePipeEndpoints {
    FD reader;
    FD writer;
};
NativePipeEndpoints createNativePipe() {
    int reader = -1, writer = -1;
    okay(dserver_rpc_native_pipe_create(&reader, &writer), "actual generated owned native-pipe creation");
    NativePipeEndpoints endpoints{FD(reader), FD(writer)};
    struct stat readIdentity{}, writeIdentity{};
    require(reader >= 0 && writer >= 0 && reader != writer &&
        (fcntl(reader, F_GETFD) & FD_CLOEXEC) && (fcntl(writer, F_GETFD) & FD_CLOEXEC) &&
        fstat(reader, &readIdentity) == 0 && fstat(writer, &writeIdentity) == 0 &&
        S_ISFIFO(readIdentity.st_mode) && S_ISFIFO(writeIdentity.st_mode) &&
        readIdentity.st_dev == writeIdentity.st_dev && readIdentity.st_ino == writeIdentity.st_ino &&
        (fcntl(reader, F_GETFL) & (O_ACCMODE | O_NONBLOCK)) == O_RDONLY &&
        (fcntl(writer, F_GETFL) & (O_ACCMODE | O_NONBLOCK)) == O_WRONLY,
        "owned pipe publishes both blocking endpoints with atomic close-on-exec receipt");
    return endpoints;
}
FD nativePipeControls() {
    auto endpoints = createNativePipe();
    readonlyClassify(endpoints.reader.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
    readonlyClassify(endpoints.writer.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
    for (auto endpoint : {std::pair{endpoints.reader.fd(), DSERVER_READONLY_FILESYSTEM_ACCESS_READ},
            {endpoints.writer.fd(), DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE}}) {
        uint32_t route = 71, access = 72;
        okay(dserver_rpc_readonly_filesystem_classify_owned_pipe(endpoint.first, &route, &access),
            "actual typed classifier checks registered pipe endpoint");
        require(route == DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE && access == endpoint.second,
            "typed classifier separates owned pipes from other native objects and supplies direction");
    }
    AdapterOperand reader, writer;
    okay(darling_readonly_acquire(endpoints.reader.fd(), &reader.value), "adapter captures positively owned native pipe reader");
    okay(darling_readonly_acquire(endpoints.writer.fd(), &writer.value), "adapter captures positively owned native pipe writer");
    require(reader.value.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE &&
        writer.value.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE,
        "both owned pipe endpoints have explicit native routes");
    FD alias(dup(endpoints.reader.fd()));
    require(alias.fd() >= 0, "duplicate owned native reader");
    readonlyClassify(alias.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
    const auto path = "/proc/self/fd/" + std::to_string(alias.fd());
    FD reopenedReader(open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    FD reopenedBoth(open(path.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC));
    require(reopenedReader.fd() >= 0 && reopenedBoth.fd() >= 0, "reopen native endpoints of a positively owned pipe");
    readonlyClassify(reopenedReader.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
    readonlyClassify(reopenedBoth.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
    uint32_t pipeRoute = 71, pipeAccess = 72;
    require(dserver_rpc_readonly_filesystem_classify_owned_pipe(reopenedBoth.fd(), &pipeRoute, &pipeAccess) == -EOPNOTSUPP &&
        pipeRoute == 71 && pipeAccess == 72, "new pipe contract refuses unsupported bidirectional reopen without changing older classification");
    FD ordinaryObject(static_cast<int>(syscall(SYS_memfd_create, "typed-pipe-non-pipe", MFD_CLOEXEC)));
    require(ordinaryObject && dserver_rpc_readonly_filesystem_classify_owned_pipe(ordinaryObject.fd(), &pipeRoute, &pipeAccess) == -EOPNOTSUPP &&
        pipeRoute == 71 && pipeAccess == 72, "typed pipe contract cannot authorize other native object classes");

    int unknown[2];
    require(pipe2(unknown, O_CLOEXEC) == 0, "unregistered native pipe remains a separate routing object");
    FD unknownReader(unknown[0]), unknownWriter(unknown[1]);
    readonlyClassifyRefused(unknownReader.fd(), EBADF);
    readonlyClassifyRefused(unknownWriter.fd(), EBADF);
    require(dserver_rpc_readonly_filesystem_classify_owned_pipe(unknownReader.fd(), &pipeRoute, &pipeAccess) == -EBADF &&
        pipeRoute == 71 && pipeAccess == 72, "unregistered pipe does not acquire the typed owned-pipe result");
    require(dup2(unknownReader.fd(), endpoints.reader.fd()) == endpoints.reader.fd(),
        "replace positively owned descriptor number with an unknown pipe");
    readonlyClassifyRefused(endpoints.reader.fd(), EBADF);
    require(dup2(endpoints.writer.fd(), unknownReader.fd()) == unknownReader.fd(),
        "replace unknown descriptor number with a positively owned alias");
    readonlyClassify(unknownReader.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
    std::array<uint8_t, 4> data{};
    require(darling_readonly_read(&reader.value, data.data(), data.size()) == -EOPNOTSUPP,
        "managed file methods do not consume native pipe data");
    require(write(writer.value.fd, "pipe", 4) == 4, "write through the adapter's retained native writer");
    pollfd readable{reader.value.fd, POLLIN, 0};
    require(poll(&readable, 1, 1000) == 1 && (readable.revents & POLLIN) &&
        read(reader.value.fd, data.data(), data.size()) == 4 && std::equal(data.begin(), data.end(), "pipe"),
        "captured native reader keeps the owned object after original-number replacement");

    auto eof = createNativePipe();
    FD lastWriter(dup(eof.writer.fd()));
    require(lastWriter.fd() >= 0, "owned pipe final-writer alias control");
    eof.writer = FD();
    pollfd hangup{eof.reader.fd(), POLLIN, 0};
    require(poll(&hangup, 1, 0) == 0, "live writer alias preserves ordinary empty-pipe behavior");
    lastWriter = FD();
    require(poll(&hangup, 1, 1000) == 1 && (hangup.revents & POLLHUP) &&
        read(eof.reader.fd(), data.data(), 1) == 0,
        "identity-only Server pin cannot postpone native EOF or HUP");

    darling_readonly_release(&reader.value);
    alias = FD(); reopenedReader = FD(); reopenedBoth = FD(); endpoints.reader = FD(); unknownWriter = FD();
    struct sigaction ignored{}, previous{};
    ignored.sa_handler = SIG_IGN; sigemptyset(&ignored.sa_mask);
    require(sigaction(SIGPIPE, &ignored, &previous) == 0, "bound broken-pipe signal observation");
    errno = 0;
    const auto written = write(writer.value.fd, "x", 1);
    const auto writeError = errno;
    require(sigaction(SIGPIPE, &previous, nullptr) == 0, "restore native broken-pipe signal disposition");
    require(written == -1 && writeError == EPIPE,
        "identity-only Server pin cannot suppress native EPIPE after final reader close");
    unknownReader = FD();
    darling_readonly_release(&writer.value);
    return std::move(endpoints.writer);
}
int readonlyPathStat(const std::string& path, darling_recorded_regular_stat& values) {
    return dserver_rpc_readonly_filesystem_regular_path_stat(static_cast<uint32_t>(path.size()),
        reinterpret_cast<const uint8_t*>(path.data()), &values.present, &values.device, &values.inode,
        &values.links, &values.size, &values.blocks512, &values.block_size, &values.uid, &values.gid,
        &values.permissions, &values.flags, &values.generation,
        &values.access.seconds, &values.access.nanoseconds,
        &values.modification.seconds, &values.modification.nanoseconds,
        &values.change.seconds, &values.change.nanoseconds, &values.birth.seconds, &values.birth.nanoseconds);
}
int readonlyTypedPathStat(const std::string& path, uint32_t policy, darling_recorded_path_stat& result) {
    auto& values = result.fields;
    return dserver_rpc_readonly_filesystem_path_stat(static_cast<uint32_t>(path.size()),
        reinterpret_cast<const uint8_t*>(path.data()), policy, &result.kind,
        &values.present, &values.device, &values.inode, &values.links, &values.size,
        &values.blocks512, &values.block_size, &values.uid, &values.gid,
        &values.permissions, &values.flags, &values.generation,
        &values.access.seconds, &values.access.nanoseconds, &values.modification.seconds,
        &values.modification.nanoseconds, &values.change.seconds, &values.change.nanoseconds,
        &values.birth.seconds, &values.birth.nanoseconds);
}

int readonlyDispatchedPathStat(const std::string& path, uint32_t policy, uint32_t& route, darling_recorded_path_stat& result) {
    auto& values = result.fields;
    return dserver_rpc_readonly_filesystem_path_stat_dispatch(static_cast<uint32_t>(path.size()),
        reinterpret_cast<const uint8_t*>(path.data()), policy, &route, &result.kind,
        &values.present, &values.device, &values.inode, &values.links, &values.size,
        &values.blocks512, &values.block_size, &values.uid, &values.gid,
        &values.permissions, &values.flags, &values.generation,
        &values.access.seconds, &values.access.nanoseconds, &values.modification.seconds,
        &values.modification.nanoseconds, &values.change.seconds, &values.change.nanoseconds,
        &values.birth.seconds, &values.birth.nanoseconds);
}

int readonlyCwdPathStat(const std::string& path, uint32_t policy, uint32_t& route, darling_recorded_path_stat& result) {
    auto& values = result.fields;
    return dserver_rpc_readonly_filesystem_path_stat_cwd(static_cast<uint32_t>(path.size()),
        reinterpret_cast<const uint8_t*>(path.data()), policy, &route, &result.kind,
        &values.present, &values.device, &values.inode, &values.links, &values.size,
        &values.blocks512, &values.block_size, &values.uid, &values.gid,
        &values.permissions, &values.flags, &values.generation,
        &values.access.seconds, &values.access.nanoseconds, &values.modification.seconds,
        &values.modification.nanoseconds, &values.change.seconds, &values.change.nanoseconds,
        &values.birth.seconds, &values.birth.nanoseconds);
}

int readonlyCwd(uint32_t operation, const std::string& path, uint32_t& route) {
    return dserver_rpc_readonly_filesystem_cwd(operation, static_cast<uint32_t>(path.size()),
        reinterpret_cast<const uint8_t*>(path.data()), &route);
}
void readonlyCwdControls() {
    uint32_t route = UINT32_MAX;
    darling_recorded_path_stat observed{};
    okay(readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, "/private", route),
        "actual authenticated Process chdir");
    require(route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED, "Process chdir selects only managed authority");
    okay(readonlyCwdPathStat("config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, route, observed),
        "actual selected relative stat after chdir");
    require(route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED && observed.fields.inode == selectedRegularStat.inode &&
        observed.fields.device == selectedRegularStat.device && observed.fields.permissions == 0,
        "relative path shares recorded identity with the already qualified descriptor");
    okay(readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY, "", route),
        "query selected open namespace without changing cwd");
    require(route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED, "cwd route query returns explicit managed selection");
    int opened = -1;
    Filesystem::ReadonlyDescriptorMetadata metadata{};
    okay(dserver_rpc_readonly_filesystem_open_cwd(6, reinterpret_cast<const uint8_t*>("config"),
        DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, &opened, &metadata.kind, &metadata.uid,
        &metadata.gid, &metadata.mode, &metadata.size, &metadata.links, &metadata.contentRevision),
        "actual generated cwd-open uses the retained Process directory");
    FD cwdLease(opened);
    require(metadata.uid == selectedRegularStat.uid && metadata.gid == selectedRegularStat.gid &&
        metadata.size == selectedRegularStat.size && (fcntl(cwdLease.fd(), F_GETFD) & FD_CLOEXEC),
        "cwd-open retains recorded metadata and atomic descriptor ownership");
    route = UINT32_MAX;
    okay(dserver_rpc_readonly_filesystem_classify_dispatch(cwdLease.fd(), &route),
        "actual generated selected descriptor dispatch");
    require(route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED, "cwd-open alias selects its managed description");
    cwdLease = FD();
    okay(readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR, "/", route), "actual Thread cwd override");
    okay(readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, "/private", route), "change Process cwd under Thread override");
    route = UINT32_MAX;
    require(readonlyCwdPathStat("config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, route, observed) == -ENOENT &&
        route == UINT32_MAX && observed.fields.inode == selectedRegularStat.inode,
        "Process chdir preserves the calling Thread override and failed metadata outputs");
    okay(readonlyCwdPathStat("private/config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, route, observed),
        "Thread override is the relative lookup anchor");
    okay(readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR, "", route), "clear actual Thread cwd override");
    route = UINT32_MAX;
    require(readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR, "", route) == -EBADF && route == UINT32_MAX,
        "repeated Thread cwd reset fails without publishing a route");
    okay(readonlyCwdPathStat("config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, route, observed),
        "cleared Thread override resumes Process cwd");
    route = UINT32_MAX;
    require(readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, "/private/config", route) == -ENOTDIR &&
        readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, "/private/missing", route) == -ENOENT &&
        readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY, "", route) == -EOPNOTSUPP && route == UINT32_MAX,
        "invalid cwd and unsupported native-only operations preserve the managed selection");
    okay(readonlyCwdPathStat("config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, route, observed),
        "failed cwd changes retain the previous real anchor");
    okay(readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, "..", route), "relative parent chdir uses retained directory");
    okay(readonlyCwdPathStat("config-link", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN, route, observed),
        "relative literal symlink metadata after parent chdir");
    require(route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED && observed.kind == DARLING_RECORDED_KIND_SYMLINK,
        "relative lstat preserves explicit final-component policy");
}

FD readonlyClientControls() {
    uint32_t version = 0, path = 0, count = 0, capabilities = 0;
    okay(dserver_rpc_readonly_filesystem_status(&version, &path, &count, &capabilities),
        "actual generated selected transport status");
    require(version == 1 && path == 4096 && count == 4096 &&
        capabilities == DSERVER_READONLY_FILESYSTEM_CAPABILITIES,
        "selected read-only protocol advertises exactly the implemented capabilities");
    readonlyOpenPolicyControls();
    auto lease = readonlyOpenConfiguration();
    readonlyDescription(lease.fd(), 0, 0);
    okay(dserver_rpc_readonly_filesystem_regular_stat(
        lease.fd(), &selectedRegularStat.present, &selectedRegularStat.device,
        &selectedRegularStat.inode, &selectedRegularStat.links, &selectedRegularStat.size,
        &selectedRegularStat.blocks512, &selectedRegularStat.block_size,
        &selectedRegularStat.uid, &selectedRegularStat.gid, &selectedRegularStat.permissions,
        &selectedRegularStat.flags, &selectedRegularStat.generation,
        &selectedRegularStat.access.seconds, &selectedRegularStat.access.nanoseconds,
        &selectedRegularStat.modification.seconds, &selectedRegularStat.modification.nanoseconds,
        &selectedRegularStat.change.seconds, &selectedRegularStat.change.nanoseconds,
        &selectedRegularStat.birth.seconds, &selectedRegularStat.birth.nanoseconds),
        "actual authenticated selected-image regular-stat RPC");
    require(darling_recorded_regular_stat_valid_transport(&selectedRegularStat),
        "regular-stat provider returns the shared bounded projection");
    require(selectedRegularStat.device == 301 && selectedRegularStat.inode != 0 &&
        selectedRegularStat.links == 1 && selectedRegularStat.size == strlen(configurationBytes) &&
        selectedRegularStat.block_size > 0 && selectedRegularStat.uid == 999 &&
        selectedRegularStat.gid == 888 && selectedRegularStat.permissions == 0 &&
        selectedRegularStat.flags == 0 && selectedRegularStat.generation == 57,
        "protected format-2 selection reaches the authenticated stat provider");
    darling_recorded_regular_stat pathStat{};
    okay(readonlyPathStat("/private/config", pathStat), "actual selected path stat without descriptor rights");
    require(pathStat.device == selectedRegularStat.device && pathStat.inode == selectedRegularStat.inode &&
        pathStat.uid == selectedRegularStat.uid && pathStat.gid == selectedRegularStat.gid &&
        pathStat.permissions == selectedRegularStat.permissions && pathStat.size == selectedRegularStat.size,
        "path and descriptor stat share recorded identity and permissions");
    darling_recorded_path_stat directory{}, link{}, followed{};
    okay(readonlyTypedPathStat("/private", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, directory),
        "actual selected directory stat");
    okay(readonlyTypedPathStat("/config-link", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN, link),
        "actual selected literal symlink stat");
    okay(readonlyTypedPathStat("/config-link", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, followed),
        "actual selected followed symlink stat");
    require(directory.kind == DARLING_RECORDED_KIND_DIRECTORY && directory.fields.links >= 2 &&
        link.kind == DARLING_RECORDED_KIND_SYMLINK && link.fields.inode != pathStat.inode &&
        followed.kind == DARLING_RECORDED_KIND_REGULAR && followed.fields.inode == pathStat.inode &&
        directory.fields.device == pathStat.device && link.fields.device == pathStat.device,
        "directory and symlink metadata share the selected identity domain without conflating types");
    uint32_t dispatchedRoute = UINT32_MAX;
    darling_recorded_path_stat dispatched{};
    okay(readonlyDispatchedPathStat("/private", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
        dispatchedRoute, dispatched), "actual authenticated selected namespace directory dispatch");
    require(dispatchedRoute == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        dispatched.kind == directory.kind && dispatched.fields.inode == directory.fields.inode &&
        dispatched.fields.device == directory.fields.device,
        "dispatch route and typed directory metadata share the selected namespace");
    okay(readonlyDispatchedPathStat("/config-link", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN,
        dispatchedRoute, dispatched), "actual authenticated selected namespace symlink dispatch");
    require(dispatchedRoute == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        dispatched.kind == link.kind && dispatched.fields.inode == link.fields.inode,
        "dispatch retains explicit lstat final-component policy");
    const auto dispatchedBefore = dispatched; dispatchedRoute = UINT32_MAX;
    require(readonlyDispatchedPathStat("/private/missing", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
        dispatchedRoute, dispatched) == -ENOENT &&
        readonlyDispatchedPathStat("relative", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
        dispatchedRoute, dispatched) == -EOPNOTSUPP && dispatchedRoute == UINT32_MAX &&
        dispatched.kind == dispatchedBefore.kind && dispatched.fields.inode == dispatchedBefore.fields.inode,
        "selected missing and unsupported relative paths never publish a native fallback route");
    readonlyCwdControls();
    auto beforePathStat = pathStat;
    require(readonlyPathStat("/private/missing", pathStat) == -ENOENT &&
        pathStat.inode == beforePathStat.inode && pathStat.uid == beforePathStat.uid,
        "missing path stat leaves metadata unchanged");
    readonlyDescription(lease.fd(), 0, 0);
    readonlyRead(lease.fd(), 0, 4096, configurationBytes);
    readonlyRead(lease.fd(), 7, 5, std::string(configurationBytes).substr(7, 5));
    readonlyRead(lease.fd(), 0, 7, std::string(configurationBytes).substr(0, 7));
    readonlyRead(lease.fd(), strlen(configurationBytes), 16, "");
    readonlyRead(lease.fd(), 0, 0, "");
    readonlyDescription(lease.fd(), 0, 0);
    readonlySequential(lease.fd(), 7, std::string(configurationBytes).substr(0, 7));
    readonlyDescription(lease.fd(), 7, 0);
    // The generated private wrapper rejects an unrepresentable wire count
    // locally with this native provider's bad-message result.
    readonlyReadRefused(lease.fd(), 0, 4097, EBADMSG);
    readonlyReadRefused(lease.fd(), UINT64_MAX, 1, EOVERFLOW);
    readonlyOpenRefused("private/config", EINVAL);
    readonlyOpenRefused(std::string("/private/config\0suffix", 22), EINVAL);
    readonlyOpenRefused(std::string(4096, '/'), ENAMETOOLONG);
    readonlyOpenRefused("/private/missing", ENOENT);
    // Native data written to the lifetime pipe cannot become file operations.
    require(write(lease.fd(), "x", 1) == 1, "lease pipe accepts inert native bytes");
    readonlyRead(lease.fd(), 0, 4096, configurationBytes);

    // Both native and Mach-O exec checkouts are outside this selected
    // transport's scope. Refusal precedes any native listener mutation.
    for (bool macho : {false, true}) {
        int listener[2]; require(pipe2(listener, O_CLOEXEC) == 0, "exec refusal control pipe");
        FD reader(listener[0]), writer(listener[1]);
        const int flags = fcntl(reader.fd(), F_GETFL);
        uint64_t attempt = 71, processIdentity = 72;
        require(flags >= 0 && !(flags & O_NONBLOCK) &&
            dserver_rpc_checkout(reader.fd(), macho, -1, &attempt, &processIdentity) == -EOPNOTSUPP &&
            attempt == 0 && processIdentity == 0 && fcntl(reader.fd(), F_GETFL) == flags,
            "selected native and Mach-O exec checkout refuse before listener mutation");
        readonlyRead(lease.fd(), 0, 4096, configurationBytes);
    }

    FD ordinaryDuplicate(dup(lease.fd()));
    FD closeOnExecDuplicate(fcntl(lease.fd(), F_DUPFD_CLOEXEC, 0));
    require(ordinaryDuplicate.fd() >= 0 && closeOnExecDuplicate.fd() >= 0 &&
        !(fcntl(ordinaryDuplicate.fd(), F_GETFD) & FD_CLOEXEC) &&
        (fcntl(closeOnExecDuplicate.fd(), F_GETFD) & FD_CLOEXEC), "native alias close-on-exec flags stay per descriptor");
    readonlyClassify(lease.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED);
    readonlyClassify(ordinaryDuplicate.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED);
    readonlyClassify(closeOnExecDuplicate.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED);
    const std::string leasePath = "/proc/self/fd/" + std::to_string(lease.fd());
    FD reopenedReader(open(leasePath.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC));
    FD reopenedBoth(open(leasePath.c_str(), O_RDWR | O_NONBLOCK | O_CLOEXEC));
    require(reopenedReader.fd() >= 0 && reopenedBoth.fd() >= 0, "reopen actual inert endpoints for wrong-access controls");
    readonlyClassifyRefused(reopenedReader.fd(), EBADF);
    readonlyClassifyRefused(reopenedBoth.fd(), EBADF);
    readonlyReadRefused(reopenedReader.fd(), 0, 1, EBADF);
    readonlyReadRefused(reopenedBoth.fd(), 0, 1, EBADF);
    readonlySequential(ordinaryDuplicate.fd(), 5, std::string(configurationBytes).substr(7, 5));
    readonlyDescription(closeOnExecDuplicate.fd(), 12, 0);
    readonlyRead(lease.fd(), 1, 3, std::string(configurationBytes).substr(1, 3));
    readonlyDescription(lease.fd(), 12, 0);
    { auto independent = readonlyOpenConfiguration(); readonlyDescription(independent.fd(), 0, 0); }
    const int nativeFlags = fcntl(lease.fd(), F_GETFL);
    okay(dserver_rpc_readonly_filesystem_set_flags(ordinaryDuplicate.fd(), DSERVER_READONLY_FILESYSTEM_FLAG_APPEND),
        "actual generated shared file-status flag update");
    readonlyDescription(closeOnExecDuplicate.fd(), 12, DSERVER_READONLY_FILESYSTEM_FLAG_APPEND);
    require(fcntl(lease.fd(), F_GETFL) == nativeFlags &&
        dserver_rpc_readonly_filesystem_set_flags(lease.fd(), 2) == -EINVAL,
        "shared recorded flags do not mutate native pipe status and unsupported flags refuse");
    readonlyDescription(lease.fd(), 12, DSERVER_READONLY_FILESYSTEM_FLAG_APPEND);
    readonlySeek(ordinaryDuplicate.fd(), -5, DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT, 7);
    readonlySequential(closeOnExecDuplicate.fd(), 5, std::string(configurationBytes).substr(7, 5));
    readonlySeek(lease.fd(), -2, DSERVER_READONLY_FILESYSTEM_SEEK_END, strlen(configurationBytes) - 2);
    readonlySequential(ordinaryDuplicate.fd(), 4096, std::string(configurationBytes).substr(strlen(configurationBytes) - 2));
    readonlySequential(lease.fd(), 1, "");
    readonlySequential(lease.fd(), 0, "");
    readonlyDescription(lease.fd(), strlen(configurationBytes), DSERVER_READONLY_FILESYSTEM_FLAG_APPEND);
    readonlySeek(lease.fd(), INT64_MAX, DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN, INT64_MAX);
    readonlySequentialRefused(lease.fd(), 1, EOVERFLOW);
    readonlySeekRefused(lease.fd(), 1, DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT, EOVERFLOW);
    readonlySeekRefused(lease.fd(), -1, DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN, EINVAL);
    readonlySeekRefused(lease.fd(), INT64_MIN, DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT, EINVAL);
    readonlySeekRefused(lease.fd(), 0, 3, EINVAL);
    readonlySequentialRefused(lease.fd(), 4097, EBADMSG);
    readonlyDescription(lease.fd(), INT64_MAX, DSERVER_READONLY_FILESYSTEM_FLAG_APPEND);
    readonlySeek(lease.fd(), 0, DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN, 0);
    okay(dserver_rpc_readonly_filesystem_set_flags(lease.fd(), 0), "clear shared recorded flags");
    int other[2]; require(pipe2(other, O_CLOEXEC) == 0, "independent wrong-object control pipe");
    FD otherReader(other[0]), otherWriter(other[1]);
    readonlyClassifyRefused(otherReader.fd(), EBADF);
    readonlyClassifyRefused(otherWriter.fd(), EBADF);
    readonlyClassify(server_startup_rpc_socket, DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
    readonlyReadRefused(otherReader.fd(), 0, 1, EBADF);
    readonlyReadRefused(otherWriter.fd(), 0, 1, EBADF);
    FD regular(static_cast<int>(syscall(SYS_memfd_create, "readonly-lease-control", MFD_CLOEXEC)));
    require(regular.fd() >= 0, "regular native descriptor control");
    readonlyClassify(regular.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
    readonlyReadRefused(regular.fd(), 0, 1, EBADF);
    readonlyRead(ordinaryDuplicate.fd(), 1, 6, std::string(configurationBytes).substr(1, 6));
    readonlyRead(closeOnExecDuplicate.fd(), 2, 6, std::string(configurationBytes).substr(2, 6));
    const int originalNumber = lease.fd();
    lease = FD();
    require(dup2(otherWriter.fd(), originalNumber) == originalNumber, "reuse closed lease number for a different kernel object");
    FD reused(originalNumber);
    readonlyReadRefused(reused.fd(), 0, 1, EBADF);
    readonlyClassifyRefused(reused.fd(), EBADF);
    require(dup2(regular.fd(), reused.fd()) == reused.fd(), "reuse prior lease number for an ordinary native file");
    readonlyClassify(reused.fd(), DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
    require(dup2(ordinaryDuplicate.fd(), otherWriter.fd()) == otherWriter.fd(), "dup2 replaces a native destination with the real lease");
    readonlyRead(otherWriter.fd(), 0, 4096, configurationBytes);
    ordinaryDuplicate = FD();
    readonlyRead(closeOnExecDuplicate.fd(), 0, 4096, configurationBytes);

    // The queued SCM_RIGHTS reference is the sole writer before reception.
    int queued[2]; require(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, queued) == 0,
        "native queued-descriptor lifetime control");
    FD queueSender(queued[0]), queueReceiver(queued[1]);
    auto queuedLease = readonlyOpenConfiguration();
    sendDescriptor(queueSender.fd(), 'K', queuedLease.fd());
    queuedLease = FD();
    auto received = receiveDescriptor(queueReceiver.fd(), 'K');
    readonlyRead(received.fd(), 0, 4096, configurationBytes);
    readonlyAdapterControls();
    return closeOnExecDuplicate;
}
bool hasPipeReader(const struct stat& identity) {
    for (int descriptor : descriptors()) {
        struct stat candidate{};
        if (fstat(descriptor, &candidate) == 0 && candidate.st_dev == identity.st_dev &&
            candidate.st_ino == identity.st_ino && S_ISFIFO(candidate.st_mode) &&
            (fcntl(descriptor, F_GETFL) & O_ACCMODE) == O_RDONLY) return true;
    }
    return false;
}
bool hasPipeIdentityPin(const struct stat& identity) {
    for (int descriptor : descriptors()) {
        struct stat candidate{};
        const int flags = fcntl(descriptor, F_GETFL);
        if (flags >= 0 && (flags & O_PATH) && fstat(descriptor, &candidate) == 0 &&
            candidate.st_dev == identity.st_dev && candidate.st_ino == identity.st_ino &&
            S_ISFIFO(candidate.st_mode)) return true;
    }
    return false;
}
void ordinaryIdentity(uid_t uid, gid_t gid, bool dumpable) {
    std::array<uid_t, 3> users{}; std::array<gid_t, 3> groups{};
    require(getresuid(&users[0], &users[1], &users[2]) == 0 && users == std::array<uid_t, 3>{uid, uid, uid} &&
        getresgid(&groups[0], &groups[1], &groups[2]) == 0 && groups == std::array<gid_t, 3>{gid, gid, gid},
        "all native identities permanently ordinary");
    require(static_cast<uid_t>(setfsuid(static_cast<uid_t>(-1))) == uid &&
        static_cast<gid_t>(setfsgid(static_cast<gid_t>(-1))) == gid, "native filesystem IDs remain ordinary");
    gid_t supplementary = 0;
    require(getgroups(1, &supplementary) == 1 && supplementary == gid, "actual native supplementary group snapshot");
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct capability[2]{};
    require(syscall(SYS_capget, &header, capability) == 0, "observe native capabilities");
    for (const auto& part : capability)
        require(!part.effective && !part.permitted && !part.inheritable, "native capabilities are empty");
    require(prctl(PR_GET_DUMPABLE) == (dumpable ? 1 : 0) &&
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1, "native confinement retained");
}
void childDrop(uid_t uid, gid_t gid) {
    require(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == 0 &&
        prctl(PR_SET_KEEPCAPS, 0) == 0 && setgroups(1, &gid) == 0 &&
        setresgid(gid, gid, gid) == 0 && setresuid(uid, uid, uid) == 0, "client native privilege drop");
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct empty[2]{};
    require(syscall(SYS_capset, &header, empty) == 0 && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
        prctl(PR_SET_DUMPABLE, 1) == 0 && prctl(PR_SET_PDEATHSIG, SIGKILL) == 0,
        "client post-drop lifetime and ordinary dumpability");
    ordinaryIdentity(uid, gid, true);
}

StartupDirectories writablePrefix(const char* lowerPath, const char* prefixPath, uid_t uid, gid_t gid) {
    const std::string prefix(prefixPath);
    require(prefix.size() > 6 && prefix.substr(prefix.size() - 6) == "/mount", "fresh fixed prefix mount leaf");
    const auto parent = prefix.substr(0, prefix.size() - 6);
    for (const char* leaf : {"upper", "work"}) {
        std::string path = parent + '/' + leaf;
        require(mkdir(path.c_str(), 0700) == 0 && chown(path.c_str(), uid, gid) == 0, "fresh private writable prefix layer");
    }
    FD lower(open(lowerPath, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    FD upper(open((parent + "/upper").c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    FD work(open((parent + "/work").c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(lower.fd() >= 0 && upper.fd() >= 0 && work.fd() >= 0, "pin actual writable-overlay inputs");
    const std::string options = "lowerdir=/proc/self/fd/" + std::to_string(lower.fd()) +
        ",upperdir=/proc/self/fd/" + std::to_string(upper.fd()) + ",workdir=/proc/self/fd/" + std::to_string(work.fd());
    require(mount("overlay", prefixPath, "overlay", MS_NOSUID | MS_NODEV, options.c_str()) == 0,
        "mount actual writable legacy prefix overlay");
    FD mounted(open(prefixPath, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct statfs filesystem{}; struct stat identity{};
    require(mounted.fd() >= 0 && fstatfs(mounted.fd(), &filesystem) == 0 &&
        filesystem.f_type == OVERLAYFS_SUPER_MAGIC && !(filesystem.f_flags & ST_RDONLY) &&
        fstat(mounted.fd(), &identity) == 0 && identity.st_uid == uid && identity.st_gid == gid &&
        (identity.st_mode & 07777) == 0700, "writable ordinary-owned actual prefix root");
    auto result = StartupDirectories::captureRootKernelOverlay(lower.fd(), mounted.fd());
    require(result.available() && result.state() == StartupDirectories::State::Captured, "capture real startup directories");
    return result;
}

void connectRpc(const std::string& prefix) {
    if (server_startup_rpc_socket >= 0) close(server_startup_rpc_socket);
    server_startup_rpc_socket = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    require(server_startup_rpc_socket >= 0, "native generated-RPC socket");
    sockaddr_un local{}; local.sun_family = AF_UNIX;
    // An automatically allocated abstract address is distinct for every
    // native client, including a rejected additional process.
    require(bind(server_startup_rpc_socket, reinterpret_cast<sockaddr*>(&local), sizeof(sa_family_t)) == 0,
        "kernel assigns client reply address");
    sockaddr_un server{}; server.sun_family = AF_UNIX;
    const std::string name = prefix + "/.darlingserver.sock";
    require(name.size() < sizeof(server.sun_path), "bounded server socket path");
    memcpy(server.sun_path, name.c_str(), name.size() + 1);
    require(connect(server_startup_rpc_socket, reinterpret_cast<sockaddr*>(&server), sizeof(server)) == 0,
        "connect actual server datagram listener");
    timeval deadline{5, 0};
    require(setsockopt(server_startup_rpc_socket, SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof(deadline)) == 0 &&
        setsockopt(server_startup_rpc_socket, SOL_SOCKET, SO_SNDTIMEO, &deadline, sizeof(deadline)) == 0,
        "bounded real RPC transport");
}
std::array<uint32_t, 6> rpcCredentials(uint32_t operation, uint32_t first = 0, uint32_t second = 0) {
    std::array<uint32_t, 6> result{};
    okay(dserver_rpc_credentials(operation, first, second, &result[0], &result[1], &result[2],
        &result[3], &result[4], &result[5]), "actual generated credential RPC");
    return result;
}
int reap(pid_t pid) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        int status = 0; pid_t result = waitpid(pid, &status, WNOHANG);
        if (result == pid) { require(WIFEXITED(status), "client exited normally"); return WEXITSTATUS(status); }
        require((result == 0 || (result < 0 && errno == EINTR)) && std::chrono::steady_clock::now() < deadline,
            "bounded exact client reap");
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

struct CountedReadDestination {
    uint32_t format = 1;
    uint32_t page = 0;
    uint64_t address = 0;
};

struct CountedReadWork {
    std::shared_ptr<Process> process;
    std::shared_ptr<Thread> thread;
    std::shared_ptr<const RetainedImageMemory> image;
    FD writer;
    uintptr_t address = 0;
    size_t requested = 0, transferred = 0;
    uint64_t acceptedBefore = 0, completedBefore = 0;
    int error = -EIO;
    bool actualWorker = false, done = false;
    std::exception_ptr failure;
    std::mutex mutex;
    std::condition_variable completed;
};

// The native client is held on its fixture control socket with no RPC in
// flight. Use its real registered microthread for this internal observation,
// so accepted work belongs to the same Thread as the selected description.
// This Call has no wire number, reply, guest entry point or production hook.
class CountedReadCall final: public Call {
    std::shared_ptr<CountedReadWork> _work;
public:
    explicit CountedReadCall(std::shared_ptr<CountedReadWork> work, dserver_rpc_callhdr_t header = {}):
        Call(work->thread, Address(), &header), _work(std::move(work)) {}
    Number number() const override { return Number::Invalid; }
    void processCall() override {
        try {
            require(Thread::currentThread().get() == _work->thread.get(),
                "private read runs on the exact registered client microthread");
            require(_work->thread->activeCall().get() == this,
                "private read owns its exact active fixture Call");
            {
                const auto before = _work->thread->snapshotBlockingWork();
                require(before.entries.empty(), "private read has no predecessor native work");
                _work->acceptedBefore = before.totalAccepted;
                _work->completedBefore = before.totalCompleted;
            }
            // All inputs and results remain in this heap owner while the real
            // production reader suspends and resumes the client microthread.
            _work->error = RetainedImageMemoryFixture::read(*_work->process, _work->thread,
                _work->writer.fd(), _work->image, _work->address, _work->requested, _work->transferred);
            const auto after = _work->thread->snapshotBlockingWork();
            require(after.entries.empty() && after.totalAccepted == _work->acceptedBefore + 1 &&
                after.totalCompleted == _work->completedBefore + 1,
                "private read completes exactly one actual accepted native worker");
            _work->actualWorker = true;
        } catch (...) {
            _work->failure = std::current_exception();
        }
        try {
            auto active = _work->thread->activeCall();
            require(active.get() == this, "private read deactivates only its exact fixture Call");
            _work->thread->deactivateCall(std::move(active));
        } catch (...) {
            if (!_work->failure) _work->failure = std::current_exception();
        }
        {
            std::lock_guard lock(_work->mutex);
            _work->done = true;
        }
        _work->completed.notify_one();
    }
};

int countedReadOnClient(const std::shared_ptr<Process>& process, const std::shared_ptr<Thread>& thread,
    int writer, const std::shared_ptr<const RetainedImageMemory>& image, uintptr_t address,
    size_t requested, size_t& transferred, bool& actualWorker) {
    auto work = std::make_shared<CountedReadWork>();
    work->process = process; work->thread = thread; work->image = image;
    work->writer = FD(fcntl(writer, F_DUPFD_CLOEXEC, 0));
    require(work->writer.fd() >= 0, "fixture Call independently owns its selected writer");
    work->address = address; work->requested = requested; work->transferred = transferred;
    auto call = std::make_shared<CountedReadCall>(work);
    thread->defer(true);
    try {
        require(!thread->isDead() && !thread->activeCall() && !thread->pendingCall(),
            "held native client has an inactive fixture Call slot");
        thread->setPendingCall(call);
        // Queue while deferred: an early worker parks, and undefer supplies
        // its wake; otherwise this queued item runs after deferral retires.
        Server::sharedInstance().scheduleThread(thread);
    } catch (...) {
        if (thread->pendingCall().get() == call.get()) thread->setPendingCall(nullptr);
        thread->undefer();
        throw;
    }
    thread->undefer();
    {
        std::unique_lock lock(work->mutex);
        work->completed.wait(lock, [&] { return work->done; });
    }
    // Completion notification occurs inside processCall. Fence the actual
    // scheduler return before releasing its owners or queuing another Call.
    thread->defer(true);
    try {
        require(!thread->activeCall() && !thread->pendingCall(),
            "completed fixture Call retires before its next admission");
    } catch (...) {
        thread->undefer();
        throw;
    }
    thread->undefer();
    if (work->failure) std::rethrow_exception(work->failure);
    transferred = work->transferred;
    actualWorker = work->actualWorker;
    return work->error;
}

// Only the held original native child supplies this fixture destination. It
// is not a guest-memory RPC, import mechanism, or production provider factory.
void countedReadClient(int control) {
    const long nativePage = sysconf(_SC_PAGESIZE);
    require(nativePage > 0 && nativePage <= 65536, "bounded anonymous fixture page size");
    const size_t page = static_cast<size_t>(nativePage);
    auto* memory = static_cast<uint8_t*>(mmap(nullptr, 4 * page, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    require(memory != MAP_FAILED, "allocate owned anonymous fixture pages");
    memset(memory, 0x5a, 4 * page);
    require(mprotect(memory + 2 * page, page, PROT_NONE) == 0 &&
        mprotect(memory + 3 * page, page, PROT_READ) == 0, "protect owned anonymous fixture destinations");
    auto lease = readonlyOpenConfiguration();
    sendDescriptor(control, 'M', lease.fd());
    CountedReadDestination destination{};
    destination.page = static_cast<uint32_t>(page);
    destination.address = reinterpret_cast<uintptr_t>(memory);
    sendExact(control, &destination, sizeof(destination));
    // The only executable image remains paused here until the owning observer
    // finishes every delivery against its retained address-space descriptor.
    expectByte(control, 'm');
    require(mprotect(memory + 2 * page, 2 * page, PROT_READ | PROT_WRITE) == 0,
        "restore fixture destinations for complete byte inspection");
    bool exact = true;
    for (size_t index = 0; index < 4 * page; ++index) {
        uint8_t expected = 0x5a;
        if (index >= 64 && index < 70) expected = static_cast<uint8_t>(configurationBytes[index - 64]);
        if (index >= 2 * page - 8 && index < 2 * page)
            expected = static_cast<uint8_t>(configurationBytes[6 + index - (2 * page - 8)]);
        if (memory[index] != expected) exact = false;
    }
    require(exact, "only actual full and short delivered prefixes changed child memory");
    require(munmap(memory, 4 * page) == 0, "release owned anonymous fixture pages");
    sendByte(control, 'v');
}

std::string countedReadObserver(const std::shared_ptr<Process>& process,
    const std::shared_ptr<Thread>& thread, pid_t clientPid, int control,
    FD memoryOwnerChannel, pid_t supervisor) {
    // Require the bounded VM configuration independently of the later runner
    // mechanism check. A missing or conflicting boot argument is refusal.
    FD commandLine(open("/proc/cmdline", O_RDONLY | O_CLOEXEC));
    std::array<char, 16384> boot{};
    const ssize_t length = commandLine.fd() < 0 ? -1 : read(commandLine.fd(), boot.data(), boot.size());
    require(length > 0 && static_cast<size_t>(length) < boot.size(), "read bounded fixture boot configuration");
    std::istringstream tokens(std::string(boot.data(), static_cast<size_t>(length)));
    unsigned selected = 0;
    for (std::string token; tokens >> token;) {
        if (token.rfind("proc_mem.force_override=", 0) != 0) continue;
        require(token == "proc_mem.force_override=never", "fixture native memory access does not force protection");
        ++selected;
    }
    require(selected == 1, "one explicit no-force native memory fixture setting");
    auto writer = receiveDescriptor(control, 'M');
    CountedReadDestination destination{};
    receiveExact(control, &destination, sizeof(destination));
    require(destination.format == 1 && destination.page == sysconf(_SC_PAGESIZE) &&
        destination.page > 0 && destination.page <= 65536 && destination.address != 0 &&
        destination.address % destination.page == 0 &&
        destination.address <= UINTPTR_MAX - 4 * static_cast<uint64_t>(destination.page),
        "exact owned anonymous fixture destination envelope");
    // Process registry membership and the still-held direct-child lifetime
    // bind this fixture-only supervisor capture to the original image.
    require(process->id() == clientPid && thread->id() == clientPid && thread->process() == process,
        "capture belongs to the original authenticated native child");
    siginfo_t exited{};
    require(waitid(P_PID, clientPid, &exited, WEXITED | WNOHANG | WNOWAIT) == 0 && exited.si_pid == 0,
        "original child remains alive and unreaped while held for image capture");
    std::shared_ptr<const RetainedImageMemory> image;
    const struct ucred ownerPeer{supervisor, 0, 0};
    okay(RetainedImageMemoryFixture::captureFromSupervisor(*process, std::move(memoryOwnerChannel), ownerPeer, image),
        "adopt exact supervisor-owned held fixture address space");
    require(memoryOwnerChannel.fd() < 0, "one-shot receiver consumed the supervisor channel before delivery");
    exited = {};
    require(waitid(P_PID, clientPid, &exited, WEXITED | WNOHANG | WNOWAIT) == 0 && exited.si_pid == 0,
        "original child remains held and unreaped after image-owner publication");
    auto cursor = [&] {
        ReadonlyDescriptorMetadata metadata;
        OpenDescriptionStatus description;
        okay(process->readonlyFilesystemDescriptionStatus(thread, writer.fd(), metadata, description),
            "observe shared fixture description cursor");
        require(metadata.size == selectedRegularStat.size && description.access == DataAccess::Read,
            "delivery consumes the selected immutable source description");
        return description.offset;
    };
    require(cursor() == 0, "counted fixture owns a separate initial source cursor");
    bool actualWorker = false;
    auto readInto = [&](uintptr_t address, size_t requested, size_t& count) {
        return countedReadOnClient(process, thread, writer.fd(), image, address, requested, count, actualWorker);
    };
    size_t full = 97, shortened = 97, zero = 97, eof = 97, fault = 97;
    okay(readInto(destination.address + 64, 6, full), "actual worker full counted delivery");
    const uint64_t fullOffset = cursor();
    require(full == 6 && fullOffset == 6, "full delivered count joins the shared cursor");
    okay(readInto(destination.address + 2 * destination.page - 8, 16, shortened), "actual worker short counted delivery");
    const uint64_t shortOffset = cursor();
    require(shortened == 8 && shortOffset == 14, "short delivered count joins the shared cursor");
    const int faultResult = readInto(destination.address + 2 * destination.page, 4, fault);
    const uint64_t faultOffset = cursor();
    require(faultResult == -EFAULT && fault == 97 && faultOffset == 14,
        "protected no-access destination preserves count output and shared cursor");
    require(readInto(destination.address + 3 * destination.page, 4, fault) == -EFAULT &&
        fault == 97 && cursor() == 14, "read-only anonymous destination also refuses without progress");
    okay(readInto(UINTPTR_MAX, 0, zero), "zero-sized fixture read requires no writable destination");
    const uint64_t zeroOffset = cursor();
    require(zero == 0 && zeroOffset == 14, "zero request preserves shared cursor");
    uint64_t eofOffset = UINT64_MAX;
    okay(process->readonlyFilesystemSeek(thread, writer.fd(), 0, SeekOrigin::End, eofOffset), "seek fixture source EOF");
    require(eofOffset == selectedRegularStat.size, "actual selected source extent matches recorded stat");
    okay(readInto(UINTPTR_MAX, 4, eof), "source EOF requires no writable destination");
    require(eof == 0 && cursor() == eofOffset, "source EOF preserves its cursor without delivery");
    sendByte(control, 'm'); expectByte(control, 'v');
    require(actualWorker, "all counted reads completed through actual blocking worker admission");
    std::weak_ptr<const RetainedImageMemory> retired = image;
    image.reset();
    require(retired.expired(),
        "completed counted delivery retires the final fixture image owner");
    // This joined evidence deliberately keeps all general runtime claims false.
    return ",\"counted_read_delivery\":{\"format\":1,\"scope\":\"fixture-anonymous\","
        "\"actual_worker_delivery\":true,\"exact_target_retained\":true,\"shared_cursor_counted\":true,"
        "\"supervisor_owner_handoff\":true,\"owner_channel_retired\":true,\"retained_owner_retired\":true,"
        "\"zero_request_preserved\":true,\"source_eof_preserved\":true,\"fault_before_delivery_preserved\":true,"
        "\"short_delivery_counted\":true,\"runtime_qualified\":false,\"public_sequential_read_qualified\":false,"
        "\"general_mapping_qualified\":false,\"full_requested\":6,\"full_delivered\":" + std::to_string(full) +
        ",\"full_offset\":" + std::to_string(fullOffset) + ",\"short_requested\":16,\"short_delivered\":" + std::to_string(shortened) +
        ",\"short_offset\":" + std::to_string(shortOffset) + ",\"zero_delivered\":" + std::to_string(zero) +
        ",\"zero_offset\":" + std::to_string(zeroOffset) + ",\"eof_delivered\":" + std::to_string(eof) +
        ",\"eof_offset\":" + std::to_string(eofOffset) + ",\"fault_errno\":" + std::to_string(-faultResult) +
        ",\"fault_offset\":" + std::to_string(faultOffset) + ",\"source_size\":" + std::to_string(selectedRegularStat.size) + "}";
}

[[noreturn]] void client(int control, const char* prefix, uid_t uid, gid_t gid,
    const char* const* protectedPaths, pid_t serverPid, bool countedRead) {
    try {
        require(getpid() == 1 && getppid() == 0, "native initial client is PID namespace init");
        childDrop(uid, gid);
        require(descriptors() == std::vector<int>({0, 1, 2, control}), "client inherits only explicit protocol socket");
        sendByte(control, 'R');
        expectByte(control, '.', 120000); // Actual StartupComposefsChild::allowReady, after live-GC observation.
        connectRpc(prefix);
        okay(dserver_rpc_checkin(false, 0, nullptr, -1), "actual generated initial check-in");
        require(rpcCredentials(dserver_credential_get) == std::array<uint32_t, 6>{0, 0, 0, 0, 0, 0},
            "server-authored initial guest root snapshot");
        auto transportLease = readonlyClientControls();
        auto nativePipeWriter = nativePipeControls();
        auto lastCloseLease = readonlyOpenConfiguration();
        sendByte(control, 'C');
        sendDescriptor(control, 'L', transportLease.fd());
        sendDescriptor(control, 'H', lastCloseLease.fd());
        sendDescriptor(control, 'P', nativePipeWriter.fd());
        // The authenticated RPC runs in the PID-namespace client. Send its
        // validated tuple to the Server-side observer; forked address spaces
        // do not share the child's static result with the parent.
        sendReadonlyStatEvidence(control);
        lastCloseLease = FD();
        if (countedRead) countedReadClient(control);
        expectByte(control, 'd');
        rpcCredentials(dserver_credential_setegid, 888);
        require(rpcCredentials(dserver_credential_seteuid, 999) == std::array<uint32_t, 6>{0, 999, 0, 0, 888, 0},
            "real RPC temporary guest credential drop");
        std::array<uint32_t, 6> rejected{};
        require(dserver_rpc_credentials(dserver_credential_seteuid, 1234, 0, &rejected[0], &rejected[1], &rejected[2],
            &rejected[3], &rejected[4], &rejected[5]) == -EPERM &&
            rpcCredentials(dserver_credential_get) == std::array<uint32_t, 6>{0, 999, 0, 0, 888, 0},
            "denied generated credential RPC preserves actual task state");
        readonlyOpenRefused("/private/config", EACCES);
        darling_recorded_regular_stat deniedReadStat{};
        okay(readonlyPathStat("/private/config", deniedReadStat),
            "path stat requires traversal but not final-object read permission");
        require(deniedReadStat.uid == 999 && deniedReadStat.gid == 888 &&
            deniedReadStat.permissions == 0 && deniedReadStat.inode == selectedRegularStat.inode,
            "metadata remains independent of the caller identity and denied read");
        readonlyOpenPolicyRefused("/private-link/config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT, EACCES);
        readonlyRead(transportLease.fd(), 0, 4096, configurationBytes);
        readonlySequential(transportLease.fd(), 7, std::string(configurationBytes).substr(0, 7));
        readonlyDescription(transportLease.fd(), 7, 0);
        AdapterOperand deniedOpen;
        darling_readonly_metadata deniedMetadata{41, 42, 43, 44, 45, 46, 47};
        require(darling_readonly_open_absolute("/private/config", strlen("/private/config"),
            &deniedOpen.value, &deniedMetadata) == -EACCES && deniedOpen.value.fd == -1 &&
            deniedOpen.value.route == UINT32_MAX && deniedMetadata.uid == 42 && deniedMetadata.content_revision == 47,
            "actual adapter preserves permission denial without native fallback or output publication");
        ordinaryIdentity(uid, gid, true);
        sendByte(control, 'D'); expectByte(control, 'c');
        okay(dserver_rpc_checkin(false, 0, nullptr, -1), "actual generated repeated initial check-in");
        readonlyRead(transportLease.fd(), 7, 5, std::string(configurationBytes).substr(7, 5));
        readonlySequential(transportLease.fd(), 5, std::string(configurationBytes).substr(7, 5));
        readonlyDescription(transportLease.fd(), 12, 0);
        sendByte(control, 'E'); expectByte(control, 'r');
        rpcCredentials(dserver_credential_seteuid, 0);
        require(rpcCredentials(dserver_credential_setegid, 0) == std::array<uint32_t, 6>{0, 0, 0, 0, 0, 0},
            "real RPC saved-ID restoration");
        { auto restored = readonlyOpenConfiguration(); readonlyRead(restored.fd(), 0, 4096, configurationBytes); }
        for (size_t index = 0; index < 3; ++index) {
            errno = 0; int fd = open(protectedPaths[index], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            int error = errno; if (fd >= 0) close(fd);
            require(fd < 0 && error == EACCES, "guest root credentials do not grant native backing access");
        }
        const std::string parentDescriptors = "/proc/" + std::to_string(serverPid) + "/fd";
        errno = 0; DIR* parent = opendir(parentDescriptors.c_str());
        int denied = errno; if (parent) closedir(parent);
        require(!parent && denied == EACCES, "ordinary client cannot enumerate nondumpable server descriptors");
        // A second real process receives its own kernel-authenticated identity.
        // It cannot borrow the original startup child's retained pidfd authority.
        pid_t outsider = fork();
        require(outsider >= 0, "fork independent unauthorized native client");
        if (!outsider) {
            close(control);
            connectRpc(prefix);
            int result = dserver_rpc_checkin(false, 0, nullptr, -1);
            if (result != -EPERM) _exit(1);
            // Native fork inheritance preserves the inert writer. It does not
            // transfer this Process's selected private-image authority.
            readonlyReadRefused(transportLease.fd(), 0, 1, ENXIO);
            readonlySequentialRefused(transportLease.fd(), 1, ENXIO);
            readonlyClassifyRefused(transportLease.fd(), EBADF);
            readonlyClassifyRefused(nativePipeWriter.fd(), EBADF);
            int foreignReader = 71, foreignWriter = 72;
            require(dserver_rpc_native_pipe_create(&foreignReader, &foreignWriter) == -ENXIO &&
                foreignReader == 71 && foreignWriter == 72,
                "foreign native Process cannot acquire ordinary-pipe provenance or publish endpoints");
            readonlySeekRefused(transportLease.fd(), 0, DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN, ENXIO);
            require(dserver_rpc_readonly_filesystem_set_flags(transportLease.fd(), 0) == -ENXIO,
                "foreign native process cannot alter the original description flags");
            ClientDescription foreign{{41, 42, 43, 44, 45, 46, 47}, 48, 49, 50};
            require(readonlyDescribe(transportLease.fd(), foreign) == -ENXIO && foreign.metadata.uid == 42 &&
                foreign.metadata.revision == 47 && foreign.offset == 48 && foreign.access == 49 && foreign.flags == 50,
                "foreign descriptor status refuses with outputs preserved");
            AdapterOperand refused;
            require(darling_readonly_acquire(transportLease.fd(), &refused.value) == -ENXIO &&
                refused.value.fd == -1 && refused.value.route == UINT32_MAX,
                "foreign adapter admission never turns a retained lease into native fallback");
            uint32_t foreignRoute = UINT32_MAX;
            darling_recorded_path_stat foreignStat{}; foreignStat.kind = 93;
            require(readonlyDispatchedPathStat("/private/config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
                foreignRoute, foreignStat) == -ENXIO && foreignRoute == UINT32_MAX && foreignStat.kind == 93,
                "unselected foreign Process cannot turn namespace refusal into native fallback");
            uint32_t cwdRoute = UINT32_MAX; darling_recorded_path_stat foreignPath{};
            require(readonlyCwd(DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, "/private", cwdRoute) == -ENXIO &&
                readonlyCwdPathStat("private/config", DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
                    cwdRoute, foreignPath) == -ENXIO && cwdRoute == UINT32_MAX,
                "foreign native Process cannot acquire cwd authority or a relative stat route");
            uint32_t version = 97, path = 98, count = 99, capabilities = 100;
            require(dserver_rpc_readonly_filesystem_status(&version, &path, &count, &capabilities) == -ENXIO &&
                version == 97 && path == 98 && count == 99 && capabilities == 100,
                "foreign native process cannot discover a selected transport");
            close(server_startup_rpc_socket);
            _exit(0);
        }
        require(reap(outsider) == 0, "different actual native process cannot obtain startup attachment");
        sendByte(control, 'R'); expectByte(control, 'x');
        ordinaryIdentity(uid, gid, true);
        close(server_startup_rpc_socket); server_startup_rpc_socket = -1;
        sendByte(control, 'Q'); close(control);
        // _exit closes this writer; the observer deliberately retains another
        // one so Process retirement, rather than final-writer HUP, must revoke it.
        _exit(0);
    } catch (const std::exception& error) {
        fprintf(stderr, "FAIL actual Server native client: %s (errno=%d)\n", error.what(), errno);
        _exit(1);
    }
}

void observer(Server* server, pid_t clientPid, int control, bool countedRead,
    FD memoryOwnerChannel, pid_t supervisor) {
    try {
        expectByte(control, 'C');
        auto deathWriter = receiveDescriptor(control, 'L');
        auto lastWriter = receiveDescriptor(control, 'H');
        auto nativePipeWriter = receiveDescriptor(control, 'P');
        receiveReadonlyStatEvidence(control);
        require(selectedRegularStat.device == 301 && selectedRegularStat.inode != 0 &&
            selectedRegularStat.links == 1 && selectedRegularStat.size == strlen(configurationBytes) &&
            selectedRegularStat.uid == 999 && selectedRegularStat.gid == 888 &&
            selectedRegularStat.permissions == 0 && selectedRegularStat.flags == 0 &&
            selectedRegularStat.generation == 57,
            "Server observer receives the authenticated selected-image stat values");
        struct stat pipeIdentity{};
        require(fstat(nativePipeWriter.fd(), &pipeIdentity) == 0 && hasPipeIdentityPin(pipeIdentity),
            "actual Server retains only an identity pin for its owned native pipe");
        struct stat lastIdentity{};
        require(fstat(lastWriter.fd(), &lastIdentity) == 0 && hasPipeReader(lastIdentity),
            "actual Server retains reader while a real writer alias exists");
        lastWriter = FD();
        const auto closeDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (hasPipeReader(lastIdentity)) {
            require(std::chrono::steady_clock::now() < closeDeadline, "last-close monitor and lease retirement are bounded");
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        auto selectedProcess = processRegistry().lookupEntryByID(clientPid);
        auto selectedThread = threadRegistry().lookupEntryByID(clientPid);
        require(selectedProcess && selectedThread, "actual admitted Process and main Thread exist in real registries");
        auto process = *selectedProcess; auto thread = *selectedThread;
        require(process->id() == clientPid && process->nsid() == 1 && thread->id() == clientPid &&
            thread->nsid() == 1 && thread->process() == process, "kernel-authenticated native/main-thread identities");
        require(server->startupFilesystem().source() == StartupFilesystem::Source::Composefs,
            "actual server retains selected Composefs startup owner");
        require(server->installationDeclarations().state() == InstallationDeclarations::State::Empty,
            "selected startup never loads legacy metadata declarations");
        okay(server->startupFilesystem().status(), "selected owner confinement remains valid");
        dserver_process_info_t credentials{};
        okay(process->credentialSnapshot(credentials), "observer samples real task credential state");
        require(credentials.real_uid == 0 && credentials.effective_uid == 0 && credentials.saved_uid == 0,
            "observer sees initial guest root from actual task");
        const std::string countedEvidence = countedRead ?
            countedReadObserver(process, thread, clientPid, control, std::move(memoryOwnerChannel), supervisor) : "";
        DevelopmentHandle handle{}, duplicate{};
        okay(process->developmentFilesystemOpen(thread, "/private/config", DataAccess::Read, false, handle),
            "actual admitted Process opens selected image through internal API");
        RecordedStatus status{};
        okay(process->developmentFilesystemStatus(thread, handle, status), "actual selected object metadata");
        require(status.metadata.uid == 999 && status.metadata.gid == 888 && status.metadata.mode == 0 &&
            status.metadata.kind == Records::Kind::Regular, "explicit guest policy is independent of native root projection");
        std::vector<uint8_t> content;
        okay(process->developmentFilesystemReadSequential(thread, handle, 7, content), "initial internal description read");
        require(content == bytes(std::string(configurationBytes).substr(0, 7)), "actual immutable bytes before credential change");
        okay(process->developmentFilesystemDuplicate(thread, handle, duplicate), "duplicate actual open description");
        okay(process->developmentFilesystemChdir(thread, "/private"), "selected process relative-directory state");
        uint16_t previousMask = 0713;
        require(process->developmentFilesystemUmask(thread, 0022, previousMask) == -EOPNOTSUPP && previousMask == 0713,
            "selected startup does not invent guest umask import");
        DevelopmentHandle refused{};
        require(process->developmentFilesystemCreate(thread, "/new", 0600, DataAccess::ReadWrite, false, refused) == -EROFS &&
            !refused.process && !refused.attachment && !refused.serial,
            "immutable startup creation refuses without publishing handle");
        require(process->developmentFilesystemChmod(thread, handle, 0777) == -EROFS,
            "guest root cannot mutate selected immutable policy");
        require(process->detachDevelopmentFilesystem() == -EOPNOTSUPP, "startup attachment cannot be detached through development API");
        sendByte(control, 'd'); expectByte(control, 'D');
        okay(process->credentialSnapshot(credentials), "observer samples RPC-updated actual task");
        require(credentials.real_uid == 0 && credentials.effective_uid == 999 && credentials.saved_uid == 0 &&
            credentials.effective_gid == 888, "internal filesystem sees current actual credential tuple");
        refused = {};
        require(process->developmentFilesystemOpen(thread, "config", DataAccess::Read, false, refused) == -EACCES &&
            !refused.process && !refused.attachment && !refused.serial,
            "fresh read is denied by explicit mode0000 after RPC credential drop");
        content.clear();
        okay(process->developmentFilesystemReadSequential(thread, duplicate, 5, content),
            "previous actual open description survives credential drop");
        require(content == bytes(std::string(configurationBytes).substr(7, 5)), "duplicate shares retained description offset");
        sendByte(control, 'c'); expectByte(control, 'E');
        OpenDescriptionStatus description{};
        okay(process->developmentFilesystemDescriptionStatus(thread, handle, description), "description after repeated real check-in");
        require(description.offset == 12, "repeated check-in preserves actual existing table and shared cursor");
        RecordedStatus relative{};
        okay(process->developmentFilesystemPathStatus(thread, "config", PathFinalSymlink::Follow, relative),
            "repeated check-in preserves existing relative-directory state");
        require(relative.key == status.key && relative.metadata.mode == 0, "same selected object and guest policy survive repeated check-in");
        sendByte(control, 'r'); expectByte(control, 'R');
        okay(process->credentialSnapshot(credentials), "observer sees saved-ID restoration");
        require(credentials.effective_uid == 0 && credentials.effective_gid == 0, "restored actual task credentials");
        DevelopmentHandle restored{};
        okay(process->developmentFilesystemOpen(thread, "config", DataAccess::Read, false, restored),
            "fresh internal open succeeds only after real credential restoration");
        content.clear();
        okay(process->developmentFilesystemRead(thread, restored, 0, 1024, content), "read actual image after live-GC and credential controls");
        require(content == bytes(configurationBytes), "all selected immutable bytes retained");
        for (const auto& current : {handle, duplicate, restored})
            okay(process->developmentFilesystemClose(thread, current), "retire actual internal description entry");
        sendByte(control, 'x'); expectByte(control, 'Q');
        require(reap(clientPid) == 0, "original actual native client exited and was reaped");
        close(control);
        pollfd retired{deathWriter.fd(), POLLERR, 0};
        require(poll(&retired, 1, 5000) == 1 && (retired.revents & POLLERR),
            "Process death releases the lease reader despite another process retaining a writer");
        const auto pipeDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (hasPipeIdentityPin(pipeIdentity)) {
            require(std::chrono::steady_clock::now() < pipeDeadline,
                "actual Process death retires native-pipe provenance despite surviving foreign writer");
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        ReadonlyDescriptorDisposition route = ReadonlyDescriptorDisposition::Native;
        require(process->readonlyFilesystemClassify(thread, nativePipeWriter.fd(), route) == -ESRCH &&
            route == ReadonlyDescriptorDisposition::Native,
            "dead Process cannot revive ordinary-pipe routing from a retained native descriptor");
        nativePipeWriter = FD();
        std::vector<uint8_t> refusedBytes{0x5a};
        uint64_t refusedOffset = 71;
        ReadonlyDescriptorMetadata refusedMetadata{41, 42, 43, 44, 45, 46, 47};
        OpenDescriptionStatus refusedDescription{48, DataAccess::Write, DescriptionFlags::Append};
        require(process->readonlyFilesystemClassify(thread, deathWriter.fd(), route) == -ESRCH &&
            route == ReadonlyDescriptorDisposition::Native &&
            process->readonlyFilesystemRead(thread, deathWriter.fd(), 1, refusedBytes) == -ESRCH &&
            process->readonlyFilesystemSeek(thread, deathWriter.fd(), 0, SeekOrigin::Begin, refusedOffset) == -ESRCH &&
            process->readonlyFilesystemDescriptionStatus(thread, deathWriter.fd(), refusedMetadata, refusedDescription) == -ESRCH &&
            process->readonlyFilesystemSetStatusFlags(thread, deathWriter.fd(), DescriptionFlags::None) == -ESRCH &&
            refusedBytes == std::vector<uint8_t>{0x5a} && refusedOffset == 71 && refusedMetadata.uid == 42 &&
            refusedDescription.offset == 48 && refusedDescription.flags == DescriptionFlags::Append,
            "actual Process death refuses every shared-description operation without publishing fallback or outputs");
        deathWriter = FD();
        process.reset(); thread.reset(); selectedProcess.reset(); selectedThread.reset();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (processRegistry().lookupEntryByID(clientPid) || threadRegistry().lookupEntryByID(clientPid)) {
            require(std::chrono::steady_clock::now() < deadline, "real process/thread death retirement is bounded");
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        printf("{\"passed\":true,\"observations\":{\"checks\":%u,\"actual_server_constructor\":true,\"actual_server_loop\":true,\"actual_dtape_runtime\":true,\"generated_rpc_checkin\":true,\"kernel_authenticated_client\":true,\"actual_process_thread\":true,\"generated_rpc_credentials\":true,\"private_mode_denial\":true,\"retained_description_read\":true,\"repeat_checkin_preserved_state\":true,\"foreign_native_process_refused\":true,\"saved_id_restore\":true,\"native_backing_access_denied\":true,\"internal_filesystem_observer\":true,\"client_reaped\":true,\"client_status\":0,\"registries_retired\":true,\"server_teardown_by_supervisor\":true,\"production_startup\":false,\"runtime_admitted\":false,\"darwin_guest_qualified\":false,\"launchd_qualified\":false,\"readonly_transport\":{\"format\":5,\"protocol_version\":1,\"path_maximum\":4095,\"read_limit\":4096,\"capabilities\":%u,\"generated_status_open_read_at\":true,\"generated_explicit_open_policy\":true,\"final_symlink_refusal\":true,\"prefix_symlink_traversal\":true,\"open_policy_failure_outputs_preserved\":true,\"native_adapter_open_policy\":true,\"recorded_metadata\":true,\"inert_writer_only\":true,\"bounded_positional_bytes\":true,\"failure_outputs_preserved\":true,\"native_dup_close_lifetime\":true,\"descriptor_reuse_refused\":true,\"wrong_kernel_objects_refused\":true,\"queued_writer_retained\":true,\"last_close_reader_retired\":true,\"foreign_process_refused\":true,\"credential_drop_retained_read\":true,\"repeat_checkin_retained_lease\":true,\"saved_id_fresh_open\":true,\"native_and_macho_exec_refused\":true,\"exec_refusal_preserved_lease\":true,\"process_death_revoked\":true,\"generated_read_seek_describe_set_flags\":true,\"sequential_bytes_and_shared_cursor\":true,\"positional_read_preserved_cursor\":true,\"seek_bounds_and_output_preserved\":true,\"recorded_description_metadata\":true,\"shared_status_flags\":true,\"native_descriptor_classification\":true,\"unknown_fifo_terminal_refusal\":true,\"classification_reuse_and_alias\":true,\"rejected_operations_preserve_state\":true,\"native_dormant_adapter_chain\":true,\"adapter_pinned_native_fallback\":true,\"adapter_terminal_refusal\":true,\"native_counted_positional_delivery\":true,\"native_partial_delivery_preserves_cursor\":true,\"native_guest_memory_refusals\":true,\"generated_native_pipe_create\":true,\"owned_native_pipe_classification\":true,\"typed_owned_pipe_classification\":true,\"native_pipe_alias_and_reuse\":true,\"native_pipe_endpoint_semantics\":true,\"native_pipe_foreign_refused\":true,\"native_pipe_process_retirement\":true,\"public_native_pipe_abi\":false,\"public_darwin_fd_abi\":false,\"public_sequential_read_qualified\":false,\"public_guest_memory_delivery\":false,\"fork_exec_inheritance\":false,\"authenticated_cwd_path_stat\":true,\"authenticated_path_dispatch\":true,\"authenticated_regular_stat\":true,\"protected_selection_reporting\":true,\"backing_observation_stat_fields\":true,\"stat_query_preserves_description\":true,\"regular_stat\":{\"selection_format\":2,\"source\":\"backing-observation\",\"present\":%u,\"device\":%d,\"inode\":%llu,\"links\":%llu,\"size\":%llu,\"blocks512\":%llu,\"block_size\":%llu,\"uid\":%u,\"gid\":%u,\"permissions\":%u,\"flags\":%u,\"generation\":%u,\"access\":{\"seconds\":%lld,\"nanoseconds\":%d},\"modification\":{\"seconds\":%lld,\"nanoseconds\":%d},\"change\":{\"seconds\":%lld,\"nanoseconds\":%d},\"birth\":{\"seconds\":%lld,\"nanoseconds\":%d}}}%s}}\n", checks.load(), DSERVER_READONLY_FILESYSTEM_CAPABILITIES, selectedRegularStat.present, selectedRegularStat.device, static_cast<unsigned long long>(selectedRegularStat.inode), static_cast<unsigned long long>(selectedRegularStat.links), static_cast<unsigned long long>(selectedRegularStat.size), static_cast<unsigned long long>(selectedRegularStat.blocks512), static_cast<unsigned long long>(selectedRegularStat.block_size), selectedRegularStat.uid, selectedRegularStat.gid, selectedRegularStat.permissions, selectedRegularStat.flags, selectedRegularStat.generation, static_cast<long long>(selectedRegularStat.access.seconds), selectedRegularStat.access.nanoseconds, static_cast<long long>(selectedRegularStat.modification.seconds), selectedRegularStat.modification.nanoseconds, static_cast<long long>(selectedRegularStat.change.seconds), selectedRegularStat.change.nanoseconds, static_cast<long long>(selectedRegularStat.birth.seconds), selectedRegularStat.birth.nanoseconds, countedEvidence.c_str());
        fflush(stdout);
        // Main continues the real Server loop. The external VM supervisor owns
        // its pidfd, bounded termination, process reap, namespace and GC checks.
    } catch (const std::exception& error) {
        fprintf(stderr, "FAIL actual Server observer: %s (errno=%d)\n", error.what(), errno);
        _exit(1);
    }
}
}

int main(int argc, char** argv) {
    try {
        const bool countedRead = argc == 16 && !strcmp(argv[13], "--memory-owner-fd") &&
            !strcmp(argv[15], "--counted-read-fixture");
        require((argc == 13 || countedRead) && !strcmp(argv[1], "--installed"), "fixed installed Server fixture arguments");
        for (int index : {2, 5, 7, 10, 11, 12}) require(argv[index][0] == '/', "absolute fixed fixture path");
        require(!getuid() && !geteuid() && !getgid() && !getegid(), "startup begins as native root");
        const uid_t uid = ordinaryId(argv[8]); const gid_t gid = ordinaryId(argv[9]);
        const auto manifest = digest(argv[4]), image = digest(argv[6]);
        require(strlen(argv[3]) == 32, "exact generation identifier length");
        const pid_t supervisor = getppid(), serverPid = getpid();
        require(setgroups(1, &gid) == 0 && prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == supervisor &&
            prctl(PR_SET_DUMPABLE, 0) == 0, "root single-threaded startup confinement");
        FD memoryOwnerChannel;
        std::string memoryOwnerRole;
        if (countedRead) {
            const unsigned descriptor = ordinaryId(argv[14]);
            require(descriptor >= 3 && descriptor <= INT_MAX, "bounded dedicated memory-owner descriptor");
            memoryOwnerChannel = FD(static_cast<int>(descriptor));
            require(descriptors() == std::vector<int>({0, 1, 2, memoryOwnerChannel.fd()}),
                "counted fixture inherits only supervisor streams and its typed owner channel");
            const struct ucred ownerPeer{supervisor, 0, 0};
            okay(RetainedImageMemoryFixture::prepareSupervisorChannel(memoryOwnerChannel.fd(), ownerPeer),
                "original supervisor owns the dedicated close-on-exec memory channel");
            memoryOwnerRole = ",\"memory_owner_channel_fds\":[" + std::to_string(memoryOwnerChannel.fd()) + "]";
        } else require(descriptors() == std::vector<int>({0, 1, 2}), "fixture inherits only external supervisor streams");
        auto directories = writablePrefix(argv[11], argv[12], uid, gid);
        const std::vector<int> directoryFds{directories.installedLower()->descriptor(), directories.assembledPrefix()->descriptor()};
        int pair[2];
        require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "native initial-client readiness socket");
        pid_t child = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, nullptr, nullptr, nullptr, 0);
        require(child >= 0, "clone actual native client in child PID namespace");
        if (!child) {
            memoryOwnerChannel = FD();
            close(pair[0]); directories.reset();
            const char* paths[]{argv[2], argv[5], argv[7]};
            client(pair[1], argv[12], uid, gid, paths, serverPid, countedRead);
        }
        close(pair[1]);
        expectByte(pair[0], 'R');
        printf("{\"phase\":\"instance\",\"host_pid\":%d,\"launchd_pid\":%d,\"native_client_pid\":%d,\"launchd_waiting\":true,\"protocol_fds\":[%d],\"child_control_fd\":%d,\"startup_directory_fds\":%s,\"real_startup_directories\":true,\"prefix_writable_overlay\":true,\"prefix_native_uid\":%u,\"prefix_native_gid\":%u,\"prefix_native_mode\":448%s}\n",
            serverPid, child, child, pair[0], pair[1], jsonNumbers(directoryFds).c_str(), uid, gid, memoryOwnerRole.c_str());
        fflush(stdout); expectByte(STDIN_FILENO, 'M', 45000);
        const auto beforeGuard = descriptors();
        StartupComposefsChild childGuard;
        okay(StartupComposefsChild::adopt(child, pair[0], childGuard), "retain actual startup child pidfd");
        const auto guardFds = added(descriptors(), beforeGuard);
        require(guardFds.size() == 1, "one original startup guard pidfd");
        const auto beforeCapture = descriptors();
        int groupCount = getgroups(0, nullptr);
        require(groupCount >= 0 && groupCount <= 65536, "bounded current launcher group count");
        std::vector<gid_t> launcherGroups(static_cast<size_t>(groupCount));
        require(getgroups(groupCount, launcherGroups.data()) == groupCount, "capture actual launcher supplementary groups");
        std::sort(launcherGroups.begin(), launcherGroups.end());
        require(launcherGroups == std::vector<gid_t>{gid}, "captured launcher groups equal independent fixture expectation");
        StartupComposefsRequest request;
        okay(StartupComposefsRequest::installedSelection(argv[10], uid, gid, launcherGroups, request), "actual installed selection request");
        StartupComposefsGeneration prepared;
        okay(StartupComposefsCoordinator::prepare(std::move(request), childGuard, prepared), "actual helper capture/drop transaction");
        ordinaryIdentity(uid, gid, false);
        require(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == supervisor, "ordinary Server parent lifetime");
        const ComposefsGeneration* selected = nullptr;
        okay(prepared.get(selected), "completed selected generation confinement");
        require(selected && selected->identifier() == argv[3] && selected->manifestDigest() == manifest &&
            selected->imageVerityDigest() == image, "owner matches independently supplied ID and policy/image digests");
        const auto rootFds = added(descriptors(), beforeCapture);
        require(rootFds.size() == 1 && (fcntl(rootFds[0], F_GETFD) & FD_CLOEXEC), "exact one selected retained backing root");
        require(directoryNumbers("/proc/self/task").size() == 1, "no native worker before selected owner transfer");
        struct stat nativeRoot{};
        require(stat("/", &nativeRoot) == 0, "observe native root device before selected authority startup");
        const int32_t nativeRootDevice = static_cast<int32_t>(static_cast<uint32_t>(nativeRoot.st_dev));
        require(nativeRootDevice > 0 &&
            FilesystemAuthority::validateReadonlyGuestDevice(nativeRootDevice) == -EADDRINUSE,
            "explicit guest device validator rejects a native-visible root device");
        const auto beforeServer = descriptors();
        signal(SIGPIPE, SIG_IGN);
        Message::initializeServerCredentials();
        auto* server = new Server(argv[12], std::move(directories), {}, std::move(prepared), &childGuard);
        require(!prepared && server->startupFilesystem().source() == StartupFilesystem::Source::Composefs,
            "real Server constructor consumes selected owner before workers and listener");
        std::vector<int> startupProcessFds, namespaceReservationFds, serverFds;
        for (int fd : added(descriptors(), beforeServer)) {
            const std::string target = fdTarget(fd);
            if (target == "anon_inode:[pidfd]") startupProcessFds.push_back(fd);
            else if (target.rfind("mnt:[", 0) == 0) namespaceReservationFds.push_back(fd);
            else serverFds.push_back(fd);
        }
        require(startupProcessFds.size() == 1 && namespaceReservationFds.size() == 1 &&
            namespaceReservationHeld() && serverFds.size() == 4,
            "real Server retains the original child, one exclusive mount-namespace reservation and exact event descriptors");
        printf("{\"ready\":true,\"phase\":\"server-ready\",\"host_pid\":%d,\"root_fd\":%d,\"root_fds\":%s,\"retained_descriptors\":1,\"dumpable\":0,\"native_transition\":true,\"startup_owner\":true,\"typed_handoff_completed\":true,\"startup_owner_consumed\":true,\"startup_coordinator_joined\":true,\"installed_selector_joined\":true,\"selector_invoked\":true,\"strict_helper_policy_enforced\":true,\"launchd_pid\":%d,\"native_client_pid\":%d,\"launchd_waiting\":true,\"protocol_fds\":[%d],\"startup_directory_fds\":%s,\"child_guard_fds\":%s,\"startup_process_fds\":%s,\"namespace_reservation_fds\":%s,\"namespace_reservation_held\":true,\"server_fds\":%s,\"single_native_thread_before_owner\":true,\"source_mode\":\"composefs\",\"prefix_writable_overlay\":true,\"prefix_native_uid\":%u,\"prefix_native_gid\":%u,\"prefix_native_mode\":448%s}\n",
            serverPid, rootFds[0], jsonNumbers(rootFds).c_str(), child, child, pair[0], jsonNumbers(directoryFds).c_str(),
            jsonNumbers(guardFds).c_str(), jsonNumbers(startupProcessFds).c_str(), jsonNumbers(namespaceReservationFds).c_str(), jsonNumbers(serverFds).c_str(), uid, gid, memoryOwnerRole.c_str());
        fflush(stdout); expectByte(STDIN_FILENO, 'G', 45000);
        okay(childGuard.allowReady(), "actual startup guard releases native client after constructed Server");
        std::thread(observer, server, child, pair[0], countedRead, std::move(memoryOwnerChannel), supervisor).detach();
        server->start();
        throw std::runtime_error("actual Server loop returned");
    } catch (const std::exception& error) {
        fprintf(stderr, "FAIL actual Server startup: %s (errno=%d)\n", error.what(), errno);
        return 1;
    }
}
