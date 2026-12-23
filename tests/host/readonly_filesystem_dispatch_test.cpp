// Actual generated classes, the read-only call.cpp handlers, and production
// Message/FD implementations. Process and Thread are explicit transport seams;
// this executable does not establish startup admission or filesystem authority.
#include <darlingserver/message.hpp>
#include <darlingserver/utility.hpp>
#include <darlingserver/filesystem-descriptor-lease.hpp>
#include <darlingserver/filesystem-open-description.hpp>
#include <darlingserver/filesystem-read-destination.hpp>
#include <algorithm>
#include <darlingserver/filesystem-path-resolver.hpp>
#include <darlingserver/readonly-filesystem-protocol.h>
#include <darlingserver/recorded-regular-stat.h>
#include <darlingserver/recorded-statfs.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wunused-function"
#include <darlingserver/rpc.h>
#pragma GCC diagnostic pop
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <type_traits>
#include <unistd.h>
#include <vector>

static bool failNextAllocation = false;
static bool failRightsAllocation = false;
static unsigned failRightsCountdown = 0;
static int watchedWriter = -1;
static unsigned writerCloses = 0;
static int watchedReader = -1;
static unsigned readerCloses = 0;
extern "C" void* __real_malloc(size_t);
extern "C" int __real_close(int);
extern "C" void* __wrap_malloc(size_t size) {
    if (failRightsCountdown && size == CMSG_SPACE(sizeof(ucred)) + CMSG_SPACE(sizeof(int)) &&
        --failRightsCountdown == 0) { errno = ENOMEM; return nullptr; }
    if (failRightsAllocation && size == CMSG_SPACE(sizeof(ucred)) + CMSG_SPACE(sizeof(int))) {
        failRightsAllocation = false; errno = ENOMEM; return nullptr;
    }
    return __real_malloc(size);
}
extern "C" int __wrap_close(int descriptor) {
    if (descriptor >= 0 && descriptor == watchedWriter) ++writerCloses;
    if (descriptor >= 0 && descriptor == watchedReader) ++readerCloses;
    return __real_close(descriptor);
}
__attribute__((noinline)) void* operator new(size_t size) {
    if (failNextAllocation) { failNextAllocation = false; throw std::bad_alloc(); }
    if (void* result = __real_malloc(size ? size : 1)) return result;
    throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* pointer) noexcept { std::free(pointer); }
__attribute__((noinline)) void operator delete(void* pointer, size_t) noexcept { std::free(pointer); }

namespace DarlingServer {
static darling_recorded_statfs fixtureStatfs() {
    darling_recorded_statfs value{};
    value.present = DARLING_RECORDED_STATFS_REQUIRED | DARLING_RECORDED_STATFS_FILES;
    value.fsid0 = -301; value.files = 117; value.flags = DARLING_RECORDED_STATFS_READONLY;
    const char type[] = "recorded", mount[] = "/", source[] = "recorded:0123456789abcdef0123456789abcdef";
    value.type_name_length = sizeof(type); std::memcpy(value.type_name, type, sizeof(type));
    value.mount_name_length = sizeof(mount); std::memcpy(value.mount_name, mount, sizeof(mount));
    value.source_name_length = sizeof(source); std::memcpy(value.source_name, source, sizeof(source));
    return value;
}
struct StartupFilesystem {};
struct Server {
    static Server& sharedInstance() { static Server owner; return owner; }
    const StartupFilesystem& startupFilesystem() const { static StartupFilesystem startup; return startup; }
};
class Thread;
class Process {
public:
    int statusCode = 0, openCode = 0, readCode = 0;
    int classifyCode = 0, seekCode = 0, describeCode = 0, flagsCode = 0, pipeCode = 0;
    int statCode = 0; unsigned statCalls = 0; bool malformedStat = false;
    int exception = 0, allocationFailure = 0, sourceWriter = -1;
    unsigned statusCalls = 0, openCalls = 0, readCalls = 0;
    unsigned classifyCalls = 0, sequentialCalls = 0, seekCalls = 0, describeCalls = 0, flagsCalls = 0, pipeCalls = 0;
    uint64_t observedOffset = 0;
    unsigned guestReadCalls = 0; uint32_t guestOperation = 0;
    unsigned directoryReadCalls = 0, directorySeekCalls = 0, statfsPathCalls = 0, statfsDescriptorCalls = 0;
    int directoryReadCode = 0, directorySeekCode = 0, statfsCode = 0;
    uint64_t directoryActual = 32, directoryPosition = UINT64_C(0x100000007);
    uint64_t observedDestination = 0, observedBase = 0;
    uint32_t observedLayout = 0;
    darling_recorded_statfs statfsOutput = fixtureStatfs();
    std::vector<Filesystem::ReadDestination> observedDestinations;
    uint64_t sharedOffset = 12, soughtOffset = 31;
    int64_t observedDisplacement = 0;
    Filesystem::SeekOrigin observedOrigin{};
    Filesystem::PathFinalSymlink observedPolicy{};
    Filesystem::ReadonlyDescriptorDisposition route = Filesystem::ReadonlyDescriptorDisposition::Managed;
    Filesystem::DescriptionFlags sharedFlags = Filesystem::DescriptionFlags::Append;
    Filesystem::DataAccess access = Filesystem::DataAccess::Read;
    uint32_t kind = 1;
    uint32_t pipeAccess = 0;
    uint32_t nodeAccess = DSERVER_READONLY_FILESYSTEM_ACCESS_READ, nodeFlags = 0;
    uint32_t observedOpenOptions = 0, observedFlagsOperation = 0, observedInputFlags = 0;
    unsigned nodeFlagsCalls = 0, descriptorPathCalls = 0;
    int descriptorPathCode = 0;
    uint32_t observedCapacity = 0;
    std::string returnedPath = "/private";
    size_t requested = 0, produced = 3;
    int observedWriter = -1;
    std::shared_ptr<Thread> observedThread;
    std::string observedPath;
    void throwRequested() {
        if (exception == 1) throw std::bad_alloc();
        if (exception == 2) throw std::system_error(EPERM, std::generic_category());
        if (exception == 3) throw std::runtime_error("controlled backend failure");
    }
    int readonlyFilesystemCapabilities(const std::shared_ptr<Thread>& thread,
            const StartupFilesystem&, uint32_t& capabilities) {
        ++statusCalls; observedThread = thread; throwRequested();
        capabilities = route == Filesystem::ReadonlyDescriptorDisposition::Native ?
            (DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH | DSERVER_READONLY_FILESYSTEM_CAP_CWD | DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH | DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH) : DSERVER_READONLY_FILESYSTEM_CAPABILITIES;
        return statusCode;
    }
    int readonlyFilesystemOpen(const std::shared_ptr<Thread>& thread, const std::string& path,
            FD& writer, Filesystem::ReadonlyDescriptorMetadata& metadata, Filesystem::PathFinalSymlink finalSymlink) {
        ++openCalls; observedThread = thread; observedPath = path; observedPolicy = finalSymlink;
        if (sourceWriter >= 0) {
            int duplicate = fcntl(sourceWriter, F_DUPFD_CLOEXEC, 0);
            if (duplicate < 0) throw std::system_error(errno, std::generic_category());
            writer = FD(duplicate); watchedWriter = duplicate; writerCloses = 0;
        }
        metadata = {1, 31, 47, 04750, 77, 3, 99};
        throwRequested();
        // Arm only after the returned writer exists. The next generated reply
        // must either own it or leave it to the argument's production FD RAII.
        if (allocationFailure == 1) failNextAllocation = true;
        if (allocationFailure == 2) failRightsAllocation = true;
        return openCode;
    }
    int readonlyFilesystemOpenCwd(const std::shared_ptr<Thread>& thread, const std::string& path,
            FD& writer, Filesystem::ReadonlyDescriptorMetadata& metadata, Filesystem::PathFinalSymlink policy) {
        return readonlyFilesystemOpen(thread, path, writer, metadata, policy);
    }
    int readonlyFilesystemOpenPath(const std::shared_ptr<Thread>& thread, const std::string& path,
            uint32_t options, Filesystem::PathFinalSymlink policy, FD& writer,
            Filesystem::ReadonlyDescriptorMetadata& metadata) {
        observedOpenOptions = options;
        const int code = readonlyFilesystemOpen(thread, path, writer, metadata, policy);
        metadata.kind = kind;
        return code;
    }
    int readonlyFilesystemOpenAt(const std::shared_ptr<Thread>& thread, int directory, const std::string& path,
            uint32_t options, Filesystem::PathFinalSymlink policy, FD& writer,
            Filesystem::ReadonlyDescriptorMetadata& metadata) {
        observedWriter = directory;
        return readonlyFilesystemOpenPath(thread, path, options, policy, writer, metadata);
    }
    int readonlyFilesystemClassifyDispatch(const std::shared_ptr<Thread>& thread,
            const StartupFilesystem&, int descriptor, Filesystem::ReadonlyDescriptorDisposition& result) {
        return readonlyFilesystemClassify(thread, descriptor, result);
    }
    int readonlyFilesystemClassifyOwnedPipe(const std::shared_ptr<Thread>& thread,
            const StartupFilesystem&, int descriptor, Filesystem::ReadonlyDescriptorDisposition& result,
            uint32_t& direction) {
        direction = pipeAccess;
        return readonlyFilesystemClassify(thread, descriptor, result);
    }
    int readonlyFilesystemReadAt(const std::shared_ptr<Thread>& thread, int writer,
            uint64_t offset, size_t count, std::vector<uint8_t>& output) {
        ++readCalls; observedThread = thread; observedWriter = writer;
        observedOffset = offset; requested = count;
        output.assign(produced, 0x73); throwRequested(); return readCode;
    }
    int readonlyFilesystemClassify(const std::shared_ptr<Thread>& thread, int descriptor,
            Filesystem::ReadonlyDescriptorDisposition& result) {
        ++classifyCalls; observedThread = thread; observedWriter = descriptor;
        throwRequested(); result = route; return classifyCode;
    }
    int readonlyFilesystemRead(const std::shared_ptr<Thread>& thread, int writer,
            size_t count, std::vector<uint8_t>& output) {
        ++sequentialCalls; observedThread = thread; observedWriter = writer; requested = count;
        output.assign(produced, 0x73); throwRequested();
        if (!readCode) sharedOffset += produced;
        return readCode;
    }
    int readonlyFilesystemReadGuest(const std::shared_ptr<Thread>& thread, int writer,
            std::vector<Filesystem::ReadDestination> destinations, uint32_t operation, int64_t offset, uint64_t& output) {
        ++guestReadCalls; observedThread = thread; observedWriter = writer;
        observedDestinations = std::move(destinations); guestOperation = operation; observedDisplacement = offset;
        requested = 0; for (const auto& destination : observedDestinations) requested += destination.length;
        throwRequested(); output = produced;
        if (!readCode && operation == DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL) sharedOffset += produced;
        return readCode;
    }
    int readonlyFilesystemSeek(const std::shared_ptr<Thread>& thread, int writer,
            int64_t displacement, Filesystem::SeekOrigin origin, uint64_t& output) {
        ++seekCalls; observedThread = thread; observedWriter = writer;
        observedDisplacement = displacement; observedOrigin = origin; throwRequested();
        output = soughtOffset;
        if (!seekCode) sharedOffset = soughtOffset;
        return seekCode;
    }
    int readonlyFilesystemDirectoryRead(const std::shared_ptr<Thread>& thread, int descriptor,
            uint64_t destination, uint64_t count, uint64_t base, uint32_t layout, uint64_t& actual) {
        ++directoryReadCalls; observedThread = thread; observedWriter = descriptor;
        observedDestination = destination; requested = count; observedBase = base; observedLayout = layout;
        throwRequested(); actual = directoryActual; return directoryReadCode;
    }
    int readonlyFilesystemDirectorySeek(const std::shared_ptr<Thread>& thread, int descriptor,
            int64_t offset, Filesystem::SeekOrigin origin, uint64_t& position) {
        ++directorySeekCalls; observedThread = thread; observedWriter = descriptor;
        observedDisplacement = offset; observedOrigin = origin;
        throwRequested(); position = directoryPosition; return directorySeekCode;
    }
    int readonlyFilesystemStatfsPath(const std::shared_ptr<Thread>& thread,
            const std::string& path, darling_recorded_statfs& value) {
        ++statfsPathCalls; observedThread = thread; observedPath = path;
        throwRequested(); value = statfsOutput; return statfsCode;
    }
    int readonlyFilesystemStatfsDescriptor(const std::shared_ptr<Thread>& thread,
            int descriptor, darling_recorded_statfs& value) {
        ++statfsDescriptorCalls; observedThread = thread; observedWriter = descriptor;
        throwRequested(); value = statfsOutput; return statfsCode;
    }
    int readonlyFilesystemDescriptionStatus(const std::shared_ptr<Thread>& thread, int writer,
            Filesystem::ReadonlyDescriptorMetadata& metadata, Filesystem::OpenDescriptionStatus& status) {
        ++describeCalls; observedThread = thread; observedWriter = writer; throwRequested();
        metadata = {kind, 31, 47, 04750, 77, 3, 99}; status = {sharedOffset, access, sharedFlags};
        return describeCode;
    }
    int readonlyFilesystemRegularStat(const std::shared_ptr<Thread>& thread, int writer,
            darling_recorded_regular_stat& values) {
        ++statCalls; observedThread = thread; observedWriter = writer; throwRequested();
        values.present = DARLING_RECORDED_STAT_ALL;
        values.device = -301;
        values.inode = 77;
        values.links = 3;
        values.size = 99;
        values.blocks512 = 8;
        values.block_size = 4096;
        values.uid = 31;
        values.gid = 47;
        values.permissions = 04750;
        values.flags = 0;
        values.generation = 57;
        values.access.seconds = -7;
        values.access.nanoseconds = 123;
        values.modification.seconds = 15;
        values.modification.nanoseconds = 456;
        values.change.seconds = 20;
        values.change.nanoseconds = 789;
        values.birth.seconds = -8;
        values.birth.nanoseconds = 999;
        if (malformedStat) values.present = 0;
        return statCode;
    }
    int readonlyFilesystemRegularPathStat(const std::shared_ptr<Thread>& thread,
            const std::string& path, darling_recorded_regular_stat& values) {
        observedPath = path;
        return readonlyFilesystemRegularStat(thread, -1, values);
    }
    int readonlyFilesystemPathStat(const std::shared_ptr<Thread>& thread, const std::string& path,
            Filesystem::PathFinalSymlink policy, darling_recorded_path_stat& result) {
        observedPolicy = policy; result.kind = kind;
        return readonlyFilesystemRegularPathStat(thread, path, result.fields);
    }
    int readonlyFilesystemPathStatDispatch(const std::shared_ptr<Thread>& thread,
            const StartupFilesystem&, const std::string& path, Filesystem::PathFinalSymlink policy,
            Filesystem::ReadonlyDescriptorDisposition& selectedRoute, darling_recorded_path_stat& result) {
        selectedRoute = route;
        return readonlyFilesystemPathStat(thread, path, policy, result);
    }
    int readonlyFilesystemPathStatCwd(const std::shared_ptr<Thread>& thread,
            const StartupFilesystem& startup, const std::string& path, Filesystem::PathFinalSymlink policy,
            Filesystem::ReadonlyDescriptorDisposition& selectedRoute, darling_recorded_path_stat& result) {
        return readonlyFilesystemPathStatDispatch(thread, startup, path, policy, selectedRoute, result);
    }
    unsigned queryCalls = 0; int queryCode = 0, queryMask = 0; bool queryHasDirectory = false;
    Filesystem::CredentialBasis queryBasis = Filesystem::CredentialBasis::Real;
    std::string returnedLink = "abc";
    uint64_t preparedSize = 40;
    int readonlyFilesystemPrepareExec(std::shared_ptr<Thread> thread, std::string&& path,
            FD& image, uint64_t& imageSize) {
        ++queryCalls; observedThread = thread; observedPath = std::move(path);
        int duplicate = fcntl(sourceWriter, F_DUPFD_CLOEXEC, 0);
        if (duplicate < 0) throw std::system_error(errno, std::generic_category());
        image = FD(duplicate); imageSize = preparedSize; watchedWriter = duplicate; writerCloses = 0;
        if (allocationFailure == 1) failNextAllocation = true;
        if (allocationFailure == 2) failRightsAllocation = true;
        return queryCode;
    }
    int readonlyFilesystemReadlink(const std::shared_ptr<Thread>& thread, const std::string& path,
            const int* directory, uint32_t count, std::string& target) {
        ++queryCalls; observedThread = thread; observedPath = path; observedCapacity = count;
        queryHasDirectory = directory != nullptr; observedWriter = directory ? *directory : -1;
        throwRequested(); target = returnedLink; return queryCode;
    }
    int readonlyFilesystemAccess(const std::shared_ptr<Thread>& thread, const std::string& path,
            const int* directory, int mask, Filesystem::CredentialBasis basis, Filesystem::PathFinalSymlink policy) {
        ++queryCalls; observedThread = thread; observedPath = path; queryMask = mask;
        queryHasDirectory = directory != nullptr; observedWriter = directory ? *directory : -1;
        queryBasis = basis; observedPolicy = policy; throwRequested(); return queryCode;
    }
    int readonlyFilesystemStatAt(const std::shared_ptr<Thread>& thread, int directory,
            const std::string& path, Filesystem::PathFinalSymlink policy, darling_recorded_path_stat& output) {
        observedPath = path; observedPolicy = policy; output.kind = kind;
        return readonlyFilesystemRegularStat(thread, directory, output.fields);
    }
    int readonlyFilesystemDescriptorStat(const std::shared_ptr<Thread>& thread, int descriptor,
            darling_recorded_path_stat& output, const StartupFilesystem* startup) {
        if (startup != &Server::sharedInstance().startupFilesystem()) return -EINVAL;
        output.kind = kind;
        return readonlyFilesystemRegularStat(thread, descriptor, output.fields);
    }
    int cwdCode = 0;
    unsigned cwdCalls = 0;
    uint32_t observedCwdOperation = 0;
    int readonlyFilesystemCwd(const std::shared_ptr<Thread>& thread, const StartupFilesystem&,
            uint32_t operation, const std::string& path, Filesystem::ReadonlyDescriptorDisposition& result) {
        ++cwdCalls; observedThread = thread; observedCwdOperation = operation; observedPath = path;
        throwRequested(); result = route; return cwdCode;
    }
    int readonlyFilesystemDescriptorCwd(const std::shared_ptr<Thread>& thread, int descriptor, uint32_t operation) {
        ++cwdCalls; observedThread = thread; observedWriter = descriptor; observedCwdOperation = operation;
        throwRequested(); return cwdCode;
    }
    int readonlyFilesystemDescriptorPath(const std::shared_ptr<Thread>& thread, int descriptor,
            uint32_t capacity, std::string& output) {
        ++descriptorPathCalls; observedThread = thread; observedWriter = descriptor; observedCapacity = capacity;
        throwRequested(); output = returnedPath; return descriptorPathCode;
    }
    int readonlyFilesystemClassifyNode(const std::shared_ptr<Thread>& thread, const StartupFilesystem&,
            int descriptor, Filesystem::ReadonlyDescriptorDisposition& outputRoute, uint32_t& outputKind,
            uint32_t& outputAccess) {
        outputKind = kind; outputAccess = nodeAccess;
        return readonlyFilesystemClassify(thread, descriptor, outputRoute);
    }
    int readonlyFilesystemDescriptorFlags(const std::shared_ptr<Thread>& thread, int descriptor,
            uint32_t operation, uint32_t flags, uint32_t& outputKind, uint32_t& outputAccess, uint32_t& outputFlags) {
        ++nodeFlagsCalls; observedThread = thread; observedWriter = descriptor;
        observedFlagsOperation = operation; observedInputFlags = flags; throwRequested();
        if (!flagsCode && operation == DSERVER_READONLY_FILESYSTEM_FLAGS_SET) nodeFlags = flags;
        outputKind = kind; outputAccess = nodeAccess; outputFlags = nodeFlags;
        return flagsCode;
    }
    int readonlyFilesystemSetStatusFlags(const std::shared_ptr<Thread>& thread, int writer,
            Filesystem::DescriptionFlags flags) {
        ++flagsCalls; observedThread = thread; observedWriter = writer; throwRequested();
        if (!flagsCode) sharedFlags = flags;
        return flagsCode;
    }
    int createNativePipe(const std::shared_ptr<Thread>& thread, FD& reader, FD& writer) {
        ++pipeCalls; observedThread = thread;
        int descriptors[2];
        if (pipe2(descriptors, O_CLOEXEC)) throw std::system_error(errno, std::generic_category());
        reader = FD(descriptors[0]); writer = FD(descriptors[1]);
        watchedReader = reader.fd(); watchedWriter = writer.fd(); readerCloses = writerCloses = 0;
        throwRequested();
        if (allocationFailure == 1) failNextAllocation = true;
        if (allocationFailure == 2) failRightsAllocation = true;
        if (allocationFailure == 4) failRightsCountdown = 2;
        return pipeCode;
    }
};
class Call;
static std::optional<Message> delivered;
class Thread {
public:
    std::shared_ptr<Process> owner;
    bool failDelivery = false;
    std::shared_ptr<Process> process() const { return owner; }
    void pushCallReply(const std::shared_ptr<Call>&, Message&& message) {
        if (failDelivery) throw std::runtime_error("controlled reply delivery failure");
        delivered.emplace(std::move(message));
    }
};
struct NullLog {
    static constexpr int endLog = 0;
    NullLog& debug() { return *this; }
    template<class T> NullLog& operator<<(const T&) { return *this; }
};
class Call {
public:
    enum class Number { ReadonlyFilesystemStatus, ReadonlyFilesystemOpen, ReadonlyFilesystemReadAt,
        ReadonlyFilesystemClassify, ReadonlyFilesystemRead, ReadonlyFilesystemSeek,
        ReadonlyFilesystemDescribe, ReadonlyFilesystemSetFlags, NativePipeCreate, ReadonlyFilesystemOpenPolicy, ReadonlyFilesystemRegularStat, ReadonlyFilesystemRegularPathStat, ReadonlyFilesystemPathStat, ReadonlyFilesystemPathStatDispatch, ReadonlyFilesystemPathStatCwd, ReadonlyFilesystemCwd, ReadonlyFilesystemOpenCwd, ReadonlyFilesystemClassifyDispatch, ReadonlyFilesystemClassifyOwnedPipe, ReadonlyFilesystemReadGuest, ReadonlyFilesystemReadvGuest,
        ReadonlyFilesystemOpenPath, ReadonlyFilesystemOpenAt, ReadonlyFilesystemStatAt,
        ReadonlyFilesystemDescriptorStat, ReadonlyFilesystemDescriptorCwd, ReadonlyFilesystemDescriptorPath,
        ReadonlyFilesystemClassifyNode, ReadonlyFilesystemDescriptorFlags,
        ReadonlyFilesystemDirectoryRead, ReadonlyFilesystemDirectorySeek,
        ReadonlyFilesystemStatfsPath, ReadonlyFilesystemStatfsDescriptor,
        ReadonlyFilesystemReadlinkPath, ReadonlyFilesystemReadlinkAt, ReadonlyFilesystemAccessPath, ReadonlyFilesystemAccessAt,
        ReadonlyFilesystemPrepareExec };
    std::weak_ptr<Thread> _thread;
    Address _replyAddress;
    dserver_rpc_callhdr_t _header;
    inline static NullLog rpcReplyLog;
    Call(std::shared_ptr<Thread> thread, Address address, dserver_rpc_callhdr_t* header):
        _thread(thread), _replyAddress(address), _header(*header) {}
    virtual ~Call() = default;
    virtual Number number() const = 0;
    virtual void processCall() = 0;
    virtual void sendBasicReply(int) { throw std::runtime_error("unimplemented basic reply"); }
    static void sendReply(Message&& message) { delivered.emplace(std::move(message)); }
    class ReadonlyFilesystemStatus;
    class ReadonlyFilesystemOpen;
    class ReadonlyFilesystemOpenPolicy;
    class ReadonlyFilesystemReadAt;
    class ReadonlyFilesystemClassify;
    class ReadonlyFilesystemRead;
    class ReadonlyFilesystemSeek;
    class ReadonlyFilesystemDescribe;
    class ReadonlyFilesystemRegularStat;
    class ReadonlyFilesystemRegularPathStat;
    class ReadonlyFilesystemPathStat;
    class ReadonlyFilesystemPathStatDispatch;
    class ReadonlyFilesystemPathStatCwd;
    class ReadonlyFilesystemCwd;
    class ReadonlyFilesystemOpenCwd;
    class ReadonlyFilesystemClassifyDispatch;
    class ReadonlyFilesystemClassifyOwnedPipe;
    class ReadonlyFilesystemReadGuest;
    class ReadonlyFilesystemReadvGuest;
    class ReadonlyFilesystemOpenPath;
    class ReadonlyFilesystemOpenAt;
    class ReadonlyFilesystemStatAt;
    class ReadonlyFilesystemDescriptorStat;
    class ReadonlyFilesystemDescriptorCwd;
    class ReadonlyFilesystemDescriptorPath;
    class ReadonlyFilesystemClassifyNode;
    class ReadonlyFilesystemDescriptorFlags;
    class ReadonlyFilesystemDirectoryRead;
    class ReadonlyFilesystemDirectorySeek;
    class ReadonlyFilesystemStatfsPath;
    class ReadonlyFilesystemStatfsDescriptor;
    class ReadonlyFilesystemReadlinkPath;
    class ReadonlyFilesystemReadlinkAt;
    class ReadonlyFilesystemAccessPath;
    class ReadonlyFilesystemAccessAt;
    class ReadonlyFilesystemPrepareExec;
    class ReadonlyFilesystemSetFlags;
    class NativePipeCreate;
};
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
#include READONLY_GENERATED_CLASSES
#pragma GCC diagnostic pop
}
#include READONLY_DISPATCH_METHODS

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
static bool allZero(const void* bytes, size_t size) {
    const auto* data = static_cast<const unsigned char*>(bytes);
    for (size_t index = 0; index < size; ++index) if (data[index]) return false;
    return true;
}
struct Fixture {
    int pipe[2]{-1, -1};
    std::shared_ptr<Process> process = std::make_shared<Process>();
    std::shared_ptr<Thread> thread = std::make_shared<Thread>();
    Fixture() {
        require(!pipe2(pipe, O_CLOEXEC | O_NONBLOCK), "create inert transport marker");
        thread->owner = process; process->sourceWriter = pipe[1];
    }
    ~Fixture() {
        delivered.reset(); process->observedThread.reset(); watchedWriter = watchedReader = -1;
        close(pipe[0]); close(pipe[1]);
    }
};
template<class Class, class Wire>
static std::shared_ptr<Class> construct(const std::shared_ptr<Thread>& thread, Wire& wire, int writer = -1) {
    Message request(sizeof(wire), 0);
    std::memcpy(request.data().data(), &wire, sizeof(wire));
    if (writer >= 0) request.pushDescriptor(writer);
    auto result = std::make_shared<Class>(thread, reinterpret_cast<Wire*>(request.data().data()), std::move(request));
    CHECK(request.descriptors().empty(), "the actual generated constructor transfers each declared request descriptor once");
    return result;
}
static std::shared_ptr<Call::ReadonlyFilesystemOpen> openCall(Fixture& fixture,
        const char* path = "/x", uint32_t length = 2) {
    dserver_rpc_call_readonly_filesystem_open_t wire{};
    wire.header.number = dserver_callnum_readonly_filesystem_open;
    wire.body.path_length = length;
    if (path) std::memcpy(wire.body.path, path, std::min<size_t>(length, sizeof(wire.body.path)));
    return construct<Call::ReadonlyFilesystemOpen>(fixture.thread, wire);
}
static std::shared_ptr<Call::ReadonlyFilesystemReadAt> readCall(Fixture& fixture,
        uint64_t offset = 17, uint32_t requested = 7) {
    dserver_rpc_call_readonly_filesystem_read_at_t wire{};
    wire.header.number = dserver_callnum_readonly_filesystem_read_at;
    wire.body.writer = 0; wire.body.offset = offset; wire.body.requested_count = requested;
    int duplicate = fcntl(fixture.pipe[1], F_DUPFD_CLOEXEC, 0);
    require(duplicate >= 0, "prepare received writer ownership");
    watchedWriter = duplicate; writerCloses = 0;
    return construct<Call::ReadonlyFilesystemReadAt>(fixture.thread, wire, duplicate);
}
static std::shared_ptr<Call::ReadonlyFilesystemOpenPolicy> openPolicyCall(Fixture& fixture, uint32_t policy) {
    dserver_rpc_call_readonly_filesystem_open_policy_t wire{};
    wire.header.number = dserver_callnum_readonly_filesystem_open_policy;
    wire.body.path_length = 2; std::memcpy(wire.body.path, "/x", 2);
    wire.body.final_symlink = policy;
    return construct<Call::ReadonlyFilesystemOpenPolicy>(fixture.thread, wire);
}
template<class Wire> static Wire reply() {
    require(delivered && delivered->data().size() == sizeof(Wire), "capture actual generated reply");
    Wire wire; std::memcpy(&wire, delivered->data().data(), sizeof(wire)); return wire;
}
template<class Wire = dserver_rpc_reply_readonly_filesystem_open_t>
static void expectOpenError(int code, const char* label) {
    auto wire = reply<Wire>();
    CHECK(wire.header.code == code && wire.body.writer == -1 && delivered->descriptors().empty(), label);
    wire.body.writer = 0;
    CHECK(allZero(&wire.body, sizeof(wire.body)), "an open error clears all recorded fields and wire padding");
}
static void expectReadError(int code, const char* label) {
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_read_at_t>();
    CHECK(wire.header.code == code && delivered->descriptors().empty() && allZero(&wire.body, sizeof(wire.body)), label);
}
static void openDispatch() {
    Fixture fixture;
    auto call = openCall(fixture); call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_open_t>();
    CHECK(wire.header.code == 0 && wire.body.writer == 0 && wire.body.kind == 1 &&
        wire.body.uid == 31 && wire.body.gid == 47 && wire.body.mode == 04750 &&
        wire.body.size == 77 && wire.body.links == 3 && wire.body.content_revision == 99 &&
        fixture.process->observedPath == "/x" && fixture.process->observedThread == fixture.thread &&
        fixture.process->observedPolicy == Filesystem::PathFinalSymlink::Follow,
        "the actual handler passes the selected Thread and inline path and serializes the recorded tuple");
    CHECK(delivered->descriptors().size() == 1 && delivered->descriptors()[0] == watchedWriter && writerCloses == 0,
        "the actual generated reply owns exactly the inert writer returned by Process");
    delivered.reset();
    CHECK(writerCloses == 1 && fcntl(watchedWriter, F_GETFD) < 0 && errno == EBADF,
        "discarding the actual unsent Message closes its transferred writer once");
    for (int code : {-EACCES, -ENXIO, -EAGAIN, 1}) {
        fixture.process->openCode = code;
        call->processCall(); expectOpenError(code > 0 ? -EIO : code, "the actual open handler returns a canonical operation refusal");
        CHECK(writerCloses == 1 && fcntl(watchedWriter, F_GETFD) < 0,
            "even a backend that supplies a writer on failure cannot leak it into the reply");
        delivered.reset();
    }
    fixture.process->openCode = 0;
    for (int exception : {1, 2, 3}) {
        fixture.process->exception = exception;
        call->processCall(); expectOpenError(exception == 1 ? -ENOMEM : exception == 2 ? -EPERM : -EIO,
            "the actual open handler converts backend exceptions into canonical errors");
        CHECK(writerCloses == 1, "exception paths retain exactly one owner of a created inert writer");
        delivered.reset();
    }
}
static void openPolicyDispatch() {
    Fixture fixture;
    for (uint32_t policy : {DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW,
                           DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT}) {
        auto call = openPolicyCall(fixture, policy); call->processCall();
        auto wire = reply<dserver_rpc_reply_readonly_filesystem_open_policy_t>();
        CHECK(wire.header.code == 0 && wire.body.kind == 1 && wire.body.size == 77 &&
            wire.body.writer == 0 && delivered->descriptors().size() == 1 &&
            fixture.process->observedPolicy == (policy == 0 ? Filesystem::PathFinalSymlink::Follow : Filesystem::PathFinalSymlink::Reject) &&
            fixture.process->observedPath == "/x" && fixture.process->observedThread == fixture.thread,
            "the policy handler maps each wire value to the existing resolver policy and preserves owned metadata");
        delivered.reset();
    }
    const unsigned admitted = fixture.process->openCalls;
    for (uint32_t invalid : {UINT32_C(2), UINT32_MAX}) {
        auto call = openPolicyCall(fixture, invalid); call->processCall();
        expectOpenError<dserver_rpc_reply_readonly_filesystem_open_policy_t>(-EINVAL,
            "invalid final-symlink policy returns a canonical empty refusal");
    }
    CHECK(fixture.process->openCalls == admitted,
        "invalid final-symlink policy never reaches the Process or creates a writer");
    auto call = openPolicyCall(fixture, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT);
    fixture.process->openCode = -ELOOP; call->processCall();
    expectOpenError<dserver_rpc_reply_readonly_filesystem_open_policy_t>(-ELOOP,
        "the final-symlink refusal passes through without retry or fallback");
    CHECK(writerCloses == 1 && fixture.process->openCalls == admitted + 1,
        "a refused policy open closes any backend writer exactly once");
}
static void malformedPaths() {
    Fixture fixture;
    auto empty = openCall(fixture, nullptr, 0); empty->processCall(); expectOpenError(-EINVAL, "empty paths are refused");
    auto relative = openCall(fixture, "xx", 2); relative->processCall(); expectOpenError(-EINVAL, "relative paths are refused");
    auto nul = openCall(fixture, "/\0x", 3); nul->processCall(); expectOpenError(-EINVAL, "embedded NUL paths are refused");
    std::string longPath(4096, 'x'); longPath[0] = '/';
    auto longCall = openCall(fixture, longPath.data(), 4096); longCall->processCall();
    expectOpenError(-ENAMETOOLONG, "a full-capacity path is an operation error rather than an unbounded copy");
    CHECK(fixture.process->openCalls == 0, "invalid path shapes never reach the Process open operation");
}
static void readDispatch() {
    Fixture fixture;
    auto call = readCall(fixture); int captured = watchedWriter; call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_read_at_t>();
    CHECK(wire.header.code == 0 && wire.body.actual_count == 3 &&
        wire.body.data[0] == 0x73 && wire.body.data[2] == 0x73 &&
        allZero(wire.body.data + 3, sizeof(wire.body.data) - 3),
        "the actual read handler publishes only initialized returned bytes with a zero inline tail");
    CHECK(fixture.process->observedWriter == captured && fixture.process->observedThread == fixture.thread &&
        fixture.process->observedOffset == 17 && fixture.process->requested == 7 &&
        fcntl(captured, F_GETFD) >= 0 && writerCloses == 0,
        "read dispatch keeps the received writer alive throughout the Process operation");
    fixture.process->produced = 8; call->processCall();
    expectReadError(-EIO, "a backend overrun is refused before any bytes are serialized");
    fixture.process->produced = 3; fixture.process->readCode = -EBADF; call->processCall();
    expectReadError(-EBADF, "a read failure never exposes private bytes left in a backend output vector");
    fixture.process->readCode = 0;
    for (int exception : {1, 2, 3}) {
        fixture.process->exception = exception; call->processCall();
        expectReadError(exception == 1 ? -ENOMEM : exception == 2 ? -EPERM : -EIO,
            "read exceptions preserve the canonical empty error body");
    }
    call.reset();
    CHECK(writerCloses == 1 && fcntl(captured, F_GETFD) < 0 && errno == EBADF && fcntl(fixture.pipe[1], F_GETFD) >= 0,
        "the generated Call destructor closes only its received writer duplicate once");
}
static void basicAndMissingThread() {
    Fixture fixture;
    auto open = openCall(fixture); open->sendBasicReply(-EAGAIN);
    expectOpenError(-EAGAIN, "a reply-bearing open can send a canonical pending-call refusal");
    auto read = readCall(fixture); read->sendBasicReply(-EAGAIN);
    expectReadError(-EAGAIN, "a reply-bearing read can send a canonical pending-call refusal");
    dserver_rpc_call_readonly_filesystem_status_t statusWire{};
    statusWire.header.number = dserver_callnum_readonly_filesystem_status;
    auto status = construct<Call::ReadonlyFilesystemStatus>(fixture.thread, statusWire);
    status->sendBasicReply(-EAGAIN);
    auto refused = reply<dserver_rpc_reply_readonly_filesystem_status_t>();
    CHECK(refused.header.code == -EAGAIN && allZero(&refused.body, sizeof(refused.body)),
        "a pending-call status refusal publishes no successful capability values");
    status->processCall(); auto available = reply<dserver_rpc_reply_readonly_filesystem_status_t>();
    CHECK(available.header.code == 0 && available.body.protocol_version == 1 && available.body.path_capacity == 4096 &&
        available.body.read_limit == 4096 && available.body.capabilities == 131071,
        "the actual status handler publishes transport availability only after the Process operation succeeds");
    fixture.process->observedThread.reset(); fixture.thread.reset();
    open->processCall(); expectOpenError(-ESRCH, "a vanished managed Thread cannot perform an open");
    read->processCall(); expectReadError(-ESRCH, "a vanished managed Thread cannot perform a read");
    status->processCall(); auto gone = reply<dserver_rpc_reply_readonly_filesystem_status_t>();
    CHECK(gone.header.code == -ESRCH && allZero(&gone.body, sizeof(gone.body)),
        "a vanished managed Thread cannot advertise transport availability");
}
static void replyFailureOwnership(bool policy, int failure) {
    Fixture fixture;
    std::shared_ptr<Call> call;
    if (policy) call = openPolicyCall(fixture, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT);
    else call = openCall(fixture);
    fixture.process->allocationFailure = failure;
    fixture.thread->failDelivery = failure == 3;
    const unsigned before = fdCount(); bool threw = false;
    try { call->processCall(); } catch (const std::exception&) { threw = true; }
    failNextAllocation = false; failRightsAllocation = false;
    CHECK(threw && !delivered && writerCloses == 1 && fcntl(watchedWriter, F_GETFD) < 0 && fdCount() == before,
        "reply-buffer, ancillary-allocation and delivery failures close the generated reply's owned writer exactly once");
}
template<class Class, class Wire>
static std::shared_ptr<Class> capturedCall(Fixture& fixture, Wire& wire) {
    int duplicate = fcntl(fixture.pipe[1], F_DUPFD_CLOEXEC, 0);
    require(duplicate >= 0, "prepare captured operation descriptor");
    return construct<Class>(fixture.thread, wire, duplicate);
}
template<class Wire> static void expectEmptyError(int code, const char* label) {
    auto wire = reply<Wire>();
    CHECK(wire.header.code == code && allZero(&wire.body, sizeof(wire.body)) && delivered->descriptors().empty(), label);
}
static void sequentialDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_read_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_read;
    request.body.requested_count = 7;
    auto call = capturedCall<Call::ReadonlyFilesystemRead>(fixture, request);
    call->processCall(); auto wire = reply<dserver_rpc_reply_readonly_filesystem_read_t>();
    CHECK(wire.header.code == 0 && wire.body.actual_count == 3 && wire.body.data[0] == 0x73 &&
        allZero(wire.body.data + 3, sizeof(wire.body.data) - 3) &&
        fixture.process->requested == 7 && fixture.process->observedThread == fixture.thread &&
        fixture.process->sequentialCalls == 1 && fixture.process->readCalls == 0,
        "sequential dispatch selects the authenticated Process read once with no client offset");
    int captured = fixture.process->observedWriter;
    CHECK(fcntl(captured, F_GETFD) >= 0 && fixture.process->sharedOffset == 15,
        "the generated sequential Call retains its captured writer through result commit");
    fixture.process->readCode = -ESTALE; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_t>(-ESTALE,
        "sequential admission refusal serializes no private backend bytes");
    fixture.process->readCode = 0; fixture.process->produced = 8; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_t>(-EIO,
        "sequential backend overrun cannot escape the requested capacity");
    fixture.process->produced = 3; fixture.process->exception = 1; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_t>(-ENOMEM,
        "a sequential backend exception receives the canonical empty failure envelope");
    call.reset();
    CHECK(fcntl(captured, F_GETFD) < 0 && errno == EBADF && fcntl(fixture.pipe[1], F_GETFD) >= 0,
        "sequential Call destruction retires only the captured duplicate");
    request.body.requested_count = 4097;
    auto oversized = capturedCall<Call::ReadonlyFilesystemRead>(fixture, request);
    unsigned before = fixture.process->sequentialCalls;
    oversized->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_t>(-EINVAL,
        "an oversized sequential read is refused even if it reaches the handler");
    CHECK(fixture.process->sequentialCalls == before, "oversized read never enters the Process operation");
}
static void guestScalarDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_read_guest_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_read_guest;
    request.body.destination = UINT64_C(0x1234000001); request.body.requested = 131089;
    fixture.process->produced = 131089;
    auto call = capturedCall<Call::ReadonlyFilesystemReadGuest>(fixture, request);
    call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_read_guest_t>();
    const int captured = fixture.process->observedWriter;
    CHECK(wire.header.code == 0 && wire.body.actual == 131089 && fixture.process->guestReadCalls == 1 &&
        fixture.process->observedDestinations.size() == 1 &&
        fixture.process->observedDestinations[0].address == request.body.destination &&
        fixture.process->observedDestinations[0].length == request.body.requested &&
        fixture.process->sharedOffset == 131101 && fixture.process->observedThread == fixture.thread &&
        fcntl(captured, F_GETFD) >= 0 && delivered->descriptors().empty(),
        "scalar dispatch owns the captured object and passes one wide destination to one counted Process operation");
    fixture.process->readCode = -EFAULT; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_guest_t>(-EFAULT,
        "a failed scalar delivery exposes no speculative backend count");
    fixture.process->readCode = 0; fixture.process->produced = 131090; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_guest_t>(-EIO,
        "scalar dispatch refuses a count exceeding the captured request");
    fixture.process->produced = 31; fixture.process->exception = 1; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_guest_t>(-ENOMEM,
        "scalar delivery exceptions retain a canonical empty error body");
    fixture.process->exception = 0;
    request.body.operation = DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL;
    request.body.offset = INT64_C(0x100000007);
    auto positional = capturedCall<Call::ReadonlyFilesystemReadGuest>(fixture, request);
    const auto cursor = fixture.process->sharedOffset;
    positional->processCall(); wire = reply<dserver_rpc_reply_readonly_filesystem_read_guest_t>();
    CHECK(wire.header.code == 0 && wire.body.actual == 31 && fixture.process->sharedOffset == cursor &&
        fixture.process->observedDisplacement == request.body.offset &&
        fixture.process->guestOperation == DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL,
        "positional dispatch preserves a wide explicit offset and the shared cursor");
    request.body.offset = -1;
    auto negative = capturedCall<Call::ReadonlyFilesystemReadGuest>(fixture, request);
    const unsigned before = fixture.process->guestReadCalls;
    negative->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_guest_t>(-EINVAL,
        "negative positional offsets refuse before destination admission");
    request.body.operation = DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL; request.body.offset = 0;
    request.body.requested = static_cast<uint64_t>(INT64_MAX) + 1;
    auto oversized = capturedCall<Call::ReadonlyFilesystemReadGuest>(fixture, request);
    oversized->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_guest_t>(-EINVAL,
        "scalar size beyond the public signed result range refuses before the Process operation");
    CHECK(fixture.process->guestReadCalls == before, "invalid scalar arguments cause no counted operation");
    call.reset();
    CHECK(fcntl(captured, F_GETFD) < 0 && errno == EBADF && fcntl(fixture.pipe[1], F_GETFD) >= 0,
        "scalar Call retirement closes only its retained descriptor duplicate");
}
static void encodeTuple(uint8_t* bytes, uint64_t address, uint64_t length) {
    for (unsigned index = 0; index < 8; ++index) {
        bytes[index] = static_cast<uint8_t>(address >> (index * 8));
        bytes[8 + index] = static_cast<uint8_t>(length >> (index * 8));
    }
}
static void guestVectorDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_readv_guest_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_readv_guest;
    request.body.vector_count = 1024;
    request.body.slice0_length = request.body.slice1_length = request.body.slice2_length = request.body.slice3_length = 4096;
    uint8_t* slices[]{request.body.slice0, request.body.slice1, request.body.slice2, request.body.slice3};
    for (unsigned index = 0; index < 1024; ++index)
        encodeTuple(slices[index / 256] + (index % 256) * 16, UINT64_C(0x1234000000) + index * 128,
            index == 1023 ? 145 : 128);
    fixture.process->produced = 131089;
    auto call = capturedCall<Call::ReadonlyFilesystemReadvGuest>(fixture, request);
    call->processCall(); auto wire = reply<dserver_rpc_reply_readonly_filesystem_readv_guest_t>();
    CHECK(wire.header.code == 0 && wire.body.actual == 131089 && fixture.process->guestReadCalls == 1 &&
        fixture.process->observedDestinations.size() == 1024 && fixture.process->requested == 131089 &&
        fixture.process->observedDestinations.front().address == UINT64_C(0x1234000000) &&
        fixture.process->observedDestinations.back().address == UINT64_C(0x1234000000) + 1023 * 128 &&
        fixture.process->observedDestinations.back().length == 145 && fixture.process->sharedOffset == 131101,
        "one vector operation decodes every fixed little-endian tuple and publishes the actual aggregate count");
    fixture.process->produced = 131090; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_readv_guest_t>(-EIO,
        "vector dispatch refuses a count exceeding the checked aggregate");
    const unsigned before = fixture.process->guestReadCalls;
    request.body.vector_count = 1025;
    auto excessive = capturedCall<Call::ReadonlyFilesystemReadvGuest>(fixture, request);
    excessive->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_readv_guest_t>(-EINVAL,
        "a vector count above the public limit never reaches the Process");
    request.body.vector_count = 1024; request.body.slice3_length = 4080;
    auto truncated = capturedCall<Call::ReadonlyFilesystemReadvGuest>(fixture, request);
    truncated->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_readv_guest_t>(-EINVAL,
        "the vector count determines the exact length of all four slices");
    request.body.slice3_length = 4096;
    encodeTuple(request.body.slice0, 1, static_cast<uint64_t>(INT64_MAX));
    auto overflow = capturedCall<Call::ReadonlyFilesystemReadvGuest>(fixture, request);
    overflow->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_readv_guest_t>(-EINVAL,
        "an aggregate vector size beyond the signed result range refuses without delivery");
    CHECK(fixture.process->guestReadCalls == before, "invalid vector metadata cannot start a counted worker");
    fixture.process->produced = 0; request = {};
    request.header.number = dserver_callnum_readonly_filesystem_readv_guest;
    auto empty = capturedCall<Call::ReadonlyFilesystemReadvGuest>(fixture, request);
    empty->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_readv_guest_t>(-EINVAL,
        "zero vectors return the documented invalid-count error before destination admission");
    CHECK(fixture.process->guestReadCalls == before, "zero vectors cannot start a counted worker");
    request.body.vector_count = 1; request.body.slice0_length = 16;
    auto zeroLength = capturedCall<Call::ReadonlyFilesystemReadvGuest>(fixture, request);
    zeroLength->processCall(); wire = reply<dserver_rpc_reply_readonly_filesystem_readv_guest_t>();
    CHECK(wire.header.code == 0 && wire.body.actual == 0 && fixture.process->observedDestinations.size() == 1 &&
        fixture.process->observedDestinations[0].length == 0 &&
        fixture.process->guestReadCalls == before + 1,
        "one valid zero-length vector enters the authenticated operation and returns zero bytes");
    fixture.process->produced = 3;
    fixture.thread->failDelivery = true;
    const auto cursor = fixture.process->sharedOffset;
    bool threw = false;
    try { call->processCall(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw && fixture.process->guestReadCalls == before + 2 && fixture.process->sharedOffset == cursor + 3,
        "lost counted-vector replies neither replay nor undo the one committed operation");
    fixture.thread->failDelivery = false;
    fixture.process->observedThread.reset(); fixture.thread.reset();
    call->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_readv_guest_t>(-ESRCH,
        "a vanished managed Thread cannot enter a new counted-vector operation");
}
static void classificationDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_classify_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_classify;
    auto call = capturedCall<Call::ReadonlyFilesystemClassify>(fixture, request);
    for (auto route : {Filesystem::ReadonlyDescriptorDisposition::Managed, Filesystem::ReadonlyDescriptorDisposition::Native}) {
        fixture.process->route = route; call->processCall();
        auto wire = reply<dserver_rpc_reply_readonly_filesystem_classify_t>();
        CHECK(wire.header.code == 0 && wire.body.route == (route == Filesystem::ReadonlyDescriptorDisposition::Managed ? 1U : 0U) &&
            fixture.process->observedThread == fixture.thread && fcntl(fixture.process->observedWriter, F_GETFD) >= 0,
            "classification returns an explicit route from the authenticated Process for the captured object");
    }
    fixture.process->classifyCode = -EBADF; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_classify_t>(-EBADF,
        "a foreign or unknown writer classification error stays terminal");
    fixture.process->classifyCode = 0;
    fixture.process->route = static_cast<Filesystem::ReadonlyDescriptorDisposition>(2); call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_classify_t>(-EIO,
        "an unrecognized backend disposition cannot become successful native fallback");
}
static void seekDispatch() {
    Fixture fixture;
    const Filesystem::SeekOrigin origins[] = {Filesystem::SeekOrigin::Begin, Filesystem::SeekOrigin::Current, Filesystem::SeekOrigin::End};
    for (uint32_t origin = 0; origin < 3; ++origin) {
        dserver_rpc_call_readonly_filesystem_seek_t request{};
        request.header.number = dserver_callnum_readonly_filesystem_seek;
        request.body.offset = -23; request.body.origin = origin;
        auto call = capturedCall<Call::ReadonlyFilesystemSeek>(fixture, request); call->processCall();
        auto wire = reply<dserver_rpc_reply_readonly_filesystem_seek_t>();
        CHECK(wire.header.code == 0 && wire.body.new_offset == 31 && fixture.process->observedDisplacement == -23 &&
            fixture.process->observedOrigin == origins[origin] && fixture.process->observedThread == fixture.thread,
            "seek dispatch maps every private origin and signed displacement to one Process operation");
    }
    dserver_rpc_call_readonly_filesystem_seek_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_seek; request.body.origin = 3;
    auto invalid = capturedCall<Call::ReadonlyFilesystemSeek>(fixture, request); invalid->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_seek_t>(-EINVAL,
        "an unknown seek origin returns an initialized error before the Process operation");
    CHECK(fixture.process->seekCalls == 3, "invalid seek origins cannot mutate the shared cursor");
    request.body.origin = 0; auto call = capturedCall<Call::ReadonlyFilesystemSeek>(fixture, request);
    fixture.process->seekCode = -EOVERFLOW; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_seek_t>(-EOVERFLOW,
        "a refused seek cannot expose a backend offset left in its output slot");
    fixture.process->seekCode = 0; fixture.process->exception = 2; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_seek_t>(-EPERM,
        "a seek backend exception preserves its native operation status");
}
static void descriptionAndFlagsDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_describe_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_describe;
    auto describe = capturedCall<Call::ReadonlyFilesystemDescribe>(fixture, request); describe->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_describe_t>();
    CHECK(wire.header.code == 0 && wire.body.kind == 1 && wire.body.uid == 31 && wire.body.gid == 47 &&
        wire.body.mode == 04750 && wire.body.size == 77 && wire.body.links == 3 && wire.body.content_revision == 99 &&
        wire.body.offset == 12 && wire.body.access == 1 && wire.body.flags == 1,
        "description maps recorded metadata and the shared status to the private wire values");
    dserver_rpc_call_readonly_filesystem_set_flags_t setRequest{};
    setRequest.header.number = dserver_callnum_readonly_filesystem_set_flags;
    for (uint32_t flags : {0U, 1U, 2U}) {
        setRequest.body.flags = flags;
        auto set = capturedCall<Call::ReadonlyFilesystemSetFlags>(fixture, setRequest); set->processCall();
        auto changed = reply<dserver_rpc_reply_readonly_filesystem_set_flags_t>();
        CHECK(changed.header.code == (flags > 1 ? -EINVAL : 0) && delivered->descriptors().empty(),
            "set-flags accepts only the implemented private shared flag subset");
        describe->processCall(); wire = reply<dserver_rpc_reply_readonly_filesystem_describe_t>();
        CHECK(wire.header.code == 0 && wire.body.flags == (flags ? 1U : 0U) && wire.body.access == 1,
            "status observes accepted flag changes without granting write access");
    }
    CHECK(fixture.process->flagsCalls == 2, "unknown shared flags never enter the Process mutation");
    for (int scenario : {0, 1, 2}) {
        fixture.process->kind = scenario == 0 ? 2 : 1;
        fixture.process->access = scenario == 1 ? Filesystem::DataAccess::Write : Filesystem::DataAccess::Read;
        fixture.process->sharedFlags = scenario == 2 ? static_cast<Filesystem::DescriptionFlags>(2) : Filesystem::DescriptionFlags::None;
        describe->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_describe_t>(-EIO,
            "description refuses backend metadata or flags outside this negotiated slice");
    }
    fixture.process->describeCode = -ESTALE; describe->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_describe_t>(-ESTALE,
        "a description refusal returns no stale metadata or shared status fields");
}
static void regularStatDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_regular_stat_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_regular_stat;
    auto call = capturedCall<Call::ReadonlyFilesystemRegularStat>(fixture, request);
    call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_regular_stat_t>();
    CHECK(wire.header.code == 0 && wire.body.device == -301 && wire.body.inode == 77 &&
        wire.body.present == DARLING_RECORDED_STAT_ALL && wire.body.birth_seconds == -8 &&
        wire.body.birth_nanoseconds == 999 && delivered->descriptors().empty(),
        "stat dispatcher publishes explicit metadata and no native rights");
    fixture.process->malformedStat = true; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_regular_stat_t>(-EIO,
        "malformed backend stat output cannot become a successful wire tuple");
    fixture.process->malformedStat = false; fixture.process->statCode = -ENODATA; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_regular_stat_t>(-ENODATA,
        "unbound policy error publishes no backend metadata");
    fixture.process->statCode = 0; fixture.process->exception = 2; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_regular_stat_t>(-EPERM,
        "stat backend exception retains terminal operation status");
    CHECK(fixture.process->statCalls == 4, "stat dispatch does not retry backend operations");
}
static void regularPathStatDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_regular_path_stat_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_regular_path_stat;
    request.body.path_length = 2;
    std::memcpy(request.body.path, "/x", 2);
    auto call = construct<Call::ReadonlyFilesystemRegularPathStat>(fixture.thread, request);
    call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_regular_path_stat_t>();
    CHECK(wire.header.code == 0 && wire.body.inode == 77 && fixture.process->observedPath == "/x" &&
        fixture.process->observedWriter == -1 && delivered->descriptors().empty(),
        "path stat dispatch passes exact bounded text and returns no lease");
    fixture.process->statCode = -EACCES; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_regular_path_stat_t>(-EACCES,
        "path stat permission refusal publishes no metadata");
    request.body.path[0] = 'x';
    auto malformed = construct<Call::ReadonlyFilesystemRegularPathStat>(fixture.thread, request);
    malformed->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_regular_path_stat_t>(-EINVAL,
        "relative path refuses before backend entry");
    CHECK(fixture.process->statCalls == 2, "no path stat retries or malformed backend calls");
}
static void typedPathStatDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_path_stat_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_path_stat;
    request.body.path_length = 2; std::memcpy(request.body.path, "/x", 2);
    request.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
    fixture.process->kind = DARLING_RECORDED_KIND_SYMLINK;
    auto call = construct<Call::ReadonlyFilesystemPathStat>(fixture.thread, request);
    call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_path_stat_t>();
    CHECK(wire.header.code == 0 && wire.body.kind == DARLING_RECORDED_KIND_SYMLINK &&
        wire.body.inode == 77 && fixture.process->observedPolicy == Filesystem::PathFinalSymlink::Retain &&
        delivered->descriptors().empty(), "typed stat retains final symlink and publishes recorded kind");
    fixture.process->kind = 99; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_path_stat_t>(-EIO, "invalid backend kind refuses");
    request.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT;
    auto invalid = construct<Call::ReadonlyFilesystemPathStat>(fixture.thread, request);
    invalid->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_path_stat_t>(-EINVAL, "open-only reject policy refuses");
    CHECK(fixture.process->statCalls == 2, "invalid policy never enters backend");
}
static void namespacePathStatDispatch() {
    Fixture fixture;
    fixture.process->route = Filesystem::ReadonlyDescriptorDisposition::Native;
    dserver_rpc_call_readonly_filesystem_status_t statusRequest{};
    statusRequest.header.number = dserver_callnum_readonly_filesystem_status;
    auto status = construct<Call::ReadonlyFilesystemStatus>(fixture.thread, statusRequest);
    status->processCall();
    auto available = reply<dserver_rpc_reply_readonly_filesystem_status_t>();
    CHECK(available.header.code == 0 && available.body.capabilities == (DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH | DSERVER_READONLY_FILESYSTEM_CAP_CWD | DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH | DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH),
        "Legacy negotiation advertises namespace and cwd dispatch without managed descriptor capabilities");
    fixture.process->route = Filesystem::ReadonlyDescriptorDisposition::Managed;
    dserver_rpc_call_readonly_filesystem_path_stat_dispatch_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_path_stat_dispatch;
    request.body.path_length = 2; std::memcpy(request.body.path, "/x", 2);
    request.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
    fixture.process->kind = DARLING_RECORDED_KIND_SYMLINK;
    auto call = construct<Call::ReadonlyFilesystemPathStatDispatch>(fixture.thread, request);
    call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_path_stat_dispatch_t>();
    CHECK(wire.header.code == 0 && wire.body.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        wire.body.kind == DARLING_RECORDED_KIND_SYMLINK && wire.body.inode == 77 &&
        fixture.process->observedPolicy == Filesystem::PathFinalSymlink::Retain && delivered->descriptors().empty(),
        "selected path dispatch returns route and metadata together without descriptor rights");
    fixture.process->statCode = -EACCES; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_path_stat_dispatch_t>(-EACCES,
        "selected refusal publishes neither a native route nor metadata");
    fixture.process->statCode = 0;
    fixture.process->route = Filesystem::ReadonlyDescriptorDisposition::Native;
    request.body.path[0] = 'x';
    auto native = construct<Call::ReadonlyFilesystemPathStatDispatch>(fixture.thread, request);
    native->processCall(); wire = reply<dserver_rpc_reply_readonly_filesystem_path_stat_dispatch_t>();
    CHECK(wire.header.code == 0 && wire.body.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE &&
        wire.body.kind == 0 && wire.body.present == 0 && wire.body.inode == 0 && fixture.process->observedPath == "xx",
        "explicit native route preserves relative text and publishes no managed metadata");
    fixture.process->route = static_cast<Filesystem::ReadonlyDescriptorDisposition>(99); call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_path_stat_dispatch_t>(-EIO,
        "unknown backend namespace cannot authorize native routing");
    request.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT;
    auto invalid = construct<Call::ReadonlyFilesystemPathStatDispatch>(fixture.thread, request);
    invalid->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_path_stat_dispatch_t>(-EINVAL,
        "path dispatch rejects unsupported policy before backend entry");
    CHECK(fixture.process->statCalls == 4, "path dispatch performs no retries or invalid-policy lookup");
}
static void cwdDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_cwd_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_cwd;
    request.body.operation = DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR;
    request.body.path_length = 2; std::memcpy(request.body.path, "x/", 2);
    auto change = construct<Call::ReadonlyFilesystemCwd>(fixture.thread, request);
    change->processCall();
    auto result = reply<dserver_rpc_reply_readonly_filesystem_cwd_t>();
    CHECK(result.header.code == 0 && result.body.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        fixture.process->observedCwdOperation == DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR &&
        fixture.process->observedPath == "x/" && fixture.process->observedThread == fixture.thread,
        "cwd dispatch preserves path bytes and uses the authenticated Thread");
    fixture.process->cwdCode = -EACCES; change->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_cwd_t>(-EACCES,
        "cwd dispatch permission error has an empty reply without native fallback");
    fixture.process->cwdCode = 0;
    fixture.process->route = Filesystem::ReadonlyDescriptorDisposition::Native;
    change->processCall(); result = reply<dserver_rpc_reply_readonly_filesystem_cwd_t>();
    CHECK(result.header.code == 0 && result.body.route == DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE,
        "cwd dispatch returns Native only as a successful backend result");
    fixture.process->route = static_cast<Filesystem::ReadonlyDescriptorDisposition>(99);
    change->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_cwd_t>(-EIO, "unknown cwd route is terminal");
    for (uint32_t operation : {UINT32_C(0), UINT32_C(99), DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR,
            DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY}) {
        request.body.operation = operation;
        auto invalid = construct<Call::ReadonlyFilesystemCwd>(fixture.thread, request);
        invalid->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_cwd_t>(-EINVAL,
            "cwd operation or unexpected path refuses before the backend");
    }
    CHECK(fixture.process->cwdCalls == 4, "invalid cwd requests never enter the backend");
    request.body.operation = DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR;
    request.body.path_length = 0; std::memset(request.body.path, 0, sizeof(request.body.path));
    fixture.process->route = Filesystem::ReadonlyDescriptorDisposition::Managed;
    auto clear = construct<Call::ReadonlyFilesystemCwd>(fixture.thread, request);
    clear->processCall(); result = reply<dserver_rpc_reply_readonly_filesystem_cwd_t>();
    CHECK(result.header.code == 0 && result.body.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        fixture.process->observedPath.empty(), "thread override clear carries no invented directory operand");
    fixture.thread->failDelivery = true;
    bool threw = false;
    try { clear->processCall(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw && fixture.process->cwdCalls == 6, "lost cwd reply does not replay the committed operation");
    fixture.thread->failDelivery = false;

    dserver_rpc_call_readonly_filesystem_path_stat_cwd_t stat{};
    stat.header.number = dserver_callnum_readonly_filesystem_path_stat_cwd;
    stat.body.path_length = 2; std::memcpy(stat.body.path, "x/", 2);
    stat.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
    fixture.process->kind = DARLING_RECORDED_KIND_DIRECTORY;
    auto inspect = construct<Call::ReadonlyFilesystemPathStatCwd>(fixture.thread, stat);
    inspect->processCall(); auto metadata = reply<dserver_rpc_reply_readonly_filesystem_path_stat_cwd_t>();
    CHECK(metadata.header.code == 0 && metadata.body.route == DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED &&
        metadata.body.kind == DARLING_RECORDED_KIND_DIRECTORY && fixture.process->observedPath == "x/",
        "cwd-aware dispatch forwards relative text to the distinct authenticated operation");
}
static void openNamespaceDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_open_cwd_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_open_cwd;
    request.body.path_length = 4; std::memcpy(request.body.path, "leaf", 4);
    request.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
    auto open = construct<Call::ReadonlyFilesystemOpenCwd>(fixture.thread, request);
    open->processCall();
    auto opened = reply<dserver_rpc_reply_readonly_filesystem_open_cwd_t>();
    CHECK(opened.header.code == 0 && opened.body.writer == 0 && opened.body.kind == 1 &&
        delivered->descriptors().size() == 1 && fixture.process->observedPath == "leaf",
        "cwd-open forwards captured relative text and transfers the existing owned reply");
    delivered.reset();
    fixture.process->openCode = -ENOENT;
    open->processCall(); opened = reply<dserver_rpc_reply_readonly_filesystem_open_cwd_t>();
    CHECK(opened.header.code == -ENOENT && opened.body.writer == -1 && delivered->descriptors().empty(),
        "failed cwd-open publishes no writer or fallback route");
    delivered.reset();
    const auto calls = fixture.process->openCalls;
    request.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
    auto invalid = construct<Call::ReadonlyFilesystemOpenCwd>(fixture.thread, request);
    invalid->processCall(); opened = reply<dserver_rpc_reply_readonly_filesystem_open_cwd_t>();
    CHECK(opened.header.code == -EINVAL && fixture.process->openCalls == calls,
        "cwd-open rejects unsupported final-component policy before opening");
    delivered.reset();

    dserver_rpc_call_readonly_filesystem_classify_dispatch_t classifyRequest{};
    classifyRequest.header.number = dserver_callnum_readonly_filesystem_classify_dispatch;
    auto classify = capturedCall<Call::ReadonlyFilesystemClassifyDispatch>(fixture, classifyRequest);
    for (auto route : {Filesystem::ReadonlyDescriptorDisposition::Native, Filesystem::ReadonlyDescriptorDisposition::Managed}) {
        fixture.process->route = route;
        classify->processCall(); auto classified = reply<dserver_rpc_reply_readonly_filesystem_classify_dispatch_t>();
        CHECK(classified.header.code == 0 && classified.body.route == static_cast<uint32_t>(route),
            "namespace descriptor dispatcher preserves explicit native and managed selections");
        delivered.reset();
    }
    fixture.process->route = static_cast<Filesystem::ReadonlyDescriptorDisposition>(9);
    classify->processCall();
    CHECK(reply<dserver_rpc_reply_readonly_filesystem_classify_dispatch_t>().header.code == -EIO,
        "namespace descriptor dispatcher refuses an unknown route");
    delivered.reset();
}

static void ownedPipeDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_classify_owned_pipe_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_classify_owned_pipe;
    auto call = capturedCall<Call::ReadonlyFilesystemClassifyOwnedPipe>(fixture, request);
    for (auto item : {std::pair{Filesystem::ReadonlyDescriptorDisposition::Native, uint32_t{0}},
            {Filesystem::ReadonlyDescriptorDisposition::Managed, uint32_t{0}},
            {Filesystem::ReadonlyDescriptorDisposition::OwnedPipe, DSERVER_READONLY_FILESYSTEM_ACCESS_READ},
            {Filesystem::ReadonlyDescriptorDisposition::OwnedPipe, DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE}}) {
        fixture.process->route = item.first; fixture.process->pipeAccess = item.second;
        call->processCall(); auto wire = reply<dserver_rpc_reply_readonly_filesystem_classify_owned_pipe_t>();
        CHECK(wire.header.code == 0 && wire.body.route == static_cast<uint32_t>(item.first) &&
            wire.body.access == item.second && delivered->descriptors().empty(),
            "typed pipe dispatcher returns explicit route and one endpoint direction without another descriptor");
        delivered.reset();
    }
    for (auto item : {std::pair{Filesystem::ReadonlyDescriptorDisposition::OwnedPipe, uint32_t{0}},
            {Filesystem::ReadonlyDescriptorDisposition::OwnedPipe, uint32_t{3}},
            {Filesystem::ReadonlyDescriptorDisposition::Native, uint32_t{1}},
            {static_cast<Filesystem::ReadonlyDescriptorDisposition>(9), uint32_t{0}}}) {
        fixture.process->route = item.first; fixture.process->pipeAccess = item.second;
        call->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_classify_owned_pipe_t>(-EIO,
            "typed pipe dispatcher refuses inconsistent route and direction together");
        delivered.reset();
    }
    fixture.process->route = Filesystem::ReadonlyDescriptorDisposition::OwnedPipe;
    fixture.process->pipeAccess = DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE;
    fixture.process->classifyCode = -EBADF; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_classify_owned_pipe_t>(-EBADF,
        "typed pipe failure cannot publish a partial route or direction");
    delivered.reset();
}

static void committedReplyFailure() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_read_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_read; request.body.requested_count = 7;
    auto read = capturedCall<Call::ReadonlyFilesystemRead>(fixture, request);
    fixture.thread->failDelivery = true;
    bool threw = false;
    try { read->processCall(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw && !delivered && fixture.process->sequentialCalls == 1 && fixture.process->sharedOffset == 15,
        "lost sequential delivery preserves the single committed operation without replay or cursor rollback");
    dserver_rpc_call_readonly_filesystem_seek_t seekRequest{};
    seekRequest.header.number = dserver_callnum_readonly_filesystem_seek;
    auto seek = capturedCall<Call::ReadonlyFilesystemSeek>(fixture, seekRequest);
    threw = false;
    try { seek->processCall(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw && !delivered && fixture.process->seekCalls == 1 && fixture.process->sharedOffset == 31,
        "lost seek delivery does not execute or undo the mutation a second time");
    dserver_rpc_call_readonly_filesystem_set_flags_t flagsRequest{};
    flagsRequest.header.number = dserver_callnum_readonly_filesystem_set_flags;
    auto flags = capturedCall<Call::ReadonlyFilesystemSetFlags>(fixture, flagsRequest);
    threw = false;
    try { flags->processCall(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw && !delivered && fixture.process->flagsCalls == 1 && fixture.process->sharedFlags == Filesystem::DescriptionFlags::None,
        "lost flag delivery leaves exactly the committed server status change");
}
static void nextBasicAndMissingThread() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_classify_t classifyWire{};
    dserver_rpc_call_readonly_filesystem_read_t readWire{};
    dserver_rpc_call_readonly_filesystem_seek_t seekWire{};
    dserver_rpc_call_readonly_filesystem_describe_t describeWire{};
    dserver_rpc_call_readonly_filesystem_set_flags_t flagsWire{};
    classifyWire.header.number = dserver_callnum_readonly_filesystem_classify;
    readWire.header.number = dserver_callnum_readonly_filesystem_read;
    seekWire.header.number = dserver_callnum_readonly_filesystem_seek;
    describeWire.header.number = dserver_callnum_readonly_filesystem_describe;
    flagsWire.header.number = dserver_callnum_readonly_filesystem_set_flags;
    auto classify = capturedCall<Call::ReadonlyFilesystemClassify>(fixture, classifyWire);
    auto read = capturedCall<Call::ReadonlyFilesystemRead>(fixture, readWire);
    auto seek = capturedCall<Call::ReadonlyFilesystemSeek>(fixture, seekWire);
    auto describe = capturedCall<Call::ReadonlyFilesystemDescribe>(fixture, describeWire);
    auto flags = capturedCall<Call::ReadonlyFilesystemSetFlags>(fixture, flagsWire);
    fixture.thread.reset();
    for (bool basic : {true, false}) {
        int code = basic ? -EAGAIN : -ESRCH;
        if (basic) classify->sendBasicReply(code); else classify->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_classify_t>(code, "pending or vanished-thread classification stays terminal");
        if (basic) read->sendBasicReply(code); else read->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_read_t>(code, "pending or vanished-thread sequential read has an empty error body");
        if (basic) seek->sendBasicReply(code); else seek->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_seek_t>(code, "pending or vanished-thread seek publishes no offset");
        if (basic) describe->sendBasicReply(code); else describe->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_describe_t>(code, "pending or vanished-thread describe publishes no status");
        if (basic) flags->sendBasicReply(code); else flags->processCall();
        auto wire = reply<dserver_rpc_reply_readonly_filesystem_set_flags_t>();
        CHECK(wire.header.code == code && delivered->descriptors().empty(), "pending or vanished-thread set-flags returns a terminal error");
    }
    CHECK(fixture.process->classifyCalls == 0 && fixture.process->sequentialCalls == 0 && fixture.process->seekCalls == 0 &&
        fixture.process->describeCalls == 0 && fixture.process->flagsCalls == 0,
        "no next-slice operation can enter the Process without its selected Thread");
}
static void nativePipeDispatch() {
    Fixture fixture;
    dserver_rpc_call_native_pipe_create_t request{}; request.header.number = dserver_callnum_native_pipe_create;
    auto call = construct<Call::NativePipeCreate>(fixture.thread, request);
    const unsigned before = fdCount();
    call->processCall(); auto wire = reply<dserver_rpc_reply_native_pipe_create_t>();
    auto descriptors = delivered->descriptors();
    CHECK(wire.header.code == 0 && wire.body.reader == 0 && wire.body.writer == 1 && descriptors.size() == 2 &&
        (fcntl(descriptors[0], F_GETFL) & O_ACCMODE) == O_RDONLY &&
        (fcntl(descriptors[1], F_GETFL) & O_ACCMODE) == O_WRONLY &&
        (fcntl(descriptors[0], F_GETFD) & FD_CLOEXEC) && (fcntl(descriptors[1], F_GETFD) & FD_CLOEXEC),
        "the real creation handler transfers both endpoint owners in canonical reader/writer order");
    CHECK(fixture.process->pipeCalls == 1 && fixture.process->observedThread == fixture.thread &&
        readerCloses == 0 && writerCloses == 0, "native creation uses the authenticated selected Process exactly once");
    delivered.reset();
    CHECK(readerCloses == 1 && writerCloses == 1 && fdCount() == before,
        "retiring the generated reply releases both transferred endpoint owners exactly once");
    for (int code : {-EMFILE, -EOPNOTSUPP, 1}) {
        fixture.process->pipeCode = code; call->processCall(); wire = reply<dserver_rpc_reply_native_pipe_create_t>();
        CHECK(wire.header.code == (code > 0 ? -EIO : code) && wire.body.reader == -1 && wire.body.writer == -1 &&
            delivered->descriptors().empty() && readerCloses == 1 && writerCloses == 1 && fdCount() == before,
            "creation refusals close any prepared endpoints and publish only a canonical two-index error");
        delivered.reset();
    }
    fixture.process->pipeCode = 0;
    for (int exception : {1, 2, 3}) {
        fixture.process->exception = exception; call->processCall(); wire = reply<dserver_rpc_reply_native_pipe_create_t>();
        CHECK(wire.header.code == (exception == 1 ? -ENOMEM : exception == 2 ? -EPERM : -EIO) &&
            wire.body.reader == -1 && wire.body.writer == -1 && delivered->descriptors().empty() &&
            readerCloses == 1 && writerCloses == 1 && fdCount() == before,
            "every backend exception retires both prepared pipe owners without publishing a partial result");
        delivered.reset();
    }
    fixture.process->exception = 0; call->sendBasicReply(-EAGAIN); wire = reply<dserver_rpc_reply_native_pipe_create_t>();
    CHECK(wire.header.code == -EAGAIN && wire.body.reader == -1 && wire.body.writer == -1 && delivered->descriptors().empty(),
        "pending creation refusal carries neither endpoint");
    fixture.process->observedThread.reset(); fixture.thread.reset(); call->processCall();
    wire = reply<dserver_rpc_reply_native_pipe_create_t>();
    CHECK(wire.header.code == -ESRCH && wire.body.reader == -1 && wire.body.writer == -1 && delivered->descriptors().empty(),
        "vanished authenticated Thread cannot enter native pipe creation");
}
static void nativePipeReplyFailures() {
    for (int failure : {1, 2, 4, 3}) {
        Fixture fixture;
        dserver_rpc_call_native_pipe_create_t request{}; request.header.number = dserver_callnum_native_pipe_create;
        auto call = construct<Call::NativePipeCreate>(fixture.thread, request);
        fixture.process->allocationFailure = failure; fixture.thread->failDelivery = failure == 3;
        const unsigned before = fdCount(); bool threw = false;
        try { call->processCall(); } catch (const std::exception&) { threw = true; }
        failNextAllocation = false; failRightsAllocation = false; failRightsCountdown = 0;
        CHECK(threw && !delivered && readerCloses == 1 && writerCloses == 1 &&
            fcntl(watchedReader, F_GETFD) < 0 && fcntl(watchedWriter, F_GETFD) < 0 && fdCount() == before &&
            fixture.process->pipeCalls == 1,
            "buffer first-right second-right and delivery failures close both owners exactly once without replay");
    }
}

static std::shared_ptr<Call> nodeOpenCall(Fixture& fixture, bool at,
        const std::string& path = "x/", uint32_t options = DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY,
        uint32_t policy = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW) {
    if (at) {
        dserver_rpc_call_readonly_filesystem_open_at_t wire{};
        wire.header.number = dserver_callnum_readonly_filesystem_open_at;
        wire.body.path_length = path.size(); wire.body.final_symlink = policy; wire.body.open_options = options;
        std::memcpy(wire.body.path, path.data(), std::min(path.size(), sizeof(wire.body.path)));
        int captured = fcntl(fixture.pipe[1], F_DUPFD_CLOEXEC, 0);
        require(captured >= 0, "capture directory anchor for actual generated Call");
        watchedReader = captured; readerCloses = 0;
        return construct<Call::ReadonlyFilesystemOpenAt>(fixture.thread, wire, captured);
    }
    dserver_rpc_call_readonly_filesystem_open_path_t wire{};
    wire.header.number = dserver_callnum_readonly_filesystem_open_path;
    wire.body.path_length = path.size(); wire.body.final_symlink = policy; wire.body.open_options = options;
    std::memcpy(wire.body.path, path.data(), std::min(path.size(), sizeof(wire.body.path)));
    return construct<Call::ReadonlyFilesystemOpenPath>(fixture.thread, wire);
}

static void nodeOpenDispatch() {
    for (bool at : {false, true}) {
        Fixture fixture; fixture.process->kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
        auto call = nodeOpenCall(fixture, at, "x/", DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY |
            DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT);
        call->processCall();
        auto wire = reply<dserver_rpc_reply_readonly_filesystem_open_path_t>();
        CHECK(wire.header.code == 0 && wire.body.kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY &&
            wire.body.writer == 0 && wire.body.uid == 31 && wire.body.size == 77 &&
            delivered->descriptors().size() == 1 && fixture.process->observedPath == "x/" &&
            fixture.process->observedOpenOptions == 3 && fixture.process->observedPolicy == Filesystem::PathFinalSymlink::Reject &&
            fixture.process->observedThread == fixture.thread &&
            (!at || (fixture.process->observedWriter == watchedReader && fcntl(watchedReader, F_GETFD) >= 0)),
            "new node opens preserve typed metadata options policy and the captured relative anchor");
        delivered.reset();
        CHECK(writerCloses == 1, "discarding either new open reply closes its returned writer once");
        for (int code : {-EACCES, -ENOTDIR, -ELOOP, -EBADF, 1}) {
            fixture.process->openCode = code; call->processCall();
            expectOpenError<dserver_rpc_reply_readonly_filesystem_open_path_t>(code > 0 ? -EIO : code,
                "new node open errors publish no descriptor or stale metadata");
            CHECK(writerCloses == 1, "a new node open failure closes even a supplied backend writer once");
        }
        fixture.process->openCode = 0;
        fixture.process->kind = DSERVER_READONLY_FILESYSTEM_KIND_REGULAR; call->processCall();
        expectOpenError<dserver_rpc_reply_readonly_filesystem_open_path_t>(-EIO,
            "a successful backend cannot return a regular object for directory-required open");
        fixture.process->kind = 99; call->processCall();
        expectOpenError<dserver_rpc_reply_readonly_filesystem_open_path_t>(-EIO,
            "a successful backend cannot publish an unknown object kind");
        fixture.process->kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
        fixture.process->sourceWriter = -1; call->processCall();
        expectOpenError<dserver_rpc_reply_readonly_filesystem_open_path_t>(-EIO,
            "new typed open cannot claim success without an owned reply descriptor");
        call.reset();
        CHECK(!at || (readerCloses == 1 && fcntl(watchedReader, F_GETFD) < 0 &&
            fcntl(fixture.pipe[1], F_GETFD) >= 0), "relative open releases only its captured input after dispatch lifetime");
    }
    Fixture fixture;
    auto ordinary = nodeOpenCall(fixture, false, "/x", 0); ordinary->processCall();
    CHECK(reply<dserver_rpc_reply_readonly_filesystem_open_path_t>().body.kind == DSERVER_READONLY_FILESYSTEM_KIND_REGULAR,
        "ordinary node open still admits a typed regular object");
    delivered.reset();
    const unsigned before = fixture.process->openCalls;
    for (bool at : {false, true}) {
        for (const std::string& path : {std::string(), std::string("x\0y", 3), std::string(4096, 'x')}) {
            auto call = nodeOpenCall(fixture, at, path); call->processCall();
            expectOpenError<dserver_rpc_reply_readonly_filesystem_open_path_t>(path.size() == 4096 ? -ENAMETOOLONG : -EINVAL,
                "both appended open handlers validate bounded nonempty NUL-free names");
        }
        auto options = nodeOpenCall(fixture, at, "x/", 4); options->processCall();
        expectOpenError<dserver_rpc_reply_readonly_filesystem_open_path_t>(-EINVAL, "unknown node-open options are refused");
        auto policy = nodeOpenCall(fixture, at, "x/", 0, DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN);
        policy->processCall();
        expectOpenError<dserver_rpc_reply_readonly_filesystem_open_path_t>(-EINVAL, "open does not accept stat's retain policy");
    }
    CHECK(fixture.process->openCalls == before, "invalid new open requests never invoke the Process seam");
}

static void nodeOpenReplyFailures() {
    for (bool at : {false, true}) for (int failure : {1, 2, 3}) {
        Fixture fixture; fixture.process->kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
        auto call = nodeOpenCall(fixture, at);
        fixture.process->allocationFailure = failure; fixture.thread->failDelivery = failure == 3;
        const unsigned before = fdCount(); bool threw = false;
        try { call->processCall(); } catch (const std::exception&) { threw = true; }
        failNextAllocation = false; failRightsAllocation = false;
        CHECK(threw && !delivered && writerCloses == 1 && fdCount() == before &&
            (!at || (readerCloses == 0 && fcntl(watchedReader, F_GETFD) >= 0)),
            "new open reply allocation or delivery failure closes its output without losing its captured input");
    }
}

static void directoryStatDispatch() {
    Fixture fixture; fixture.process->kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
    dserver_rpc_call_readonly_filesystem_descriptor_stat_t descriptor{};
    descriptor.header.number = dserver_callnum_readonly_filesystem_descriptor_stat;
    auto call = capturedCall<Call::ReadonlyFilesystemDescriptorStat>(fixture, descriptor);
    call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_descriptor_stat_t>();
    const int captured = fixture.process->observedWriter;
    CHECK(wire.header.code == 0 && wire.body.kind == DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY &&
        wire.body.device == -301 && wire.body.inode == 77 && wire.body.generation == 57 &&
        fixture.process->observedThread == fixture.thread && fcntl(captured, F_GETFD) >= 0,
        "descriptor stat packs directory identity from the captured live descriptor");
    fixture.process->kind = DARLING_RECORDED_KIND_SYMLINK; call->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_descriptor_stat_t>(-EIO,
        "descriptor stat refuses a backend symlink kind rather than broadening descriptor admission");
    fixture.process->kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY; fixture.process->malformedStat = true;
    call->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_descriptor_stat_t>(-EIO,
        "descriptor stat rejects incomplete recorded fields");
    fixture.process->malformedStat = false; fixture.process->statCode = -EBADF;
    call->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_descriptor_stat_t>(-EBADF,
        "descriptor stat error clears every scalar field");
    call.reset();
    CHECK(fcntl(captured, F_GETFD) < 0 && fcntl(fixture.pipe[1], F_GETFD) >= 0,
        "descriptor-stat Call releases its own captured duplicate");
    fixture.process->statCode = 0; fixture.process->kind = DARLING_RECORDED_KIND_SYMLINK;
    dserver_rpc_call_readonly_filesystem_stat_at_t at{};
    at.header.number = dserver_callnum_readonly_filesystem_stat_at;
    at.body.path_length = 6; std::memcpy(at.body.path, "config", 6);
    at.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
    auto relative = capturedCall<Call::ReadonlyFilesystemStatAt>(fixture, at); relative->processCall();
    auto result = reply<dserver_rpc_reply_readonly_filesystem_stat_at_t>();
    CHECK(result.header.code == 0 && result.body.kind == DARLING_RECORDED_KIND_SYMLINK &&
        result.body.inode == 77 && fixture.process->observedPath == "config" &&
        fixture.process->observedPolicy == Filesystem::PathFinalSymlink::Retain,
        "stat-at retains a final symlink and carries typed fields with its relative anchor");
    const unsigned admitted = fixture.process->statCalls;
    at.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT;
    auto invalid = capturedCall<Call::ReadonlyFilesystemStatAt>(fixture, at); invalid->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_stat_at_t>(-EINVAL,
        "stat-at rejects open's reject policy before calling Process");
    at.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW;
    at.body.path[1] = 0;
    invalid = capturedCall<Call::ReadonlyFilesystemStatAt>(fixture, at); invalid->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_stat_at_t>(-EINVAL,
        "stat-at rejects embedded NUL bytes before calling Process");
    CHECK(fixture.process->statCalls == admitted, "invalid stat-at inputs do not reach the authority seam");
}

static void directoryCwdAndPathDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_descriptor_cwd_t cwd{};
    cwd.header.number = dserver_callnum_readonly_filesystem_descriptor_cwd;
    for (uint32_t operation : {DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR, DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR}) {
        cwd.body.operation = operation;
        auto call = capturedCall<Call::ReadonlyFilesystemDescriptorCwd>(fixture, cwd); call->processCall();
        CHECK(reply<dserver_rpc_reply_readonly_filesystem_descriptor_cwd_t>().header.code == 0 &&
            fixture.process->observedCwdOperation == operation && fcntl(fixture.process->observedWriter, F_GETFD) >= 0,
            "descriptor cwd preserves process or thread operation and the captured anchor");
    }
    const unsigned admitted = fixture.process->cwdCalls;
    cwd.body.operation = DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR;
    auto invalid = capturedCall<Call::ReadonlyFilesystemDescriptorCwd>(fixture, cwd); invalid->processCall();
    CHECK(reply<dserver_rpc_reply_readonly_filesystem_descriptor_cwd_t>().header.code == -EINVAL &&
        fixture.process->cwdCalls == admitted, "thread clear remains the separate no-descriptor cwd operation");
    cwd.body.operation = DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR; fixture.process->cwdCode = -ENOTDIR;
    auto refused = capturedCall<Call::ReadonlyFilesystemDescriptorCwd>(fixture, cwd); refused->processCall();
    CHECK(reply<dserver_rpc_reply_readonly_filesystem_descriptor_cwd_t>().header.code == -ENOTDIR,
        "descriptor cwd preserves the nondirectory refusal without fallback");

    dserver_rpc_call_readonly_filesystem_descriptor_path_t path{};
    path.header.number = dserver_callnum_readonly_filesystem_descriptor_path; path.body.capacity = 9;
    auto call = capturedCall<Call::ReadonlyFilesystemDescriptorPath>(fixture, path); call->processCall();
    auto wire = reply<dserver_rpc_reply_readonly_filesystem_descriptor_path_t>();
    CHECK(wire.header.code == 0 && wire.body.actual_count == 9 && !std::memcmp(wire.body.path, "/private", 9) &&
        allZero(wire.body.path + 9, sizeof(wire.body.path) - 9) && fixture.process->observedCapacity == 9,
        "descriptor path includes one final NUL and zeroes the bounded unused reply tail");
    for (const std::string& malformed : {std::string(), std::string("relative"), std::string("/x\0y", 4), std::string(9, '/')}) {
        fixture.process->returnedPath = malformed; call->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_descriptor_path_t>(-EIO,
            "descriptor path rejects malformed successful backend paths before publication");
    }
    fixture.process->returnedPath = "/private"; fixture.process->descriptorPathCode = -ERANGE;
    call->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_descriptor_path_t>(-ERANGE,
        "short-capacity descriptor path preserves its canonical backend error");
    fixture.process->descriptorPathCode = 0;
    const unsigned paths = fixture.process->descriptorPathCalls;
    for (uint32_t capacity : {UINT32_C(0), UINT32_C(1025)}) {
        path.body.capacity = capacity;
        auto bounded = capturedCall<Call::ReadonlyFilesystemDescriptorPath>(fixture, path); bounded->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_descriptor_path_t>(-EINVAL,
            "descriptor path rejects zero and over-limit capacities before backend access");
    }
    CHECK(fixture.process->descriptorPathCalls == paths, "invalid path capacities do not reach Process");
}

static void directoryClassificationAndFlagsDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_classify_node_t classifier{};
    classifier.header.number = dserver_callnum_readonly_filesystem_classify_node;
    auto call = capturedCall<Call::ReadonlyFilesystemClassifyNode>(fixture, classifier);
    struct Tuple { Filesystem::ReadonlyDescriptorDisposition route; uint32_t kind, access; bool valid; };
    for (const auto& row : {
        Tuple{Filesystem::ReadonlyDescriptorDisposition::Native, 0, 0, true},
        Tuple{Filesystem::ReadonlyDescriptorDisposition::Managed, 1, 1, true},
        Tuple{Filesystem::ReadonlyDescriptorDisposition::Managed, 2, 1, true},
        Tuple{Filesystem::ReadonlyDescriptorDisposition::OwnedPipe, 0, 1, true},
        Tuple{Filesystem::ReadonlyDescriptorDisposition::OwnedPipe, 0, 2, true},
        Tuple{Filesystem::ReadonlyDescriptorDisposition::Native, 1, 0, false},
        Tuple{Filesystem::ReadonlyDescriptorDisposition::Managed, 3, 1, false},
        Tuple{Filesystem::ReadonlyDescriptorDisposition::Managed, 2, 2, false},
        Tuple{Filesystem::ReadonlyDescriptorDisposition::OwnedPipe, 2, 1, false},
        Tuple{Filesystem::ReadonlyDescriptorDisposition::OwnedPipe, 0, 3, false}}) {
        fixture.process->route = row.route; fixture.process->kind = row.kind; fixture.process->nodeAccess = row.access;
        call->processCall();
        auto wire = reply<dserver_rpc_reply_readonly_filesystem_classify_node_t>();
        CHECK(row.valid ? (wire.header.code == 0 && wire.body.route == static_cast<uint32_t>(row.route) &&
            wire.body.kind == row.kind && wire.body.access == row.access) :
            (wire.header.code == -EIO && allZero(&wire.body, sizeof(wire.body))),
            "node classifier publishes only coherent native managed or directional-pipe tuples");
    }
    fixture.process->kind = DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY;
    fixture.process->nodeAccess = DSERVER_READONLY_FILESYSTEM_ACCESS_READ;
    dserver_rpc_call_readonly_filesystem_descriptor_flags_t flags{};
    flags.header.number = dserver_callnum_readonly_filesystem_descriptor_flags;
    flags.body.operation = DSERVER_READONLY_FILESYSTEM_FLAGS_SET;
    flags.body.flags = DSERVER_READONLY_FILESYSTEM_FLAG_APPEND | DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK;
    auto setter = capturedCall<Call::ReadonlyFilesystemDescriptorFlags>(fixture, flags); setter->processCall();
    auto changed = reply<dserver_rpc_reply_readonly_filesystem_descriptor_flags_t>();
    CHECK(changed.header.code == 0 && changed.body.kind == 2 && changed.body.access == 1 && changed.body.flags == 3 &&
        fixture.process->observedInputFlags == 3, "typed flags set publishes directory access and shared status together");
    flags.body.operation = DSERVER_READONLY_FILESYSTEM_FLAGS_GET; flags.body.flags = 0;
    auto getter = capturedCall<Call::ReadonlyFilesystemDescriptorFlags>(fixture, flags); getter->processCall();
    CHECK(reply<dserver_rpc_reply_readonly_filesystem_descriptor_flags_t>().body.flags == 3,
        "typed flags get observes the prior shared status");
    const unsigned admitted = fixture.process->nodeFlagsCalls;
    for (const auto& inputs : {std::pair<uint32_t, uint32_t>{0, 1}, {1, 4}, {2, 0}}) {
        flags.body.operation = inputs.first; flags.body.flags = inputs.second;
        auto invalid = capturedCall<Call::ReadonlyFilesystemDescriptorFlags>(fixture, flags); invalid->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_descriptor_flags_t>(-EINVAL,
            "typed flags reject unknown operations or masks and nonzero GET input");
    }
    CHECK(fixture.process->nodeFlagsCalls == admitted, "invalid flag requests never mutate backend state");
    fixture.process->nodeFlags = 4; getter->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_descriptor_flags_t>(-EIO,
        "unknown backend status bits cannot escape in the typed flags reply");
    fixture.process->nodeFlags = 3; fixture.process->flagsCode = -EBADF; getter->processCall();
    expectEmptyError<dserver_rpc_reply_readonly_filesystem_descriptor_flags_t>(-EBADF,
        "typed flags failure clears all successful metadata");
}

static void directoryReadDispatch() {
    for (uint32_t layout : {DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY,
                            DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE}) {
        Fixture fixture;
        dserver_rpc_call_readonly_filesystem_directory_read_t request{};
        request.header.number = dserver_callnum_readonly_filesystem_directory_read;
        request.body.destination = UINT64_C(0x1234000001);
        request.body.base_address = UINT64_C(0x2345000003);
        request.body.requested = 100000; request.body.layout = layout;
        fixture.process->directoryActual = DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT;
        auto call = capturedCall<Call::ReadonlyFilesystemDirectoryRead>(fixture, request);
        call->processCall(); auto wire = reply<dserver_rpc_reply_readonly_filesystem_directory_read_t>();
        const int captured = fixture.process->observedWriter;
        CHECK(wire.header.code == 0 && wire.body.actual == 65536 && delivered->descriptors().empty() &&
            fixture.process->directoryReadCalls == 1 && fixture.process->observedThread == fixture.thread &&
            fixture.process->observedDestination == request.body.destination &&
            fixture.process->observedBase == request.body.base_address &&
            fixture.process->requested == 100000 && fixture.process->observedLayout == layout &&
            fcntl(captured, F_GETFD) >= 0,
            "directory delivery passes both wide addresses and the layout to one captured operation and permits a bounded short batch");
        fixture.process->directoryActual = 0; call->processCall();
        CHECK(reply<dserver_rpc_reply_readonly_filesystem_directory_read_t>().body.actual == 0 &&
            reply<dserver_rpc_reply_readonly_filesystem_directory_read_t>().header.code == 0,
            "directory EOF returns the backend's actual zero count without inventing records");
        for (uint64_t actual : {UINT64_C(1), UINT64_C(8), UINT64_C(65537), UINT64_C(100004)}) {
            fixture.process->directoryActual = actual; call->processCall();
            expectEmptyError<dserver_rpc_reply_readonly_filesystem_directory_read_t>(-EIO,
                "directory replies reject incomplete or over-limit backend byte counts");
        }
        fixture.process->directoryActual = 32;
        for (int code : {-EFAULT, -EBADF, -ENOTDIR, 1}) {
            fixture.process->directoryReadCode = code; call->processCall();
            expectEmptyError<dserver_rpc_reply_readonly_filesystem_directory_read_t>(code > 0 ? -EIO : code,
                "directory delivery failures expose no speculative count and retain exact ordinary errors");
        }
        fixture.process->directoryReadCode = 0;
        for (int exception : {1, 2, 3}) {
            fixture.process->exception = exception; call->processCall();
            expectEmptyError<dserver_rpc_reply_readonly_filesystem_directory_read_t>(exception == 1 ? -ENOMEM : exception == 2 ? -EPERM : -EIO,
                "directory backend exceptions map to canonical empty failure replies");
        }
        fixture.process->exception = 0;
        const unsigned admitted = fixture.process->directoryReadCalls;
        for (const auto& input : {std::pair<uint64_t, uint32_t>{0, layout},
                {static_cast<uint64_t>(INT64_MAX) + 1, layout}, {8192, 0}, {8192, 3}}) {
            request.body.requested = input.first; request.body.layout = input.second;
            auto invalid = capturedCall<Call::ReadonlyFilesystemDirectoryRead>(fixture, request);
            invalid->processCall();
            expectEmptyError<dserver_rpc_reply_readonly_filesystem_directory_read_t>(-EINVAL,
                "zero or unrepresentable directory sizes and unknown layouts refuse before Process delivery");
        }
        CHECK(fixture.process->directoryReadCalls == admitted, "invalid directory delivery requests do not reach the memory owner");
        call->sendBasicReply(-ESTALE);
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_directory_read_t>(-ESTALE,
            "a directory read basic error carries no data count");
        fixture.thread->owner.reset(); call->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_directory_read_t>(-ESRCH,
            "directory read without a live Process refuses before delivery");
        call.reset();
        CHECK(fcntl(captured, F_GETFD) < 0 && errno == EBADF && fcntl(fixture.pipe[1], F_GETFD) >= 0,
            "directory read retires its captured descriptor exactly with the Call and preserves the caller alias");
    }
}

static void directorySeekDispatch() {
    Fixture fixture;
    dserver_rpc_call_readonly_filesystem_directory_seek_t request{};
    request.header.number = dserver_callnum_readonly_filesystem_directory_seek;
    request.body.offset = INT64_C(0x100000007); request.body.origin = DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN;
    auto call = capturedCall<Call::ReadonlyFilesystemDirectorySeek>(fixture, request);
    call->processCall(); auto wire = reply<dserver_rpc_reply_readonly_filesystem_directory_seek_t>();
    const int captured = fixture.process->observedWriter;
    CHECK(wire.header.code == 0 && wire.body.position == UINT64_C(0x100000007) &&
        fixture.process->observedDisplacement == request.body.offset &&
        fixture.process->observedOrigin == Filesystem::SeekOrigin::Begin &&
        fixture.process->observedThread == fixture.thread && fcntl(captured, F_GETFD) >= 0,
        "directory seek preserves a wide opaque cookie and captured authenticated object");
    request.body.offset = 0; request.body.origin = DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT;
    auto current = capturedCall<Call::ReadonlyFilesystemDirectorySeek>(fixture, request); current->processCall();
    CHECK(reply<dserver_rpc_reply_readonly_filesystem_directory_seek_t>().body.position == wire.body.position &&
        fixture.process->observedDisplacement == 0 && fixture.process->observedOrigin == Filesystem::SeekOrigin::Current,
        "directory current-position query selects its distinct zero-displacement operation");
    for (int code : {-EINVAL, -EBADF, -ENOTDIR, 1}) {
        fixture.process->directorySeekCode = code; call->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_directory_seek_t>(code > 0 ? -EIO : code,
            "directory seek errors do not disclose a position or convert an unissued cookie to success");
    }
    fixture.process->directorySeekCode = 0; fixture.process->directoryPosition = static_cast<uint64_t>(INT64_MAX) + 1;
    call->processCall(); expectEmptyError<dserver_rpc_reply_readonly_filesystem_directory_seek_t>(-EIO,
        "unrepresentable directory backend positions cannot escape the signed public seek result");
    const unsigned admitted = fixture.process->directorySeekCalls;
    for (const auto& input : {std::pair<int64_t, uint32_t>{-1, 0}, {0, 2}, {0, 3}, {1, 1}}) {
        request.body.offset = input.first; request.body.origin = input.second;
        auto invalid = capturedCall<Call::ReadonlyFilesystemDirectorySeek>(fixture, request); invalid->processCall();
        expectEmptyError<dserver_rpc_reply_readonly_filesystem_directory_seek_t>(-EINVAL,
            "directory seek rejects negative cookies, END, unknown origin and nonzero CURRENT before dispatch");
    }
    CHECK(fixture.process->directorySeekCalls == admitted, "invalid directory seeks cannot reach description state");
    call.reset();
    CHECK(fcntl(captured, F_GETFD) < 0 && errno == EBADF && fcntl(fixture.pipe[1], F_GETFD) >= 0,
        "directory seek releases only its own captured descriptor");
}

template<bool Descriptor> static void statfsDispatch() {
    using Request = std::conditional_t<Descriptor, dserver_rpc_call_readonly_filesystem_statfs_descriptor_t,
        dserver_rpc_call_readonly_filesystem_statfs_path_t>;
    using Reply = std::conditional_t<Descriptor, dserver_rpc_reply_readonly_filesystem_statfs_descriptor_t,
        dserver_rpc_reply_readonly_filesystem_statfs_path_t>;
    Fixture fixture; Request request{};
    request.header.number = Descriptor ? dserver_callnum_readonly_filesystem_statfs_descriptor : dserver_callnum_readonly_filesystem_statfs_path;
    request.body.type_capacity = 16; request.body.mount_capacity = request.body.source_capacity = 1024;
    if constexpr (!Descriptor) { request.body.path_length = 2; std::memcpy(request.body.path, "x/", 2); }
    auto make = [&]() -> std::shared_ptr<Call> {
        if constexpr (Descriptor) return capturedCall<Call::ReadonlyFilesystemStatfsDescriptor>(fixture, request);
        else return construct<Call::ReadonlyFilesystemStatfsPath>(fixture.thread, request);
    };
    auto call = make(); call->processCall(); const auto wire = reply<Reply>();
    const int captured = fixture.process->observedWriter;
    CHECK(wire.header.code == 0 && wire.body.present == fixture.process->statfsOutput.present &&
        wire.body.files == 117 && wire.body.fsid0 == -301 && wire.body.fsid1 == 0 &&
        wire.body.flags == DARLING_RECORDED_STATFS_READONLY && wire.body.block_size == 0 &&
        wire.body.type_name_length == 9 && !std::memcmp(wire.body.type_name, "recorded", 9) &&
        wire.body.mount_name_length == 2 && !std::memcmp(wire.body.mount_name, "/", 2) &&
        wire.body.source_name_length == 42 && !std::memcmp(wire.body.source_name, fixture.process->statfsOutput.source_name, 42) &&
        allZero(wire.body.type_name + 9, sizeof(wire.body.type_name) - 9) &&
        allZero(wire.body.mount_name + 2, sizeof(wire.body.mount_name) - 2) &&
        allZero(wire.body.source_name + 42, sizeof(wire.body.source_name) - 42) && delivered->descriptors().empty(),
        "statfs dispatch publishes the exact available scalar groups and three bounded logical names with zero wire tails");
    CHECK(fixture.process->observedThread == fixture.thread &&
        (Descriptor ? fixture.process->statfsDescriptorCalls == 1 && fixture.process->statfsPathCalls == 0 && fcntl(captured, F_GETFD) >= 0 :
            fixture.process->statfsPathCalls == 1 && fixture.process->statfsDescriptorCalls == 0 && fixture.process->observedPath == "x/"),
        "statfs chooses exactly the authenticated descriptor or effective relative-path Process method");
    for (int malformed = 0; malformed < 7; ++malformed) {
        fixture.process->statfsOutput = fixtureStatfs(); auto& value = fixture.process->statfsOutput;
        if (malformed == 0) value.present |= UINT32_C(0x80000000);
        if (malformed == 1) value.block_size = 4096;
        if (malformed == 2) value.present &= ~DARLING_RECORDED_STATFS_FSID;
        if (malformed == 3) value.type_name[2] = 0;
        if (malformed == 4) value.mount_name[0] = 'x';
        if (malformed == 5) value.source_name[sizeof(value.source_name) - 1] = 1;
        if (malformed == 6) value.flags = 3;
        call->processCall(); expectEmptyError<Reply>(-EIO,
            "statfs rejects unknown presence, unavailable nonzero fields and malformed logical names before publication");
    }
    fixture.process->statfsOutput = fixtureStatfs();
    for (int code : {-EBADF, -ENOENT, -EOPNOTSUPP, 1}) {
        fixture.process->statfsCode = code; call->processCall();
        expectEmptyError<Reply>(code > 0 ? -EIO : code, "statfs operation errors clear all scalar and name output fields");
    }
    fixture.process->statfsCode = 0;
    for (int exception : {1, 2, 3}) {
        fixture.process->exception = exception; call->processCall();
        expectEmptyError<Reply>(exception == 1 ? -ENOMEM : exception == 2 ? -EPERM : -EIO,
            "statfs exceptions cannot expose a partially populated volume reply");
    }
    fixture.process->exception = 0;
    for (unsigned which = 0; which < 3; ++which) {
        uint32_t* capacity = which == 0 ? &request.body.type_capacity : which == 1 ? &request.body.mount_capacity : &request.body.source_capacity;
        const uint32_t limit = which == 0 ? 16 : 1024;
        for (uint32_t invalid : {UINT32_C(0), limit + 1}) {
            *capacity = invalid; const unsigned admitted = fixture.process->statfsDescriptorCalls + fixture.process->statfsPathCalls;
            auto bad = make(); bad->processCall(); expectEmptyError<Reply>(-EINVAL,
                "each statfs output capacity must be nonzero and within its distinct bound");
            CHECK(fixture.process->statfsDescriptorCalls + fixture.process->statfsPathCalls == admitted,
                "invalid statfs capacities refuse before any backend metadata operation");
        }
        *capacity = 1; auto shortOutput = make(); shortOutput->processCall();
        expectEmptyError<Reply>(-ERANGE, "each statfs logical name independently respects the supplied output capacity");
        *capacity = limit;
    }
    if constexpr (!Descriptor) {
        for (unsigned malformed : {0U, 1U, 2U}) {
            request.body.path_length = malformed == 0 ? 0 : malformed == 1 ? 4096 : 2;
            request.body.path[0] = malformed == 2 ? 0 : 'x';
            const auto admitted = fixture.process->statfsPathCalls;
            auto bad = make(); bad->processCall(); expectEmptyError<Reply>(malformed == 1 ? -ENAMETOOLONG : -EINVAL,
                "statfs refuses empty, overlong and embedded-NUL paths before resolution");
            CHECK(fixture.process->statfsPathCalls == admitted, "invalid statfs text does not enter path resolution");
        }
    }
    call->sendBasicReply(-ESTALE); expectEmptyError<Reply>(-ESTALE, "statfs basic failures have empty scalar and byte output");
    fixture.thread->owner.reset(); call->processCall();
    expectEmptyError<Reply>(-ESRCH, "statfs without a live Process returns a canonical empty refusal");
    call.reset();
    if constexpr (Descriptor) CHECK(fcntl(captured, F_GETFD) < 0 && errno == EBADF && fcntl(fixture.pipe[1], F_GETFD) >= 0,
        "descriptor statfs retains its input through reply construction and releases only that capture");
}

template<bool At> static void readlinkDispatch() {
    using Wire = std::conditional_t<At, dserver_rpc_call_readonly_filesystem_readlink_at_t, dserver_rpc_call_readonly_filesystem_readlink_path_t>;
    using Reply = std::conditional_t<At, dserver_rpc_reply_readonly_filesystem_readlink_at_t, dserver_rpc_reply_readonly_filesystem_readlink_path_t>;
    using Class = std::conditional_t<At, Call::ReadonlyFilesystemReadlinkAt, Call::ReadonlyFilesystemReadlinkPath>;
    Fixture fixture; Wire wire{}; wire.body.path_length = 2; std::memcpy(wire.body.path, "/x", 2); wire.body.requested_count = 3;
    wire.header.number = At ? dserver_callnum_readonly_filesystem_readlink_at : dserver_callnum_readonly_filesystem_readlink_path;
    auto make = [&] {
        if constexpr (At) { wire.body.directory = 0; return construct<Class>(fixture.thread, wire, dup(fixture.pipe[1])); }
        else return construct<Class>(fixture.thread, wire);
    };
    auto call = make(); call->processCall(); auto value = reply<Reply>();
    CHECK(value.header.code == 0 && value.body.actual_count == 3 && !std::memcmp(value.body.target, "abc", 3) &&
        allZero(value.body.target + 3, sizeof(value.body.target) - 3) && fixture.process->queryHasDirectory == At &&
        fixture.process->observedThread == fixture.thread && fixture.process->observedPath == "/x",
        "readlink handler keeps counted literal bytes, authenticated caller and optional anchor");
    fixture.process->returnedLink.clear(); wire.body.requested_count = 0;
    auto zero = make(); zero->processCall(); expectEmptyError<Reply>(0, "zero link count still enters Process resolution");
    CHECK(fixture.process->queryCalls == 2, "zero requested count does not bypass selected link checks");
    fixture.process->returnedLink = "abcd"; call->processCall();
    expectEmptyError<Reply>(-EIO, "backend cannot publish more link bytes than requested");
    fixture.process->returnedLink = "abc";
    for (int code : {-ENOENT, -ESTALE, 1}) {
        fixture.process->queryCode = code; call->processCall();
        expectEmptyError<Reply>(code > 0 ? -EIO : code, "link refusal empties every byte even after backend output");
    }
    fixture.process->queryCode = 0;
    for (int exception : {1, 2, 3}) {
        fixture.process->exception = exception; call->processCall();
        expectEmptyError<Reply>(exception == 1 ? -ENOMEM : exception == 2 ? -EPERM : -EIO, "link exceptions keep canonical replies");
    }
    fixture.process->exception = 0;
    for (unsigned bad : {0U, 1U, 2U, 3U}) {
        wire.body.path_length = bad == 0 ? 0 : bad == 1 ? 4096 : 2;
        wire.body.path[0] = bad == 2 ? 0 : '/'; wire.body.requested_count = bad == 3 ? 4097 : 3;
        unsigned before = fixture.process->queryCalls; auto invalid = make(); invalid->processCall();
        expectEmptyError<Reply>(bad == 0 ? -ENOENT : bad == 1 ? -ENAMETOOLONG : -EINVAL, "invalid link text/count refuses before resolution");
        CHECK(fixture.process->queryCalls == before, "malformed link request never invokes Process");
    }
}

template<bool At> static void accessDispatch() {
    using Wire = std::conditional_t<At, dserver_rpc_call_readonly_filesystem_access_at_t, dserver_rpc_call_readonly_filesystem_access_path_t>;
    using Reply = std::conditional_t<At, dserver_rpc_reply_readonly_filesystem_access_at_t, dserver_rpc_reply_readonly_filesystem_access_path_t>;
    using Class = std::conditional_t<At, Call::ReadonlyFilesystemAccessAt, Call::ReadonlyFilesystemAccessPath>;
    Fixture fixture; Wire wire{}; wire.body.path_length = 2; std::memcpy(wire.body.path, "/x", 2);
    wire.header.number = At ? dserver_callnum_readonly_filesystem_access_at : dserver_callnum_readonly_filesystem_access_path;
    wire.body.mode = 4; wire.body.credential_basis = DSERVER_READONLY_FILESYSTEM_CREDENTIAL_EFFECTIVE;
    wire.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN;
    auto make = [&] {
        if constexpr (At) { wire.body.directory = 0; return construct<Class>(fixture.thread, wire, dup(fixture.pipe[1])); }
        else return construct<Class>(fixture.thread, wire);
    };
    auto status = [&](int code, const char* label) {
        auto observed = reply<Reply>();
        CHECK(observed.header.code == code && sizeof(observed) == sizeof(dserver_rpc_replyhdr_t) &&
            delivered->descriptors().empty(), label);
    };
    auto call = make(); call->processCall(); status(0, "access success transfers no bytes or descriptors");
    CHECK(fixture.process->queryMask == 4 && fixture.process->queryBasis == Filesystem::CredentialBasis::Effective &&
        fixture.process->observedPolicy == Filesystem::PathFinalSymlink::Retain && fixture.process->queryHasDirectory == At,
        "access passes explicit mask, credential basis, final link policy and optional anchor");
    for (int code : {-EACCES, -EROFS, -ESTALE, 1}) {
        fixture.process->queryCode = code; call->processCall(); status(code > 0 ? -EIO : code, "access propagates exact operation refusal");
    }
    fixture.process->queryCode = 0;
    for (unsigned bad : {0U, 1U, 2U}) {
        auto saved = wire;
        if (bad == 0) wire.body.mode = 8;
        if (bad == 1) wire.body.credential_basis = 2;
        if (bad == 2) wire.body.final_symlink = DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT;
        auto before = fixture.process->queryCalls; auto invalid = make(); invalid->processCall();
        status(-EINVAL, "access rejects unknown mask, basis and final-link values");
        CHECK(fixture.process->queryCalls == before, "invalid access options never select a backend operation"); wire = saved;
    }
}

static void executablePreparationDispatch() {
    using Wire = dserver_rpc_call_readonly_filesystem_prepare_exec_t;
    using Reply = dserver_rpc_reply_readonly_filesystem_prepare_exec_t;
    Fixture fixture; Wire wire{};
    wire.header.number = dserver_callnum_readonly_filesystem_prepare_exec;
    wire.body.path_length = 2; std::memcpy(wire.body.path, "/x", 2);
    auto call = construct<Call::ReadonlyFilesystemPrepareExec>(fixture.thread, wire);
    call->processCall(); auto success = reply<Reply>();
    CHECK(success.header.code == 0 && success.body.image_fd == 0 && success.body.image_size == 40 &&
        delivered->descriptors().size() == 1 && fixture.process->observedPath == "/x" &&
        fixture.process->observedThread == fixture.thread,
        "new generated preparation handler transfers one owned image and exact size");
    delivered.reset();
    fixture.process->queryCode = -EACCES; call->processCall(); auto refused = reply<Reply>();
    CHECK(refused.header.code == -EACCES && refused.body.image_fd == -1 && refused.body.image_size == 0 &&
        delivered->descriptors().empty() && writerCloses == 1,
        "rejected preparation closes candidate and clears descriptor and size");
    delivered.reset(); fixture.process->queryCode = 0; fixture.process->preparedSize = 0;
    call->processCall(); auto malformed = reply<Reply>();
    CHECK(malformed.header.code == -EIO && malformed.body.image_fd == -1 && malformed.body.image_size == 0 &&
        delivered->descriptors().empty() && writerCloses == 1,
        "malformed successful Process result is not published");
    delivered.reset(); fixture.process->preparedSize = 40;
    for (int failure : {1, 2, 3}) {
        fixture.process->allocationFailure = failure; fixture.thread->failDelivery = failure == 3;
        const unsigned before = fdCount(); bool threw = false;
        try { call->processCall(); } catch (const std::exception&) { threw = true; }
        failNextAllocation = false; failRightsAllocation = false;
        CHECK(threw && !delivered && writerCloses == 1 && fdCount() == before,
            "failed generated reply construction or delivery retires the prepared descriptor once");
    }
    fixture.process->allocationFailure = 0; fixture.thread->failDelivery = false;
    wire.body.path_length = 0; const auto before = fixture.process->queryCalls;
    auto empty = construct<Call::ReadonlyFilesystemPrepareExec>(fixture.thread, wire);
    empty->processCall(); auto invalid = reply<Reply>();
    CHECK(invalid.header.code == -ENOENT && fixture.process->queryCalls == before &&
        delivered->descriptors().empty(), "empty preparation pathname refuses before Process selection");
}

int main() {
    alarm(30); const unsigned before = fdCount();
#ifdef READONLY_TEST_EXEC_PREPARATION_ONLY
    executablePreparationDispatch();
#elif defined(READONLY_TEST_PATH_QUERIES_ONLY)
    readlinkDispatch<false>(); readlinkDispatch<true>(); accessDispatch<false>(); accessDispatch<true>();
#else
    openDispatch(); openPolicyDispatch(); malformedPaths(); readDispatch(); basicAndMissingThread();
    for (int failure : {1, 2, 3}) replyFailureOwnership(false, failure);
    for (int failure : {1, 3}) replyFailureOwnership(true, failure);
    sequentialDispatch(); classificationDispatch(); seekDispatch(); descriptionAndFlagsDispatch(); regularStatDispatch(); regularPathStatDispatch(); typedPathStatDispatch(); namespacePathStatDispatch();
    guestScalarDispatch(); guestVectorDispatch();
    cwdDispatch(); openNamespaceDispatch(); ownedPipeDispatch(); committedReplyFailure(); nextBasicAndMissingThread();
    nativePipeDispatch(); nativePipeReplyFailures();
    nodeOpenDispatch(); nodeOpenReplyFailures(); directoryStatDispatch();
    directoryCwdAndPathDispatch(); directoryClassificationAndFlagsDispatch();
    directoryReadDispatch(); directorySeekDispatch(); statfsDispatch<false>(); statfsDispatch<true>();
    readlinkDispatch<false>(); readlinkDispatch<true>(); accessDispatch<false>(); accessDispatch<true>();
    executablePreparationDispatch();
#endif
    CHECK(fdCount() == before, "all actual Message/generated dispatch controls restore their descriptor count");
    std::printf("readonly filesystem dispatch controls: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
