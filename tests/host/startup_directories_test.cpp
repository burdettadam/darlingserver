// SPDX-License-Identifier: GPL-3.0-or-later
// Native descriptors and the actual registration/Object/FD implementations.
// The extracted kernel mount helpers use controlled mount endpoints and a
// selected lower-open failure; the other fault injections are labeled below.
#include <darlingserver/startup-directories.hpp>
#include <darlingserver/kernel-overlay.hpp>
#include <darlingserver/indexed-overlay-preparation.hpp>
#include <darlingserver/prefix-setup.hpp>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <initializer_list>
#include <linux/openat2.h>
#include <memory>
#include <new>
#include <string>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <vector>

using DarlingServer::FD;
using DarlingServer::Filesystem::NativeMetadata;
using DarlingServer::Filesystem::Object;
using DarlingServer::Filesystem::StartupDirectories;
using Mode = DarlingServer::RunMode::Mode;
using State = StartupDirectories::State;
static_assert(std::is_nothrow_move_constructible_v<StartupDirectories>);
static_assert(std::is_nothrow_move_assignable_v<StartupDirectories>);
static_assert(!std::is_copy_constructible_v<StartupDirectories>);

static unsigned checks, failures;
#define CHECK(condition, message) do { ++checks; const bool passed = (condition); \
    std::printf("%s: %s\n", passed ? "PASS" : "FAIL", message); failures += !passed; } while (0)
static void require(bool condition, const char* message) {
    if (condition) return;
    std::fprintf(stderr, "BLOCKED: %s (errno %d: %s)\n", message, errno, std::strerror(errno));
    std::exit(2);
}

// Arm only around the registration allocation, never during setup/reporting.
static bool failAllocation;
__attribute__((noinline)) void* operator new(std::size_t size) {
    if (failAllocation) { failAllocation = false; throw std::bad_alloc(); }
    void* result = std::malloc(size ? size : 1);
    if (!result) throw std::bad_alloc();
    return result;
}
__attribute__((noinline)) void operator delete(void* value) noexcept { std::free(value); }
__attribute__((noinline)) void operator delete(void* value, std::size_t) noexcept { std::free(value); }

// Only the actual Object::pin duplication and metadata syscalls are faulted.
static unsigned duplicateCalls, failDuplicateAt, statxCalls, failStatxAt;
static int statxError;
static bool omitMountId;
extern "C" int __real_fcntl(int, int, ...);
extern "C" int __wrap_fcntl(int fd, int command, ...) {
    if (command == F_GETFD || command == F_GETFL) return __real_fcntl(fd, command);
    va_list args;
    va_start(args, command);
    const int value = va_arg(args, int);
    va_end(args);
    if (command == F_DUPFD_CLOEXEC && ++duplicateCalls == failDuplicateAt) {
        errno = EMFILE;
        return -1;
    }
    return __real_fcntl(fd, command, value);
}
extern "C" long __real_syscall(long, ...);
extern "C" long __wrap_syscall(long number, ...) {
    va_list args;
    va_start(args, number);
    if (number == SYS_statx) {
        const int fd = va_arg(args, int);
        const char* path = va_arg(args, const char*);
        const int flags = va_arg(args, int);
        const unsigned mask = va_arg(args, unsigned);
        auto* output = va_arg(args, struct statx*);
        va_end(args);
        if (++statxCalls == failStatxAt) { errno = statxError; return -1; }
        long result = __real_syscall(number, fd, path, flags, mask, output);
        if (result == 0 && omitMountId) output->stx_mask &= ~STATX_MNT_ID;
        return result;
    }
    if (number == SYS_openat2) {
        const int fd = va_arg(args, int);
        const char* path = va_arg(args, const char*);
        auto* how = va_arg(args, struct open_how*);
        const size_t size = va_arg(args, size_t);
        va_end(args);
        return __real_syscall(number, fd, path, how, size);
    }
    va_end(args);
    std::fprintf(stderr, "FAIL: unexpected wrapped syscall %ld\n", number);
    std::abort();
}

static unsigned descriptorCount() {
    DIR* directory = opendir("/proc/self/fd");
    require(directory != nullptr, "native descriptor inventory");
    unsigned count = 0;
    while (dirent* entry = readdir(directory)) {
        if (std::strcmp(entry->d_name, ".") && std::strcmp(entry->d_name, "..")) ++count;
    }
    closedir(directory);
    return count;
}
static bool unavailable(const StartupDirectories& value, State state, int error) {
    return value.state() == state && value.nativeError() == error && !value.available() &&
        value.installedLower() == nullptr && value.assembledPrefix() == nullptr;
}
static bool sameObject(int left, int right) {
    struct stat a{}, b{};
    return fstat(left, &a) == 0 && fstat(right, &b) == 0 &&
        a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
static NativeMetadata nativeMetadata(const Object& object) {
    NativeMetadata data{};
    int error = object.metadata(data);
    if (error < 0) { errno = -error; require(false, "required native statx mount metadata"); }
    return data;
}
static int waitFor(pid_t child) {
    int status = 0;
    pid_t result;
    do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
    require(result == child, "reap bounded native child");
    return WIFEXITED(status) ? WEXITSTATUS(status) : 255;
}
static int openDirectory(const std::string& path) {
    require(mkdir(path.c_str(), 0700) == 0, "create private directory");
    int result = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    require(result >= 0, "open private directory");
    return result;
}

static void upperObservationControls(const std::string& root) {
    FD lower(openDirectory(root + "/origin-lower"));
    FD upper(openDirectory(root + "/origin-upper"));
    FD mounted(open("/proc", O_PATH | O_DIRECTORY | O_CLOEXEC));
    FD otherMounted(open("/proc/self", O_PATH | O_DIRECTORY | O_CLOEXEC));
    require(mounted.fd() >= 0 && otherMounted.fd() >= 0, "hold distinct roots on the native proc mount");
    Object heldUpper, heldMerged, unrelatedMerged;
    require(Object::pin(upper.fd(), heldUpper) == 0 && Object::pin(mounted.fd(), heldMerged) == 0 &&
        Object::pin(otherMounted.fd(), unrelatedMerged) == 0, "hold native root observations");
    require(nativeMetadata(heldMerged).mountId == nativeMetadata(unrelatedMerged).mountId,
        "the proc child is on the captured comparison mount");
    const unsigned count = descriptorCount();
    auto captured = StartupDirectories::captureRootKernelOverlay(lower.fd(), mounted.fd(), upper.fd());
    CHECK(captured.available() && captured.nativeError() == 0 && descriptorCount() == count + 2,
        "upper observation leaves the existing descriptor count unchanged");
    CHECK(captured.checkWritableUpperRoot(heldMerged, heldUpper) == 0 &&
        captured.checkWritableUpperRoot(unrelatedMerged, heldUpper) == -ESTALE,
        "upper observation is paired with the exact assembled root");

    require(rename((root + "/origin-upper").c_str(), (root + "/origin-old-upper").c_str()) == 0, "move the observed upper");
    FD replacement(openDirectory(root + "/origin-upper"));
    Object unrelatedUpper;
    require(Object::pin(replacement.fd(), unrelatedUpper) == 0, "hold a replacement upper");
    CHECK(captured.checkWritableUpperRoot(heldMerged, heldUpper) == 0 &&
        captured.checkWritableUpperRoot(heldMerged, unrelatedUpper) == -ESTALE,
        "a replacement path cannot select the observed upper");
    auto moved = std::move(captured);
    CHECK(captured.checkWritableUpperRoot(heldMerged, heldUpper) == -ENXIO &&
        moved.checkWritableUpperRoot(heldMerged, heldUpper) == 0,
        "moving startup state transfers the observation with the pair");
    moved.reset();
    CHECK(moved.checkWritableUpperRoot(heldMerged, heldUpper) == -ENXIO, "reset retires the upper observation");

    auto rejected = [&](std::optional<int> candidate, int error) {
        const unsigned before = descriptorCount();
        auto pair = StartupDirectories::captureRootKernelOverlay(lower.fd(), mounted.fd(), candidate);
        return pair.available() && pair.nativeError() == 0 &&
            pair.checkWritableUpperRoot(heldMerged, heldUpper) == error && descriptorCount() == before + 2;
    };
    CHECK(rejected(std::nullopt, -ENODATA) && rejected(-1, -EBADF),
        "absent and invalid uppers preserve the legacy pair");
    CHECK(rejected(lower.fd(), -ESTALE) && rejected(otherMounted.fd(), -EXDEV),
        "the installed lower and alternate directory on the assembled mount cannot supply upper evidence");
}

static void registrationControls(const std::string& root) {
    const unsigned startCount = descriptorCount();
    FD lower(openDirectory(root + "/lower"));
    FD prefix(openDirectory(root + "/prefix"));
    const unsigned borrowedCount = descriptorCount();
    const int lowerFlags = fcntl(lower.fd(), F_GETFL);
    const int prefixFlags = fcntl(prefix.fd(), F_GETFL);
    auto pair = StartupDirectories::captureRootKernelOverlay(lower.fd(), prefix.fd());
    if (!pair.available()) { errno = -pair.nativeError(); require(false, "native startup reference capture"); }
    CHECK(pair.state() == State::Captured && pair.nativeError() == 0, "successful pair has an explicit captured state");
    const int lowerRef = pair.installedLower()->descriptor();
    const int prefixRef = pair.assembledPrefix()->descriptor();
    CHECK(lowerRef >= 0 && prefixRef >= 0 && lowerRef != prefixRef && lowerRef != lower.fd() && prefixRef != prefix.fd(),
        "pair independently owns two descriptors");
    CHECK(descriptorCount() == borrowedCount + 2, "successful capture retains exactly two descriptors");
    CHECK(sameObject(lowerRef, lower.fd()) && sameObject(prefixRef, prefix.fd()), "both retained references identify the borrowed directories");
    CHECK((fcntl(lowerRef, F_GETFL) & O_PATH) && (fcntl(prefixRef, F_GETFL) & O_PATH), "read-open inputs become path-only references");
    CHECK((fcntl(lowerRef, F_GETFD) & FD_CLOEXEC) && (fcntl(prefixRef, F_GETFD) & FD_CLOEXEC), "both references are close-on-exec");
    CHECK(fcntl(lower.fd(), F_GETFL) == lowerFlags && fcntl(prefix.fd(), F_GETFL) == prefixFlags,
        "capture does not change or consume borrowed descriptors");
    char byte;
    errno = 0;
    CHECK(read(lowerRef, &byte, 1) == -1 && errno == EBADF, "lower reference retains no read-open capability");
    errno = 0;
    CHECK(read(prefixRef, &byte, 1) == -1 && errno == EBADF, "prefix reference retains no read-open capability");
    const NativeMetadata lowerMetadata = nativeMetadata(*pair.installedLower());
    const NativeMetadata prefixMetadata = nativeMetadata(*pair.assembledPrefix());
    CHECK(S_ISDIR(lowerMetadata.mode) && S_ISDIR(prefixMetadata.mode), "native metadata describes directory objects");
    CHECK(lowerMetadata.owner == getuid() && prefixMetadata.owner == getuid(), "native metadata does not project a guest owner");

    {
        Object held, unrelated;
        const Object* selected = nullptr;
        require(Object::pin(prefix.fd(), held) == 0, "pin second reference to merged directory");
        CHECK(pair.lowerForPrefixRoot(held, selected) == 0 && selected == pair.installedLower(),
            "only the assembled root selects the installation root");
        selected = nullptr;
        CHECK(pair.lowerForPrefixRoot(*pair.installedLower(), selected) == -ENODATA && !selected,
            "lower and assembled references cannot be reversed");
        CHECK(StartupDirectories().lowerForPrefixRoot(held, selected) == -ENXIO && !selected,
            "an absent registration never selects a root");
        require(rename((root + "/prefix").c_str(), (root + "/old-prefix").c_str()) == 0, "move prefix");
        FD other(openDirectory(root + "/prefix"));
        require(Object::pin(other.fd(), unrelated) == 0, "hold new prefix");
        CHECK(pair.lowerForPrefixRoot(unrelated, selected) == -ENODATA && !selected,
            "same-name replacement cannot inherit root ownership");
        CHECK(pair.lowerForPrefixRoot(held, selected) == 0 && selected == pair.installedLower(),
            "rename cannot redirect the live pair");
        require(rmdir((root + "/prefix").c_str()) == 0 &&
            rename((root + "/old-prefix").c_str(), (root + "/prefix").c_str()) == 0, "restore prefix");
    }

    require(rename((root + "/lower").c_str(), (root + "/renamed-lower").c_str()) == 0, "rename lower fixture");
    FD replacement(openDirectory(root + "/lower"));
    CHECK(sameObject(lowerRef, lower.fd()) && !sameObject(lowerRef, replacement.fd()), "pathname replacement does not redirect the retained lower");
    require(rmdir((root + "/renamed-lower").c_str()) == 0, "unlink held empty directory");
    CHECK(sameObject(lowerRef, lower.fd()) && nativeMetadata(*pair.installedLower()).inode == lowerMetadata.inode,
        "unlinked directory remains the held object");

    CHECK(unavailable(StartupDirectories{}, State::Empty, 0), "default state admits no references");
    CHECK(unavailable(StartupDirectories::unregistered(Mode::Root), State::BackendUnavailable, 0), "Root without kernel assembly reports backend unavailable");
    CHECK(unavailable(StartupDirectories::unregistered(Mode::Rootless), State::RootlessUnavailable, 0), "Rootless mode admits no startup pair");
    CHECK(unavailable(StartupDirectories::unregistered(Mode::NonRoot), State::NonRootUnavailable, 0), "NonRoot mode admits no startup pair");
    CHECK(unavailable(StartupDirectories::unregistered(static_cast<Mode>(-1)), State::CaptureUnavailable, -EINVAL), "invalid mode cannot admit a pair");
    CHECK(unavailable(StartupDirectories::bindingUnavailable(-EACCES), State::BindingUnavailable, -EACCES), "failed setup binding preserves its native error");
    CHECK(unavailable(StartupDirectories::bindingUnavailable(0), State::BindingUnavailable, -EINVAL), "unavailable binding cannot report a fabricated success");

    const unsigned beforeErrors = descriptorCount();
    auto invalidLower = StartupDirectories::captureRootKernelOverlay(-1, prefix.fd());
    CHECK(unavailable(invalidLower, State::CaptureUnavailable, -EBADF), "invalid lower exposes neither half");
    auto invalidPrefix = StartupDirectories::captureRootKernelOverlay(lower.fd(), -1);
    CHECK(unavailable(invalidPrefix, State::CaptureUnavailable, -EBADF), "invalid prefix rolls back the captured lower");
    FD file(openat(prefix.fd(), "regular", O_CREAT | O_RDWR | O_CLOEXEC, 0600));
    require(file.fd() >= 0, "regular-file negative control");
    auto nonDirectory = StartupDirectories::captureRootKernelOverlay(file.fd(), prefix.fd());
    CHECK(unavailable(nonDirectory, State::CaptureUnavailable, -ENOTDIR), "regular-file input is not a startup directory");
    require(symlinkat("regular", prefix.fd(), "link") == 0, "symlink descriptor negative control");
    FD link(openat(prefix.fd(), "link", O_PATH | O_NOFOLLOW | O_CLOEXEC));
    require(link.fd() >= 0, "open symlink itself");
    auto symlink = StartupDirectories::captureRootKernelOverlay(link.fd(), prefix.fd());
    CHECK(unavailable(symlink, State::CaptureUnavailable, -ENOTDIR), "symlink-object input is not followed into a directory");
    file = FD();
    link = FD();
    for (unsigned stage : {1u, 2u}) {
        duplicateCalls = 0;
        failDuplicateAt = stage;
        auto rejected = StartupDirectories::captureRootKernelOverlay(lower.fd(), prefix.fd());
        failDuplicateAt = 0;
        CHECK(unavailable(rejected, State::CaptureUnavailable, -EMFILE), "native duplicate failure at either pin keeps the pair unavailable");
        CHECK(descriptorCount() == beforeErrors, "duplicate failure closes every temporary reference");
    }
    for (unsigned stage : {1u, 2u}) {
        statxCalls = 0;
        failStatxAt = stage;
        statxError = EIO;
        auto rejected = StartupDirectories::captureRootKernelOverlay(lower.fd(), prefix.fd());
        failStatxAt = 0;
        CHECK(unavailable(rejected, State::CaptureUnavailable, -EIO), "native metadata failure at either pin preserves its error");
        CHECK(descriptorCount() == beforeErrors, "metadata failure retains neither half");
    }
    statxCalls = 0;
    failStatxAt = 1;
    statxError = ENOSYS;
    auto noStatx = StartupDirectories::captureRootKernelOverlay(lower.fd(), prefix.fd());
    failStatxAt = 0;
    CHECK(unavailable(noStatx, State::CaptureUnavailable, -ENOSYS), "unavailable statx records an error instead of admitting a pair");
    omitMountId = true;
    auto noMountId = StartupDirectories::captureRootKernelOverlay(lower.fd(), prefix.fd());
    omitMountId = false;
    CHECK(unavailable(noMountId, State::CaptureUnavailable, -ENOTSUP), "missing native mount identity is explicit capture unavailability");
    failAllocation = true;
    auto noMemory = StartupDirectories::captureRootKernelOverlay(lower.fd(), prefix.fd());
    CHECK(!failAllocation && unavailable(noMemory, State::CaptureUnavailable, -ENOMEM), "candidate allocation failure is nonfatal and admits neither half");
    CHECK(descriptorCount() == beforeErrors && fcntl(lower.fd(), F_GETFD) >= 0 && fcntl(prefix.fd(), F_GETFD) >= 0,
        "all failed captures preserve caller ownership without leaking descriptors");
    CHECK(pair.available() && sameObject(pair.installedLower()->descriptor(), lower.fd()), "independent failed captures leave an existing pair intact");

    int savedInput = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 0);
    require(savedInput >= 0, "save native standard input for descriptor-zero control");
    require(dup2(lower.fd(), STDIN_FILENO) == STDIN_FILENO, "install directory at descriptor zero");
    auto zero = StartupDirectories::captureRootKernelOverlay(STDIN_FILENO, prefix.fd());
    CHECK(zero.available() && sameObject(zero.installedLower()->descriptor(), lower.fd()),
        "descriptor zero is a valid borrowed startup directory");
    zero.reset();
    CHECK(sameObject(STDIN_FILENO, lower.fd()), "capture and reset do not consume borrowed descriptor zero");
    require(dup2(savedInput, STDIN_FILENO) == STDIN_FILENO, "restore native standard input");
    close(savedInput);

    pid_t child = fork();
    require(child >= 0, "fork descriptor-table copy control");
    if (child == 0) {
        alarm(3);
        pair.reset();
        bool closed = fcntl(lowerRef, F_GETFD) < 0 && errno == EBADF && fcntl(prefixRef, F_GETFD) < 0 && errno == EBADF;
        _exit(closed && fcntl(lower.fd(), F_GETFD) >= 0 ? 0 : 1);
    }
    CHECK(waitFor(child) == 0, "child can release its copied references while keeping its borrowed inputs");
    CHECK(sameObject(lowerRef, lower.fd()) && sameObject(prefixRef, prefix.fd()), "child cleanup leaves the parent descriptor table intact");
    char lowerText[32], prefixText[32];
    std::snprintf(lowerText, sizeof(lowerText), "%d", lowerRef);
    std::snprintf(prefixText, sizeof(prefixText), "%d", prefixRef);
    child = fork();
    require(child >= 0, "fork close-on-exec control");
    if (child == 0) {
        alarm(3);
        execl("/proc/self/exe", "startup-test", "--closed", lowerText, prefixText, static_cast<char*>(nullptr));
        _exit(111);
    }
    CHECK(waitFor(child) == 0, "both retained references close on an actual native exec");

    auto moved = std::move(pair);
    CHECK(unavailable(pair, State::Empty, 0) && moved.available() && moved.installedLower()->descriptor() == lowerRef,
        "nothrow move transfers the complete pair and empties its source");
    auto* self = &moved;
    moved = std::move(*self);
    CHECK(moved.available() && moved.installedLower()->descriptor() == lowerRef, "self move preserves the registration");
    auto old = StartupDirectories::captureRootKernelOverlay(replacement.fd(), prefix.fd());
    require(old.available(), "replacement pair for move assignment");
    const int oldLower = old.installedLower()->descriptor(), oldPrefix = old.assembledPrefix()->descriptor();
    old = std::move(moved);
    CHECK(unavailable(moved, State::Empty, 0) && old.installedLower()->descriptor() == lowerRef,
        "move assignment replaces both references together");
    CHECK(fcntl(oldLower, F_GETFD) < 0 && errno == EBADF && fcntl(oldPrefix, F_GETFD) < 0 && errno == EBADF,
        "move assignment releases the previous pair");
    old.reset();
    CHECK(unavailable(old, State::Empty, 0) && fcntl(lowerRef, F_GETFD) < 0 && errno == EBADF,
        "reset releases the retained objects and state");
    int reuse = fcntl(prefix.fd(), F_DUPFD_CLOEXEC, lowerRef);
    require(reuse == lowerRef, "reuse retired reference number");
    pair.reset();
    moved.reset();
    old.reset();
    CHECK(sameObject(reuse, prefix.fd()), "moved-from and repeated cleanup do not close a reused descriptor");
    close(reuse);
    replacement = FD();
    lower = FD();
    prefix = FD();
    CHECK(descriptorCount() == startCount, "registration lifecycle leaves no native descriptor leak");
}

// Setup location/mode checks and mount endpoints are adapters; the selected
// lower-open failure is injected below. All of procFdPath, moveOntoPrefix and
// mountOverlayfs below are extracted verbatim.
namespace DarlingServer::Config {
static std::string lowerPath;
static const std::string& libexecPath() { return lowerPath; }
}
static const char* setupDir;
static bool makeSetupDir(const std::string& path) {
    return mkdir(path.c_str(), 0700) == 0 || errno == EEXIST;
}
static bool optionPathsArePlain(std::initializer_list<std::string>) { return true; }
static bool replaceLowerAtMount, bindingOpenFails;
static int firstMountError, laterMountError, moveError;
static unsigned mountCalls, moveCalls;
static std::vector<std::string> mountOptions;
static std::vector<ino_t> observedLowerInodes;
static ino_t expectedLowerInode;
static std::string retiredLowerPath;
static int controlled_open(const char* path, int flags) {
    if (bindingOpenFails && path == DarlingServer::Config::lowerPath && (flags & O_PATH)) {
        errno = EACCES;
        return -1;
    }
    return ::open(path, flags);
}
static int controlled_mount(const char*, const char*, const char*, unsigned long flags, const void* data) {
    if (flags == MS_MOVE) {
        ++moveCalls;
        if (moveError) { errno = moveError; return -1; }
        return 0;
    }
    ++mountCalls;
    mountOptions.emplace_back(static_cast<const char*>(data));
    if (replaceLowerAtMount && mountCalls == 1) {
        require(rename(DarlingServer::Config::lowerPath.c_str(), retiredLowerPath.c_str()) == 0, "rename lower at controlled mount boundary");
        require(mkdir(DarlingServer::Config::lowerPath.c_str(), 0700) == 0, "install replacement lower name at mount boundary");
    }
    const std::string& options = mountOptions.back();
    const size_t begin = options.find("lowerdir=");
    const size_t end = options.find(',', begin);
    require(begin == 0 && end != std::string::npos, "actual lower mount option");
    const std::string path = options.substr(9, end - 9);
    FD actual(::open(path.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
    require(actual.fd() >= 0, "native resolution of actual mount lower option");
    struct stat metadata{};
    require(fstat(actual.fd(), &metadata) == 0, "observe actual lower option object");
    observedLowerInodes.push_back(metadata.st_ino);
    int error = mountCalls == 1 ? firstMountError : laterMountError;
    if (error) { errno = error; return -1; }
    return 0;
}
// Exercise the real directory walker as the current caller without changing IDs.
template<class Fn>
static bool runAsUser(uid_t uid, gid_t gid, Fn&& fn) {
    return uid == getuid() && gid == getgid() && fn();
}
// Adapters for the actual recorded selection helper. No mode is inferred
// from the test environment or a WSL host probe.
[[maybe_unused]] static int openAsUser(int dirFd, const char* path, int flags, uid_t uid, gid_t gid) {
    if (uid != getuid() || gid != getgid()) { errno = EACCES; return -1; }
    return openat(dirFd, path, flags | O_CLOEXEC);
}
[[maybe_unused]] static bool isOnWsl1() { return false; }
#define open controlled_open
[[maybe_unused]] static constexpr Mode runMode = Mode::Root;
#define mount controlled_mount
#include STARTUP_HELPERS_INC
#undef mount
#undef open

static int invokeMount(int prefix, int work, FD* lower, int* error) {
#if STARTUP_HAS_BINDING
    return mountOverlayfs(prefix, work, lower, error);
#else
    // Signature-only historical adapter. It cannot manufacture registration.
    (void)lower;
    (void)error;
    return mountOverlayfs(prefix, work);
#endif
}
// Simulate remounting the same directory, never changing its mount ID.
static bool flipReadOnly;
static int mountObservationError;
extern "C" int __real_fstatvfs(int, struct statvfs*);
extern "C" int __wrap_fstatvfs(int fd, struct statvfs* state) {
    if (mountObservationError) { errno = mountObservationError; return -1; }
    int result = __real_fstatvfs(fd, state);
    if (!result && flipReadOnly) state->f_flag ^= ST_RDONLY;
    return result;
}

static unsigned mountCase;
static void beginMountCase(const std::string& root, std::string& setup, FD& prefix, FD& work) {
    const std::string base = root + "/mount-" + std::to_string(++mountCase);
    require(mkdir(base.c_str(), 0700) == 0, "private mount-endpoint control directory");
    DarlingServer::Config::lowerPath = base + "/lower";
    FD lower(openDirectory(DarlingServer::Config::lowerPath));
    struct stat metadata{};
    require(fstat(lower.fd(), &metadata) == 0, "original lower identity");
    expectedLowerInode = metadata.st_ino;
    retiredLowerPath = base + "/retired-lower";
    setup = base + "/setup";
    setupDir = setup.c_str();
    prefix = FD(openDirectory(base + "/prefix"));
    work = FD(openDirectory(base + "/work"));
    mountCalls = moveCalls = 0;
    firstMountError = laterMountError = moveError = 0;
    replaceLowerAtMount = bindingOpenFails = false;
    mountOptions.clear();
    observedLowerInodes.clear();
}
static void mountControls(const std::string& root) {
    const unsigned initialCount = descriptorCount();
    std::string setup;
    FD prefix, work, lower;
#if STARTUP_HAS_SOURCE_CHECK
    {
        beginMountCase(root, setup, prefix, work);
        const auto& path = DarlingServer::Config::lowerPath;
        FD source(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
#ifdef STARTUP_HAS_MOUNT_STATE
        using DarlingServer::Filesystem::OverlaySource;
        OverlaySource measured;
        require(OverlaySource::observe(source.fd(), measured) == 0 && !measured.readOnly,
            "ordinary writable installation remains supported");
#else
        Object measured;
        require(Object::pin(source.fd(), measured) == 0, "hold the observed installation directory");
#endif
        std::string identity;
        require(mkdirat(source.fd(), "original", 0700) == 0, "original lower entry");
        CHECK(imageIdentity(identity, &measured) && !identity.empty() &&
            lseek(source.fd(), 0, SEEK_CUR) == 0, "measurement leaves the held directory offset unchanged");
        CHECK(mirrorDirectoriesIntoPrefix(prefix.fd(), getuid(), getgid(), &identity, &measured) &&
            faccessat(prefix.fd(), "original", F_OK, 0) == 0, "user mirror sees the measured directory");
        int error = -999;
        FD first(mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, &measured));
        CHECK(first.fd() >= 0 && error == 0 && sameObject(lower.fd(), source.fd()),
            "independent open of the measured source publishes the mounted binding");
        first = FD();
        lower = FD();
        mountCalls = moveCalls = 0;
        error = -999;
        unsigned count = descriptorCount();
#ifdef STARTUP_HAS_MOUNT_STATE
        flipReadOnly = true;
        OverlaySource readOnly;
        require(OverlaySource::observe(source.fd(), readOnly) == 0 && readOnly.readOnly,
            "retain initial read-only observation");
        CHECK(!imageIdentity(identity, &measured) && imageIdentity(identity, &readOnly),
            "measurement compares mount state with its initial observation");
        flipReadOnly = false;
        CHECK(!mirrorDirectoriesIntoPrefix(prefix.fd(), getuid(), getgid(), &identity, &readOnly),
            "a writable remount cannot start a read-only mirror pass");
        CHECK(mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, &readOnly) < 0 &&
            errno == ESTALE && !mountCalls && !moveCalls && lower.fd() < 0,
            "a writable remount of the same lower fails before mount");
        for (int unsupported : {ENOSYS, ENOTSUP}) {
            mountObservationError = unsupported;
            CHECK(OverlaySource::observe(source.fd(), readOnly) == -EIO && readOnly.readOnly,
                "unsupported mount observation must not trigger the legacy mount-ID fallback");
        }
        mountObservationError = EIO;
        CHECK(OverlaySource::observe(source.fd(), readOnly) == -EIO && readOnly.readOnly &&
            mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, &measured) < 0 &&
            errno == EIO && !mountCalls && !moveCalls, "failed mount observation cannot publish a replacement");
        mountObservationError = 0;
        readOnly = OverlaySource();
        CHECK(descriptorCount() == count, "mount-state rejection releases temporary references");
#endif
        bindingOpenFails = true;
        CHECK(mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, &measured) < 0 &&
            errno == EACCES && !mountCalls, "measured source cannot fall back to a pathname");
        bindingOpenFails = false;
        CHECK(mountOverlayfs(prefix.fd(), work.fd(), nullptr, nullptr, &measured) < 0 &&
            errno == EINVAL && !mountCalls, "measured source requires the registered mount path");
        require(rename(path.c_str(), retiredLowerPath.c_str()) == 0 && mkdir(path.c_str(), 0700) == 0,
            "replace the installation name before assembly");
        std::string changed;
        require(mkdir((path + "/replacement").c_str(), 0700) == 0, "replacement lower entry");
        CHECK(!imageIdentity(changed, &measured) && changed.empty(), "do not measure a replacement lower");
        CHECK(!mirrorDirectoriesIntoPrefix(prefix.fd(), getuid(), getgid(), &identity, &measured) &&
            faccessat(prefix.fd(), "replacement", F_OK, 0) < 0 && errno == ENOENT,
            "do not mirror replacement entries with the original stamp");
        CHECK(mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, &measured) < 0 &&
            errno == ESTALE && !mountCalls && !moveCalls, "reject a new lower before any mount or move");
        CHECK(error == -999 && lower.fd() == -1 && descriptorCount() == count,
            "source mismatch publishes nothing and closes temporary references");
    }
#endif
#ifdef STARTUP_HAS_INDEXED_PROFILE
    {
        using DarlingServer::Filesystem::OverlaySource;
        using DarlingServer::PrefixSetup::OverlayIndex;
        beginMountCase(root, setup, prefix, work);
        const auto& path = DarlingServer::Config::lowerPath;
        FD source(::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        OverlaySource writable, readOnly;
        require(OverlaySource::observe(source.fd(), writable) == 0 && !writable.readOnly,
            "retain ordinary writable source");
        const auto required = OverlayIndex::Required;
        int error = -999;
        CHECK(!mirrorDirectoriesIntoPrefix(prefix.fd(), getuid(), getgid(), nullptr, &writable, required) &&
            mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, &writable, required) < 0 &&
            !mountCalls && !moveCalls && error == -999 && lower.fd() < 0,
            "indexed profile rejects a writable source before walk or mount");
        CHECK(!mirrorDirectoriesIntoPrefix(prefix.fd(), getuid(), getgid(), nullptr, nullptr, required) &&
            mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, nullptr, required) < 0 && !mountCalls,
            "indexed profile cannot use optional pathname fallback");
        flipReadOnly = true;
        require(OverlaySource::observe(source.fd(), readOnly) == 0 && readOnly.readOnly,
            "observe read-only source for indexed dispatch control");
        using DarlingServer::PrefixSetup::IndexedPreparation;
        using DarlingServer::PrefixSetup::prepareIndexedOverlay;
        CHECK(prepareIndexedOverlay(writable, path, prefix.fd()) == IndexedPreparation::InvalidSource,
            "shared indexed preparation does not classify writable source as retryable");
        CHECK(prepareIndexedOverlay(readOnly, path + "/absent", prefix.fd()) == IndexedPreparation::InvalidSource,
            "shared indexed preparation rejects missing configured source");
        CHECK(prepareIndexedOverlay(readOnly, setup, prefix.fd()) == IndexedPreparation::InvalidSource,
            "shared indexed preparation rejects another directory on the same mount");
        require(mkdirat(source.fd(), "ordinary", 0700) == 0, "make ordinary directory");
        CHECK(mirrorDirectoriesIntoPrefix(prefix.fd(), getuid(), getgid(), nullptr, &readOnly, required) &&
            faccessat(prefix.fd(), "ordinary", F_OK, 0) == 0 &&
            faccessat(prefix.fd(), DarlingServer::PrefixSetup::mirrorStampFileName, F_OK, 0) < 0,
            "indexed startup reuses the ordinary resume walker without the eager stamp");
        require(mkdirat(source.fd(), "blocked", 0700) == 0, "make blocked source directory");
        require(mkdirat(source.fd(), "blocked/nested", 0700) == 0 &&
            mkdirat(prefix.fd(), "blocked", 0500) == 0, "make incomplete ordinary upper subtree");
        CHECK(prepareIndexedOverlay(readOnly, path, prefix.fd()) == IndexedPreparation::Incomplete,
            "shared indexed preparation distinguishes stable incomplete walk from invalid source");
        require(fchmodat(prefix.fd(), "blocked", 0700, 0) == 0, "make incomplete ordinary upper subtree writable");
        CHECK(prepareIndexedOverlay(readOnly, path, prefix.fd()) == IndexedPreparation::Complete,
            "shared indexed preparation retries after removing ordinary upper conflict");
        require(mkdirat(source.fd(), "added", 0700) == 0, "new directory for retry");
        CHECK(mirrorDirectoriesIntoPrefix(prefix.fd(), getuid(), getgid(), nullptr, &readOnly, required) &&
            faccessat(prefix.fd(), "added", F_OK, 0) == 0 &&
            faccessat(prefix.fd(), "ordinary", F_OK, 0) == 0,
            "indexed restart preserves existing upper directories and fills missing ones");
        FD stamp(openat(prefix.fd(), DarlingServer::PrefixSetup::mirrorStampFileName,
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
        require(stamp.fd() >= 0, "legacy-stamp control");
        require(mkdirat(source.fd(), "not-migrated", 0700) == 0, "legacy migration control entry");
        CHECK(!mirrorDirectoriesIntoPrefix(prefix.fd(), getuid(), getgid(), nullptr, &readOnly, required) &&
            faccessat(prefix.fd(), "not-migrated", F_OK, 0) < 0,
            "indexed profile refuses a legacy eager-mirror stamp before modifying the upper");
        CHECK(prepareIndexedOverlay(readOnly, path, prefix.fd()) == IndexedPreparation::InvalidSource,
            "shared indexed preparation rejects the legacy stamp rather than retrying it");
        stamp = FD();
        require(unlinkat(prefix.fd(), DarlingServer::PrefixSetup::mirrorStampFileName, 0) == 0, "remove control stamp");
        firstMountError = EINVAL;
        CHECK(mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, &readOnly, required) < 0 &&
            mountCalls == 1 && moveCalls == 0 && lower.fd() < 0 && error == -999 &&
            mountOptions[0].find(",index=on,nfs_export=off,uuid=on,metacopy=off,redirect_dir=on,xino=on") != std::string::npos,
            "production required-index mount propagates failure without legacy fallback");
        mountCalls = moveCalls = 0;
        firstMountError = 0;
        mountOptions.clear();
        FD merged(mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, &readOnly, required));
        CHECK(merged.fd() >= 0 && mountCalls == 1 && moveCalls == 1 && error == 0 &&
            sameObject(lower.fd(), source.fd()), "indexed mount publishes the exact held lower on success");
        merged = FD();
        lower = FD();
        flipReadOnly = false;
        mountCalls = moveCalls = 0;
        CHECK(!mirrorDirectoriesIntoPrefix(prefix.fd(), getuid(), getgid(), nullptr, &readOnly, required) &&
            mountOverlayfs(prefix.fd(), work.fd(), &lower, &error, &readOnly, required) < 0 &&
            !mountCalls && !moveCalls, "indexed profile rejects remount of the observed source as writable");
        FD marker(openat(prefix.fd(), fsModeFileName, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600));
        const char mode[] = "indexed-overlayfs\n";
        require(marker.fd() >= 0 && write(marker.fd(), mode, sizeof(mode)-1) == sizeof(mode)-1,
            "explicit indexed mode record");
        marker = FD();
        // The explicit indexed mode is not converted to copy by a legacy
        // setting; the normal launcher will reject unavailable Root mode.
        const char* old = getenv("DARLING_NOOVERLAYFS");
        const bool hadOld = old != nullptr;
        const std::string oldValue = old ? old : "";
        require(setenv("DARLING_NOOVERLAYFS", "1", 1) == 0, "legacy environment override control");
        CHECK(resolveFsMode(path.c_str(), prefix.fd(), getuid(), getgid()) == FsMode::IndexedOverlayfs,
            "recorded indexed mode cannot be silently changed by the legacy override");
        require(unlinkat(prefix.fd(), fsModeFileName, 0) == 0, "remove mode record");
        CHECK(resolveFsMode(path.c_str(), prefix.fd(), getuid(), getgid()) == FsMode::Copy,
            "legacy override still chooses copy without an indexed record");
        if (hadOld) require(setenv("DARLING_NOOVERLAYFS", oldValue.c_str(), 1) == 0, "restore original environment");
        else require(unsetenv("DARLING_NOOVERLAYFS") == 0, "restore unset environment");
    }
#endif
    for (int failure : {0, EINVAL, EPERM}) {
        beginMountCase(root, setup, prefix, work);
        firstMountError = failure;
        using namespace DarlingServer::PrefixSetup;
        const auto& source = DarlingServer::Config::lowerPath;
        int result = mountKernelOverlay<OverlayIndex::Required>(
            controlled_mount, setup.c_str(), source, "/upper", "/work");
        int error = errno;
        CHECK(mountCalls == 1 && moveCalls == 0 &&
            (failure ? (result == -1 && error == failure) : result == 0),
            "required indexing propagates the first result without fallback");
        CHECK(mountOptions.size() == 1 && mountOptions.front() == "lowerdir=" + source +
            ",upperdir=/upper,workdir=/work,index=on,nfs_export=off,uuid=on,metacopy=off,redirect_dir=on,xino=on",
            "indexed assembly requests the complete linked copy-up profile");
    }
    beginMountCase(root, setup, prefix, work);
    replaceLowerAtMount = true;
    int error = -999;
    FD merged(invokeMount(prefix.fd(), work.fd(), &lower, &error));
    CHECK(merged.fd() >= 0 && mountCalls == 1 && moveCalls == 1, "actual helper keeps one successful mount and move sequence");
    CHECK(observedLowerInodes.size() == 1 && observedLowerInodes[0] == expectedLowerInode,
        "mount request resolves the opened lower despite a replaced pathname");
    CHECK(mountOptions[0].find("lowerdir=/proc/self/fd/") == 0, "Root registration uses a held-descriptor lower mount option");
    CHECK(mountOptions[0].find(",upperdir=" + procFdPath(prefix.fd()) + ",") != std::string::npos,
        "Root assembly uses the exact held descriptor for its writable upper");
    CHECK(lower.fd() >= 0 && error == 0, "successful assembly publishes its actual lower descriptor");
    struct stat held{};
    CHECK(lower.fd() >= 0 && fstat(lower.fd(), &held) == 0 && held.st_ino == expectedLowerInode,
        "published lower is the object used by the mount request");
    CHECK(lower.fd() >= 0 && (fcntl(lower.fd(), F_GETFL) & O_PATH) && (fcntl(lower.fd(), F_GETFD) & FD_CLOEXEC),
        "setup binding is path-only and close-on-exec");
    auto registration = lower.fd() >= 0 ? StartupDirectories::captureRootKernelOverlay(lower.fd(), merged.fd()) :
        StartupDirectories::bindingUnavailable(-EBADF);
    CHECK(registration.available() && sameObject(registration.installedLower()->descriptor(), lower.fd()) &&
        sameObject(registration.assembledPrefix()->descriptor(), merged.fd()), "successful setup can retain that exact pair");
    lower = FD();
    merged = FD();
    CHECK(registration.available() && nativeMetadata(*registration.installedLower()).inode == expectedLowerInode,
        "registration outlives setup's original descriptors");
    registration.reset();

    beginMountCase(root, setup, prefix, work);
    replaceLowerAtMount = true;
    firstMountError = EINVAL;
    error = -999;
    merged = FD(invokeMount(prefix.fd(), work.fd(), &lower, &error));
    CHECK(merged.fd() >= 0 && mountCalls == 2 && moveCalls == 1, "EINVAL retains the existing one-time retry sequence");
    CHECK(mountOptions.size() == 2 && mountOptions[0] == mountOptions[1] + ",index=off", "retry changes only the existing index option");
    CHECK(observedLowerInodes.size() == 2 && observedLowerInodes[0] == expectedLowerInode && observedLowerInodes[1] == expectedLowerInode,
        "both mount attempts use the same held lower object");
    CHECK(lower.fd() >= 0 && error == 0, "successful retry publishes its held source once");
    merged = FD();
    lower = FD();

    for (int failure : {EPERM, EINVAL}) {
        beginMountCase(root, setup, prefix, work);
        firstMountError = failure;
        laterMountError = EIO;
        lower = FD(fcntl(prefix.fd(), F_DUPFD_CLOEXEC, 0));
        require(lower.fd() >= 0, "existing output reference");
        const int oldLower = lower.fd();
        error = -999;
        const unsigned count = descriptorCount();
        int result = invokeMount(prefix.fd(), work.fd(), &lower, &error);
        CHECK(result < 0 && mountCalls == (failure == EINVAL ? 2u : 1u) && moveCalls == 0,
            "failed mount preserves existing error retry policy");
        CHECK(lower.fd() == oldLower && sameObject(lower.fd(), prefix.fd()) && error == -999,
            "failed mount leaves output descriptor and binding status untouched");
        CHECK(descriptorCount() == count, "failed mount closes its private lower binding");
        lower = FD();
    }

    beginMountCase(root, setup, prefix, work);
    moveError = EBUSY;
    lower = FD(fcntl(prefix.fd(), F_DUPFD_CLOEXEC, 0));
    require(lower.fd() >= 0, "move failure output reference");
    const int oldLower = lower.fd();
    error = -999;
    unsigned count = descriptorCount();
    int result = invokeMount(prefix.fd(), work.fd(), &lower, &error);
    CHECK(result < 0 && moveCalls == 1, "failed assembly move returns failure");
    CHECK(lower.fd() == oldLower && error == -999 && descriptorCount() == count,
        "failed move closes both private descriptors without publishing a lower");
    lower = FD();

    beginMountCase(root, setup, prefix, work);
    bindingOpenFails = true;
    error = -999;
    merged = FD(invokeMount(prefix.fd(), work.fd(), &lower, &error));
    CHECK(merged.fd() >= 0 && mountCalls == 1 && moveCalls == 1, "optional binding failure does not prevent ordinary assembly");
    CHECK(mountOptions[0].find("lowerdir=" + DarlingServer::Config::lowerPath + ",") == 0,
        "unavailable optional binding retains the existing pathname mount input");
    CHECK(lower.fd() == -1 && error == -EACCES, "failed binding never publishes a separately reopened lower");
    registration = StartupDirectories::bindingUnavailable(error);
    CHECK(unavailable(registration, State::BindingUnavailable, -EACCES), "ordinary setup can retain exact binding unavailability");
    merged = FD();

    beginMountCase(root, setup, prefix, work);
    replaceLowerAtMount = true;
    count = descriptorCount();
    merged = FD(invokeMount(prefix.fd(), work.fd(), nullptr, nullptr));
    CHECK(merged.fd() >= 0 && mountOptions[0].find("lowerdir=" + DarlingServer::Config::lowerPath + ",") == 0,
        "unregistered mode keeps its existing pathname source");
    CHECK(observedLowerInodes[0] != expectedLowerInode, "unregistered source is not falsely reported as descriptor-bound");
    CHECK(descriptorCount() == count + 1, "unregistered setup retains only its existing merged descriptor");
    merged = FD();
    prefix = FD();
    work = FD();
    CHECK(descriptorCount() == initialCount, "all controlled setup paths leave no descriptor leak");
}

int main(int argc, char** argv) {
    if (argc == 4 && !std::strcmp(argv[1], "--closed")) {
        int first = std::atoi(argv[2]), second = std::atoi(argv[3]);
        return fcntl(first, F_GETFD) < 0 && errno == EBADF && fcntl(second, F_GETFD) < 0 && errno == EBADF ? 0 : 1;
    }
    alarm(15);
    require((argc == 2 || (argc == 3 && !std::strcmp(argv[2], "--mount-only"))) && getuid() != 0 && geteuid() != 0,
        "ordinary native identity and private fixture argument");
    const uid_t uid = getuid(), euid = geteuid();
    const gid_t gid = getgid(), egid = getegid();
    if (argc == 2) {
        registrationControls(argv[1]);
        upperObservationControls(argv[1]);
    }
    mountControls(argv[1]);
    CHECK(getuid() == uid && geteuid() == euid && getgid() == gid && getegid() == egid, "native control identity is unchanged");
    std::printf("startup directories: %u checks, %u failures\n", checks, failures);
    return failures ? 1 : 0;
}
