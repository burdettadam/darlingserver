// Two actual Composefs captures share the existing authority/path/description
// behavior. This fixture supplies no guest syscall attachment or admission.
#include "immutable_authority_test_support.hpp"
#include <darlingserver/startup-composefs-generation.hpp>
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/startup-directories.hpp>
#include <optional>
#include <linux/magic.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <type_traits>

// The native fixture does not instantiate the full server or its workers. It
// exercises the exact private transfer used by Server's pre-worker member
// initializer, with native capture and confinement rather than a model capsule.
namespace DarlingServer {
class Server {
public:
    static StartupComposefsGeneration take(StartupComposefsGeneration&& prepared) {
        return StartupComposefsGeneration::checkedForServer(std::move(prepared));
    }
    static Filesystem::FilesystemAuthority authority(const StartupFilesystem& filesystem) {
        return filesystem._composefsAuthority;
    }
    static int initialProcessDescriptor(const StartupFilesystem& filesystem) {
        return filesystem._initialProcessFD.fd();
    }
    static int initialProcessStatus(const StartupFilesystem& filesystem, pid_t process) {
        return filesystem.initialProcessStatus(process);
    }
};
}

static_assert(!std::is_copy_constructible_v<StartupComposefsGeneration>);
static_assert(!std::is_copy_assignable_v<StartupComposefsGeneration>);
static_assert(std::is_nothrow_move_constructible_v<StartupComposefsGeneration>);
static_assert(std::is_nothrow_move_assignable_v<StartupComposefsGeneration>);

namespace {
ComposefsGenerationSelection selected(const char* id, const char* manifest, const char* image,
    uint32_t uid, uint32_t gid) {
    ComposefsGenerationSelection result;
    result.generation.identifier = id;
    require(result.generation.identifier.size() == 32 && std::all_of(result.generation.identifier.begin(),
        result.generation.identifier.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }),
        "generation identifier syntax");
    require(digest(manifest, result.generation.manifestDigest) && digest(image, result.imageVerityDigest),
        "selection digest syntax");
    result.volume.fill(0); result.volume[0] = 0xa7; result.volume.back() = 0x31;
    result.finalUid = uid; result.finalGid = gid; result.finalGroups = {gid};
    return result;
}

bool sameNativeFid(const Key& first, const Key& second) {
    return first.handleProfile == second.handleProfile && first.type == second.type && first.bytes == second.bytes;
}

bool sameSignalMask(const sigset_t& first, const sigset_t& second) {
    for (int value = 1; value < NSIG; ++value)
        if (sigismember(&first, value) != sigismember(&second, value)) return false;
    return true;
}

int ordinaryRefusal() {
    require(getuid() && geteuid() && getgid() && getegid(), "ordinary refusal requires actual nonzero native IDs");
    const auto before = descriptors();
    const int dumpable = prctl(PR_GET_DUMPABLE);
    const auto selection = selected(std::string(32, '1').c_str(), std::string(64, '2').c_str(),
        std::string(64, '3').c_str(), getuid(), getgid());
    ComposefsGeneration output;
    require(ComposefsGeneration::captureInvestigationAt(-1, -1, -1, selection, output) == -EPERM && !output,
        "ordinary caller refused before observing supplied descriptors");
    require(descriptors() == before && prctl(PR_GET_DUMPABLE) == dumpable,
        "ordinary refusal preserves descriptors and dumpability");
    std::array<uid_t, 3> usersBefore{}, usersAfter{};
    std::array<gid_t, 3> groupsBefore{}, groupsAfter{};
    sigset_t maskBefore{}, maskAfter{};
    const int noNewPrivileges = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    require(getresuid(&usersBefore[0], &usersBefore[1], &usersBefore[2]) == 0 &&
        getresgid(&groupsBefore[0], &groupsBefore[1], &groupsBefore[2]) == 0 &&
        sigprocmask(SIG_SETMASK, nullptr, &maskBefore) == 0, "ordinary transition pre-observations");
    require(ComposefsGeneration::captureAndDrop("/nonexistent-composefs-policy", "/nonexistent-composefs-image",
        "/nonexistent-composefs-mount", selection, output) == -EPERM && !output,
        "ordinary caller cannot enter path-based capture/drop");
    StartupComposefsGeneration startup;
    const ComposefsGeneration* visible = reinterpret_cast<const ComposefsGeneration*>(1);
    require(startup.get(visible) == 0 && !visible, "empty Composefs startup handoff is inert");
    auto emptyServer = Server::take(std::move(startup));
    FilesystemAuthority emptyAuthority;
    require(!startup && !emptyServer && std::move(emptyServer).consumeForInvestigation(emptyAuthority) == -ENOENT,
        "empty pre-worker handoff cannot construct authority");
    require(StartupComposefsGeneration::captureAndDrop("/nonexistent-composefs-policy", "/nonexistent-composefs-image",
        "/nonexistent-composefs-mount", selection, startup) == -EPERM && !startup &&
        startup.get(visible) == 0 && !visible, "ordinary caller cannot mint a completed startup owner");
    require(getresuid(&usersAfter[0], &usersAfter[1], &usersAfter[2]) == 0 &&
        getresgid(&groupsAfter[0], &groupsAfter[1], &groupsAfter[2]) == 0 &&
        sigprocmask(SIG_SETMASK, nullptr, &maskAfter) == 0 && usersBefore == usersAfter && groupsBefore == groupsAfter &&
        sameSignalMask(maskBefore, maskAfter) && descriptors() == before && prctl(PR_GET_DUMPABLE) == dumpable &&
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == noNewPrivileges,
        "ordinary transition refusal preserves all observed native state");
    for (const char* path : {"relative", "/a/../b", "/a//b", "/a/"}) {
        require(ComposefsGeneration::captureAndDrop(path, "/image", "/mounted", selection, output) == -EINVAL &&
            !output && descriptors() == before, "invalid source path refuses before native transition");
        require(StartupComposefsGeneration::captureAndDrop(path, "/image", "/mounted", selection, startup) == -EINVAL &&
            !startup && descriptors() == before, "invalid startup source path refuses before native transition");
    }
    auto invalid = selection;
    invalid.finalGroups = {2, 1};
    require(ComposefsGeneration::captureAndDrop("/policy", "/image", "/mounted", invalid, output) == -EINVAL && !output,
        "unordered native group policy refuses before native transition");
    puts("{\"passed\":true,\"ordinary_capture_refused\":true,\"native_transition_refused\":true,\"startup_owner_refused\":true,\"runtime_admitted\":false}");
    return 0;
}

void capture(const char* directory, const char* imagePath, const char* mountPath,
    const ComposefsGenerationSelection& selection, bool negatives, ComposefsGeneration& output) {
    const auto before = descriptors();
    FD generation(open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    FD image(open(imagePath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    FD mounted(open(mountPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(generation.fd() >= 0 && image.fd() >= 0 && mounted.fd() >= 0, "borrowed protected capture inputs");
    struct stat nativeConfig{};
    require(fstatat(mounted.fd(), "private/config", &nativeConfig, AT_SYMLINK_NOFOLLOW) == 0 &&
        nativeConfig.st_uid == 0 && nativeConfig.st_gid == 0 && (nativeConfig.st_mode & 07777) == 0444,
        "native config is root-owned readable projection");
    okay(ComposefsGeneration::captureInvestigationAt(mounted.fd(), image.fd(), generation.fd(), selection, output),
        "typed Composefs capture");
    require(output && output.identifier() == selection.generation.identifier &&
        output.manifestDigest() == selection.generation.manifestDigest && output.imageVerityDigest() == selection.imageVerityDigest,
        "typed capture binds exact selected policy and fs-verity image digest");
    require(output.entryCount() >= 11 && output.entryCount() <= maxEdges,
        "bounded complete fixture includes shared behavior paths");
    const auto after = descriptors();
    require(after.size() == before.size() + 4, "capture adds exactly one root beyond three borrowed inputs");
    if (!negatives) return;
    const size_t count = output.entryCount();
    for (unsigned kind = 0; kind < 4; ++kind) {
        auto wrong = selection;
        if (kind == 0) wrong.imageVerityDigest[0] ^= 1;
        else if (kind == 1) wrong.generation.manifestDigest[0] ^= 1;
        else if (kind == 2) wrong.generation.identifier[0] = wrong.generation.identifier[0] == '0' ? '1' : '0';
        const int error = ComposefsGeneration::captureInvestigationAt(kind == 3 ? generation.fd() : mounted.fd(),
            image.fd(), generation.fd(), wrong, output);
        require(error < 0 && output.identifier() == selection.generation.identifier &&
            output.manifestDigest() == selection.generation.manifestDigest &&
            output.imageVerityDigest() == selection.imageVerityDigest && output.entryCount() == count && descriptors() == after,
            "wrong selection or non-OverlayFS input refuses without replacing a live capture");
    }
}

void policyIsolation(FilesystemAuthority& original, FilesystemAuthority& alternate) {
    PathContext first, second;
    okay(PathContext::create(original, first), "original policy context");
    okay(PathContext::create(alternate, second), "alternate policy context");
    PathResolver a(first), c(second);
    const auto oldStatus = pathStatus(a, "/private/config"), changed = pathStatus(c, "/private/config");
    require(sameNativeFid(oldStatus.key, changed.key) && oldStatus.key.volume == changed.key.volume &&
        oldStatus.key.generation != changed.key.generation && oldStatus.key != changed.key,
        "changed policy over the same image receives a different complete key");
    require(oldStatus.metadata.uid == 999 && oldStatus.metadata.gid == 888 &&
        changed.metadata.uid == 1000 && changed.metadata.gid == 889 && changed.metadata.mode == 0,
        "same native object reports separately selected guest ownership");
    PathSelection stale;
    okay(a.resolve("/private/config", credentials(0, 0), {}, stale), "original policy path selection");
    RecordedReference output;
    require(c.openSelected(stale, credentials(0, 0), DataAccess::Read, output) == -EBADF && !output,
        "alternate policy cannot adopt a retained path from the old policy");
}

bool generationIsolation(FilesystemAuthority& a, FilesystemAuthority& b, size_t backingDescriptors) {
    bool nativeCollision = false;
    {
        PathContext first, second;
        okay(PathContext::create(a, first), "generation A context");
        okay(PathContext::create(b, second), "generation B context");
        PathResolver old(first), current(second);
        const auto oldStatus = pathStatus(old, "/private/config"), currentStatus = pathStatus(current, "/private/config");
        nativeCollision = sameNativeFid(oldStatus.key, currentStatus.key);
        require(oldStatus.key.volume == currentStatus.key.volume && oldStatus.key.generation != currentStatus.key.generation &&
            oldStatus.key != currentStatus.key, "same publisher ID and volume do not alias distinct image/policy generations");
        RecordedReference oldGrant;
        okay(old.open("/private/config", credentials(0, 0), DataAccess::Read, PathFinalSymlink::Follow, oldGrant),
            "old generation grant");
        auto unchangedStatus = oldStatus;
        const auto sentinel = bytes("unchanged foreign-reference output");
        auto content = sentinel;
        require(b.status(oldGrant, unchangedStatus) == -EBADF && unchangedStatus.key == oldStatus.key &&
            b.read(oldGrant, 0, 7, content) == -EBADF && content == sentinel,
            "new generation rejects old object and data references without publishing output");
        PathSelection stale;
        okay(old.resolve("/private/config", credentials(0, 0), {}, stale), "old generation selected path");
        RecordedReference untouched = oldGrant;
        require(current.openSelected(stale, credentials(0, 0), DataAccess::Read, untouched) == -EBADF &&
            status(a, untouched).key == oldStatus.key, "new generation refuses old path selection atomically");
        require(a.state() == ComponentState::ActiveDevelopment && b.state() == ComponentState::ActiveDevelopment,
            "foreign references do not poison either valid generation");
    }
    require(descriptors().size() == backingDescriptors, "cross-generation refusals release temporary data descriptors");
    {
        Task task(0, 0);
        Process process(&task.value); auto thread = process.addThread();
        PathContext prior;
        okay(PathContext::create(a, prior), "old Process context");
        okay(process.attachDevelopmentFilesystem(std::move(prior), 0022), "old Process attachment");
        DevelopmentHandle handle;
        okay(process.developmentFilesystemOpen(thread, "/data/a-only", DataAccess::Read, false, handle),
            "open description owns old generation");
        RecordedStatus before{};
        okay(process.developmentFilesystemStatus(thread, handle, before), "old generation description metadata");
        std::vector<uint8_t> expectedBytes;
        okay(process.developmentFilesystemRead(thread, handle, 0, 32, expectedBytes), "old generation initial bytes");
        require(expectedBytes.size() == 32, "old generation has the authored unique payload");
        // This local selection is not a production generation selector. Existing
        // Processes keep their own session, and detach still refuses live handles.
        a = FilesystemAuthority();
        PathContext selectedContext;
        okay(PathContext::create(b, selectedContext), "select generation B for new path operations");
        PathResolver selectedResolver(selectedContext);
        require(pathStatus(selectedResolver, "/private/config").metadata.uid == 1000,
            "new selected context observes B policy");
        PathSelection absent;
        require(selectedResolver.resolve("/data/a-only", credentials(0, 0), {}, absent) == -ENOENT && !absent.object,
            "new selected generation has no old-only payload name");
        std::vector<uint8_t> content;
        okay(process.developmentFilesystemReadSequential(thread, handle, 32, content), "old description after selecting B");
        RecordedStatus retained{};
        okay(process.developmentFilesystemStatus(thread, handle, retained), "old metadata after selecting B");
        require(content == expectedBytes && retained.key == before.key && retained.metadata == before.metadata &&
            retained.nativeSize == before.nativeSize, "old description retains A's unique data and policy after external A owner retires");
        require(process.detachDevelopmentFilesystem() == -EBUSY, "live old description still prevents session detachment");
        okay(process.developmentFilesystemClose(thread, handle), "close old generation description");
        okay(process.detachDevelopmentFilesystem(), "retire old generation session");
        require(descriptors().size() == backingDescriptors + 1,
            "retirement closes A root and data while preserving B root and two Process lifetime descriptors");
    }
    require(descriptors().size() == backingDescriptors - 1, "only B root remains after old Process retirement");
    return nativeCollision;
}

// A separate one-image consumer exercises the actual fixed native transaction.
// The outer fixture still owns upstream source-FD mounting and attached lifetime.
int nativeTransition(int argc, char** argv) {
    require(argc == 10 || (argc == 11 && !strcmp(argv[10], "--wrong-image-digest")),
        "single-generation native transition arguments");
    const bool wrongDigest = argc == 11;
    const auto uid = ordinaryId(argv[8]), gid = ordinaryId(argv[9]);
    auto selection = selected(argv[3], argv[4], argv[6], uid, gid);
    if (wrongDigest) selection.imageVerityDigest[0] ^= 1;
    require(!getuid() && !geteuid() && !getgid() && !getegid(), "native transition starts as root");
    const pid_t parent = getppid();
    require(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == parent && prctl(PR_SET_DUMPABLE, 0) == 0,
        "empty native transition process confinement");
    const auto initial = descriptors();
    require(initial == std::vector<int>({0, 1, 2}), "transition inherits only protocol streams");
    sigset_t block{}, beforeMask{}, afterMask{};
    require(sigemptyset(&block) == 0 && sigaddset(&block, SIGUSR1) == 0 &&
        sigprocmask(SIG_BLOCK, &block, nullptr) == 0 && sigprocmask(SIG_SETMASK, nullptr, &beforeMask) == 0,
        "transition starts with a nonempty signal mask");
    ComposefsGeneration captured;
    okay(ComposefsGeneration::captureAndDrop(argv[2], argv[5], argv[7], selection, captured),
        "actual Composefs capture/drop factory");
    require(!wrongDigest, "wrong selected digest must terminate instead of returning");
    // Native ID changes clear the parent-death signal. The parent timeout owns
    // the complete transition; rearm the same parent after the factory returns.
    require(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == parent, "transition parent lifetime");
    ordinaryIdentity(uid, gid);
    require(sigprocmask(SIG_SETMASK, nullptr, &afterMask) == 0 && sameSignalMask(beforeMask, afterMask),
        "transition restores the original signal mask");
    require(captured && captured.identifier() == selection.generation.identifier &&
        captured.manifestDigest() == selection.generation.manifestDigest &&
        captured.imageVerityDigest() == selection.imageVerityDigest, "transition binds the selected generation");
    const size_t entries = captured.entryCount();
    require(entries >= 11 && entries <= maxEdges, "transition captured the complete bounded fixture");
    okay(captured.confinementStatus(), "transition capsule final confinement");
    const auto held = descriptors();
    std::vector<int> added;
    std::set_difference(held.begin(), held.end(), initial.begin(), initial.end(), std::back_inserter(added));
    require(held.size() == initial.size() + 1 && added.size() == 1, "transition retains one idle mounted root");
    const int root = added.front();
    require(fcntl(root, F_GETFD) & FD_CLOEXEC, "transition root is close-on-exec");
    for (const char* path : {argv[2], argv[5], argv[7]}) {
        int reopened = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (reopened >= 0) { close(reopened); throw std::runtime_error("ordinary transition actor reopened private source"); }
        require(errno == EACCES, "ordinary transition actor cannot reopen a private source");
    }
    require(setresuid(0, 0, 0) == -1 && errno == EPERM && setresgid(0, 0, 0) == -1 && errno == EPERM,
        "transition actor cannot reacquire native root");
    FilesystemAuthority authority;
    okay(FilesystemAuthority::constructComposefsInvestigation(std::move(captured), authority),
        "transition capsule joins shared authority");
    require(!captured && descriptors() == held, "transition authority consumes exact capsule without added idle FDs");
    printf("{\"ready\":true,\"host_pid\":%d,\"root_fd\":%d,\"root_fds\":[%d],\"retained_descriptors\":1,\"dumpable\":0,\"native_transition\":true}\n",
        hostPid(), root, root);
    fflush(stdout);
    struct pollfd request{STDIN_FILENO, POLLIN, 0};
    require(poll(&request, 1, 15000) == 1 && (request.revents & POLLIN), "bounded transition parent release wait");
    char release = 0;
    require(read(STDIN_FILENO, &release, 1) == 1 && release == 'G', "transition independent parent observation finished");
    ordinaryIdentity(uid, gid);
    policyAndPaths(authority, held.size(), 999, 888);
    descriptions(authority, held.size());
    require(descriptors() == held, "transition authority preserves one idle root after operations");
    require(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP &&
        ComposefsGeneration::activationStatus() == -EOPNOTSUPP, "transition remains dormant");
    okay(authority.close(), "retire transition authority");
    require(descriptors() == initial, "transition root and granted descriptors retire");
    ordinaryIdentity(uid, gid);
    printf("{\"passed\":true,\"observations\":{\"checks\":%u,\"entry_count\":%zu,\"descriptors_retired\":true,\"idle_backing_descriptors\":1,\"explicit_guest_policy_enforced\":true,\"shared_paths_and_descriptions\":true,\"native_transition_completed\":true,\"signal_mask_restored\":true,\"runtime_admitted\":false,\"production_startup\":false}}\n",
        checks, entries);
    return 0;
}

std::string descriptorTarget(int descriptor) {
    char path[64], target[128];
    const int written = snprintf(path, sizeof(path), "/proc/self/fd/%d", descriptor);
    require(written > 0 && static_cast<size_t>(written) < sizeof(path), "namespace descriptor path");
    const ssize_t count = readlink(path, target, sizeof(target));
    require(count > 0 && static_cast<size_t>(count) < sizeof(target), "namespace descriptor target");
    return {target, static_cast<size_t>(count)};
}

bool namespaceReservationHeld() {
    FD probe(open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC));
    require(probe.fd() >= 0, "open independent mount namespace reservation probe");
    errno = 0;
    if (flock(probe.fd(), LOCK_EX | LOCK_NB) == 0) {
        (void)flock(probe.fd(), LOCK_UN);
        return false;
    }
    return errno == EWOULDBLOCK || errno == EAGAIN;
}

void startupRelease(char expected) {
    struct pollfd request{STDIN_FILENO, POLLIN, 0};
    require(poll(&request, 1, 20000) == 1 && (request.revents & POLLIN), "bounded startup supervisor release wait");
    char command = 0;
    require(read(STDIN_FILENO, &command, 1) == 1 && command == expected, "ordered startup supervisor release");
}

StartupDirectories startupDirectoryFixture(const char* lowerPath, const char* prefixPath) {
    FD lower(open(lowerPath, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(lower.fd() >= 0, "pin protected legacy fixture lower before assembly");
    FD unmountedPrefix(open(prefixPath, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(unmountedPrefix.fd() >= 0, "pin legacy fixture mountpoint before assembly");
    FD fixtureRoot(openat(unmountedPrefix.fd(), "..", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(fixtureRoot.fd() >= 0 && mkdirat(fixtureRoot.fd(), "legacy-empty", 0700) == 0,
        "create fresh empty legacy fixture lower beside the mountpoint");
    FD empty(openat(fixtureRoot.fd(), "legacy-empty", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat emptyStatus{};
    require(empty.fd() >= 0 && fstat(empty.fd(), &emptyStatus) == 0 && S_ISDIR(emptyStatus.st_mode) &&
        emptyStatus.st_uid == 0 && emptyStatus.st_gid == 0 && !(emptyStatus.st_mode & 0077),
        "pin private root-owned empty legacy fixture lower");
    // Without an upper/work directory, OverlayFS needs at least two lower
    // layers. Keep the authored tree first and add only an empty bottom layer:
    // https://docs.kernel.org/filesystems/overlayfs.html#multiple-lower-layers
    const std::string options = "lowerdir=/proc/self/fd/" + std::to_string(lower.fd()) +
        ":/proc/self/fd/" + std::to_string(empty.fd());
    require(mount("overlay", prefixPath, "overlay", MS_RDONLY | MS_NOSUID | MS_NODEV, options.c_str()) == 0,
        "assemble minimal real legacy kernel overlay in existing instance namespace");
    FD prefix(open(prefixPath, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(prefix.fd() >= 0, "pin successfully assembled legacy fixture prefix");
    struct statfs filesystem{};
    constexpr auto mountFlags = ST_RDONLY | ST_NOSUID | ST_NODEV;
    require(fstatfs(prefix.fd(), &filesystem) == 0 && filesystem.f_type == OVERLAYFS_SUPER_MAGIC &&
        (filesystem.f_flags & mountFlags) == mountFlags,
        "assembled legacy fixture is readonly nosuid nodev OverlayFS");
    auto retained = StartupDirectories::captureRootKernelOverlay(lower.fd(), prefix.fd());
    require(retained.available() && retained.state() == StartupDirectories::State::Captured,
        "real startup directory owner retains the actual kernel lower and prefix");
    return retained;
}

std::vector<int> startupDirectoryDescriptors(const StartupDirectories& retained) {
    require(retained.available() && retained.installedLower() && retained.assembledPrefix(),
        "legacy startup directory owner remains populated");
    std::vector<int> result{retained.installedLower()->descriptor(), retained.assembledPrefix()->descriptor()};
    require(result[0] > 2 && result[1] > 2 && result[0] != result[1], "distinct retained legacy startup directories");
    for (int descriptor : result) {
        require((fcntl(descriptor, F_GETFD) & FD_CLOEXEC) && (fcntl(descriptor, F_GETFL) & O_PATH),
            "legacy startup references remain close-on-exec path capabilities");
    }
    return result;
}

struct StartupChild {
    pid_t pid = -1;
    int control = -1;
    ~StartupChild() {
        if (control >= 0) close(control);
        if (pid > 0) {
            kill(pid, SIGKILL);
            while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
        }
    }
    int finish(char command, int root = -1, int lower = -1, int prefix = -1) {
        struct { char operation; int roots[3]; } message{command, {root, lower, prefix}};
        require(send(control, &message, sizeof(message), MSG_NOSIGNAL) == sizeof(message), "release launchd-like child");
        struct pollfd request{control, POLLIN, 0};
        require(poll(&request, 1, 15000) == 1 && (request.revents & POLLIN), "bounded launchd-like child result wait");
        char answer = 0;
        require(recv(control, &answer, 1, 0) == 1 && answer == 'D', "launchd-like child completed expected control");
        int status = 0;
        pid_t waited;
        do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
        const pid_t expected = pid;
        if (waited == expected) pid = -1;
        require(waited == expected && WIFEXITED(status), "reap launchd-like child");
        close(control); control = -1;
        return WEXITSTATUS(status);
    }
};

[[noreturn]] void startupChild(int control, pid_t nativeParent, uid_t uid, gid_t gid,
    const struct stat& instanceNamespace, const char* const* paths) {
    try {
        alarm(55);
        // This clone is PID 1 in its own PID namespace and shares the already
        // established instance mount namespace, exactly like root-mode startup.
        require(getpid() == 1, "launchd-like child is namespace PID 1");
        drop(uid, gid, getppid());
        require(prctl(PR_SET_DUMPABLE, 1) == 0, "launchd-like child keeps ordinary dumpability");
        struct stat current{};
        require(stat("/proc/self/ns/mnt", &current) == 0 && current.st_dev == instanceNamespace.st_dev &&
            current.st_ino == instanceNamespace.st_ino, "launchd-like child shares existing instance mount namespace");
        require(descriptors() == std::vector<int>({0, 1, 2, control}), "launchd-like child inherits only its protocol socket");
        char ready = 'R';
        require(send(control, &ready, 1, MSG_NOSIGNAL) == 1, "launchd-like child readiness");
        char admitted = 0;
        require(recv(control, &admitted, 1, 0) == 1 && admitted == '.',
            "actual coordinator child guard sends the final readiness byte");
        struct { char operation; int roots[3]; } message{};
        require(recv(control, &message, sizeof(message), MSG_WAITALL) == sizeof(message), "launchd-like child waits for fixture checks");
        require(message.operation == 'G' || message.operation == 'X', "fixed child release or cancellation");
        if (message.operation == 'G') {
            for (size_t index = 0; index < 3; ++index) {
                const int reopened = open(paths[index], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                if (reopened >= 0) close(reopened);
                require(reopened < 0 && errno == EACCES, "launchd-like child cannot open protected source or mount");
            }
            for (int descriptor : message.roots) {
                require(descriptor > 2, "parent identifies protected generation and retained legacy roots");
                const auto rootPath = std::string("/proc/") + std::to_string(nativeParent) + "/fd/" + std::to_string(descriptor);
                const int reopened = open(rootPath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                if (reopened >= 0) close(reopened);
                require(reopened < 0 && errno == EACCES, "launchd-like child cannot recover any parent root capability");
            }
        }
        char done = 'D';
        require(send(control, &done, 1, MSG_NOSIGNAL) == 1, "launchd-like child result");
        close(control);
        _exit(0);
    } catch (const std::exception& error) {
        fprintf(stderr, "FAIL Composefs startup child: %s (errno=%d)\n", error.what(), errno);
        _exit(1);
    }
}

int startupOwner(int argc, char** argv) {
    const std::vector<std::string> modes{"--helper-failure", "--capture-failure", "--parent-kill",
        "--namespace-pin", "--unprotected-helper", "--unprotected-ancestry", "--runtime-mismatch",
        "--selection-mismatch", "--helper-timeout", "--helper-parent-kill", "--missing-selection",
        "--malformed-selection", "--launcher-mismatch", "--helper-hash-mismatch", "--stale-selection"};
    require(argc == 13 || (argc == 14 && std::find(modes.begin(), modes.end(), argv[13]) != modes.end()),
        "fixed coordinator startup fixture argument count");
    const std::string mode = argc == 14 ? argv[13] : "normal";
    const bool factoryRefusal = mode == "--unprotected-helper" || mode == "--unprotected-ancestry" ||
        mode == "--runtime-mismatch" || mode == "--selection-mismatch" || mode == "--missing-selection" ||
        mode == "--malformed-selection" || mode == "--launcher-mismatch" || mode == "--helper-hash-mismatch" ||
        mode == "--stale-selection";
    const auto uid = ordinaryId(argv[8]), gid = ordinaryId(argv[9]);
    auto selection = selected(argv[3], argv[4], argv[6], uid, gid);
    for (int index : {2, 5, 7, 10, 11, 12}) require(argv[index][0] == '/', "absolute fixed startup fixture input");
    require(!getuid() && !geteuid() && !getgid() && !getegid(), "startup owner begins as native root");
    // Match the launcher's inherited supplementary groups independently of
    // the installation record. The real child inherits this kernel snapshot.
    require(setgroups(1, &gid) == 0, "author native launcher group fixture before clone");
    const pid_t supervisor = getppid(), nativeParent = hostPid();
    require(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == supervisor && prctl(PR_SET_DUMPABLE, 0) == 0,
        "empty startup owner initial confinement");
    const auto streams = descriptors();
    require(streams == std::vector<int>({0, 1, 2}), "startup owner inherits only supervisor streams");
    struct stat instanceNamespace{};
    require(stat("/proc/self/ns/mnt", &instanceNamespace) == 0, "observe existing instance mount namespace without retaining it");
    auto startupDirectories = startupDirectoryFixture(argv[11], argv[12]);
    const auto legacy = startupDirectoryDescriptors(startupDirectories);
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0, "launchd-like startup handshake");
    StartupChild child;
    child.control = sockets[0];
    const pid_t cloned = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, nullptr, nullptr, nullptr, 0);
    require(cloned >= 0, "clone launchd-like PID namespace without new mount namespace");
    if (!cloned) {
        close(sockets[0]);
        startupDirectories.reset(); // Match main: launchd never inherits these references.
        const char* paths[]{argv[2], argv[5], argv[7]};
        startupChild(sockets[1], nativeParent, uid, gid, instanceNamespace, paths);
    }
    child.pid = cloned;
    close(sockets[1]);
    struct pollfd childReady{child.control, POLLIN, 0};
    char ready = 0;
    require(poll(&childReady, 1, 15000) == 1 && (childReady.revents & POLLIN) &&
        recv(child.control, &ready, 1, 0) == 1 && ready == 'R', "ordinary launchd-like child is waiting before mount");
    const auto initial = descriptors();
    auto expectedInitial = streams;
    expectedInitial.insert(expectedInitial.end(), legacy.begin(), legacy.end());
    expectedInitial.push_back(child.control);
    std::sort(expectedInitial.begin(), expectedInitial.end());
    require(initial == expectedInitial, "parent retains only child handshake and real startup directory owners before mount");
    printf("{\"phase\":\"instance\",\"host_pid\":%d,\"launchd_pid\":%d,\"launchd_waiting\":true,\"protocol_fds\":[%d],\"child_control_fd\":%d,\"startup_directory_fds\":[%d,%d],\"real_startup_directories\":true}\n",
        nativeParent, cloned, child.control, sockets[1], legacy[0], legacy[1]);
    fflush(stdout);
    startupRelease('M');
    StartupComposefsChild childGuard;
    okay(StartupComposefsChild::adopt(cloned, child.control, childGuard), "actual startup child lifetime adoption");
    child.pid = -1; // The real guard is now the sole pre-readiness child owner.
    const auto guarded = descriptors();
    std::vector<int> childGuardDescriptors;
    std::set_difference(guarded.begin(), guarded.end(), initial.begin(), initial.end(), std::back_inserter(childGuardDescriptors));
    require(childGuardDescriptors.size() == 1 && (fcntl(childGuardDescriptors.front(), F_GETFD) & FD_CLOEXEC),
        "actual child lifetime guard owns one close-on-exec pidfd");
    int groupCount = getgroups(0, nullptr);
    require(groupCount >= 0 && groupCount <= 65536, "bounded current launcher group count");
    std::vector<gid_t> launcherGroups(groupCount);
    require(getgroups(groupCount, launcherGroups.data()) == groupCount,
        "capture current native launcher supplementary groups");
    std::sort(launcherGroups.begin(), launcherGroups.end());
    require(launcherGroups == selection.finalGroups, "observed launcher groups match explicit fixture expectation");
    StartupComposefsRequest request;
    int requestError = StartupComposefsRequest::installedSelection(argv[10], uid, gid, launcherGroups, request);
    Records::Domain imageDomain{};
    if (!requestError) {
        okay(request.installedImageDomain(imageDomain), "bind mount domain to installed image before drop");
        require(imageDomain.volume != Records::VolumeId{} && imageDomain.generation != Records::GenerationId{},
            "mount domain carries the selected volume and scoped generation");
    }
    if (mode == "--stale-selection") {
        okay(requestError, "read protected selector before exact inode replacement control");
        const std::string record = std::string(argv[10]) + "/selection.json";
        const std::string replacement = std::string(argv[10]) + "/selection.next";
        require(rename(replacement.c_str(), record.c_str()) == 0,
            "replace selected record with an independently authored identical-byte inode");
        Records::Domain stale{};
        require(request.installedImageDomain(stale) == -ESTALE && stale.volume == Records::VolumeId{},
            "replaced selector cannot supply a new mount domain");
        StartupComposefsGeneration refused;
        requestError = StartupComposefsCoordinator::prepare(std::move(request), childGuard, refused);
        require(requestError == -ESTALE && !request && !refused && !childGuard,
            "changed selector identity refuses before helper and retires request and child");
    }
    if (factoryRefusal) {
        require(requestError < 0 && !request, "protected installed request refuses the selected malformed boundary");
        childGuard.retire();
        errno = 0;
        require(waitpid(cloned, nullptr, WNOHANG) < 0 && errno == ECHILD, "refused installation's waiting child is already reaped");
        close(child.control); child.control = -1;
        startupDirectories.reset();
        require(descriptors() == streams && !getuid() && !geteuid() && prctl(PR_GET_DUMPABLE) == 0,
            "installation refusal retires sources without entering capture");
        printf("{\"phase\":\"installation-refused\",\"error\":%d,\"child_reaped\":true,\"descriptors_retired\":true,\"capture_entered\":false,\"helper_started\":false,\"startup_coordinator_joined\":true,\"installed_selector_joined\":true,\"selector_invoked\":true,\"selector_record_replaced\":%s}\n", requestError,
            mode == "--stale-selection" ? "true" : "false");
        return 72;
    }
    okay(requestError, "actual protected installed selection record request");
    sigset_t block{}, beforeMask{}, afterMask{};
    require(sigemptyset(&block) == 0 && sigaddset(&block, SIGUSR1) == 0 &&
        sigprocmask(SIG_BLOCK, &block, nullptr) == 0 && sigprocmask(SIG_SETMASK, nullptr, &beforeMask) == 0,
        "startup begins native transition with nonempty signal mask");
    StartupComposefsGeneration prepared;
    okay(StartupComposefsCoordinator::prepare(std::move(request), childGuard, prepared),
        "actual protected helper coordinator and typed capture/drop");
    require(mode != "--capture-failure" && mode != "--helper-failure" && mode != "--helper-timeout" &&
        mode != "--helper-parent-kill", "deliberate startup failure cannot publish a completed owner");
    require(request.installedImageDomain(imageDomain) == -EPERM, "consumed request cannot reissue a mount domain");
    require(!request && startupDirectoryDescriptors(startupDirectories) == legacy,
        "coordinator consumes installation pins and preserves real startup directory references");
    require(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == supervisor, "ordinary startup parent lifetime");
    ordinaryIdentity(uid, gid);
    require(sigprocmask(SIG_SETMASK, nullptr, &afterMask) == 0 && sameSignalMask(beforeMask, afterMask), "startup signal mask restored");
    struct stat afterNamespace{};
    require(stat("/proc/self/ns/mnt", &afterNamespace) == 0 && afterNamespace.st_dev == instanceNamespace.st_dev &&
        afterNamespace.st_ino == instanceNamespace.st_ino, "helper and capture preserve existing instance namespace");
    const ComposefsGeneration* visible = nullptr;
    okay(prepared.get(visible), "completed startup owner current confinement");
    require(visible && visible->identifier() == selection.generation.identifier &&
        visible->manifestDigest() == selection.generation.manifestDigest &&
        visible->imageVerityDigest() == selection.imageVerityDigest, "startup owner retains exact independent selection");
    const size_t entries = visible->entryCount();
    const auto held = descriptors();
    std::vector<int> added;
    std::set_difference(held.begin(), held.end(), guarded.begin(), guarded.end(), std::back_inserter(added));
    require(held.size() == guarded.size() + 1 && added.size() == 1 && (fcntl(added.front(), F_GETFD) & FD_CLOEXEC),
        "startup retains one close-on-exec root beyond its child handshake");
    const int root = added.front();
    std::optional<StartupFilesystem> filesystem(std::in_place, std::move(startupDirectories),
        StartupProtectedGeneration(), std::move(prepared), "/nonexistent-legacy-catalog-must-not-be-opened", &childGuard);
    require(!prepared && filesystem->source() == StartupFilesystem::Source::Composefs &&
        filesystem->legacyDeclarations().state() == InstallationDeclarations::State::Empty,
        "actual pre-worker owner consumes selected policy without opening legacy declarations");
    okay(filesystem->status(), "selected startup filesystem validates shared confinement");
    require(startupDirectoryDescriptors(filesystem->directories()) == legacy,
        "selected owner preserves exact separate legacy directory references");
    const int initialProcessDescriptor = Server::initialProcessDescriptor(*filesystem);
    const auto afterFilesystem = descriptors();
    std::vector<int> filesystemAdded;
    std::set_difference(afterFilesystem.begin(), afterFilesystem.end(), held.begin(), held.end(),
        std::back_inserter(filesystemAdded));
    std::vector<int> namespaceReservationFds;
    for (int descriptor : filesystemAdded)
        if (descriptorTarget(descriptor).rfind("mnt:[", 0) == 0)
            namespaceReservationFds.push_back(descriptor);
    require(initialProcessDescriptor > 2 && filesystemAdded.size() == 2 &&
        namespaceReservationFds.size() == 1,
        "selected owner adds only its original child pidfd and one namespace reservation");
    const int namespaceReservationDescriptor = namespaceReservationFds.front();
    struct stat reservationIdentity{}, currentNamespace{};
    struct statfs reservationFilesystem{};
    require((fcntl(initialProcessDescriptor, F_GETFD) & FD_CLOEXEC) &&
        (fcntl(namespaceReservationDescriptor, F_GETFD) & FD_CLOEXEC) &&
        fstat(namespaceReservationDescriptor, &reservationIdentity) == 0 &&
        fstatfs(namespaceReservationDescriptor, &reservationFilesystem) == 0 &&
        stat("/proc/self/ns/mnt", &currentNamespace) == 0 &&
        reservationFilesystem.f_type == NSFS_MAGIC &&
        reservationIdentity.st_dev == currentNamespace.st_dev &&
        reservationIdentity.st_ino == currentNamespace.st_ino && namespaceReservationHeld(),
        "retained close-on-exec reservation pins this mount namespace and excludes another owner");
    auto expectedOwned = held;
    expectedOwned.push_back(initialProcessDescriptor);
    expectedOwned.push_back(namespaceReservationDescriptor);
    std::sort(expectedOwned.begin(), expectedOwned.end());
    require(afterFilesystem == expectedOwned,
        "selected owner retains exactly the backing root, original child pidfd and namespace reservation");
    okay(Server::initialProcessStatus(*filesystem, cloned), "exact original waiting child remains admissible");
    require(Server::initialProcessStatus(*filesystem, getpid()) == -EPERM,
        "server process cannot substitute for the retained initial child");
    FilesystemAuthority authority = Server::authority(*filesystem);
    printf("{\"ready\":true,\"host_pid\":%d,\"root_fd\":%d,\"root_fds\":[%d],\"retained_descriptors\":1,\"dumpable\":0,\"native_transition\":true,\"startup_owner\":true,\"typed_handoff_completed\":true,\"startup_owner_consumed\":true,\"startup_coordinator_joined\":true,\"installed_selector_joined\":true,\"selector_invoked\":true,\"strict_helper_policy_enforced\":true,\"startup_filesystem_prepared\":true,\"legacy_declarations_unused\":true,\"launchd_pid\":%d,\"launchd_waiting\":true,\"protocol_fds\":[%d],\"startup_directory_fds\":[%d,%d],\"child_guard_fds\":[%d],\"startup_process_fds\":[%d]}\n",
        nativeParent, root, root, cloned, child.control, legacy[0], legacy[1], childGuardDescriptors.front(), initialProcessDescriptor);
    fflush(stdout);
    startupRelease('G');
    okay(childGuard.allowReady(), "actual coordinator child guard final readiness release");
    child.pid = cloned; // Readiness transferred ownership; the fixture now waits for its checks.
    const int childStatus = child.finish('G', root, legacy[0], legacy[1]);
    require(childStatus == 0, "released launchd-like child is denied protected paths and parent descriptor");
    const auto active = descriptors();
    require(active.size() == streams.size() + 5,
        "selected root, original child pidfd, namespace reservation and real startup directories remain after child retirement");
    require(Server::initialProcessStatus(*filesystem, cloned) == -ESRCH,
        "retired original child cannot authorize a new process attachment");
    okay(filesystem->status(), "child retirement does not invalidate retained image authority");
    policyAndPaths(authority, active.size(), 999, 888);
    descriptions(authority, active.size());
    {
        PathContext context;
        okay(PathContext::create(authority, context), "startup lazy payload context");
        RecordedReference unique;
        okay(PathResolver(context).open("/data/a-only", credentials(0, 0), DataAccess::Read, PathFinalSymlink::Follow, unique),
            "first post-GC startup unique payload grant");
        std::vector<uint8_t> content;
        okay(authority.read(unique, 0, 32, content), "post-GC startup unique payload read");
        DeclarationGeneration expectedPrefix{};
        // First 32 bytes of the authored SHAKE-256 fixture, independently of
        // the mount and repository: "darling-composefs-a-only-v1".
        require(digest("a1147f814db04b0a77bebb2e65b7f5d65e642b2f7a8027e5778972c6b5f5c406", expectedPrefix) &&
            content == std::vector<uint8_t>(expectedPrefix.begin(), expectedPrefix.end()),
            "startup unique payload retains exact authored bytes after live collection");
    }
    require(descriptors() == active && FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP &&
        ComposefsGeneration::activationStatus() == -EOPNOTSUPP, "startup owner remains dormant with one idle root");
    require(authority.close() == -EBUSY, "selected owner keeps its exact path context alive");
    filesystem.reset();
    okay(authority.close(), "retire startup capability while mount remains instance-owned");
    require(!namespaceReservationHeld(), "closing the final authority releases its mount-namespace reservation");
    require(descriptors() == streams, "startup capability and child protocol descriptors retire");
    ordinaryIdentity(uid, gid);
    printf("{\"passed\":true,\"observations\":{\"checks\":%u,\"entry_count\":%zu,\"descriptors_retired\":true,\"idle_backing_descriptors\":1,\"explicit_guest_policy_enforced\":true,\"shared_paths_and_descriptions\":true,\"native_transition_completed\":true,\"signal_mask_restored\":true,\"typed_handoff_completed\":true,\"startup_owner_consumed\":true,\"startup_filesystem_prepared\":true,\"legacy_declarations_unused\":true,\"initial_process_lifetime_verified\":true,\"namespace_reservation_exclusive\":true,\"child_reaped\":true,\"child_status\":0,\"launchd_access_denied\":true,\"instance_mount_namespace_preserved\":true,\"startup_coordinator_joined\":true,\"installed_selector_joined\":true,\"selector_invoked\":true,\"real_startup_directories_preserved\":true,\"coordinator_ready_guard_completed\":true,\"runtime_admitted\":false,\"production_startup\":false}}\n", checks, entries);
    return 0;
}

int native(int argc, char** argv) {
    require(argc >= 15, "two-image native argument count");
    bool withdrawal = false;
    const char* alternateDirectory = nullptr;
    const char* alternateManifest = nullptr;
    for (int index = 15; index < argc; ++index) {
        if (!strcmp(argv[index], "--confinement-loss") && !withdrawal) withdrawal = true;
        else if (!strcmp(argv[index], "--policy-only") && !alternateDirectory && index + 2 < argc) {
            alternateDirectory = argv[++index]; alternateManifest = argv[++index];
        } else require(false, "fixed optional native arguments");
    }
    const auto uid = ordinaryId(argv[13]), gid = ordinaryId(argv[14]);
    std::array<ComposefsGenerationSelection, 2> selection{
        selected(argv[2], argv[3], argv[5], uid, gid), selected(argv[8], argv[9], argv[11], uid, gid)};
    require(selection[0].generation.identifier == selection[1].generation.identifier &&
        selection[0].generation.manifestDigest != selection[1].generation.manifestDigest &&
        selection[0].imageVerityDigest != selection[1].imageVerityDigest,
        "two explicit selections deliberately reuse publisher ID while changing policy and image");
    require(getuid() == 0 && geteuid() == 0 && getgid() == 0 && getegid() == 0, "native root capture context");
    const pid_t parent = getppid();
    require(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == parent && prctl(PR_SET_DUMPABLE, 0) == 0,
        "nondumpable native capture process");
    const auto initial = descriptors();
    require(initial == std::vector<int>({0, 1, 2}), "native fixture inherits only protocol streams");
    std::array<ComposefsGeneration, 2> captured;
    std::array<int, 2> roots{};
    std::array<size_t, 2> entries{};
    for (size_t index = 0; index < captured.size(); ++index) {
        const auto before = descriptors();
        const size_t base = index * 6 + 1;
        capture(argv[base], argv[base + 3], argv[base + 5], selection[index], index == 0, captured[index]);
        entries[index] = captured[index].entryCount();
        const auto after = descriptors();
        std::vector<int> added;
        std::set_difference(after.begin(), after.end(), before.begin(), before.end(), std::back_inserter(added));
        require(added.size() == 1 && after.size() == before.size() + 1, "capture closes borrowed inputs and retains only its root");
        roots[index] = added.front();
    }
    ComposefsGeneration alternate;
    if (alternateDirectory) {
        const auto changed = selected(argv[2], alternateManifest, argv[5], uid, gid);
        require(changed.generation.manifestDigest != selection[0].generation.manifestDigest, "alternate policy actually differs");
        capture(alternateDirectory, argv[4], argv[6], changed, false, alternate);
    }
    drop(uid, gid, parent);
    std::array<FilesystemAuthority, 2> authority;
    for (size_t index = 0; index < captured.size(); ++index) {
        okay(captured[index].confinementStatus(), "post-drop typed confinement");
        okay(FilesystemAuthority::constructComposefsInvestigation(std::move(captured[index]), authority[index]), "typed authority join");
        require(!captured[index], "join consumes exact capture");
        int direct = open(argv[index * 6 + 6], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (direct >= 0) { close(direct); throw std::runtime_error("ordinary actor reopened private mount path"); }
        require(errno == EACCES, "ordinary direct native mount path is denied");
    }
    if (alternate) {
        FilesystemAuthority alternateAuthority;
        okay(FilesystemAuthority::constructComposefsInvestigation(std::move(alternate), alternateAuthority), "same image alternate policy join");
        policyIsolation(authority[0], alternateAuthority);
        okay(alternateAuthority.close(), "retire alternate policy before native readiness");
    }
    const auto held = descriptors();
    require(held.size() == initial.size() + 2, "exactly one idle root for each of two selected generations");
    for (int root : roots) {
        struct stat state{};
        require(fstat(root, &state) == 0 && S_ISDIR(state.st_mode) && (fcntl(root, F_GETFD) & FD_CLOEXEC),
            "retained capabilities are close-on-exec roots");
        FD config(openat(root, "private/config", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
        require(config.fd() >= 0, "ordinary native capability can read the guest mode-zero projection");
    }
    require(setresuid(0, 0, 0) == -1 && errno == EPERM && setresgid(0, 0, 0) == -1 && errno == EPERM,
        "ordinary actor cannot reacquire native root");
    printf("{\"ready\":true,\"host_pid\":%d,\"root_fd\":%d,\"root_fds\":[%d,%d],\"retained_descriptors\":2,\"dumpable\":0}\n",
        hostPid(), roots[0], roots[0], roots[1]);
    fflush(stdout);
    struct pollfd request{STDIN_FILENO, POLLIN, 0};
    require(poll(&request, 1, 15000) == 1 && (request.revents & POLLIN), "bounded parent release wait");
    char release = 0;
    require(read(STDIN_FILENO, &release, 1) == 1 && release == 'G', "parent completed independent actor observation");
    ordinaryIdentity(uid, gid);
    if (withdrawal) {
        confinementLoss(authority[0]);
        authority[0] = FilesystemAuthority(); authority[1] = FilesystemAuthority();
        require(descriptors() == initial, "all roots and data descriptors retire after confinement withdrawal");
        printf("{\"passed\":true,\"observations\":{\"checks\":%u,\"confinement_loss_refused\":true,\"sticky_withdrawal\":true,\"descriptors_retired\":true,\"runtime_admitted\":false}}\n", checks);
        return 0;
    }
    for (size_t index = 0; index < authority.size(); ++index) {
        policyAndPaths(authority[index], held.size(), index ? 1000 : 999, index ? 889 : 888);
        descriptions(authority[index], held.size());
        require(descriptors() == held, "shared operations preserve two constant idle root descriptors");
    }
    const bool collided = generationIsolation(authority[0], authority[1], held.size());
    require(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP && ComposefsGeneration::activationStatus() == -EOPNOTSUPP,
        "production admission remains unavailable");
    okay(authority[1].close(), "close final selected generation");
    require(descriptors() == initial, "all selected and retired generation capabilities close");
    ordinaryIdentity(uid, gid);
    printf("{\"passed\":true,\"observations\":{\"checks\":%u,\"entry_counts\":[%zu,%zu],\"descriptors_retired\":true,\"idle_backing_descriptors\":2,\"explicit_guest_policy_enforced\":true,\"shared_paths_and_descriptions\":true,\"cross_generation_refused\":true,\"native_fid_collision_observed\":%s,\"policy_only_isolation\":%s,\"old_description_lifetime\":true,\"runtime_admitted\":false}}\n",
        checks, entries[0], entries[1], collided ? "true" : "false", alternateDirectory ? "true" : "false");
    return 0;
}
}

int main(int argc, char** argv) {
    alarm(60);
    try {
        if (argc == 2 && !strcmp(argv[1], "--ordinary-refusal")) return ordinaryRefusal();
        if (argc > 1 && !strcmp(argv[1], "--native-transition")) return nativeTransition(argc, argv);
        if (argc > 1 && !strcmp(argv[1], "--startup-owner")) return startupOwner(argc, argv);
        return native(argc, argv);
    } catch (const std::exception& error) {
        fprintf(stderr, "FAIL Composefs authority component: %s (errno=%d)\n", error.what(), errno);
        return 1;
    }
}
