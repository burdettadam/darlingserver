// Two actual Composefs captures share the existing authority/path/description
// behavior. This fixture supplies no guest syscall attachment or admission.
#include "immutable_authority_test_support.hpp"
#include <darlingserver/startup-composefs-generation.hpp>
#include <sched.h>
#include <sys/socket.h>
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

void startupRelease(char expected) {
    struct pollfd request{STDIN_FILENO, POLLIN, 0};
    require(poll(&request, 1, 20000) == 1 && (request.revents & POLLIN), "bounded startup supervisor release wait");
    char command = 0;
    require(read(STDIN_FILENO, &command, 1) == 1 && command == expected, "ordered startup supervisor release");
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
    int finish(char command, int root = -1) {
        struct { char operation; int root; } message{command, root};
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
        struct { char operation; int root; } message{};
        require(recv(control, &message, sizeof(message), 0) == sizeof(message), "launchd-like child waits for parent");
        require(message.operation == 'G' || message.operation == 'X', "fixed child release or cancellation");
        if (message.operation == 'G') {
            for (size_t index = 0; index < 3; ++index) {
                const int reopened = open(paths[index], O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                if (reopened >= 0) close(reopened);
                require(reopened < 0 && errno == EACCES, "launchd-like child cannot open protected source or mount");
            }
            const auto rootPath = std::string("/proc/") + std::to_string(nativeParent) + "/fd/" + std::to_string(message.root);
            const int reopened = open(rootPath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (reopened >= 0) close(reopened);
            require(reopened < 0 && errno == EACCES, "launchd-like child cannot recover parent root capability");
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

struct StartupHelperResult { int status; std::string json; };

StartupHelperResult startupHelper(const char* helper, const char* repository, const char* selectedDigest,
    const char* target, const char* trace, int childControl) {
    int streams[2];
    require(pipe2(streams, O_CLOEXEC) == 0, "mount helper result pipe");
    const pid_t parent = getpid();
    const pid_t child = fork();
    require(child >= 0, "fork fixed mount helper before capture");
    if (!child) {
        close(streams[0]); close(childControl);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent || dup2(streams[1], STDOUT_FILENO) < 0) _exit(127);
        close(streams[1]);
        // Diagnostic tracing is confined to this test-only fixed helper.
        // PTRACE_O_EXITKILL prevents an abruptly retired tracer from leaving a
        // privileged mount helper alive. Parent capture/drop is never traced.
        const char* arguments[]{"/usr/bin/strace", "--kill-on-exit", "-qq", "-f", "-s", "256", "-e",
            "trace=fsopen,fsconfig,fsmount,move_mount,open_tree,mount_setattr,flock,close", "-o", trace,
            "/opt/composefs-runtime/ld-linux-x86-64.so.2", "--library-path", "/opt/composefs-runtime",
            helper, "mount", repository, selectedDigest, target, nullptr};
        const char* environment[]{"PATH=/usr/bin:/bin", "LC_ALL=C", "LANG=C", nullptr};
        execve(arguments[0], const_cast<char* const*>(arguments), const_cast<char* const*>(environment));
        _exit(127);
    }
    close(streams[1]);
    StartupChild lifetime;
    lifetime.pid = child; lifetime.control = streams[0];
    std::string output;
    for (;;) {
        struct pollfd request{streams[0], POLLIN, 0};
        require(poll(&request, 1, 20000) == 1 && (request.revents & (POLLIN | POLLHUP)), "bounded fixed mount helper result wait");
        char buffer[4096];
        const ssize_t length = read(streams[0], buffer, sizeof(buffer));
        if (length < 0 && errno == EINTR) continue;
        require(length >= 0, "fixed mount helper result read");
        if (!length) break;
        require(output.size() + static_cast<size_t>(length) <= 65536, "bounded fixed mount helper JSON");
        output.append(buffer, static_cast<size_t>(length));
    }
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited == child) lifetime.pid = -1;
    require(waited == child && WIFEXITED(status), "reap fixed mount helper and tracer");
    require(!output.empty() && output.back() == '\n', "mount helper emits one complete JSON event");
    output.pop_back();
    require(!output.empty() && output.front() == '{' && output.back() == '}' && output.find('\n') == std::string::npos,
        "mount helper emits one bounded JSON object for independent validation");
    return {WEXITSTATUS(status), std::move(output)};
}

int startupOwner(int argc, char** argv) {
    require(argc == 13 || (argc == 14 && (!strcmp(argv[13], "--helper-failure") || !strcmp(argv[13], "--wrong-image-digest"))),
        "fixed startup owner argument count");
    const bool helperFailure = argc == 14 && !strcmp(argv[13], "--helper-failure");
    const bool wrongDigest = argc == 14 && !strcmp(argv[13], "--wrong-image-digest");
    const auto uid = ordinaryId(argv[8]), gid = ordinaryId(argv[9]);
    auto selection = selected(argv[3], argv[4], argv[6], uid, gid);
    for (int index : {2, 5, 7, 10, 11, 12}) require(argv[index][0] == '/', "absolute fixed startup fixture input");
    require(!getuid() && !geteuid() && !getgid() && !getegid(), "startup owner begins as native root");
    const pid_t supervisor = getppid(), nativeParent = hostPid();
    require(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == supervisor && prctl(PR_SET_DUMPABLE, 0) == 0,
        "empty startup owner initial confinement");
    const auto streams = descriptors();
    require(streams == std::vector<int>({0, 1, 2}), "startup owner inherits only supervisor streams");
    struct stat instanceNamespace{};
    require(stat("/proc/self/ns/mnt", &instanceNamespace) == 0, "observe existing instance mount namespace without retaining it");
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) == 0, "launchd-like startup handshake");
    StartupChild child;
    child.control = sockets[0];
    const pid_t cloned = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, nullptr, nullptr, nullptr, 0);
    require(cloned >= 0, "clone launchd-like PID namespace without new mount namespace");
    if (!cloned) {
        close(sockets[0]);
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
    require(initial == std::vector<int>({0, 1, 2, child.control}), "parent retains only child handshake before mount");
    printf("{\"phase\":\"instance\",\"host_pid\":%d,\"launchd_pid\":%d,\"launchd_waiting\":true,\"protocol_fds\":[%d],\"child_control_fd\":%d}\n",
        nativeParent, child.pid, child.control, sockets[1]);
    fflush(stdout);
    startupRelease('M');
    const std::string absentDigest(64, '0');
    auto helper = startupHelper(argv[10], argv[11], helperFailure ? absentDigest.c_str() : argv[6], argv[7], argv[12], child.control);
    require(descriptors() == initial, "all helper transport and source descriptors are retired before capture");
    if (helperFailure) {
        require(helper.status == 2, "fixed helper refuses the deliberately absent image");
        const int childStatus = child.finish('X');
        require(childStatus == 0 && descriptors() == streams, "helper refusal cancels and reaps waiting launchd-like child");
        printf("{\"phase\":\"helper-refused\",\"helper_reaped\":true,\"helper_returncode\":2,\"helper\":%s,\"child_reaped\":true,\"child_status\":0}\n", helper.json.c_str());
        return 72;
    }
    require(helper.status == 0, "fixed upstream mount helper succeeds");
    printf("{\"phase\":\"mounted\",\"helper\":%s,\"helper_reaped\":true}\n", helper.json.c_str());
    fflush(stdout);
    // Only the independent supervisor checks source-FD-only mount transport.
    // The production owner has no caller-supplied callback or tracing permit.
    startupRelease('C');
    sigset_t block{}, beforeMask{}, afterMask{};
    require(sigemptyset(&block) == 0 && sigaddset(&block, SIGUSR1) == 0 &&
        sigprocmask(SIG_BLOCK, &block, nullptr) == 0 && sigprocmask(SIG_SETMASK, nullptr, &beforeMask) == 0,
        "startup begins native transition with nonempty signal mask");
    if (wrongDigest) selection.imageVerityDigest[0] ^= 1;
    StartupComposefsGeneration prepared;
    okay(StartupComposefsGeneration::captureAndDrop(argv[2], argv[5], argv[7], selection, prepared), "actual typed startup capture/drop");
    require(!wrongDigest, "wrong startup image digest terminates before readiness");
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
    std::set_difference(held.begin(), held.end(), initial.begin(), initial.end(), std::back_inserter(added));
    require(held.size() == initial.size() + 1 && added.size() == 1 && (fcntl(added.front(), F_GETFD) & FD_CLOEXEC),
        "startup retains one close-on-exec root beyond its child handshake");
    const int root = added.front();
    auto checked = Server::take(std::move(prepared));
    require(!prepared && checked && checked.get(visible) == 0 && visible, "exact pre-worker typed owner transfer");
    FilesystemAuthority authority;
    okay(std::move(checked).consumeForInvestigation(authority), "completed startup owner joins shared immutable authority");
    require(!checked && descriptors() == held, "startup owner consumed without opening additional backing descriptors");
    printf("{\"ready\":true,\"host_pid\":%d,\"root_fd\":%d,\"root_fds\":[%d],\"retained_descriptors\":1,\"dumpable\":0,\"native_transition\":true,\"startup_owner\":true,\"typed_handoff_completed\":true,\"startup_owner_consumed\":true,\"launchd_pid\":%d,\"launchd_waiting\":true,\"protocol_fds\":[%d]}\n",
        nativeParent, root, root, child.pid, child.control);
    fflush(stdout);
    startupRelease('G');
    const int childStatus = child.finish('G', root);
    require(childStatus == 0, "released launchd-like child is denied protected paths and parent descriptor");
    const auto active = descriptors();
    require(active.size() == streams.size() + 1, "only selected root remains after child retirement");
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
    okay(authority.close(), "retire startup capability while mount remains instance-owned");
    require(descriptors() == streams, "startup capability and child protocol descriptors retire");
    ordinaryIdentity(uid, gid);
    printf("{\"passed\":true,\"observations\":{\"checks\":%u,\"entry_count\":%zu,\"descriptors_retired\":true,\"idle_backing_descriptors\":1,\"explicit_guest_policy_enforced\":true,\"shared_paths_and_descriptions\":true,\"native_transition_completed\":true,\"signal_mask_restored\":true,\"typed_handoff_completed\":true,\"startup_owner_consumed\":true,\"child_reaped\":true,\"child_status\":0,\"launchd_access_denied\":true,\"instance_mount_namespace_preserved\":true,\"runtime_admitted\":false,\"production_startup\":false}}\n", checks, entries);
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
