// Two actual Composefs captures share the existing authority/path/description
// behavior. This fixture supplies no guest syscall attachment or admission.
#include "immutable_authority_test_support.hpp"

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
    require(getresuid(&usersAfter[0], &usersAfter[1], &usersAfter[2]) == 0 &&
        getresgid(&groupsAfter[0], &groupsAfter[1], &groupsAfter[2]) == 0 &&
        sigprocmask(SIG_SETMASK, nullptr, &maskAfter) == 0 && usersBefore == usersAfter && groupsBefore == groupsAfter &&
        sameSignalMask(maskBefore, maskAfter) && descriptors() == before && prctl(PR_GET_DUMPABLE) == dumpable &&
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == noNewPrivileges,
        "ordinary transition refusal preserves all observed native state");
    for (const char* path : {"relative", "/a/../b", "/a//b", "/a/"}) {
        require(ComposefsGeneration::captureAndDrop(path, "/image", "/mounted", selection, output) == -EINVAL &&
            !output && descriptors() == before, "invalid source path refuses before native transition");
    }
    auto invalid = selection;
    invalid.finalGroups = {2, 1};
    require(ComposefsGeneration::captureAndDrop("/policy", "/image", "/mounted", invalid, output) == -EINVAL && !output,
        "unordered native group policy refuses before native transition");
    puts("{\"passed\":true,\"ordinary_capture_refused\":true,\"native_transition_refused\":true,\"runtime_admitted\":false}");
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
        return native(argc, argv);
    } catch (const std::exception& error) {
        fprintf(stderr, "FAIL Composefs authority component: %s (errno=%d)\n", error.what(), errno);
        return 1;
    }
}
