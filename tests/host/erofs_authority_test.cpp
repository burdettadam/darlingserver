// Actual EROFS capture and native transition; common authority/path/description
// controls also exercise the distinct Composefs binding. Linux component only.
#include "immutable_authority_test_support.hpp"

namespace {
ErofsGenerationSelection selected(const char* id, const char* manifest, const char* image, uint32_t uid, uint32_t gid) {
    ErofsGenerationSelection result;
    result.generation.identifier = id;
    require(result.generation.identifier.size() == 32 && std::all_of(result.generation.identifier.begin(),
        result.generation.identifier.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }), "generation identifier syntax");
    require(digest(manifest, result.generation.manifestDigest) && digest(image, result.imageDigest), "selection digest syntax");
    result.volume.fill(0); result.volume[0] = 0xa7; result.volume.back() = 0x31;
    result.finalUid = uid; result.finalGid = gid; result.finalGroups = {gid};
    return result;
}


int ordinaryRefusal() {
    require(getuid() && geteuid() && getgid() && getegid(), "ordinary refusal requires actual nonzero native IDs");
    const auto before = descriptors();
    const int dumpable = prctl(PR_GET_DUMPABLE);
    const auto selection = selected(std::string(32, '1').c_str(), std::string(64, '2').c_str(), std::string(64, '3').c_str(), getuid(), getgid());
    ErofsGeneration output;
    require(ErofsGeneration::captureInvestigationAt(-1, -1, -1, selection, output) == -EPERM && !output,
        "ordinary caller refused before observing supplied descriptors");
    require(descriptors() == before && prctl(PR_GET_DUMPABLE) == dumpable, "ordinary refusal preserves process state");
    puts("{\"passed\":true,\"ordinary_capture_refused\":true,\"runtime_admitted\":false}");
    return 0;
}


int native(int argc, char** argv) {
    require(argc == 9 || (argc == 10 && !strcmp(argv[9], "--confinement-loss")), "fixed native argument count");
    const bool withdrawal = argc == 10;
    const auto selection = selected(argv[2], argv[3], argv[5], ordinaryId(argv[7]), ordinaryId(argv[8]));
    require(getuid() == 0 && geteuid() == 0 && getgid() == 0 && getegid() == 0, "native root capture context");
    const pid_t parent = getppid();
    require(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == parent && prctl(PR_SET_DUMPABLE, 0) == 0,
        "nondumpable native capture process");
    const auto initial = descriptors();
    require(initial == std::vector<int>({0, 1, 2}), "native fixture inherits only protocol streams");
    FD generation(open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    FD image(open(argv[4], O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    FD mounted(open(argv[6], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(generation.fd() >= 0 && image.fd() >= 0 && mounted.fd() >= 0, "borrowed protected capture inputs");
    struct stat nativeConfig{};
    require(fstatat(mounted.fd(), "private/config", &nativeConfig, AT_SYMLINK_NOFOLLOW) == 0 &&
        nativeConfig.st_uid == 0 && nativeConfig.st_gid == 0 && (nativeConfig.st_mode & 07777) == 0444,
        "native config is root-owned readable projection");
    ErofsGeneration captured;
    okay(ErofsGeneration::captureInvestigationAt(mounted.fd(), image.fd(), generation.fd(), selection, captured), "typed EROFS capture");
    require(captured && captured.identifier() == selection.generation.identifier &&
        captured.manifestDigest() == selection.generation.manifestDigest && captured.imageDigest() == selection.imageDigest,
        "typed capture binds exact selected generation and image");
    const size_t entryCount = captured.entryCount();
    require(entryCount == 11, "complete authority fixture has eleven nonroot declarations");
    const auto afterCapture = descriptors();
    require(afterCapture.size() == initial.size() + 4, "capture retains exactly one root descriptor beyond three borrowed inputs");
    for (unsigned kind = 0; kind < 4; ++kind) {
        auto wrong = selection;
        if (kind == 0) wrong.imageDigest[0] ^= 1;
        else if (kind == 1) wrong.generation.manifestDigest[0] ^= 1;
        else if (kind == 2) wrong.generation.identifier[0] = wrong.generation.identifier[0] == '0' ? '1' : '0';
        const int error = ErofsGeneration::captureInvestigationAt(kind == 3 ? generation.fd() : mounted.fd(),
            image.fd(), generation.fd(), wrong, captured);
        require(error < 0 && captured.identifier() == selection.generation.identifier &&
            captured.manifestDigest() == selection.generation.manifestDigest && captured.imageDigest() == selection.imageDigest &&
            captured.entryCount() == entryCount && descriptors() == afterCapture,
            "wrong binding or non-EROFS input refuses atomically");
    }
    mounted = FD(); image = FD(); generation = FD();
    const auto held = descriptors();
    std::vector<int> added;
    std::set_difference(held.begin(), held.end(), initial.begin(), initial.end(), std::back_inserter(added));
    require(held.size() == initial.size() + 1 && added.size() == 1, "all capture inputs closed except capsule root");
    const int rootFd = added.front();
    struct stat rootState{};
    require(fstat(rootFd, &rootState) == 0 && S_ISDIR(rootState.st_mode) && (fcntl(rootFd, F_GETFD) & FD_CLOEXEC),
        "only retained capability is close-on-exec directory");
    drop(selection.finalUid, selection.finalGid, parent);
    okay(captured.confinementStatus(), "post-drop typed confinement");
    int direct = open(argv[6], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (direct >= 0) { close(direct); throw std::runtime_error("ordinary actor reopened private mount path"); }
    require(errno == EACCES, "ordinary direct native path is denied");
    require(setresuid(0, 0, 0) == -1 && errno == EPERM && setresgid(0, 0, 0) == -1 && errno == EPERM,
        "ordinary actor cannot reacquire native root");
    {
        FD nativeRead(openat(rootFd, "private/config", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
        require(nativeRead.fd() >= 0, "ordinary root capability can lazily reopen native-readable config");
        char content[128];
        const ssize_t count = pread(nativeRead.fd(), content, sizeof(content), 0);
        require(count >= 0 && std::string(content, static_cast<size_t>(count)) == configurationBytes,
            "native readability is independent of guest mode0000");
    }
    FilesystemAuthority authority;
    okay(FilesystemAuthority::constructErofsInvestigation(std::move(captured), authority), "typed shared authority join");
    require(!captured && descriptors() == held, "join consumes capsule without per-object descriptor pins");
    printf("{\"ready\":true,\"host_pid\":%d,\"root_fd\":%d,\"retained_descriptors\":1,\"dumpable\":0}\n", hostPid(), rootFd);
    fflush(stdout);
    struct pollfd request{STDIN_FILENO, POLLIN, 0};
    require(poll(&request, 1, 15000) == 1 && (request.revents & POLLIN), "bounded parent release wait");
    char release = 0;
    require(read(STDIN_FILENO, &release, 1) == 1 && release == 'G', "parent completed independent actor observation");
    ordinaryIdentity(selection.finalUid, selection.finalGid);
    if (withdrawal) {
        confinementLoss(authority);
        authority = FilesystemAuthority();
        require(descriptors() == initial, "poisoned authority destruction retires its sole root and data descriptors");
        ordinaryIdentity(selection.finalUid, selection.finalGid);
        printf("{\"passed\":true,\"observations\":{\"checks\":%u,\"confinement_loss_refused\":true,\"sticky_withdrawal\":true,\"descriptors_retired\":true,\"runtime_admitted\":false}}\n", checks);
        return 0;
    }
    policyAndPaths(authority, held.size());
    require(descriptors() == held, "path and grant operations return to one retained root");
    descriptions(authority, held.size());
    require(descriptors() == held, "Process descriptions return to one retained root");
    for (unsigned pass = 0; pass < 3; ++pass) {
        PathContext context; okay(PathContext::create(authority, context), "repeat context");
        PathResolver resolver(context); RecordedReference object;
        okay(resolver.open("/private/config", credentials(0, 0), DataAccess::Read, PathFinalSymlink::Follow, object), "lazy close/reopen");
        std::vector<uint8_t> value;
        okay(authority.read(object, pass, 7, value), "lazy partial read");
        require(value == bytes(std::string(configurationBytes).substr(pass, 7)), "lazy reopen reads exact selected bytes");
    }
    require(descriptors() == held, "repeated lazy opens have constant idle descriptor use");
    require(FilesystemAuthority::productionActivationStatus() == -EOPNOTSUPP && ErofsGeneration::activationStatus() == -EOPNOTSUPP,
        "production admission remains unavailable");
    okay(authority.close(), "close immutable authority after releasing references");
    require(authority.state() == ComponentState::Closed && authority.closeStatus() == CloseStatus::Confirmed && descriptors() == initial,
        "successful close retires sole root descriptor");
    RecordedReference unavailable;
    require(authority.root(unavailable) == -EBADF && !unavailable, "closed authority cannot issue a new reference");
    ordinaryIdentity(selection.finalUid, selection.finalGid);
    printf("{\"passed\":true,\"observations\":{\"checks\":%u,\"descriptors_retired\":true,\"idle_backing_descriptors\":1,\"explicit_guest_policy_enforced\":true,\"shared_paths_and_descriptions\":true,\"runtime_admitted\":false}}\n", checks);
    return 0;
}
}

int main(int argc, char** argv) {
    alarm(60);
    try {
        if (argc == 2 && !strcmp(argv[1], "--ordinary-refusal")) return ordinaryRefusal();
        return native(argc, argv);
    } catch (const std::exception& error) {
        fprintf(stderr, "FAIL EROFS authority component: %s (errno=%d)\n", error.what(), errno);
        return 1;
    }
}
