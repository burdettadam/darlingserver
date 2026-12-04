// Actual native EROFS capture -> ordinary process -> shared authority, path and
// open-description operations. Process/Thread lifetime is the same bounded
// fixture as existing description tests; native filesystem calls are unwrapped.
// This is Linux component evidence, never Darwin guest/runtime admission.
#include <darlingserver/process.hpp>
#include <darlingserver/image-generation.hpp>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <iterator>
#include <linux/capability.h>
#include <poll.h>
#include <signal.h>
#include <stdexcept>
#include <string>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;
using namespace DarlingServer::Filesystem::Records;

// Existing Process/Thread fixture seams. The task credential implementation and
// every filesystem method below are the normal production translation units.
thread_local unsigned processLockDepth, threadLockDepth, credentialLockDepth;
std::atomic<unsigned> lockedAllocations{0}, lockedNativeCalls{0}, lockedReleases{0}, lockedWaits{0};
const security_token_t KERNEL_SECURITY_TOKEN = {{0, 1}};
const audit_token_t KERNEL_AUDIT_TOKEN = {{0}};
void dtape_task_retain(dtape_task_t* task) { __atomic_add_fetch(&task->references, 1, __ATOMIC_RELAXED); }
void dtape_task_release(dtape_task_t* task) { __atomic_sub_fetch(&task->references, 1, __ATOMIC_RELAXED); }
extern "C" void dtape_sq_task_tokens_changed(dtape_task_t* task) { ++task->notifications; }

namespace {
unsigned checks = 0;
constexpr const char* configurationBytes = "explicitly declared private configuration\n";

void require(bool condition, const char* label) {
    ++checks;
    if (!condition) throw std::runtime_error(label);
}
void okay(int error, const char* label) {
    ++checks;
    if (error) throw std::runtime_error(std::string(label) + " returned " + std::to_string(error));
}
std::vector<uint8_t> bytes(const std::string& value) { return {value.begin(), value.end()}; }
OperationCredentials credentials(uint32_t uid, uint32_t gid) { return {uid, uid, gid, gid, {}, 0022}; }

std::vector<int> descriptors() {
    DIR* directory = opendir("/proc/self/fd");
    require(directory != nullptr, "open descriptor inventory");
    const int own = dirfd(directory);
    std::vector<int> result;
    errno = 0;
    while (auto* entry = readdir(directory)) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char* end = nullptr;
        const long value = strtol(entry->d_name, &end, 10);
        if (!end || *end || value < 0 || value > 1048576) { closedir(directory); throw std::runtime_error("descriptor inventory syntax"); }
        if (value != own) result.push_back(static_cast<int>(value));
        errno = 0;
    }
    const bool complete = errno == 0;
    closedir(directory);
    require(complete, "complete descriptor inventory");
    std::sort(result.begin(), result.end());
    return result;
}

pid_t hostPid() {
    FILE* status = fopen("/proc/self/status", "re");
    require(status != nullptr, "read native process status");
    char line[1024];
    long result = 0;
    while (fgets(line, sizeof(line), status))
        if (!strncmp(line, "NSpid:", 6)) { result = strtol(line + 6, nullptr, 10); break; }
    fclose(status);
    require(result > 0 && result <= INT32_MAX, "native outer PID observation");
    return static_cast<pid_t>(result);
}

bool digest(const char* text, DeclarationGeneration& output) {
    if (strlen(text) != output.size() * 2) return false;
    auto nibble = [](char value) { return value >= '0' && value <= '9' ? value - '0' : value >= 'a' && value <= 'f' ? value - 'a' + 10 : -1; };
    for (size_t index = 0; index < output.size(); ++index) {
        const int high = nibble(text[index * 2]), low = nibble(text[index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        output[index] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}
uint32_t ordinaryId(const char* text) {
    char* end = nullptr; errno = 0;
    const unsigned long value = strtoul(text, &end, 10);
    require(!errno && end != text && end && !*end && value > 0 && value < UINT32_MAX, "nonzero ordinary identity syntax");
    return static_cast<uint32_t>(value);
}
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

void ordinaryIdentity(uid_t uid, gid_t gid) {
    std::array<uid_t, 3> users{};
    std::array<gid_t, 3> groups{};
    require(getresuid(&users[0], &users[1], &users[2]) == 0 &&
        getresgid(&groups[0], &groups[1], &groups[2]) == 0 &&
        users == std::array<uid_t, 3>{uid, uid, uid} && groups == std::array<gid_t, 3>{gid, gid, gid}, "permanent ordinary native IDs");
    require(static_cast<uid_t>(setfsuid(static_cast<uid_t>(-1))) == uid &&
        static_cast<gid_t>(setfsgid(static_cast<gid_t>(-1))) == gid, "ordinary filesystem IDs");
    gid_t supplementary = 0;
    require(getgroups(1, &supplementary) == 1 && supplementary == gid, "exact ordinary supplementary group");
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct capabilities[2]{};
    require(syscall(SYS_capget, &header, capabilities) == 0, "observe ordinary capabilities");
    for (const auto& part : capabilities)
        require(!part.effective && !part.permitted && !part.inheritable, "no active native capabilities");
    for (int capability = 0; capability <= CAP_LAST_CAP; ++capability)
        require(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, capability, 0, 0) == 0, "no ambient native capability");
    require(prctl(PR_GET_DUMPABLE) == 0 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 &&
        prctl(PR_GET_SECUREBITS) == 0, "ordinary process confinement");
}
void drop(uid_t uid, gid_t gid, pid_t parent) {
    require(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == 0 &&
        prctl(PR_SET_KEEPCAPS, 0) == 0 && setgroups(1, &gid) == 0 &&
        setresgid(gid, gid, gid) == 0 && setresuid(uid, uid, uid) == 0, "permanent native privilege drop");
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct none[2]{};
    require(syscall(SYS_capset, &header, none) == 0 && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
        prctl(PR_SET_DUMPABLE, 0) == 0 && prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == parent,
        "post-drop confinement and parent lifetime");
    ordinaryIdentity(uid, gid);
}

struct Task {
    dtape_task_t value{};
    Task(uint32_t uid, uint32_t gid) {
        require(pthread_mutex_init(&value.xnu_task.lock, nullptr) == 0, "real task credential mutex");
        value.references = 1;
        dtape_task_initialize_credentials(&value, nullptr);
        value.credentials = {uid, uid, uid, gid, gid, gid};
    }
    ~Task() { pthread_mutex_destroy(&value.xnu_task.lock); }
};

RecordedStatus status(FilesystemAuthority& authority, const RecordedReference& reference) {
    RecordedStatus output{}; okay(authority.status(reference, output), "authority object status"); return output;
}
RecordedStatus pathStatus(PathResolver& resolver, const std::string& path) {
    RecordedStatus output{};
    okay(resolver.status(path, credentials(0, 0), PathFinalSymlink::Follow, output), "resolved object status");
    return output;
}

void policyAndPaths(FilesystemAuthority& authority, size_t backingDescriptors) {
    const auto rootCredentials = credentials(0, 0), ownerCredentials = credentials(999, 888);
    PathContext context; okay(PathContext::create(authority, context), "shared path context");
    PathResolver resolver(context);
    RecordedReference denied;
    require(resolver.open("/private/config", ownerCredentials, DataAccess::Read, PathFinalSymlink::Follow, denied) == -EACCES && !denied,
        "guest owner mode0000 denies native-readable config");
    require(resolver.access("/private/config", ownerCredentials, R_OK) == -EACCES, "guest owner access mode0000 denies");
    RecordedReference config;
    okay(resolver.open("/private/config", rootCredentials, DataAccess::Read, PathFinalSymlink::Follow, config), "guest root read grant");
    const auto configStatus = status(authority, config);
    require(configStatus.metadata.uid == 999 && configStatus.metadata.gid == 888 && configStatus.metadata.mode == 0000 &&
        configStatus.metadata.kind == Kind::Regular && configStatus.logicalLinks == 1, "config reports explicit guest identity and mode");
    std::vector<uint8_t> content;
    okay(authority.read(config, 0, 1024, content), "read guest-authorized configuration");
    require(content == bytes(configurationBytes), "configuration bytes from native EROFS");
    require(descriptors().size() == backingDescriptors + 1, "one data descriptor for one regular read grant");
    const auto task = pathStatus(resolver, "/bin/task"), alias = pathStatus(resolver, "/bin/task-alias"), independent = pathStatus(resolver, "/bin/task-independent");
    require(task.key == alias.key && task.key != independent.key && task.logicalLinks == 2 && alias.logicalLinks == 2 && independent.logicalLinks == 1,
        "declared hardlinks share key while independent equal bytes do not");
    require(task.key.handleProfile == NativeHandleProfile::IdentityOnly && configStatus.key.handleProfile == NativeHandleProfile::IdentityOnly &&
        validKey(task.key) && validKey(configStatus.key), "real objects retain complete identity-only FID keys");
    require(task.metadata.uid == 124 && task.metadata.gid == 457 && task.metadata.mode == 06755,
        "guest executable set-ID policy stays explicit metadata");
    for (const char* path : {"/link", "/absolute-link", "/bin/up-link", "/../../bin/task"})
        require(pathStatus(resolver, path).key == task.key, "existing resolver follows links and clamps root ascent");
    std::string link;
    okay(resolver.readlink("/bin/up-link", rootCredentials, link), "literal relative link");
    require(link == "../bin/task", "relative link text preserved");
    okay(resolver.readlink("/absolute-link", rootCredentials, link), "literal absolute link");
    require(link == "/bin/task", "absolute link text preserved");
    RecordedReference untouched = config;
    require(resolver.open("/link", rootCredentials, DataAccess::Read, PathFinalSymlink::Reject, untouched) == -ELOOP &&
        status(authority, untouched).key == configStatus.key, "nofollow refuses without replacing prior output");
    require(resolver.open("/missing", rootCredentials, DataAccess::Read, PathFinalSymlink::Follow, untouched) == -ENOENT &&
        status(authority, untouched).key == configStatus.key, "missing name preserves prior output");
    require(resolver.open("/bin/task", rootCredentials, DataAccess::Write, PathFinalSymlink::Follow, untouched) == -EROFS &&
        resolver.access("/bin/task", rootCredentials, W_OK) == -EROFS, "immutable backing supplies no write grant");
    require(authority.chmod(config, rootCredentials, 0777) == -EROFS &&
        authority.chown(config, rootCredentials, 123, 456) == -EROFS &&
        resolver.truncate("/private/config", rootCredentials, 0, PathFinalSymlink::Follow) == -EROFS,
        "readonly metadata and truncate paths refuse");
    require(resolver.create("/bin/new", rootCredentials, Kind::Regular, 0666, "", DataAccess::Write, untouched) == -EROFS &&
        resolver.link("/bin/task", nullptr, "/bin/new", nullptr, rootCredentials, PathFinalSymlink::Follow) == -EROFS &&
        resolver.rename("/bin/task", nullptr, "/bin/new", nullptr, rootCredentials) == -EROFS &&
        resolver.remove("/bin/task", rootCredentials, false) == -EROFS,
        "readonly namespace operations refuse");
    const auto write = authority.writeCounted(config, rootCredentials, 0, WritePlacement::Offset, bytes("x"));
    require(write.error == -EBADF && write.transferred == 0 && !write.nativeAttempted &&
        write.publication == WritePublication::NotAttempted, "readonly grant performs no native data mutation");
    content.clear(); okay(authority.read(config, 0, 1024, content), "read after mutation refusals");
    require(content == bytes(configurationBytes) && status(authority, config).metadata.mode == 0 &&
        pathStatus(resolver, "/bin/task").key == task.key, "refused mutations leave bytes policy and names intact");
    require(authority.close() == -EBUSY && authority.closeStatus() == CloseStatus::ReferencesOutstanding,
        "close refuses while path and data references are live");
    config.reset(); untouched.reset();
    require(descriptors().size() == backingDescriptors, "path references retain no per-object native descriptors");
}

void descriptions(FilesystemAuthority& authority, size_t backingDescriptors) {
    Task task(0, 0);
    Process process(&task.value); auto thread = process.addThread();
    PathContext context; okay(PathContext::create(authority, context), "description path context");
    okay(process.attachDevelopmentFilesystem(std::move(context), 0022), "existing Process attachment");
    const size_t processBaseline = descriptors().size();
    require(processBaseline == backingDescriptors + 2, "Process fixture owns only its two lifetime pipe descriptors");
    DevelopmentHandle first, duplicate, independent;
    okay(process.developmentFilesystemOpen(thread, "/bin/task", DataAccess::Read, false, first), "first regular open");
    require(descriptors().size() == processBaseline + 1, "first open adds exactly one data descriptor");
    okay(process.developmentFilesystemDuplicate(thread, first, duplicate), "duplicate regular description");
    require(descriptors().size() == processBaseline + 1, "dup shares existing data descriptor");
    okay(process.developmentFilesystemOpen(thread, "/bin/task-alias", DataAccess::Read, false, independent), "independent alias open");
    require(descriptors().size() == processBaseline + 2, "independent open adds a second data descriptor");
    std::vector<uint8_t> firstBytes, duplicateBytes, independentBytes;
    okay(process.developmentFilesystemReadSequential(thread, first, 2, firstBytes), "first sequential read");
    okay(process.developmentFilesystemReadSequential(thread, duplicate, 2, duplicateBytes), "duplicate sequential read");
    okay(process.developmentFilesystemReadSequential(thread, independent, 2, independentBytes), "independent sequential read");
    require(firstBytes == std::vector<uint8_t>({0x7f, 'E'}) && duplicateBytes == bytes("LF") && independentBytes == firstBytes,
        "dup shares cursor and independent hardlink open starts at zero");
    OpenDescriptionStatus firstStatus{}, independentStatus{};
    okay(process.developmentFilesystemDescriptionStatus(thread, first, firstStatus), "shared description cursor");
    okay(process.developmentFilesystemDescriptionStatus(thread, independent, independentStatus), "independent description cursor");
    require(firstStatus.offset == 4 && independentStatus.offset == 2 && firstStatus.access == DataAccess::Read,
        "existing descriptions maintain independent offsets and readonly access");
    std::vector<uint8_t> positional;
    okay(process.developmentFilesystemRead(thread, duplicate, 0, 4, positional), "positional read");
    okay(process.developmentFilesystemDescriptionStatus(thread, first, firstStatus), "cursor after positional read");
    require(positional == std::vector<uint8_t>({0x7f, 'E', 'L', 'F'}) && firstStatus.offset == 4,
        "positional read does not move shared cursor");
    const auto write = process.developmentFilesystemWriteSequential(thread, first, bytes("x"));
    require(write.error == -EBADF && write.transferred == 0 && !write.nativeAttempted,
        "ordinary read description rejects write before native transfer");
    okay(process.developmentFilesystemClose(thread, first), "close first duplicate entry");
    require(descriptors().size() == processBaseline + 2, "remaining duplicate retains original data descriptor");
    okay(process.developmentFilesystemClose(thread, duplicate), "close last duplicate entry");
    require(descriptors().size() == processBaseline + 1, "last duplicate retires its data descriptor");
    okay(process.developmentFilesystemClose(thread, independent), "close independent entry");
    require(descriptors().size() == processBaseline, "all description data descriptors retired");
    okay(process.detachDevelopmentFilesystem(), "detach bounded Process fixture");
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

void confinementLoss(FilesystemAuthority& authority) {
    PathContext context; okay(PathContext::create(authority, context), "withdrawal path context");
    PathResolver resolver(context); RecordedReference object;
    okay(resolver.open("/private/config", credentials(0, 0), DataAccess::Read, PathFinalSymlink::Follow, object), "withdrawal read grant");
    const auto sentinel = bytes("untouched refusal output");
    auto value = sentinel;
    // Deliberately violate the typed capsule's precondition only after the
    // supervisor's sibling probes have finished. This checks withdrawal; it
    // does not claim confidentiality during the dumpable interval. Restoration
    // is for cleanup and must never reactivate the poisoned authority.
    require(prctl(PR_SET_DUMPABLE, 1) == 0, "deliberate confinement loss");
    const int refused = authority.read(object, 0, 7, value);
    const int restored = prctl(PR_SET_DUMPABLE, 0);
    require(restored == 0, "restore dumpability for deterministic cleanup");
    require(refused == -EPERM && value == sentinel && authority.state() == ComponentState::Poisoned,
        "lost confinement withdraws even a retained read grant before output");
    require(authority.read(object, 0, 7, value) == -EUCLEAN && value == sentinel &&
        authority.close() == -EUCLEAN && authority.state() == ComponentState::Poisoned,
        "restored process observation does not reactivate poisoned authority");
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
