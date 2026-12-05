// Actual native Server/Process/Thread integration, with generated RPC wrappers.
// The client is ELF, not launchd or a Darwin program. Filesystem observations
// use the existing internal opaque-handle API from a test-only native observer.
// No production test entry point, invented open RPC, or substitute object exists.
#include <darlingserver/server.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/startup-composefs-coordinator.hpp>
#include <darlingserver/startup-filesystem.hpp>
#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <iterator>
#include <linux/capability.h>
#include <linux/magic.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdexcept>
#include <string>
#include <sys/fsuid.h>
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
using namespace DarlingServer;
using namespace DarlingServer::Filesystem;

namespace {
constexpr const char* configurationBytes = "explicitly declared private configuration\n";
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

[[noreturn]] void client(int control, const char* prefix, uid_t uid, gid_t gid,
    const char* const* protectedPaths, pid_t serverPid) {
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
        sendByte(control, 'C'); expectByte(control, 'd');
        rpcCredentials(dserver_credential_setegid, 888);
        require(rpcCredentials(dserver_credential_seteuid, 999) == std::array<uint32_t, 6>{0, 999, 0, 0, 888, 0},
            "real RPC temporary guest credential drop");
        std::array<uint32_t, 6> rejected{};
        require(dserver_rpc_credentials(dserver_credential_seteuid, 1234, 0, &rejected[0], &rejected[1], &rejected[2],
            &rejected[3], &rejected[4], &rejected[5]) == -EPERM &&
            rpcCredentials(dserver_credential_get) == std::array<uint32_t, 6>{0, 999, 0, 0, 888, 0},
            "denied generated credential RPC preserves actual task state");
        ordinaryIdentity(uid, gid, true);
        sendByte(control, 'D'); expectByte(control, 'c');
        okay(dserver_rpc_checkin(false, 0, nullptr, -1), "actual generated repeated initial check-in");
        sendByte(control, 'E'); expectByte(control, 'r');
        rpcCredentials(dserver_credential_seteuid, 0);
        require(rpcCredentials(dserver_credential_setegid, 0) == std::array<uint32_t, 6>{0, 0, 0, 0, 0, 0},
            "real RPC saved-ID restoration");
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
            close(server_startup_rpc_socket);
            _exit(result == -EPERM ? 0 : 1);
        }
        require(reap(outsider) == 0, "different actual native process cannot obtain startup attachment");
        sendByte(control, 'R'); expectByte(control, 'x');
        ordinaryIdentity(uid, gid, true);
        close(server_startup_rpc_socket); server_startup_rpc_socket = -1;
        sendByte(control, 'Q'); close(control);
        _exit(0);
    } catch (const std::exception& error) {
        fprintf(stderr, "FAIL actual Server native client: %s (errno=%d)\n", error.what(), errno);
        _exit(1);
    }
}

void observer(Server* server, pid_t clientPid, int control) {
    try {
        expectByte(control, 'C');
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
        process.reset(); thread.reset(); selectedProcess.reset(); selectedThread.reset();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (processRegistry().lookupEntryByID(clientPid) || threadRegistry().lookupEntryByID(clientPid)) {
            require(std::chrono::steady_clock::now() < deadline, "real process/thread death retirement is bounded");
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        printf("{\"passed\":true,\"observations\":{\"checks\":%u,\"actual_server_constructor\":true,\"actual_server_loop\":true,\"actual_dtape_runtime\":true,\"generated_rpc_checkin\":true,\"kernel_authenticated_client\":true,\"actual_process_thread\":true,\"generated_rpc_credentials\":true,\"private_mode_denial\":true,\"retained_description_read\":true,\"repeat_checkin_preserved_state\":true,\"foreign_native_process_refused\":true,\"saved_id_restore\":true,\"native_backing_access_denied\":true,\"internal_filesystem_observer\":true,\"client_reaped\":true,\"client_status\":0,\"registries_retired\":true,\"server_teardown_by_supervisor\":true,\"production_startup\":false,\"runtime_admitted\":false,\"darwin_guest_qualified\":false,\"launchd_qualified\":false}}\n", checks.load());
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
        require(argc == 13 && !strcmp(argv[1], "--installed"), "fixed installed Server fixture arguments");
        for (int index : {2, 5, 7, 10, 11, 12}) require(argv[index][0] == '/', "absolute fixed fixture path");
        require(!getuid() && !geteuid() && !getgid() && !getegid(), "startup begins as native root");
        const uid_t uid = ordinaryId(argv[8]); const gid_t gid = ordinaryId(argv[9]);
        const auto manifest = digest(argv[4]), image = digest(argv[6]);
        require(strlen(argv[3]) == 32, "exact generation identifier length");
        const pid_t supervisor = getppid(), serverPid = getpid();
        require(setgroups(1, &gid) == 0 && prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == supervisor &&
            prctl(PR_SET_DUMPABLE, 0) == 0, "root single-threaded startup confinement");
        require(descriptors() == std::vector<int>({0, 1, 2}), "fixture inherits only external supervisor streams");
        auto directories = writablePrefix(argv[11], argv[12], uid, gid);
        const std::vector<int> directoryFds{directories.installedLower()->descriptor(), directories.assembledPrefix()->descriptor()};
        int pair[2];
        require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "native initial-client readiness socket");
        pid_t child = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, nullptr, nullptr, nullptr, 0);
        require(child >= 0, "clone actual native client in child PID namespace");
        if (!child) {
            close(pair[0]); directories.reset();
            const char* paths[]{argv[2], argv[5], argv[7]};
            client(pair[1], argv[12], uid, gid, paths, serverPid);
        }
        close(pair[1]);
        expectByte(pair[0], 'R');
        printf("{\"phase\":\"instance\",\"host_pid\":%d,\"launchd_pid\":%d,\"native_client_pid\":%d,\"launchd_waiting\":true,\"protocol_fds\":[%d],\"child_control_fd\":%d,\"startup_directory_fds\":%s,\"real_startup_directories\":true,\"prefix_writable_overlay\":true,\"prefix_native_uid\":%u,\"prefix_native_gid\":%u,\"prefix_native_mode\":448}\n",
            serverPid, child, child, pair[0], pair[1], jsonNumbers(directoryFds).c_str(), uid, gid);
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
        const auto beforeServer = descriptors();
        signal(SIGPIPE, SIG_IGN);
        Message::initializeServerCredentials();
        auto* server = new Server(argv[12], std::move(directories), {}, std::move(prepared), &childGuard);
        require(!prepared && server->startupFilesystem().source() == StartupFilesystem::Source::Composefs,
            "real Server constructor consumes selected owner before workers and listener");
        std::vector<int> startupProcessFds, serverFds;
        for (int fd : added(descriptors(), beforeServer)) {
            if (fdTarget(fd) == "anon_inode:[pidfd]") startupProcessFds.push_back(fd);
            else serverFds.push_back(fd);
        }
        require(startupProcessFds.size() == 1 && serverFds.size() >= 4,
            "real Server owns original child identity and native event/socket descriptors");
        printf("{\"ready\":true,\"phase\":\"server-ready\",\"host_pid\":%d,\"root_fd\":%d,\"root_fds\":%s,\"retained_descriptors\":1,\"dumpable\":0,\"native_transition\":true,\"startup_owner\":true,\"typed_handoff_completed\":true,\"startup_owner_consumed\":true,\"startup_coordinator_joined\":true,\"installed_selector_joined\":true,\"selector_invoked\":true,\"strict_helper_policy_enforced\":true,\"launchd_pid\":%d,\"native_client_pid\":%d,\"launchd_waiting\":true,\"protocol_fds\":[%d],\"startup_directory_fds\":%s,\"child_guard_fds\":%s,\"startup_process_fds\":%s,\"server_fds\":%s,\"single_native_thread_before_owner\":true,\"source_mode\":\"composefs\",\"prefix_writable_overlay\":true,\"prefix_native_uid\":%u,\"prefix_native_gid\":%u,\"prefix_native_mode\":448}\n",
            serverPid, rootFds[0], jsonNumbers(rootFds).c_str(), child, child, pair[0], jsonNumbers(directoryFds).c_str(),
            jsonNumbers(guardFds).c_str(), jsonNumbers(startupProcessFds).c_str(), jsonNumbers(serverFds).c_str(), uid, gid);
        fflush(stdout); expectByte(STDIN_FILENO, 'G', 45000);
        okay(childGuard.allowReady(), "actual startup guard releases native client after constructed Server");
        std::thread(observer, server, child, pair[0]).detach();
        server->start();
        throw std::runtime_error("actual Server loop returned");
    } catch (const std::exception& error) {
        fprintf(stderr, "FAIL actual Server startup: %s (errno=%d)\n", error.what(), errno);
        return 1;
    }
}
