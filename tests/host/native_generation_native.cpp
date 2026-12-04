// Native-only qualification of the production capture/drop factory.
// This uses its public interface and real kernel observations, without hooks.
#include <darlingserver/startup-protected-generation.hpp>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <signal.h>
#include <string>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

namespace {
using DarlingServer::StartupProtectedGeneration;
using DarlingServer::Filesystem::ProtectedGeneration;
using DarlingServer::Filesystem::ProtectedGenerationSelection;

bool descriptors(std::vector<int>& result) {
    DIR* directory = opendir("/proc/self/fd");
    if (!directory) return false;
    const int own = dirfd(directory);
    std::vector<int> values;
    errno = 0;
    while (auto* entry = readdir(directory)) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char* end = nullptr;
        long value = strtol(entry->d_name, &end, 10);
        if (!end || *end || value < 0 || value > 1048576) { closedir(directory); return false; }
        if (value != own) values.push_back(static_cast<int>(value));
        errno = 0;
    }
    const bool complete = errno == 0;
    closedir(directory);
    if (!complete) return false;
    std::sort(values.begin(), values.end());
    result = std::move(values);
    return true;
}

bool ordinaryIdentity(uid_t uid, gid_t gid) {
    uid_t real, effective, saved;
    gid_t realGroup, effectiveGroup, savedGroup;
    if (getresuid(&real, &effective, &saved) || getresgid(&realGroup, &effectiveGroup, &savedGroup)) return false;
    if (real != uid || effective != uid || saved != uid || realGroup != gid || effectiveGroup != gid || savedGroup != gid) return false;
    if (static_cast<uid_t>(setfsuid(static_cast<uid_t>(-1))) != uid ||
        static_cast<gid_t>(setfsgid(static_cast<gid_t>(-1))) != gid) return false;
    gid_t group = 0;
    if (getgroups(1, &group) != 1 || group != gid) return false;
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct capabilities[2]{};
    if (syscall(SYS_capget, &header, capabilities)) return false;
    for (const auto& part : capabilities)
        if (part.effective || part.permitted || part.inheritable) return false;
    // Observe the actual ambient set as well as capget's three sets.
    for (int capability = 0; capability <= CAP_LAST_CAP; ++capability) {
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, capability, 0, 0) != 0) return false;
    }
    return prctl(PR_GET_DUMPABLE) == 0 && prctl(PR_GET_SECUREBITS) == 0;
}

bool maskEqual(const sigset_t& first, const sigset_t& second) {
    for (int value = 1; value < NSIG; ++value)
        if (sigismember(&first, value) != sigismember(&second, value)) return false;
    return true;
}

bool selection(const char* identifier, const char* digest, ProtectedGenerationSelection& result) {
    auto valid = [](const char* value, size_t count) {
        if (strlen(value) != count) return false;
        for (size_t index = 0; index < count; ++index)
            if (!((value[index] >= '0' && value[index] <= '9') || (value[index] >= 'a' && value[index] <= 'f'))) return false;
        return true;
    };
    if (!valid(identifier, 32) || !valid(digest, 64)) return false;
    result.identifier = identifier;
    auto digit = [](char value) { return value <= '9' ? value - '0' : value - 'a' + 10; };
    for (size_t index = 0; index < result.manifestDigest.size(); ++index)
        result.manifestDigest[index] = static_cast<uint8_t>((digit(digest[index * 2]) << 4) | digit(digest[index * 2 + 1]));
    return true;
}

bool matches(const ProtectedGeneration& generation, const char* path, const char* bytes) {
    std::vector<uint8_t> value;
    if (generation.readRegular(path, 0, 65536, value)) return false;
    return std::string(value.begin(), value.end()) == bytes;
}

int fail(const char* step, int error = 0) {
    fprintf(stderr, "FAIL native capture: %s (%d)\n", step, error);
    return 1;
}

int ordinaryRefusal() {
    if (!getuid() || !geteuid() || !getgid() || !getegid()) return fail("ordinary control requires actual nonzero IDs");
    std::array<uid_t, 3> before{}, after{};
    std::array<gid_t, 3> beforeGroups{}, afterGroups{};
    sigset_t beforeMask{}, afterMask{};
    if (getresuid(&before[0], &before[1], &before[2]) ||
        getresgid(&beforeGroups[0], &beforeGroups[1], &beforeGroups[2]) || sigprocmask(SIG_SETMASK, nullptr, &beforeMask))
        return fail("ordinary pre-observation");
    const int dumpable = prctl(PR_GET_DUMPABLE);
    std::vector<int> beforeDescriptors, afterDescriptors;
    if (!descriptors(beforeDescriptors)) return fail("ordinary descriptor observation");
    ProtectedGenerationSelection expected;
    expected.identifier = std::string(32, '1');
    expected.manifestDigest.fill(1);
    StartupProtectedGeneration output;
    int error = StartupProtectedGeneration::captureAndDrop("/nonexistent-native-capture-fixture", expected,
        getuid(), getgid(), {getgid()}, output);
    if (getresuid(&after[0], &after[1], &after[2]) ||
        getresgid(&afterGroups[0], &afterGroups[1], &afterGroups[2]) || sigprocmask(SIG_SETMASK, nullptr, &afterMask) ||
        !descriptors(afterDescriptors)) return fail("ordinary post-observation");
    if (error != -EPERM || output || before != after || beforeGroups != afterGroups ||
        dumpable != prctl(PR_GET_DUMPABLE) || !maskEqual(beforeMask, afterMask) || beforeDescriptors != afterDescriptors)
        return fail("ordinary refusal preserved state", error);
    puts("PASS actual ordinary captureAndDrop refusal; native-root success remains untested");
    return 0;
}
}

int main(int argc, char** argv) {
    if (argc == 2 && !strcmp(argv[1], "--ordinary-refusal")) return ordinaryRefusal();
    if (argc != 6) return fail("arguments");
    ProtectedGenerationSelection expected;
    if (!selection(argv[2], argv[3], expected)) return fail("selection syntax");
    auto parseId = [](const char* text, uint32_t& output) {
        char* end = nullptr;
        errno = 0;
        unsigned long value = strtoul(text, &end, 10);
        if (errno || !end || end == text || *end || value == 0 || value >= UINT32_MAX) return false;
        output = static_cast<uint32_t>(value);
        return true;
    };
    uint32_t uid = 0, gid = 0;
    if (!parseId(argv[4], uid) || !parseId(argv[5], gid)) return fail("ordinary ID syntax");
    const pid_t parent = getppid();
    if (getuid() || geteuid() || getgid() || getegid()) return fail("actual native root required");
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent || prctl(PR_SET_DUMPABLE, 0))
        return fail("empty native process confinement");
    std::vector<int> before, held, after;
    sigset_t originalBlock{};
    sigemptyset(&originalBlock);
    sigaddset(&originalBlock, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &originalBlock, nullptr)) return fail("initial nonempty signal mask");
    sigset_t beforeMask{}, afterMask{};
    if (!descriptors(before) || sigprocmask(SIG_SETMASK, nullptr, &beforeMask)) return fail("initial observations");
    StartupProtectedGeneration output;
    const int error = StartupProtectedGeneration::captureAndDrop(argv[1], expected, uid, gid, {gid}, output);
    if (error) return fail("factory returned refusal", error);
    // Linux clears the parent-death signal on the ID change. The outer root
    // timeout bounds the complete transition; rearm the exact parent afterward.
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) return fail("parent lifetime after drop");
    const ProtectedGeneration* captured = nullptr;
    if (!output || output.get(captured) || !captured || !ordinaryIdentity(uid, gid)) return fail("final identity and capsule");
    if (sigprocmask(SIG_SETMASK, nullptr, &afterMask) || !maskEqual(beforeMask, afterMask)) return fail("signal mask restoration");
    if (captured->identifier() != expected.identifier || captured->manifestDigest() != expected.manifestDigest ||
        captured->entryCount() != 6 || captured->observeRetained()) return fail("bound manifest and retained objects");
    if (!matches(*captured, "bin/task", "fixed first native publication payload\n") ||
        !matches(*captured, "bin/task-alias", "fixed first native publication payload\n") ||
        !matches(*captured, "private/config", "explicitly declared private configuration\n")) return fail("post-drop protected reads");
    std::vector<uint8_t> unchanged{1, 2, 3};
    if (captured->readRegular("bin/task", 0, ProtectedGeneration::maxReadBytes + 1, unchanged) != -E2BIG ||
        unchanged != std::vector<uint8_t>({1, 2, 3})) return fail("bounded read refusal");
    int reopened = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (reopened >= 0) { close(reopened); return fail("ordinary path unexpectedly readable"); }
    if (errno != EACCES) return fail("ordinary path denial", errno);
    if (!descriptors(held) || held.size() <= before.size()) return fail("retained descriptor observation");
    for (int descriptor : held) {
        if (std::find(before.begin(), before.end(), descriptor) == before.end()) {
            const int flags = fcntl(descriptor, F_GETFD);
            if (flags < 0 || !(flags & FD_CLOEXEC)) return fail("retained descriptor lacks close-on-exec");
        }
    }
    if (setresuid(0, 0, 0) != -1 || errno != EPERM || setresgid(0, 0, 0) != -1 || errno != EPERM)
        return fail("native root reacquisition was not refused");
    printf("{\"ready\":true,\"retained_descriptors\":%zu,\"dumpable\":0}\n", held.size() - before.size());
    fflush(stdout);
    char release = 0;
    if (read(STDIN_FILENO, &release, 1) != 1 || release != 'G') return fail("parent did not release held capsule");
    if (!ordinaryIdentity(uid, gid) || output.get(captured) || !captured || captured->observeRetained())
        return fail("post-observer retained confinement");
    output = StartupProtectedGeneration();
    captured = nullptr;
    if (!descriptors(after) || after != before || !ordinaryIdentity(uid, gid)) return fail("capsule descriptor retirement");
    puts("{\"passed\":true,\"descriptors_retired\":true,\"runtime_admitted\":false}");
    return 0;
}
