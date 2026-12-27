// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/native-process-identity.hpp>
#include <cassert>
#include <string>
#include <unistd.h>

using namespace DarlingServer;
static const std::string good = "Uid:\t1001 1001 1001 1001\nGid:\t1002 1002 1002 1002\n"
    "Groups:\t20 80\nCapInh:\t0\nCapPrm:\t0\nCapEff:\t0\nCapAmb:\t0\n";
int main() {
    const std::vector<uint32_t> groups{20, 80};
    auto check = [&](const std::string& s) { return NativeProcessIdentity::credentials(s, 1001, 1002, groups); };
    assert(check(good) == 0);
    assert(check("Name:\tfixture\n" + good) == 0);
    for (const auto* key : {"Uid:", "Gid:", "Groups:", "CapInh:", "CapPrm:", "CapEff:", "CapAmb:"}) {
        const size_t a = good.find(key), b = good.find('\n', a) + 1;
        const std::string row = good.substr(a, b - a);
        std::string missing = good; missing.erase(a, b - a);
        assert(check(missing) == -EPROTO);
        assert(check(good + row) == -EPROTO);
        std::string malformed = good; malformed.insert(a + std::string(key).size(), " -1");
        assert(check(malformed) == -EPROTO);
    }
    for (const auto* ids : {"1001 1001 1001 1001", "1002 1002 1002 1002"}) {
        for (unsigned slot = 0; slot < 4; ++slot) {
            std::string changed = good;
            changed.replace(changed.find(ids) + slot * 5, 4, "9999");
            assert(check(changed) == -EPERM);
        }
    }
    for (const auto* key : {"CapInh:", "CapPrm:", "CapEff:", "CapAmb:"}) {
        std::string changed = good; changed.replace(changed.find(key) + std::string(key).size() + 1, 1, "1");
        assert(check(changed) == -EPERM);
    }
    assert(NativeProcessIdentity::credentials(good, 1001, 1002, std::vector<uint32_t>{80, 20}) == -EPERM);
    assert(NativeProcessIdentity::credentials(good, 1001, 1002, std::vector<uint32_t>{20}) == -EPERM);
    assert(check(good.substr(0, good.size() - 1)) == -EPROTO);
    std::vector<uint64_t> numbers(65536);
    assert(NativeProcessIdentity::statusNumbers("1", numbers, 10) == -E2BIG);
    numbers.clear();
    assert(NativeProcessIdentity::statusNumbers("18446744073709551616", numbers, 10) == -EPROTO);
    FD proc(open("/proc/self", O_PATH | O_DIRECTORY | O_CLOEXEC));
    FD user(open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC));
    FD mount(open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC));
    assert(proc.fd() >= 0 && user.fd() >= 0 && mount.fd() >= 0);
    assert(NativeProcessIdentity::matchUserNamespace(proc.fd(), user.fd()) == 0);
    assert(NativeProcessIdentity::matchUserNamespace(proc.fd(), mount.fd()) == -ESTALE);
    assert(NativeProcessIdentity::matchUserNamespace(proc.fd(), -1) == -EBADF);
}
