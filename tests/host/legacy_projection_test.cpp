// SPDX-License-Identifier: GPL-3.0-or-later
#include <darlingserver/legacy-lower-projection.hpp>
#include <darlingserver/metadata-parser.hpp>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <grp.h>
#include <sys/wait.h>

using namespace DarlingServer::Filesystem;
using Kind = GuestMetadataDeclaration::Kind;
static unsigned checks, failures;
static void check(bool ok, const char* label) {
    ++checks; if (!ok) ++failures;
    printf("%s: %s\n", ok ? "PASS" : "FAIL", label);
}
static void require(bool ok, const char* label) {
    if (ok) return;
    fprintf(stderr, "BLOCKED: %s: %s\n", label, strerror(errno));
    exit(2);
}
static void write(const std::string& path, const char* bytes, mode_t mode) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    file << bytes; file.close();
    require(file.good() && chmod(path.c_str(), mode) == 0, "write fixture");
}
static LegacyProjectionEntry record(std::string path, Kind kind, uint16_t mode) {
    LegacyProjectionEntry entry;
    entry.declaration = {std::move(path), "fixture", kind, 0, 0, mode, {}};
    return entry;
}
static std::vector<LegacyProjectionEntry> prepare(const std::string& root) {
    require(chmod(root.c_str(), 0755) == 0, "public fixture root");
    require(mkdir((root + "/dir").c_str(), 0755) == 0, "fixture directory");
    write(root + "/dir/tool", "payload", 0755);
    require(link((root + "/dir/tool").c_str(), (root + "/alias").c_str()) == 0, "alias");
    require(symlink("dir/tool", (root + "/link").c_str()) == 0, "literal link");
    auto a = record("alias", Kind::File, 04755);
    a.size = 7; a.alias = "alias";
    require(MetadataParsing::digest("payload", a.digest) == 0, "fixture digest");
    auto b = a; b.declaration.path = "dir/tool";
    auto symlinkEntry = record("link", Kind::Symlink, 0777);
    symlinkEntry.declaration.target = "dir/tool";
    return {record("", Kind::Directory, 0755), a, record("dir", Kind::Directory, 0755), b, symlinkEntry};
}
static Object pin(const std::string& path) {
    DarlingServer::FD fd(open(path.c_str(), O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC));
    Object object;
    require(fd.fd() >= 0 && Object::pin(fd.fd(), object) == 0, "pin fixture");
    return object;
}
static int controls(const std::string& root) {
    require(getuid() != 0 && getgid() != 0, "ordinary controls require ordinary identity");
    auto entries = prepare(root);
    auto held = pin(root);
    auto verify = [&](const std::vector<LegacyProjectionEntry>& input) {
        return LegacyProjectionDetail::verifyContents(held, input, getuid(), getgid());
    };
    check(verify(entries) == 0, "different native and authored set-ID modes match public projection");
    auto match = [&](std::initializer_list<ProjectionExecutable> expected) {
        return LegacyProjectionDetail::verifyContents(held, entries, getuid(), getgid(), expected);
    };
    Object tool;
    DarlingServer::FD source(open((root + "/dir/tool").c_str(), O_PATH | O_CLOEXEC));
    require(Object::pin(source.fd(), tool) == 0, "pin installed executable");
    check(!match({{"dir/tool", tool}, {"alias", tool}}), "both declared names match the held executable");
    check(match({{"dir/tool", tool}, {"missing", tool}}) == -ENOENT, "every requested executable must exist");
    check(match({{"dir/tool", tool}, {"dir/tool", tool}}) == -EINVAL, "duplicate executable request rejected");
    check(match({{"link", tool}}) == -EACCES, "a symlink cannot stand in for the executable");
    check(match({{"alias", Object{}}}) == -EBADF, "missing executable pin rejected");
    auto partition = entries;
    partition.push_back(record("hidden/public", Kind::Directory, 0755));
    partition.push_back(record("hidden", Kind::Directory, 0700));
    check(LegacyProjectionDetail::publicSubset(partition) == 0 &&
        partition.size() == entries.size() && verify(partition) == 0,
        "private subtree omitted even with child declared before parent");
    std::set<std::string> indexed;
    check(!LegacyProjectionDetail::indexPublicOrigins(partition, [&](const auto& entry) {
        return indexed.insert(entry.path).second ? 0 : -EEXIST;
    }) && indexed.size() + 1 == entries.size() && !indexed.count("") &&
        !indexed.count("hidden") && !indexed.count("hidden/public"),
        "projected ownership only indexes verified non-root public entries");
    check(LegacyProjectionDetail::indexPublicOrigins(partition,
        [](const auto&) { return -ESTALE; }) == -ESTALE, "refuse a stale public origin");
    auto crossing = entries;
    crossing[2].declaration.mode = 0700;
    check(LegacyProjectionDetail::publicSubset(crossing) == -EACCES,
        "public copy refuses hard links into a private directory");
    auto hiddenRoot = entries;
    hiddenRoot[0].declaration.mode = 0700;
    check(LegacyProjectionDetail::publicSubset(hiddenRoot) == -EACCES,
        "private root cannot generate public copy");
    auto orphan = entries;
    orphan.push_back(record("missing/child", Kind::Directory, 0755));
    check(LegacyProjectionDetail::publicSubset(orphan) == -EINVAL,
        "public subset refuses missing ancestor");
    LegacyProjectionRoot proof;
    check(LegacyProjectionRoot::capture(held, proof) == -EPERM &&
        proof.status(held) == -ENODATA, "ordinary content check cannot mint protected lower proof");
    auto privateFile = entries; privateFile[1].declaration.mode = 0440;
    check(verify(privateFile) == -EACCES, "private file cannot enter public projection");
    auto privateDirectory = entries; privateDirectory[0].declaration.mode = 0700;
    check(verify(privateDirectory) == -EACCES, "private directory cannot enter public projection");
    auto duplicate = entries; duplicate.push_back(entries[1]);
    check(verify(duplicate) == -EINVAL, "duplicate authored path refused");
    auto wrongAlias = entries; wrongAlias[3].alias = "dir/tool";
    check(verify(wrongAlias) == -ESTALE, "merged independent alias groups refused");
    auto missingParent = entries; missingParent.erase(missingParent.begin() + 2);
    check(verify(missingParent) == -EINVAL, "missing authored ancestor refused");
    auto traversal = entries; traversal.back().declaration.path = "../other";
    check(verify(traversal) == -EINVAL, "escaping path refused");
    auto wrongDigest = entries; wrongDigest[1].digest[0] ^= 1; wrongDigest[3].digest[0] ^= 1;
    check(verify(wrongDigest) == -ESTALE, "same names and modes do not authorize different bytes");
    require(chmod((root + "/alias").c_str(), 0777) == 0, "writable mode");
    check(verify(entries) == -EPERM, "group or other writable native mode refused");
    require(chmod((root + "/alias").c_str(), 04755) == 0, "native set-ID mode");
    check(verify(entries) == -EPERM, "native set-ID projection refused");
    require(chmod((root + "/alias").c_str(), 0755) == 0, "restore public mode");
    write(root + "/extra", "unexpected", 0644);
    check(verify(entries) == -ESTALE, "unknown physical path refused");
    require(unlink((root + "/extra").c_str()) == 0, "remove unknown path");
    require(unlink((root + "/link").c_str()) == 0 && symlink("alias", (root + "/link").c_str()) == 0, "alter link");
    check(verify(entries) == -ESTALE, "changed literal symlink refused");
    require(unlink((root + "/link").c_str()) == 0 && symlink("dir/tool", (root + "/link").c_str()) == 0, "restore link");
    require(unlink((root + "/alias").c_str()) == 0, "split hard link");
    write(root + "/alias", "payload", 0755);
    check(verify(entries) == -ESTALE, "same bytes in two distinct objects do not preserve aliases");
    Object copy;
    DarlingServer::FD other(open((root + "/alias").c_str(), O_PATH | O_CLOEXEC));
    require(Object::pin(other.fd(), copy) == 0, "pin identical copy before restoring alias");
    require(unlink((root + "/alias").c_str()) == 0 &&
        link((root + "/dir/tool").c_str(), (root + "/alias").c_str()) == 0, "restore alias");
    check(!verify(entries) && match({{"alias", copy}}) == -ESTALE,
        "a valid projection rejects a held byte-identical replacement");
    write(root + "/alias", "changed", 0755);
    check(verify(entries) == -ESTALE, "changed hard-link data refused");
    write(root + "/alias", "payload", 0755);
    check(LegacyProjectionDetail::verifyContents(held, entries, 0, 0) == -EPERM,
        "ordinary content cannot claim root-owned backing");
    check(verify(entries) == 0, "restored complete projection verifies");
    return failures ? 1 : 0;
}
int main(int argc, char** argv) {
    if (argc == 2) {
        int result = controls(argv[1]);
        printf("legacy public projection: %u checks, %u failures; protected mount not exercised\n", checks, failures);
        return result;
    }
    // Mounted control is explicitly separate. A real native-root parent
    // supplies a read-only bind in a disposable private mount namespace.
    require(argc == 5 && std::string(argv[1]) == "--mounted", "mounted arguments");
    require(getuid() == 0 && getgid() == 0, "native root");
    std::string root = argv[2];
    uid_t uid = strtoul(argv[3], nullptr, 10);
    gid_t gid = strtoul(argv[4], nullptr, 10);
    require(uid && gid && uid != static_cast<uid_t>(-1) && gid != static_cast<gid_t>(-1), "ordinary target");
    // The parent created the inert contents before mounting. Reconstruct the
    // independent authored expectations without reading observed metadata.
    auto a = record("alias", Kind::File, 04755);
    a.size = 7; a.alias = "alias";
    require(MetadataParsing::digest("payload", a.digest) == 0, "mounted digest");
    auto b = a; b.declaration.path = "dir/tool";
    auto linkEntry = record("link", Kind::Symlink, 0777);
    linkEntry.declaration.target = "dir/tool";
    std::vector<LegacyProjectionEntry> entries{record("", Kind::Directory, 0755), a,
        record("dir", Kind::Directory, 0755), b, linkEntry};
    auto held = pin(root);
    LegacyProjectionRoot proof;
    const int captured = LegacyProjectionRoot::capture(held, proof);
    if (captured) fprintf(stderr, "Protected native lower proof refused: %d\n", captured);
    require(captured == 0, "actual root-owned read-only source proof");
    pid_t child = fork();
    require(child >= 0, "fork control");
    if (!child) _exit(proof.status(held) == -EPERM ? 0 : 1);
    int status = 0;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "proof cannot cross a native process lifetime");
    require(setgroups(0, nullptr) == 0 && setresgid(gid, gid, gid) == 0 && setresuid(uid, uid, uid) == 0, "drop native root");
    check(proof.verify(held, entries) == 0, "ordinary process verifies the root-captured public lower");
    auto wrong = entries; wrong[1].digest[0] ^= 1; wrong[3].digest[0] ^= 1;
    check(proof.verify(held, wrong) == -ESTALE, "selected mounted lower does not authorize wrong payload");
    auto other = pin("/");
    check(proof.status(other) == -ESTALE, "different mounted root cannot reuse source proof");
    printf("legacy mounted public projection: %u checks, %u failures; guest execution not exercised\n", checks, failures);
    return failures ? 1 : 0;
}
