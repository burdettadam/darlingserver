// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <darlingserver/filesystem-object.hpp>
#include <darlingserver/guest-metadata.hpp>
#include <darlingserver/held-ownership.hpp>
#include <darlingserver/protected-installation.hpp>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/magic.h>
#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#endif
#endif
#include <initializer_list>
#include <map>
#include <string_view>
#include <new>
#include <darlingserver/file-digest.hpp>
#include <set>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace DarlingServer::Filesystem {

// A public, runnable, read-only projection is distinct from the publisher's
// private 0700/0600 tree. This comparison never grants guest access or exec.
struct LegacyProjectionEntry {
    GuestMetadataDeclaration declaration;
    uint64_t size = 0;
    DeclarationGeneration digest{};
    // Every regular file has a group, including singleton aliases.
    std::string alias;
};

// Borrowed for one comparison on the same public mount. This does not
// establish which file a child will execute or authorize a supervisor reply.
struct ProjectionExecutable {
    std::string_view path;
    const Object& pin;
};

namespace LegacyProjectionDetail {
using Kind = GuestMetadataDeclaration::Kind;

inline int openPath(int root, const std::string& path, int flags) {
#if defined(SYS_openat2) && defined(RESOLVE_BENEATH) && defined(RESOLVE_NO_SYMLINKS) && defined(RESOLVE_NO_MAGICLINKS) && defined(RESOLVE_NO_XDEV)
    struct open_how how{};
    how.flags = flags | O_CLOEXEC | O_NOFOLLOW;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    int opened = syscall(SYS_openat2, root, path.empty() ? "." : path.c_str(), &how, sizeof(how));
    return opened < 0 ? -errno : opened;
#else
    (void)root; (void)path; (void)flags;
    return -ENOTSUP;
#endif
}

inline bool publicMode(const GuestMetadataDeclaration& entry) {
    if (entry.mode & ~07777u) return false;
    switch (entry.kind) {
        case Kind::Directory: return (entry.mode & 0555) == 0555;
        case Kind::File:
            return (entry.mode & 0444) == 0444 &&
                ((entry.mode & 0111) == 0 || (entry.mode & 0111) == 0111);
        case Kind::Symlink: return entry.mode == 0777;
    }
    return false;
}

inline bool nativeMode(const GuestMetadataDeclaration& entry, const struct stat& observed,
    uid_t uid, gid_t gid) {
    if (observed.st_uid != uid || observed.st_gid != gid) return false;
    const auto mode = observed.st_mode & 07777;
    if (entry.kind == Kind::Symlink)
        return S_ISLNK(observed.st_mode) && mode == 0777 && observed.st_nlink == 1;
    // A physically read-only view may expose root-owned 0644/0755 installation
    // modes, but may not expose native set-ID or group/other writable objects.
    if (entry.kind == Kind::Directory)
        return S_ISDIR(observed.st_mode) && (mode == 0555 || mode == 0755);
    const mode_t publicBits = (entry.mode & 0111) ? 0555 : 0444;
    return S_ISREG(observed.st_mode) && (mode == publicBits || mode == (publicBits | 0200));
}

inline int names(int descriptor, size_t limit, std::set<std::string>& output) {
    int fd = fcntl(descriptor, F_DUPFD_CLOEXEC, 0);
    if (fd < 0) return -errno;
    DIR* directory = fdopendir(fd);
    if (!directory) { int error = -errno; close(fd); return error; }
    std::unique_ptr<DIR, int(*)(DIR*)> owner(directory, closedir);
    errno = 0;
    while (auto* item = readdir(directory)) {
        if (!strcmp(item->d_name, ".") || !strcmp(item->d_name, "..")) continue;
        if (output.size() >= limit || !output.emplace(item->d_name).second) return -ESTALE;
        errno = 0;
    }
    return errno ? -errno : 0;
}

inline int payload(int descriptor, uint64_t size, const DeclarationGeneration& expected) {
    DeclarationGeneration actual{};
    if (int error = fileDigest(descriptor, size, actual)) return error;
    return actual == expected ? 0 : -ESTALE;
}

// Content/graph verification is independently testable under ordinary native
// IDs. Passing this function is NOT native protection or mount admission.
inline int verifyContents(const Object& root, const std::vector<LegacyProjectionEntry>& entries,
    uid_t expectedUid, gid_t expectedGid, std::initializer_list<ProjectionExecutable> executables = {}) {
    try {
        if (entries.empty() || entries.size() > InstallationDeclarations::maxEntries + 1) return -EINVAL;
        std::map<std::string, const LegacyProjectionEntry*> indexed;
        std::map<std::string, std::set<std::string>> children;
        std::map<std::string, size_t> aliasCounts;
        uint64_t total = 0;
        for (const auto& entry : entries) {
            const auto& declaration = entry.declaration;
            const auto& path = declaration.path;
            if (!publicMode(declaration)) return -EACCES;
            if (!indexed.emplace(path, &entry).second) return -EINVAL;
            if (declaration.kind == Kind::Directory) children.try_emplace(path);
            if (declaration.kind == Kind::File) {
                if (entry.alias.empty() || entry.size > InstallationDeclarations::maxPayloadBytes ||
                    entry.size > 16 * InstallationDeclarations::maxPayloadBytes - total) return -E2BIG;
                total += entry.size;
                ++aliasCounts[entry.alias];
            } else if (!entry.alias.empty() || entry.size) return -EINVAL;
            if (path.empty()) continue;
            if (path.front() == '/' || path.back() == '/' || path.size() > 4095) return -EINVAL;
            for (size_t at = 0; at < path.size();) {
                auto end = path.find('/', at);
                if (end == std::string::npos) end = path.size();
                auto component = path.substr(at, end - at);
                if (component.empty() || component == "." || component == ".." ||
                    component.find('\0') != std::string::npos) return -EINVAL;
                at = end + 1;
            }
        }
        if (!children.count("") || !indexed.count("")) return -EINVAL;
        for (const auto& item : indexed) {
            const auto& path = item.first;
            if (!path.empty()) {
                auto slash = path.rfind('/');
                auto parent = children.find(slash == std::string::npos ? "" : path.substr(0, slash));
                if (parent == children.end()) return -EINVAL;
                parent->second.emplace(slash == std::string::npos ? path : path.substr(slash + 1));
            }
            const auto& entry = *item.second;
            if (entry.declaration.kind == Kind::File) {
                auto group = indexed.find(entry.alias);
                if (group == indexed.end() || group->second->declaration.kind != Kind::File ||
                    group->second->alias != entry.alias || group->second->digest != entry.digest ||
                    group->second->size != entry.size || group->second->declaration.mode != entry.declaration.mode ||
                    group->second->declaration.uid != entry.declaration.uid ||
                    group->second->declaration.gid != entry.declaration.gid) return -EINVAL;
            }
        }
        if (executables.size() > entries.size()) return -EINVAL;
        std::map<std::string_view, const Object*> pending;
        for (const auto& executable : executables)
            if (!pending.emplace(executable.path, &executable.pin).second) return -EINVAL;
        NativeMetadata rootMetadata{};
        if (int error = root.metadata(rootMetadata)) return error;
        using Identity = std::pair<dev_t, ino_t>;
        std::map<std::string, Identity> groups;
        std::map<Identity, std::string> identities;
        for (const auto& item : indexed) {
            const auto& path = item.first;
            const auto& entry = *item.second;
            const auto kind = entry.declaration.kind;
            // Inspect a no-follow O_PATH pin before opening data. A wrong
            // kind must not open a device or block on a pipe.
            int fd = openPath(root.descriptor(), path, O_PATH);
            if (fd < 0) return fd;
            FD opened(fd);
            Object object;
            if (int error = Object::pin(fd, object)) return error;
            NativeMetadata native{};
            if (int error = object.metadata(native)) return error;
            if (native.mountId != rootMetadata.mountId ||
                (path.empty() && !sameNativeIdentity(native, rootMetadata))) return -EXDEV;
            struct stat before{}, after{};
            if (fstat(fd, &before) < 0) return -errno;
            if (!nativeMode(entry.declaration, before, expectedUid, expectedGid)) return -EPERM;
            // Compare against the object already pinned for hashing. Never
            // resolve an extra pathname supplied by the launch record.
            auto expected = pending.find(path);
            if (expected != pending.end()) {
                if (kind != Kind::File || !(entry.declaration.mode & 0111)) return -EACCES;
                NativeMetadata pinned{};
                if (int error = expected->second->metadata(pinned)) return error;
                if (!sameNativeIdentity(native, pinned)) return -ESTALE;
                pending.erase(expected);
            }
            FD data;
            if (kind != Kind::Symlink) {
                int readable = openPath(root.descriptor(), path,
                    kind == Kind::Directory ? O_RDONLY | O_DIRECTORY : O_RDONLY | O_NONBLOCK);
                if (readable < 0) return readable;
                data = FD(readable);
                Object identity;
                if (int error = Object::pin(readable, identity)) return error;
                NativeMetadata reread{};
                if (int error = identity.metadata(reread)) return error;
                if (!sameNativeIdentity(native, reread)) return -ESTALE;
                struct stat observed{};
                if (fstat(readable, &observed) < 0) return -errno;
                if (!HeldOwnership::unchanged(before, observed)) return -ESTALE;
            }
            if (kind == Kind::Directory) {
                std::set<std::string> actual;
                if (int error = names(data.fd(), children.at(path).size(), actual)) return error;
                if (actual != children.at(path)) return -ESTALE;
            } else if (kind == Kind::Symlink) {
                char target[4096];
                auto length = readlinkat(fd, "", target, sizeof(target));
                if (length < 0) return -errno;
                if (static_cast<size_t>(length) == sizeof(target) ||
                    entry.declaration.target != std::string(target, length)) return -ESTALE;
            } else {
                if (before.st_size < 0 || uint64_t(before.st_size) != entry.size ||
                    before.st_nlink != aliasCounts.at(entry.alias)) return -ESTALE;
                Identity identity{before.st_dev, before.st_ino};
                auto group = groups.emplace(entry.alias, identity);
                if (!group.second && group.first->second != identity) return -ESTALE;
                auto inverse = identities.emplace(identity, entry.alias);
                if (!inverse.second && inverse.first->second != entry.alias) return -ESTALE;
                if (int error = payload(data.fd(), entry.size, entry.digest)) return error;
            }
            if (fstat(fd, &after) < 0) return -errno;
            if (!HeldOwnership::unchanged(before, after)) return -ESTALE;
        }
        return pending.empty() ? 0 : -ENOENT;
    } catch (const std::bad_alloc&) { return -ENOMEM; }
}

// Both copy verification and overlay admission derive this exact public
// graph from the retained generation. Neither trusts a runtime listing.
inline int publicSubset(std::vector<LegacyProjectionEntry>& entries) {
    std::map<std::string, bool> visible;
    for (const auto& row : entries)
        if (!visible.emplace(row.declaration.path, publicMode(row.declaration)).second) return -EINVAL;
    if (!visible.count("") || !visible.at("")) return -EACCES;
    // A path sorts after its parent regardless of component depth.
    for (auto& item : visible) {
        if (item.first.empty()) continue;
        auto slash = item.first.rfind('/');
        auto parent = visible.find(slash == std::string::npos ? "" : item.first.substr(0, slash));
        if (parent == visible.end()) return -EINVAL;
        item.second = item.second && parent->second;
    }
    for (const auto& row : entries) {
        if (row.declaration.kind != Kind::File) continue;
        auto first = visible.find(row.alias);
        if (first == visible.end() || first->second != visible.at(row.declaration.path)) return -EACCES;
    }
    entries.erase(std::remove_if(entries.begin(), entries.end(), [&](const auto& row) {
        return !visible.at(row.declaration.path);
    }), entries.end());
    return 0;
}

// A projected root is handled separately by lowerOwner. Only paths
// verified on both the public lower and reference overlay can be indexed.
template<class Add>
int indexPublicOrigins(const std::vector<LegacyProjectionEntry>& verified, Add add) {
    for (const auto& row : verified) {
        if (row.declaration.path.empty()) continue;
        if (int error = add(row.declaration)) return error;
    }
    return 0;
}

inline int readOnlyMount(const Object& root) {
    struct statfs fs{};
    if (fstatfs(root.descriptor(), &fs) < 0) return -errno;
    constexpr unsigned long required = ST_RDONLY | ST_NOSUID | ST_NODEV;
    return (static_cast<unsigned long>(fs.f_flags) & required) == required ? 0 : -EPERM;
}
}

// Startup alone captures the root before dropping native privilege; a
// separately selected protected generation still supplies the expected graph.
class LegacyProjectionRoot {
    Object _root;
    NativeMetadata _identity{};
    pid_t _process = -1;
public:
    LegacyProjectionRoot() = default;
    LegacyProjectionRoot(LegacyProjectionRoot&&) = default;
    LegacyProjectionRoot& operator=(LegacyProjectionRoot&&) = default;
    LegacyProjectionRoot(const LegacyProjectionRoot&) = delete;
    LegacyProjectionRoot& operator=(const LegacyProjectionRoot&) = delete;

    static int capture(const Object& lower, LegacyProjectionRoot& output) {
        if (getuid() || geteuid() || getgid() || getegid()) return -EPERM;
        if (output._root.descriptor() >= 0) return -EBUSY;
        if (int error = LegacyProjectionDetail::readOnlyMount(lower)) return error;
        struct statfs fs{};
        if (fstatfs(lower.descriptor(), &fs) < 0) return -errno;
        if (fs.f_type != EXT4_SUPER_MAGIC) return -ENOTSUP;
        if (int error = ProtectedInstallation::unmappedMount(lower.descriptor())) return error;
        LegacyProjectionRoot candidate;
        if (int error = Object::pin(lower.descriptor(), candidate._root)) return error;
        if (int error = candidate._root.metadata(candidate._identity)) return error;
        const auto& id = candidate._identity;
        if (!id.mountRootKnown || !id.mountRoot || id.owner || id.group ||
            !S_ISDIR(id.mode) || ((id.mode & 07777) != 0555 && (id.mode & 07777) != 0755)) return -EPERM;
        candidate._process = getpid();
        output = std::move(candidate);
        return 0;
    }

    int status(const Object& lower) const {
        if (_root.descriptor() < 0) return -ENODATA;
        if (_process != getpid()) return -EPERM;
        NativeMetadata held{}, current{};
        if (int error = _root.metadata(held)) return error;
        if (int error = lower.metadata(current)) return error;
        if (!sameNativeIdentity(_identity, held) || !sameNativeIdentity(held, current) ||
            held.owner != _identity.owner || held.group != _identity.group || held.mode != _identity.mode ||
            current.owner != held.owner || current.group != held.group || current.mode != held.mode) return -ESTALE;
        return LegacyProjectionDetail::readOnlyMount(lower);
    }

    int verify(const Object& lower, const std::vector<LegacyProjectionEntry>& entries,
        std::initializer_list<ProjectionExecutable> executables = {}) const {
        if (int error = status(lower)) return error;
        if (int error = LegacyProjectionDetail::verifyContents(lower, entries, 0, 0, executables)) return error;
        return status(lower);
    }
};
}
