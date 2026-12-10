// Focused public access/faccessat controls on real retained temporary files.
// Provenance: Apple public access(2), including AT_EACCESS and AT_SYMLINK_NOFOLLOW.
#include "filesystem_authority_support.hpp"
#include <darlingserver/filesystem-path-resolver.hpp>
using namespace ComponentTest;
static void queries(const std::string& base, bool readonly) {
    Fixture f(base, readonly ? "readonly-queries" : "queries");
    f.dir("real", metadata(Kind::Directory, 501, 504, 0700));
    f.dir("effective", metadata(Kind::Directory, 502, 505, 0700));
    f.dir("group", metadata(Kind::Directory, 999, 503, 0050));
    f.file("real/file", "real", metadata(Kind::Regular, 501, 504, 0600));
    f.file("effective/file", "effective", metadata(Kind::Regular, 502, 505, 0600));
    f.file("group/file", "group", metadata(Kind::Regular, 999, 503, 0040));
    f.file("final", "final", metadata(Kind::Regular, 502, 505, 0600));
    f.symlink("dangling", "missing", metadata(Kind::Symlink, 501, 504, 0400));
    f.symlink("real/link", "file"); f.symlink("effective/link", "file"); f.symlink("link", "final");
    auto config = volume(readonly); config.handleProfile = NativeHandleProfile::IdentityOnly;
    FilesystemAuthority a; okay(f.admit(a, {}, config), "query authority");
    PathContext context; okay(PathContext::create(a, context), "query context"); PathResolver r(context);
    OperationCredentials user{501, 502, 504, 505, {}, 0022};
    auto access = [&](const char* path, int mode, CredentialBasis basis,
        PathFinalSymlink links = PathFinalSymlink::Follow, const RecordedReference* directory = nullptr) {
        return r.access(path, user, mode, directory, basis, links);
    };
    const auto real = CredentialBasis::Real, effective = CredentialBasis::Effective;
    const auto follow = PathFinalSymlink::Follow, retain = PathFinalSymlink::Retain;
    check(access("real/file", R_OK, real) == 0 && access("real/file", R_OK, effective) == -EACCES,
        "real IDs govern searched prefixes and final object");
    check(access("effective/file", R_OK, real) == -EACCES && access("effective/file", R_OK, effective) == 0,
        "effective IDs govern searched prefixes and final object");
    check(access("final", R_OK, real) == -EACCES && access("final", R_OK, effective) == 0,
        "final permissions use requested basis independently of prefix traversal");
    check(access("group/file", R_OK, real) == -EACCES && access("group/file", R_OK, effective) == -EACCES,
        "unrelated primary groups cannot search group-only prefix");
    user.supplementaryGroups = {503};
    check(access("group/file", R_OK, real) == 0 && access("group/file", R_OK, effective) == 0,
        "supplementary group remains active for either credential basis");
    user.supplementaryGroups.clear(); user.realGid = 503;
    check(access("group/file", R_OK, real) == 0 && access("group/file", R_OK, effective) == -EACCES,
        "real primary group remains independent of effective group");
    user.realGid = 504; user.effectiveGid = 503;
    check(access("group/file", R_OK, real) == -EACCES && access("group/file", R_OK, effective) == 0,
        "effective primary group remains independent of real group");
    user.effectiveGid = 505;
    check(access("dangling", F_OK, real) == -ENOENT && access("dangling", F_OK, real, retain) == 0,
        "no-follow retains a dangling link without resolving its target");
    check(access("dangling", R_OK, real, retain) == 0 && access("dangling", R_OK, effective, retain) == -EACCES,
        "literal link uses recorded permissions and selected credential basis");
    check(access("link", R_OK, real) == -EACCES && access("link", R_OK, effective) == 0,
        "final symlink traversal preserves selected credential basis");
    check(access("final", W_OK, effective) == (readonly ? -EROFS : 0), "immutable volume refuses write queries");
    check(access("dangling", W_OK, real, retain) == (readonly ? -EROFS : -EACCES),
        "literal link retains read-only and guest permission refusals");
    check(access("final", 8, real) == -EINVAL && access("final", F_OK, static_cast<CredentialBasis>(99)) == -EINVAL &&
        access("final", F_OK, real, PathFinalSymlink::Reject) == -EINVAL, "invalid modes, bases and policies refuse");
    std::string target = "unchanged";
    check(r.readlink("real/link", user, target) == -EACCES && target == "unchanged",
        "readlink effective traversal denial leaves output intact");
    check(r.readlink("effective/link", user, target) == 0 && target == "file", "readlink returns literal bytes");
    PathSelection selected; okay(r.resolve("effective", user, {}, selected), "query directory anchor");
    check(access("file", R_OK, effective, follow, &selected.object) == 0 &&
        access("file", R_OK, real, follow, &selected.object) == -EACCES, "retained anchor uses requested search basis");
    RecordedReference invalid;
    check(access("/final", R_OK, effective, follow, &invalid) == 0 &&
        access("final", R_OK, effective, follow, &invalid) == -EBADF, "absolute path omits unused anchor");
    PathContext current; okay(context.withCurrentDirectory(selected.object, user, current), "retained cwd");
    check(PathResolver(current).access("file", user, R_OK, nullptr, effective) == 0 &&
        PathResolver(current).access("file", user, R_OK) == -EACCES, "retained cwd keeps explicit basis");
}
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    alarm(30);
    try { queries(argv[1], false); queries(argv[1], true); }
    catch (const std::exception& e) { std::fprintf(stderr, "FAIL: %s\n", e.what()); return 1; }
    return finish("filesystem_path_queries");
}
