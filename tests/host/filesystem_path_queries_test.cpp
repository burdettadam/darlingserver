// Focused public access/faccessat controls on real retained temporary files.
// Provenance: Apple public access(2), including AT_EACCESS and AT_SYMLINK_NOFOLLOW.
#include "filesystem_authority_support.hpp"
#include <darlingserver/filesystem-path-resolver.hpp>
#include <atomic>
#include <chrono>
#include <future>
#include <thread>
using namespace ComponentTest;
using DarlingServer::NativeWorkContext;
using DarlingServer::NativeWorkOutcome;
using DarlingServer::NativeWorkStop;

static bool stopped(const NativeWorkOutcome& outcome, NativeWorkStop reason = NativeWorkStop::Cancelled) {
    return !outcome.succeeded() && outcome.error == 0 && outcome.stop == reason;
}

// Hold the real authority transaction at its existing mutation seam. The
// resolver's retirement predicate only reads an independently retained token.
struct AdmissionPause : Faults {
    std::atomic<bool> armed{false};
    std::promise<void> entered, release;
    std::shared_future<void> resume = release.get_future().share();
    int at(FaultPoint point) noexcept override {
        if (point == FaultPoint::BeforeNativeMutation && armed.exchange(false)) {
            entered.set_value();
            resume.wait();
        }
        return 0;
    }
};

static void controlledPaths(const std::string& base) {
    using namespace std::chrono_literals;
    Fixture f(base, "controlled-paths");
    f.dir("a"); f.file("a/file", "DATA"); f.file("sentinel", "OLD");
    f.file("denied", "PRIVATE", metadata(Kind::Regular, 101, 201, 0000));
    f.symlink("link", "a/file");
    auto config = volume(); config.handleProfile = NativeHandleProfile::IdentityOnly;
    auto pause = std::make_shared<AdmissionPause>();
    FilesystemAuthority a; okay(f.admit(a, pause, config), "controlled path authority");
    {
        auto owner = credentials();
        PathContext context; okay(PathContext::create(a, context), "controlled path context");
        PathResolver r(context); PathSelection selected;
        okay(r.resolve("sentinel", owner, {}, selected), "selection before retirement");
        const auto key = status(a, selected.object).key;
        RecordedStatus observed = status(a, selected.object);
        RecordedReference data = selected.object;
        std::string target = "unchanged";
        const NativeWorkContext retired([]() noexcept { return true; });
        check(stopped(r.resolve(retired, "a/missing", owner,
            {PathFinalSymlink::Follow, MissingFinal::Allow, CredentialBasis::Effective}, selected)) &&
            selected.name == "sentinel" && status(a, selected.object).key == key,
            "retired traversal preserves selection and cannot become an allowed missing leaf");
        check(stopped(r.status(retired, "link", owner, PathFinalSymlink::Follow, observed)) && observed.key == key,
            "retired path status preserves the caller's observation");
        check(stopped(r.readlink(retired, "link", owner, target)) && target == "unchanged",
            "retired readlink preserves literal output");
        check(stopped(r.access(retired, "link", owner, R_OK)), "retired access stays a typed stop");
        check(stopped(r.open(retired, "link", owner, DataAccess::Read, PathFinalSymlink::Follow, data)) &&
            status(a, data).key == key, "retired open preserves the previous reference");
        check(stopped(r.openSelected(retired, selected, owner, DataAccess::Read, data)) && status(a, data).key == key,
            "retired selected open preserves the previous reference");
        const auto expired = NativeWorkContext().withDeadline(NativeWorkContext::Clock::now());
        check(stopped(r.readlink(expired, "link", owner, target), NativeWorkStop::TimedOut) && target == "unchanged",
            "expired path context remains distinguishable from cancellation and preserves output");

        const NativeWorkContext live([]() noexcept { return false; });
        PathSelection resolved, missing;
        check(r.resolve(live, "a/../link", owner, {}, resolved).succeeded() &&
            r.openSelected(live, resolved, owner, DataAccess::Read, data).succeeded() && read(a, data) == "DATA",
            "controlled traversal and selected open retain dotdot and symlink selection");
        check(r.open(live, "link", owner, DataAccess::Read, PathFinalSymlink::Follow, data).succeeded() &&
            read(a, data) == "DATA", "controlled open returns actual selected data");
        check(r.status(live, "link", owner, PathFinalSymlink::Retain, observed).succeeded() &&
            observed.metadata.kind == Kind::Symlink && r.readlink(live, "link", owner, target).succeeded() && target == "a/file",
            "controlled status and readlink retain the literal-link policy");
        check(r.access(live, "denied", owner, R_OK).error == -EACCES,
            "controlled access preserves an ordinary permission refusal");
        check(r.resolve(live, "a/missing", owner,
            {PathFinalSymlink::Follow, MissingFinal::Allow, CredentialBasis::Effective}, missing).succeeded() &&
            !missing.object && missing.hasNamedLeaf() && missing.name == "missing",
            "live controlled traversal still permits an explicitly allowed missing leaf");

        RecordedReference writer;
        okay(r.open("sentinel", owner, DataAccess::ReadWrite, PathFinalSymlink::Follow, writer), "admission holder data");
        auto entered = pause->entered.get_future();
        pause->armed = true;
        int writeResult = -EINPROGRESS;
        std::thread holder([&] { writeResult = a.write(writer, owner, 0, bytes("NEW")); });
        require(entered.wait_for(2s) == std::future_status::ready, "authority holder entered");
        auto retiredWhileQueued = std::make_shared<std::atomic<bool>>(false);
        NativeWorkContext waiting([retiredWhileQueued]() noexcept { return retiredWhileQueued->load(); });
        std::promise<void> started; auto beginning = started.get_future();
        auto pending = std::async(std::launch::async, [&] {
            started.set_value();
            return r.resolve(waiting, "link", owner, {}, selected);
        });
        require(beginning.wait_for(2s) == std::future_status::ready, "queued traversal started");
        const bool queued = pending.wait_for(50ms) == std::future_status::timeout;
        retiredWhileQueued->store(true);
        const bool leftBeforeRelease = pending.wait_for(2s) == std::future_status::ready;
        pause->release.set_value(); holder.join();
        const auto outcome = pending.get();
        check(queued && leftBeforeRelease && stopped(outcome),
            "retired traversal leaves queued authority admission before the independent holder is released");
        okay(writeResult, "independent admitted write completes");
        check(selected.name == "sentinel" && status(a, selected.object).key == key &&
            a.state() == ComponentState::ActiveDevelopment && read(a, writer) == "NEW",
            "queued retirement preserves selection without poisoning or canceling the admitted write");
    }
    okay(a.close(), "controlled path clean close");
}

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
    try { queries(argv[1], false); queries(argv[1], true); controlledPaths(argv[1]); }
    catch (const std::exception& e) { std::fprintf(stderr, "FAIL: %s\n", e.what()); return 1; }
    return finish("filesystem_path_queries");
}
