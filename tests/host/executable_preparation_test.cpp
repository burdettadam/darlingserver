// Focused controls for the new preparation policy and extracted sealing seam.
// Extracts the actual private policy/header helpers without adding a production
// fixture entry to immutable admission; the complete authority also links below.
#include "filesystem_authority_support.hpp"
#include <darlingserver/sealed-payload.hpp>
#include <darlingserver/recorded-stat-projection.hpp>
#include <darlingserver/held-ownership.hpp>
#include <atomic>
#include <dirent.h>
using namespace ComponentTest;
using DarlingServer::NativeWorkContext;
using DarlingServer::NativeWorkOutcome;
using DarlingServer::NativeWorkStop;

// Test-linker observation only. Forward the actual write unchanged, then retire
// this operation after native progress without a production callback or probe.
static std::atomic<bool> copyRetired{false};
static bool retireAfterCopyWrite = false;
static size_t observedCopyBytes = 0;
extern "C" ssize_t __real_pwrite(int, const void*, size_t, off_t);
extern "C" ssize_t __wrap_pwrite(int descriptor, const void* bytes, size_t size, off_t offset) {
    const auto result = __real_pwrite(descriptor, bytes, size, offset);
    if (retireAfterCopyWrite && result > 0) {
        observedCopyBytes += static_cast<size_t>(result);
        copyRetired.store(true, std::memory_order_release);
    }
    return result;
}

static size_t openDescriptorCount() {
    DIR* directory = opendir("/proc/self/fd");
    require(directory != nullptr, "descriptor inventory");
    size_t count = 0;
    errno = 0;
    while (readdir(directory)) ++count;
    const int error = errno;
    require(closedir(directory) == 0 && !error, "descriptor inventory completion");
    return count;
}

namespace DarlingServer::Filesystem {
namespace {
using namespace Records;
#include EXECUTABLE_PREPARATION_POLICY
}
}

static ReadableObject sourceAt(const std::string& path, const std::vector<uint8_t>& bytes) {
    FD writer(open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600));
    if (writer.fd() < 0 || write(writer.fd(), bytes.data(), bytes.size()) != static_cast<ssize_t>(bytes.size()))
        throw std::runtime_error("source write");
    writer = FD();
    FD reader(open(path.c_str(), O_RDONLY | O_CLOEXEC)); ReadableObject source;
    okay(ReadableObject::pin(reader.fd(), source), "source pin");
    return source;
}

// Real native objects, complete explicit pinned seed, the actual record
// store and common stat projection. This covers metadata needed by PAM
// without authenticating anyone or granting legacy prefix authority.
static void accountOwnership(const std::string& base) {
    Fixture fixture(base, "account-ownership", metadata(Kind::Directory, 0, 0, 0755));
    fixture.dir("private", metadata(Kind::Directory, 0, 0, 0755));
    fixture.dir("private/etc", metadata(Kind::Directory, 0, 0, 0755));
    const auto protectedAccount = metadata(Kind::Regular, 0, 0, 0600);
    fixture.file("private/etc/master.passwd", "disposable metadata only", protectedAccount);
    fixture.alias("private/etc/master.passwd", "private/etc/account-alias", protectedAccount);
    fixture.dir("private/etc/pam.d", metadata(Kind::Directory, 0, 0, 0755));
    fixture.file("private/etc/pam.d/test", "disposable service metadata only", metadata(Kind::Regular, 0, 0, 0644));
    fixture.dir("Users", metadata(Kind::Directory, 0, 0, 0755));
    fixture.dir("Users/disposable", metadata(Kind::Directory, 60010, 60020, 0700));
    const auto backing = nativeStat(fixture.root.fd(), "private/etc/master.passwd");
    const auto nativeHome = nativeStat(fixture.root.fd(), "Users/disposable");
    auto config = volume();
    config.handleProfile = NativeHandleProfile::IdentityOnly;
    config.writableFileNumbers = true;
    config.writableReporting = GuestReportingSelection{INT32_MAX, {GuestStatSource::BackingObservation, 0, 0}};
    WritableObjectPins pins;
    for (const auto& seed : fixture.seed)
        pins.emplace(seed.path, retainObject(fixture.root.fd(), seed.path.empty() ? "." : seed.path.c_str()));
    FilesystemAuthority authority;
    okay(FilesystemAuthority::seedDevelopment(fixture.root.fd(), fixture.stage.fd(), fixture.store.fd(),
        config, fixture.seed, {}, authority, &pins), "admit complete account metadata component");
    const auto rootCredentials = credentials(0, 0);
    const auto ordinary = credentials(60010, 60020);
    uint64_t accountNumber = 0, homeNumber = 0;
    for (int pass = 0; pass < 2; ++pass) {
        RecordedReference root, privateDir, etc, account, alias, pamDir, service, users, home;
        okay(authority.root(root), "account root");
        okay(authority.lookup(root, "private", ordinary, privateDir), "private directory");
        okay(authority.lookup(privateDir, "etc", ordinary, etc), "account directory");
        okay(authority.lookup(etc, "master.passwd", ordinary, account), "protected account object");
        okay(authority.lookup(etc, "account-alias", ordinary, alias), "account alias");
        okay(authority.lookup(etc, "pam.d", ordinary, pamDir), "service directory");
        okay(authority.lookup(pamDir, "test", ordinary, service), "service object");
        okay(authority.lookup(root, "Users", ordinary, users), "users directory");
        okay(authority.lookup(users, "disposable", ordinary, home), "account home");
        const auto accountRecord = status(authority, account), aliasRecord = status(authority, alias);
        darling_recorded_path_stat accountStat{}, aliasStat{}, serviceStat{}, homeStat{};
        okay(developmentWritablePathStat(accountRecord, accountStat), "account projection");
        okay(developmentWritablePathStat(aliasRecord, aliasStat), "alias projection");
        okay(developmentWritablePathStat(status(authority, service), serviceStat), "service projection");
        okay(developmentWritablePathStat(status(authority, home), homeStat), "home projection");
        check(accountRecord.key == aliasRecord.key && accountStat.fields.inode == aliasStat.fields.inode &&
            accountStat.fields.links == 2 && aliasStat.fields.links == 2 &&
            accountStat.fields.uid == 0 && accountStat.fields.gid == 0 && accountStat.fields.permissions == 0600 &&
            aliasStat.fields.uid == 0 && aliasStat.fields.gid == 0,
            "account hard-link aliases use one authored guest owner, mode and reporting identity");
        check(serviceStat.fields.uid == 0 && serviceStat.fields.gid == 0 && serviceStat.fields.permissions == 0644 &&
            homeStat.fields.uid == 60010 && homeStat.fields.gid == 60020 && homeStat.fields.permissions == 0700,
            "service and account-home ownership come from records, not the native invoking user");
        check(authority.accessRetained(account, ordinary, R_OK, CredentialBasis::Effective) == -EACCES &&
            authority.accessRetained(account, rootCredentials, R_OK, CredentialBasis::Effective) == 0 &&
            authority.accessRetained(home, ordinary, W_OK | X_OK, CredentialBasis::Effective) == 0,
            "access uses the same guest owner records without granting ordinary account-database reads");
        if (pass == 0) {
            accountNumber = accountStat.fields.inode;
            homeNumber = homeStat.fields.inode;
        } else {
            check(accountStat.fields.inode == accountNumber && homeStat.fields.inode == homeNumber,
                "guest file identity survives a clean record-store close and resume");
        }
        root.reset(); privateDir.reset(); etc.reset(); account.reset(); alias.reset();
        pamDir.reset(); service.reset(); users.reset(); home.reset();
        okay(authority.close(), "close account metadata component");
        if (pass == 0)
            okay(FilesystemAuthority::resumeDevelopment(fixture.root.fd(), fixture.stage.fd(), fixture.store.fd(),
                config, {}, authority, &pins), "resume clean account metadata component");
    }
    const auto afterAccount = nativeStat(fixture.root.fd(), "private/etc/master.passwd");
    const auto afterHome = nativeStat(fixture.root.fd(), "Users/disposable");
    check(backing.st_uid == afterAccount.st_uid && backing.st_gid == afterAccount.st_gid &&
        backing.st_mode == afterAccount.st_mode && nativeHome.st_uid == afterHome.st_uid &&
        nativeHome.st_gid == afterHome.st_gid && nativeHome.st_mode == afterHome.st_mode,
        "guest record admission and reporting never chown or chmod native backing objects");
}

static void heldOwnershipControls(const std::string& directory) {
    const auto path = directory + "/owner", alias = directory + "/alias";
    FD file(open(path.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600));
    require(file.fd() >= 0 && link(path.c_str(), alias.c_str()) == 0, "create owner aliases");
    FD other(open(alias.c_str(), O_PATH | O_CLOEXEC));
    auto original = std::make_shared<Object>();
    Object linked;
    require(Object::pin(file.fd(), *original) == 0 && Object::pin(other.fd(), linked) == 0, "pin aliases");
    struct stat observed{};
    NativeMetadata native{};
    require(!fstat(file.fd(), &observed) && !original->metadata(native), "observe ownership fixture");
    HeldOwnership table;
    GuestOwner out{99, 100};
    check(table.lookup(linked, out) == -ENODATA && out.uid == 99 && out.gid == 100,
        "unbound files do not inherit backing owners");
    check(table.add(original, native.mountId + 1, observed, {23, 24}) == -ESTALE &&
        table.add(original, native.mountId, observed, {UINT32_MAX, 24}) == -EINVAL,
        "mount mismatch and reserved identity refuse binding");
    check(table.add(original, native.mountId, observed, {23, 24, 010000}) == -EINVAL &&
        table.add(original, native.mountId, observed, {23, 24, 04755}) == 0 &&
        table.add(original, native.mountId, observed, {23, 24, 0755}) == -ESTALE &&
        table.add(original, native.mountId, observed, {23, 25}) == -ESTALE,
        "conflicting owner cannot replace a held binding");
    original.reset();
    check(!table.lookup(linked, out) && out.uid == 23 && out.gid == 24 && out.permissions == 04755,
        "separately opened hard link reports the authored owner pair");
    require(!unlink(path.c_str()), "remove original alias");
    FD replacement(open(path.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600));
    Object fresh;
    require(!Object::pin(replacement.fd(), fresh), "pin replacement");
    out = {99, 100};
    check(table.lookup(fresh, out) == -ENODATA && out.uid == 99 && out.gid == 100,
        "same-name replacement has no retained ownership");
    check(table.lookup(linked, out) == -ESTALE && out.uid == 99 && out.gid == 100,
        "changed link count invalidates the retained observation");
    require(!unlink(path.c_str()) && !unlink(alias.c_str()), "remove ownership fixture");
}

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    alarm(20);
    heldOwnershipControls(argv[1]);
    try {
        OperationCredentials user{0, 502, 0, 505, {503}, 0022};
        check(executablePreparationPolicy(metadata(Kind::Regular, 502, 505, 0500), user) == 0,
            "effective owner read and execute admitted");
        check(executablePreparationPolicy(metadata(Kind::Regular, 501, 504, 0500), user) == -EACCES,
            "real root does not supply effective execution permission");
        check(executablePreparationPolicy(metadata(Kind::Regular, 501, 503, 0050), user) == 0,
            "supplementary group can supply read and execute");
        check(executablePreparationPolicy(metadata(Kind::Regular, 502, 505, 0100), user) == -EOPNOTSUPP,
            "execute-only does not gain exported read bytes");
        check(executablePreparationPolicy(metadata(Kind::Regular, 502, 505, 04500), user) == -EOPNOTSUPP,
            "set-ID preparation remains unsupported");
        using Policy = ExecutablePrivilegePolicy;
        for (uint16_t mode : {04755, 02755, 06755}) {
            check(executablePreparationPolicy(metadata(Kind::Regular, 0, 42, mode), user,
                Policy::RestrictedCandidate) == 0, "authored set-ID mode is eligible only for restricted candidate staging");
            check(executablePreparationPolicy(metadata(Kind::Regular, 0, 42, mode), user) == -EOPNOTSUPP,
                "ordinary staging does not suppress set-ID mode");
        }
        check(executablePreparationPolicy(metadata(Kind::Regular, 0, 0, 0755), user,
            Policy::RestrictedCandidate) == -EOPNOTSUPP, "ordinary modes cannot manufacture restricted candidates");
        check(executablePreparationPolicy(metadata(Kind::Regular, 502, 505, 04100), user,
            Policy::RestrictedCandidate) == -EOPNOTSUPP, "restricted execute-only cannot gain read bytes");
        check(executablePreparationPolicy(metadata(Kind::Regular, 0, 0, 04700), user,
            Policy::RestrictedCandidate) == -EACCES, "restricted staging uses effective guest access");
        check(executablePreparationPolicy(metadata(Kind::Regular, UINT32_MAX, 0, 04755), user,
            Policy::RestrictedCandidate) == -EINVAL, "invalid owner record cannot prepare a restricted image");
        check(executablePreparationPolicy(metadata(Kind::Regular, 0, 0, 014755), user,
            Policy::RestrictedCandidate) == -EINVAL, "invalid mode record cannot prepare a restricted image");
        user.effectiveUid = 0;
        check(executablePreparationPolicy(metadata(Kind::Regular, 0, 0, 0644), user) == -EACCES,
            "root still requires a recorded execute bit");
        check(executablePreparationPolicy(metadata(Kind::Directory, 0, 0, 0755), user) == -EACCES,
            "directory is not an executable image");

        std::vector<uint8_t> bytes(40, 0);
        auto word = [&](size_t offset, uint32_t value) {
            for (size_t i = 0; i < 4; ++i) bytes[offset + i] = static_cast<uint8_t>(value >> (8 * i));
        };
        word(0, 0xfeedfacf); word(4, 0x01000007); word(12, 2); word(16, 1); word(20, 8);
        auto source = sourceAt(std::string(argv[1]) + "/source", bytes);
        std::array<uint8_t, 32> digest{}; unsigned int size = 0;
        if (EVP_Digest(bytes.data(), bytes.size(), digest.data(), &size, EVP_sha256(), nullptr) != 1 || size != digest.size())
            throw std::runtime_error("fixture digest");
        ReadableObject image;
        check(SealedPayload::capture(source, bytes.size(), digest, 64, image) == 0,
            "shared capture accepts expected bytes");
        constexpr int seals = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
        check((fcntl(image.descriptor(), F_GETFL) & O_ACCMODE) == O_RDONLY &&
            (fcntl(image.descriptor(), F_GETFD) & FD_CLOEXEC) &&
            (fcntl(image.descriptor(), F_GET_SEALS) & seals) == seals,
            "published image is read-only close-on-exec and fully sealed");
        check(executablePreparationHeader(image, bytes.size()) == 0,
            "direct x86_64 executable framing accepted without claiming loader validation");
        const int previous = image.descriptor();
        auto wrong = digest; wrong[0] ^= 1;
        check(SealedPayload::capture(source, bytes.size(), wrong, 64, image) == -ESTALE && image.descriptor() == previous,
            "expected-content mismatch preserves previous output");
        check(SealedPayload::capture(source, bytes.size(), digest, 39, image) == -EFBIG && image.descriptor() == previous,
            "bounded preparation preserves previous output");
        const NativeWorkContext retired([] { return true; });
        const auto beforeStop = openDescriptorCount();
        auto stopped = SealedPayload::capture(retired, source, bytes.size(), digest, 64, image);
        check(stopped.stop == NativeWorkStop::Cancelled && !stopped.error &&
            image.descriptor() == previous && openDescriptorCount() == beforeStop,
            "pre-canceled capture preserves its output and native owners");
        const auto expired = NativeWorkContext().withDeadline(NativeWorkContext::Clock::now());
        stopped = SealedPayload::capture(expired, source, bytes.size(), digest, 64, image);
        check(stopped.stop == NativeWorkStop::TimedOut && !stopped.error && image.descriptor() == previous,
            "expired capture remains a typed stop and preserves output");
        {
            std::vector<uint8_t> large(65553, 0x5a);
            auto largeSource = sourceAt(std::string(argv[1]) + "/large-source", large);
            std::array<uint8_t, 32> largeDigest{};
            if (EVP_Digest(large.data(), large.size(), largeDigest.data(), &size, EVP_sha256(), nullptr) != 1 ||
                size != largeDigest.size()) throw std::runtime_error("large fixture digest");
            const auto beforeCopy = openDescriptorCount();
            const NativeWorkContext duringCopy([] { return copyRetired.load(std::memory_order_acquire); });
            retireAfterCopyWrite = true;
            stopped = SealedPayload::capture(duringCopy, largeSource, large.size(), largeDigest, large.size(), image);
            retireAfterCopyWrite = false;
            check(stopped.stop == NativeWorkStop::Cancelled && !stopped.error && observedCopyBytes > 0 &&
                image.descriptor() == previous && openDescriptorCount() == beforeCopy,
                "retirement after a real copy write drops the candidate without leaking owners");
            copyRetired.store(false, std::memory_order_release);
            ReadableObject retried;
            const auto completed = SealedPayload::capture(duringCopy, largeSource, large.size(), largeDigest, large.size(), retried);
            std::vector<uint8_t> retained(large.size()); size_t count = 0;
            check(completed.succeeded() && retried.readAt(retained.data(), retained.size(), 0, count) == 0 &&
                count == large.size() && retained == large && (fcntl(retried.descriptor(), F_GET_SEALS) & seals) == seals,
                "a fresh controlled capture after retirement publishes only the sealed expected bytes");
        }
        word(12, 6);
        auto library = sourceAt(std::string(argv[1]) + "/library", bytes);
        check(executablePreparationHeader(library, bytes.size()) == -EOPNOTSUPP,
            "library is outside direct executable preparation");
        word(12, 2); word(20, 9);
        auto malformed = sourceAt(std::string(argv[1]) + "/malformed", bytes);
        check(executablePreparationHeader(malformed, bytes.size()) == -ENOEXEC,
            "load-command span cannot exceed the admitted image");

        Fixture fixture(argv[1], "development");
        fixture.file("program", "untrusted", metadata(Kind::Regular, 0, 0, 06755));
        fixture.symlink("link", "program");
        auto config = volume(true); config.handleProfile = NativeHandleProfile::IdentityOnly;
        FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "development authority");
        RecordedReference root, program, link; okay(authority.root(root), "development root");
        okay(authority.lookup(root, "program", user, program), "development program");
        okay(authority.lookup(root, "link", user, link), "development link");
        uint64_t imageSize = 777;
        check(authority.prepareExecutable(program, user, 64, image, imageSize) == -EOPNOTSUPP &&
            image.descriptor() == previous && imageSize == 777,
            "read-only development source cannot manufacture admitted image content");
        RecordedReference keptReference = root;
        RecordedStatus keptStatus{}; keptStatus.nativeSize = 777;
        std::string keptLink = "unchanged";
        const std::array<NativeWorkOutcome, 7> canceledPathStages{{
            authority.status(retired, program, keptStatus),
            authority.readlink(retired, link, keptLink),
            authority.searchRetainedDirectory(retired, root, user, CredentialBasis::Effective),
            authority.parentRetainedDirectory(retired, root, user, CredentialBasis::Effective, keptReference),
            authority.lookupRetained(retired, root, "program", user, CredentialBasis::Effective, keptReference),
            authority.accessRetained(retired, program, user, R_OK),
            authority.openRetained(retired, root, "program", program, user, DataAccess::Read, keptReference),
        }};
        check(std::all_of(canceledPathStages.begin(), canceledPathStages.end(), [](const auto& result) {
                return !result.error && result.stop == NativeWorkStop::Cancelled;
            }) && keptStatus.nativeSize == 777 && keptLink == "unchanged" &&
            status(authority, keptReference).key == status(authority, root).key &&
            authority.state() == ComponentState::ActiveDevelopment,
            "retired authority pathname stages preserve outputs without poisoning the authority");
        std::shared_ptr<const ExecutableImage> prepared;
        const auto supervised = authority.prepareSupervisedExecutableImage({}, program, user, 64, prepared);
        check(supervised.error == -EOPNOTSUPP && !prepared && authority.state() == ComponentState::ActiveDevelopment,
            "supervised classification cannot admit a development record");
        const auto denied = authority.prepareRestrictedExecutableCandidate(NativeWorkContext(), program, user, 64, prepared);
        check(denied.error == -EOPNOTSUPP && !prepared && authority.state() == ComponentState::ActiveDevelopment,
            "development set-ID record cannot manufacture a restricted image or poison state");
        stopped = authority.prepareRestrictedExecutableCandidate(retired, program, user, 64, prepared);
        check(!stopped.error && stopped.stop == NativeWorkStop::Cancelled && !prepared,
            "retired restricted candidate request publishes nothing");
        stopped = authority.prepareExecutableImage(retired, program, user, 64, prepared);
        check(!stopped.error && stopped.stop == NativeWorkStop::Cancelled && !prepared &&
            authority.state() == ComponentState::ActiveDevelopment,
            "retired executable authority admission cannot publish a candidate or poison state");
        accountOwnership(argv[1]);
    } catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
    return finish("executable_preparation");
}
