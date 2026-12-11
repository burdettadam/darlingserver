// Focused controls for the new preparation policy and extracted sealing seam.
// Extracts the actual private policy/header helpers without adding a production
// fixture entry to immutable admission; the complete authority also links below.
#include "filesystem_authority_support.hpp"
#include <darlingserver/sealed-payload.hpp>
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

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    alarm(20);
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
        fixture.file("program", "untrusted", metadata(Kind::Regular, 0, 0, 0755));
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
        stopped = authority.prepareExecutableImage(retired, program, user, 64, prepared);
        check(!stopped.error && stopped.stop == NativeWorkStop::Cancelled && !prepared &&
            authority.state() == ComponentState::ActiveDevelopment,
            "retired executable authority admission cannot publish a candidate or poison state");
    } catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
    return finish("executable_preparation");
}
