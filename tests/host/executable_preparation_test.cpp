// Focused controls for the new preparation policy and extracted sealing seam.
// Extracts the actual private policy/header helpers without adding a production
// fixture entry to immutable admission; the complete authority also links below.
#include "filesystem_authority_support.hpp"
#include <darlingserver/sealed-payload.hpp>
using namespace ComponentTest;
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
        auto config = volume(true); config.handleProfile = NativeHandleProfile::IdentityOnly;
        FilesystemAuthority authority; okay(fixture.admit(authority, {}, config), "development authority");
        RecordedReference root, program; okay(authority.root(root), "development root");
        okay(authority.lookup(root, "program", user, program), "development program");
        uint64_t imageSize = 777;
        check(authority.prepareExecutable(program, user, 64, image, imageSize) == -EOPNOTSUPP &&
            image.descriptor() == previous && imageSize == 777,
            "read-only development source cannot manufacture admitted image content");
    } catch (const std::exception& error) { std::fprintf(stderr, "FAIL: %s\n", error.what()); return 1; }
    return finish("executable_preparation");
}
