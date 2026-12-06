// SPDX-License-Identifier: GPL-3.0-or-later
// Actual typed startup owner and pre-worker transfer, with an explicit model
// capture/authority. This does not model or qualify the privileged transition,
// Composefs, source-FD mounting or namespace/GC lifetime. Those use the actual
// native consumer. Ordinary IDs, dumpability, fork and descriptor retirement
// below are real kernel operations.
#include <array>
#include <darlingserver/readonly-guest-stat-policy.hpp>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <system_error>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <vector>

static unsigned checks, captures, observations;
static int captureError, authorityError;
static bool identityMismatch;
static void check(bool value, const char* text) {
    ++checks;
    if (!value) { fprintf(stderr, "FAIL: %s (errno=%d)\n", text, errno); std::exit(1); }
    printf("PASS: %s\n", text);
}

#define _DARLINGSERVER_IMAGE_GENERATION_HPP_
#define _DARLINGSERVER_FILESYSTEM_AUTHORITY_HPP_
namespace DarlingServer::Filesystem {
using DeclarationGeneration = std::array<uint8_t, 32>;
struct ProtectedGenerationSelection { std::string identifier; DeclarationGeneration manifestDigest{}; };
struct ComposefsGenerationSelection {
    ProtectedGenerationSelection generation;
    DeclarationGeneration imageVerityDigest{};
    std::array<uint8_t, 16> volume{};
    uid_t finalUid = 0;
    gid_t finalGid = 0;
    std::vector<gid_t> finalGroups;
};
class ComposefsGeneration {
    int _descriptor = -1;
    pid_t _pid = 0;
    ComposefsGenerationSelection _selection;
public:
    ComposefsGeneration() = default;
    ~ComposefsGeneration() { if (_descriptor >= 0) close(_descriptor); }
    ComposefsGeneration(const ComposefsGeneration&) = delete;
    ComposefsGeneration& operator=(const ComposefsGeneration&) = delete;
    ComposefsGeneration(ComposefsGeneration&& other) noexcept:
        _descriptor(std::exchange(other._descriptor, -1)), _pid(other._pid), _selection(std::move(other._selection)) {}
    ComposefsGeneration& operator=(ComposefsGeneration&& other) noexcept {
        if (this != &other) {
            if (_descriptor >= 0) close(_descriptor);
            _descriptor = std::exchange(other._descriptor, -1);
            _pid = other._pid;
            _selection = std::move(other._selection);
        }
        return *this;
    }
    static int captureAndDrop(const char*, const char*, const char*,
        const ComposefsGenerationSelection& expected, ComposefsGeneration& output) {
        ++captures;
        if (captureError) return captureError;
        ComposefsGeneration candidate;
        candidate._selection = expected;
        candidate._pid = getpid();
        candidate._descriptor = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (candidate._descriptor < 0) return -errno;
        output = std::move(candidate);
        return 0;
    }
    explicit operator bool() const noexcept { return _descriptor >= 0; }
    int descriptorForModelTest() const noexcept { return _descriptor; }
    std::string identifier() const { return identityMismatch ? "wrong" : _selection.generation.identifier; }
    DeclarationGeneration manifestDigest() const { return _selection.generation.manifestDigest; }
    DeclarationGeneration imageVerityDigest() const { return _selection.imageVerityDigest; }
    int confinementStatus() const {
        ++observations;
        if (_pid != getpid() || getuid() != _selection.finalUid || getgid() != _selection.finalGid) return -EPERM;
        const int dumpable = prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL);
        return dumpable < 0 ? -errno : dumpable == 0 ? 0 : -EPERM;
    }
};
class FilesystemAuthority {
    ComposefsGeneration _generation;
public:
    std::optional<ReadonlyGuestReportingSelection> observedReporting;
    static int constructComposefsInvestigation(ComposefsGeneration&& source, FilesystemAuthority& output,
        std::optional<ReadonlyGuestReportingSelection> reporting = std::nullopt) {
        if (authorityError) return authorityError;
        if (output._generation) return -EBUSY;
        if (reporting && !reporting->valid()) return -EINVAL;
        output._generation = std::move(source);
        output.observedReporting = reporting;
        return 0;
    }
    explicit operator bool() const noexcept { return bool(_generation); }
};
}

#include "../../src/startup-composefs-generation.cpp"

namespace DarlingServer {
// Model the private handoff seam only; real installedSelection admission
// remains in the coordinator and is not simulated here.
class StartupComposefsCoordinator {
public:
    static void report(StartupComposefsGeneration& owner, Filesystem::ReadonlyGuestReportingSelection reporting) {
        owner._reporting = reporting;
    }
};
class Server {
public:
    static StartupComposefsGeneration take(StartupComposefsGeneration&& prepared) {
        return StartupComposefsGeneration::checkedForServer(std::move(prepared));
    }
};
}

using namespace DarlingServer;
using namespace DarlingServer::Filesystem;
static_assert(!std::is_copy_constructible_v<StartupComposefsGeneration>);
static_assert(!std::is_copy_assignable_v<StartupComposefsGeneration>);
static_assert(std::is_nothrow_move_constructible_v<StartupComposefsGeneration>);
static_assert(std::is_nothrow_move_assignable_v<StartupComposefsGeneration>);

int main() {
    check(getuid() != 0 && getgid() != 0, "model owner tests require ordinary native IDs");
    check(prctl(PR_SET_DUMPABLE, 1UL, 0UL, 0UL, 0UL) == 0, "initial ordinary dumpability");
    StartupComposefsGeneration owner;
    const ComposefsGeneration* visible = reinterpret_cast<const ComposefsGeneration*>(1);
    check(owner.get(visible) == 0 && !visible && !owner && observations == 0,
        "empty handoff does not inspect or change native confinement");
    auto empty = Server::take(std::move(owner));
    FilesystemAuthority authority;
    check(!empty && std::move(empty).consumeForInvestigation(authority) == -ENOENT && !authority &&
        observations == 0 && prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 1,
        "empty pre-worker handoff cannot create authority or repair dumpability");
    ComposefsGenerationSelection selection;
    selection.generation.identifier = std::string(32, '1');
    selection.generation.manifestDigest.fill(2);
    selection.imageVerityDigest.fill(3);
    selection.volume.fill(4);
    selection.finalUid = getuid(); selection.finalGid = getgid(); selection.finalGroups = {getgid()};
    captureError = -ENOTSUP;
    check(StartupComposefsGeneration::captureAndDrop("/policy", "/image", "/mount", selection, owner) == -ENOTSUP &&
        !owner && captures == 1, "preflight refusal from fixed factory preserves empty startup owner");
    captureError = 0;
    check(prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0, "establish model capsule confinement before capture");
    check(StartupComposefsGeneration::captureAndDrop("/policy", "/image", "/mount", selection, owner) == 0 && owner &&
        owner.get(visible) == 0 && visible, "actual owner accepts successful complete model transaction");
    const int retained = visible->descriptorForModelTest();
    StartupComposefsCoordinator::report(owner, {301, {ReadonlyGuestStatSource::BackingObservation, 0, 57}});
    selection.generation.identifier[0] = '9'; selection.imageVerityDigest.fill(9);
    check(owner.get(visible) == 0 && visible && visible->identifier() == std::string(32, '1') &&
        visible->imageVerityDigest().front() == 3, "owner retains independent selection after caller input changes");
    const unsigned capturedBeforeBusy = captures;
    check(StartupComposefsGeneration::captureAndDrop("/other", "/other-image", "/other-mount", selection, owner) == -EBUSY &&
        owner && captures == capturedBeforeBusy && fcntl(retained, F_GETFD) >= 0,
        "occupied output refuses replacement before invoking native factory");
    identityMismatch = true;
    check(owner.get(visible) == -ESTALE && !visible && owner, "selection mismatch clears lookup output and retains owner");
    bool refused = false;
    try { auto invalid = Server::take(std::move(owner)); }
    catch (const std::system_error& error) { refused = error.code().value() == ESTALE; }
    check(refused && owner && fcntl(retained, F_GETFD) >= 0, "pre-worker transfer refuses altered selection without consuming it");
    check(std::move(owner).consumeForInvestigation(authority) == -ESTALE && !authority && owner,
        "selection mismatch cannot reach the shared authority constructor");
    identityMismatch = false;
    check(prctl(PR_SET_DUMPABLE, 1UL, 0UL, 0UL, 0UL) == 0, "revoke model native confinement");
    check(owner.get(visible) == -EPERM && !visible && owner &&
        prctl(PR_GET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 1, "owner refuses changed confinement without repairing dumpability");
    refused = false;
    try { auto invalid = Server::take(std::move(owner)); }
    catch (const std::system_error& error) { refused = error.code().value() == EPERM; }
    check(refused && owner, "pre-worker validation refuses changed native confinement");
    check(prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == 0, "restore explicit model fixture confinement");
    auto checked = Server::take(std::move(owner));
    check(checked && !owner && checked.get(visible) == 0 && visible->descriptorForModelTest() == retained,
        "pre-worker transfer moves the exact completed owner without duplicating its descriptor");
    fflush(nullptr);
    pid_t child = fork();
    check(child >= 0, "fork explicit model PID confinement control");
    if (!child) {
        const ComposefsGeneration* forked = visible;
        _exit(checked.get(forked) == -EPERM && !forked ? 0 : 1);
    }
    int status = 0;
    check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
        checked.get(visible) == 0, "forked model owner refuses a different capture PID while parent remains usable");
    authorityError = -ENOMEM;
    check(std::move(checked).consumeForInvestigation(authority) == -ENOMEM && checked && !authority &&
        fcntl(retained, F_GETFD) >= 0 && !authority.observedReporting, "shared authority refusal preserves both owners and does not publish reporting");
    authorityError = 0;
    check(std::move(checked).consumeForInvestigation(authority) == 0 && !checked && authority &&
        fcntl(retained, F_GETFD) >= 0 && authority.observedReporting &&
        authority.observedReporting->device == 301 && authority.observedReporting->policy.generation == 57 &&
        authority.observedReporting->policy.flags == 0,
        "successful consuming continuation preserves exact capability and explicitly selected reporting values");
    check(checked.get(visible) == 0 && !visible && std::move(checked).consumeForInvestigation(authority) == -ENOENT,
        "consumed owner exposes no stale capability and cannot join twice");
    authority = FilesystemAuthority();
    check(fcntl(retained, F_GETFD) < 0 && errno == EBADF, "final authority retirement closes the model root descriptor");
    fflush(nullptr);
    child = fork();
    check(child >= 0, "fork terminal post-transaction handoff failure control");
    if (!child) {
        identityMismatch = true;
        StartupComposefsGeneration failed;
        StartupComposefsGeneration::captureAndDrop("/policy", "/image", "/mount", selection, failed);
        _exit(1);
    }
    check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == EX_OSERR,
        "a failed post-transaction typed handoff terminates instead of returning to legacy startup");
    printf("PASS: %u startup Composefs ownership checks; explicit model capsule and authority only\n", checks);
    return 0;
}
