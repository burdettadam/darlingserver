// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-standard-protocol.hpp>

namespace DarlingServer {
// Correlation for supervisor-owned native births. The sender's kernel
// credentials and independently retained process pins supply authority.
struct SupervisorForkProtocol {
    enum class Phase : uint32_t {
        Prepare = 40, Prepared = 41, ParentReady = 42, Birth = 43,
        Install = 44, Installed = 45, Cancel = 46, Bound = 48, BoundAck = 49, Finalized = 50
    };
    struct Frame {
        uint32_t format;
        int32_t nativeProcess;
        uint64_t processIdentity, imageSequence, issuer, operation;
    };
    static_assert(sizeof(Frame) == 40 && offsetof(Frame, issuer) == 24);
    static constexpr uint64_t selectedOperation = uint64_t{1} << 63;
    static bool validPhase(Phase phase) noexcept {
        switch (phase) {
            case Phase::Prepare: case Phase::Prepared: case Phase::ParentReady:
            case Phase::Finalized: case Phase::Birth: case Phase::Bound: case Phase::BoundAck: case Phase::Install: case Phase::Installed: case Phase::Cancel:
                return true;
        }
        return false;
    }
    static int encode(const SupervisorStandardProtocol::Binding& parent, uint64_t issuer,
            uint64_t operation, Phase phase, Frame& output) noexcept {
        if (!SupervisorStandardProtocol::validBinding(parent) || parent.phase != dserver_exec_startup_admit || !issuer || issuer == UINT64_MAX ||
                !(operation & selectedOperation) || operation == UINT64_MAX || !validPhase(phase))
            return -EINVAL;
        output = {htole32(static_cast<uint32_t>(phase)), static_cast<int32_t>(htole32(parent.nativeProcess)),
            htole64(parent.processIdentity), htole64(parent.imageSequence), htole64(issuer), htole64(operation)};
        return 0;
    }
    static int match(const Frame& supplied, const SupervisorStandardProtocol::Binding& parent,
            uint64_t issuer, uint64_t operation, Phase phase) noexcept {
        Frame expected{};
        if (int error = encode(parent, issuer, operation, phase, expected)) return error;
        return std::memcmp(&supplied, &expected, sizeof(expected)) ? -ESTALE : 0;
    }
};
}
