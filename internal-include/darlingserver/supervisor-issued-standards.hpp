// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-standard-protocol.hpp>

namespace DarlingServer {
// Internal escrow correlation only. A frame never selects descriptors or
// authorizes a source. The independent sender retains the issued rights;
// the receiver checks them against its held Admit before acknowledging.
struct SupervisorIssuedStandards {
    struct Frame {
        uint32_t format;
        int32_t nativeProcess;
        uint64_t processIdentity, imageSequence, attempt;
        uint32_t planKind, openMask;
    };
    static_assert(sizeof(Frame) == 40 && offsetof(Frame, planKind) == 32);
    // Bind every installed restricted stop to the same RPC and lifetime endpoints.
    struct Endpoints {
        uint64_t device, inode;
        char sender[6]; // Linux autobind, including the initial abstract NUL
        uint16_t reserved;
    };
    struct CredentialRequest { Frame stop; Endpoints endpoints; };
    static_assert(sizeof(CredentialRequest) == 64);
    // An installed private stop binds the selected set-ID image and the
    // expected untainted caller. It does not grant permission to activate.
    struct CredentialReply {
        Frame stop;
        SupervisorStandardProtocol::Command image;
        uint32_t uid, gid;
    };
    static_assert(sizeof(CredentialReply) == 104);
    // Reject peers predating consumption of the execution decision before
    // the first reply. These tags identify ordering only, never activation.
    static constexpr uint32_t executionHold = 37, executionReceipt = 38;
    static int credentialReply(const SupervisorStandardProtocol::Binding& admit,
            const SupervisorStandardProtocol::Command& image, uint32_t uid, uint32_t gid,
            bool published, CredentialReply& output) noexcept {
        if (admit.attempt != 1 || !uid || !gid || uid == UINT32_MAX || gid == UINT32_MAX) return -EINVAL;
        SupervisorStandardProtocol::CommandRequest command{};
        if (int error = SupervisorStandardProtocol::encodeCommand(admit, image, command)) return error;
        Frame stop{};
        if (int error = encodeRepair(admit, stop)) return error;
        stop.format = htole32(published ? executionReceipt : executionHold);
        output = {stop, command.image, htole32(uid), htole32(gid)};
        return 0;
    }
    // Terminal qualification never has a resume acknowledgement. Neither
    // preparation nor an ordinary publication can stand in for this exchange.
#ifdef DSERVER_QUALIFY_EXEC_DECISION
    // Older qualification peers spent the execution decision after publication.
    static constexpr uint32_t terminalHold = 64, terminalPublication = 65;
#else
    static constexpr uint32_t terminalHold = 20, terminalPublication = 21;
#endif
    // Disjoint from installed and terminal exchanges at every phase.
    // A peer built for empty input cannot participate in a password exchange.
#ifdef DSERVER_QUALIFY_SUDO_COMMAND
    static constexpr uint32_t singleRequest = 71;
#else
    static constexpr uint32_t singleRequest = 66;
#endif
    static constexpr uint32_t singleHold = singleRequest + 1, singlePublication = singleRequest + 2,
        singleReceipt = singleRequest + 3, singleFinal = singleRequest + 4;
    static int singleCredentialStatus(const CredentialReply& held,
            const SupervisorStandardProtocol::Binding& admit,
            const SupervisorStandardProtocol::Command& image, uint32_t uid, uint32_t gid) noexcept {
        CredentialReply expected{};
        if (int error = credentialReply(admit, image, uid, gid, false, expected)) return error;
        expected.stop.format = htole32(singleHold);
        return std::memcmp(&held, &expected, sizeof(expected)) ? -ESTALE : 0;
    }
    static int heldCredentialStatus(const CredentialReply& held,
            const SupervisorStandardProtocol::Binding& admit,
            const SupervisorStandardProtocol::Command& image, uint32_t uid, uint32_t gid,
            bool terminal = false) noexcept {
        CredentialReply expected{};
        if (int error = credentialReply(admit, image, uid, gid, false, expected)) return error;
        if (terminal) expected.stop.format = htole32(terminalHold);
        return std::memcmp(&held, &expected, sizeof(expected)) ? -ESTALE : 0;
    }
    static unsigned count(uint32_t mask) noexcept {
        unsigned result = 0;
        for (; mask; mask >>= 1) result += mask & 1;
        return result;
    }
    static int encode(const SupervisorStandardProtocol::Binding& admit, uint32_t kind,
            uint32_t mask, Frame& output) noexcept {
        if (!SupervisorStandardProtocol::validBinding(admit) ||
                admit.phase != dserver_exec_startup_admit || (mask & ~uint32_t(7))) return -EINVAL;
        // The ordinary format must never select repair.
        if (kind != dserver_exec_standard_plan_preserve) return -EOPNOTSUPP;
        output = {htole32(6), static_cast<int32_t>(htole32(static_cast<uint32_t>(admit.nativeProcess))),
            htole64(admit.processIdentity), htole64(admit.imageSequence), htole64(admit.attempt),
            htole32(kind), htole32(mask)};
        return 0;
    }
    // The service must independently select this exchange and already own
    // all three issued descriptions. It cannot infer either from a frame.
    static int encodeRepair(const SupervisorStandardProtocol::Binding& admit, Frame& output) noexcept {
        if (!SupervisorStandardProtocol::validBinding(admit) ||
                admit.phase != dserver_exec_startup_admit) return -EINVAL;
        output = {htole32(7), static_cast<int32_t>(htole32(static_cast<uint32_t>(admit.nativeProcess))),
            htole64(admit.processIdentity), htole64(admit.imageSequence), htole64(admit.attempt),
            htole32(dserver_exec_standard_plan_repair), htole32(7)};
        return 0;
    }
    static int validateRepair(const Frame& frame, const SupervisorStandardProtocol::Binding& admit) noexcept {
        Frame expected{};
        if (int error = encodeRepair(admit, expected)) return error;
        return std::memcmp(&frame, &expected, sizeof(frame)) ? -ESTALE : 0;
    }
    // No rights accompany the post-Confirm stop or its acknowledgement.
    // Keep both messages distinct from escrow and from each other.
    static int completion(const SupervisorStandardProtocol::Binding& admit,
            Frame& request, Frame& held) noexcept {
        if (int error = encodeRepair(admit, request)) return error;
        request.format = htole32(8);
        held = request;
        held.format = htole32(9);
        return 0;
    }
    static int publication(const SupervisorStandardProtocol::Binding& admit,
            Frame& published, Frame& accepted, bool installedRepair) noexcept {
        if (int error = completion(admit, published, accepted)) return error;
        published.format = htole32(installedRepair ? installedPublication : 10);
        accepted.format = htole32(11);
        return 0;
    }
    // A preserved table never uses the repair tuple, even with all slots open.
    // Each side derives the mask from its own retained Admit table.
    static int preservedStop(const SupervisorStandardProtocol::Binding& admit, uint32_t mask,
            bool published, Frame& request, Frame& response) noexcept {
        if (int error = encode(admit, dserver_exec_standard_plan_preserve, mask, request)) return error;
        request.format = htole32(published ? 22 : 12);
        response = request;
        response.format = htole32(published ? 23 : 13);
        return 0;
    }
    // A publication ACK alone cannot establish server-side completion.
    // New publication formats reject peers predating this final exchange.
    static int finalized(const SupervisorStandardProtocol::Binding& admit,
            bool preserve, uint32_t mask, Frame& result) noexcept {
        if (preserve) {
            if (int error = encode(admit, dserver_exec_standard_plan_preserve, mask, result)) return error;
            result.format = htole32(24);
        } else {
            if (mask != 7) return -EINVAL;
            if (int error = encodeRepair(admit, result)) return error;
            result.format = htole32(25);
        }
        return 0;
    }
    static constexpr uint32_t installedPublication = 26;
    static bool valid(const Frame& frame) noexcept {
        const SupervisorStandardProtocol::Binding admit{3,
            static_cast<int32_t>(le32toh(static_cast<uint32_t>(frame.nativeProcess))),
            le64toh(frame.processIdentity), le64toh(frame.imageSequence), le64toh(frame.attempt),
            dserver_exec_startup_admit, 0};
        Frame expected{};
        return !encode(admit, le32toh(frame.planKind), le32toh(frame.openMask), expected) &&
            !std::memcmp(&frame, &expected, sizeof(frame));
    }
    // The ACK must be this exact frame, including the independently expected
    // plan kind and slot mask. Rights are ordered by ascending selected slot.
    static int validate(const Frame& frame, const SupervisorStandardProtocol::Binding& admit,
            uint32_t kind, uint32_t mask) noexcept {
        Frame expected{};
        if (int error = encode(admit, kind, mask, expected)) return error;
        return std::memcmp(&frame, &expected, sizeof(frame)) ? -ESTALE : 0;
    }
};
}
