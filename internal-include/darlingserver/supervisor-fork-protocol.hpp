// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-standard-protocol.hpp>
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
#include <darlingserver/capture-policy.hpp>
#endif

namespace DarlingServer {
// Correlation for supervisor-owned native births. The sender's kernel
// credentials and independently retained process pins supply authority.
struct SupervisorForkProtocol {
    enum class Phase : uint32_t {
        Prepare = 40, Prepared = 41, ParentReady = 42, Birth = 43,
        Install = 44, Installed = 45, Cancel = 46, Bound = 48, BoundAck = 49, Finalized = 50,
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
        TerminalReceiver = 51, TerminalDelivered = 52, TerminalRestorePrepared = 53, TerminalRestored = 54, ConfirmRestoration = 55, CommandTerminal = 56, RequestCommandTerminal = 57,
#endif
    };
    struct Frame {
        uint32_t format;
        int32_t nativeProcess;
        uint64_t processIdentity, imageSequence, issuer, operation;
    };
    static_assert(sizeof(Frame) == 40 && offsetof(Frame, issuer) == 24);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    struct TerminalReceipt {
        Frame binding;
        uint64_t receiverCookie;
    };
    static_assert(sizeof(TerminalReceipt)==48 && sizeof(TerminalReceipt)<=SupervisorStandardProtocol::responseSize);
#endif
    // Prepared carries creator slot numbers only. The two transferred
    // descriptors are still the supervisor-owned child channels.
    using TerminalNumbers = std::array<int, 3>;
    template<Phase phase>
    struct TerminalPacket {
        static_assert(phase == Phase::Prepared
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
            || phase == Phase::TerminalRestorePrepared || phase == Phase::TerminalRestored
#endif
        );
        Frame binding;
        std::array<uint32_t, 3> numbers;
        uint32_t reserved;
    };
    using TerminalPrepared = TerminalPacket<Phase::Prepared>;
    static_assert(sizeof(TerminalPrepared) == 56 && offsetof(TerminalPrepared, numbers) == 40);
    static_assert(sizeof(TerminalPrepared) <= SupervisorStandardProtocol::responseSize);
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    using RestorationPrepared = TerminalPacket<Phase::TerminalRestorePrepared>;
    using RestorationReceipt = TerminalPacket<Phase::TerminalRestored>;
    static_assert(sizeof(RestorationPrepared) == 56 && sizeof(RestorationReceipt) == 56);
#endif
    static bool validNumbers(const TerminalNumbers& slots) noexcept {
        return slots[0] >= 3 && slots[1] >= 3 && slots[2] >= 3 &&
            slots[0] != slots[1] && slots[0] != slots[2] && slots[1] != slots[2];
    }
    template<Phase phase>
    static int encodeTerminals(const SupervisorStandardProtocol::Binding& parent,
            uint64_t issuer, uint64_t operation, const TerminalNumbers& numbers,
            TerminalPacket<phase>& output) noexcept {
        if (!validNumbers(numbers)) return -EINVAL;
        TerminalPacket<phase> packet{};
        if (int error = encode(parent, issuer, operation, phase, packet.binding)) return error;
        for (size_t i = 0; i < numbers.size(); ++i) packet.numbers[i] = htole32(numbers[i]);
        output = packet;
        return 0;
    }
    template<Phase phase>
    static int decodeTerminals(const TerminalPacket<phase>& packet, const SupervisorStandardProtocol::Binding& parent,
            uint64_t issuer, uint64_t operation, TerminalNumbers& output) noexcept {
        if (int error = match(packet.binding, parent, issuer, operation, phase)) return error;
        if (packet.reserved) return -EPROTO;
        TerminalNumbers numbers{};
        for (size_t i = 0; i < numbers.size(); ++i) {
            const auto value = le32toh(packet.numbers[i]);
            if (value > static_cast<uint32_t>(std::numeric_limits<int>::max())) return -EPROTO;
            numbers[i] = static_cast<int>(value);
        }
        if (!validNumbers(numbers)) return -EPROTO;
        output = numbers;
        return 0;
    }
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    // These packets carry slot numbers only. The authenticated transport
    // must check peer identity, packet size and descriptor count separately.
    static int matchRestoration(const RestorationReceipt& packet,
            const SupervisorStandardProtocol::Binding& parent, uint64_t issuer,
            uint64_t operation, const TerminalNumbers& slots) noexcept {
        RestorationReceipt expected{};
        if (int error = encodeTerminals(parent, issuer, operation, slots, expected)) return error;
        return std::memcmp(&packet, &expected, sizeof(expected)) ? -ESTALE : 0;
    }
#endif
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    // Correlates a command-side terminal with an already registered child.
    // The packet carries no authority independently of its verified channel,
    // child process pin, completed fork lease and separately checked right.
    struct CommandTerminal {
        Frame parent;
        int32_t childProcess;
        uint32_t followerSlot;
        uint64_t childIdentity;
    };
    static_assert(sizeof(CommandTerminal) == 56);
    static int encodeCommandTerminal(const SupervisorStandardProtocol::Binding& parent,
            uint64_t issuer, uint64_t operation, pid_t child, uint64_t identity,
            int slot, CommandTerminal& output) noexcept {
        if (child <= 1 || child == parent.nativeProcess || (!identity || identity == UINT64_MAX) ||
                identity == parent.processIdentity || slot < 3) return -EINVAL;
        CommandTerminal packet{};
        if (int error=encode(parent,issuer,operation,Phase::CommandTerminal,packet.parent)) return error;
        packet.childProcess=static_cast<int32_t>(htole32(static_cast<uint32_t>(child)));
        packet.followerSlot=htole32(static_cast<uint32_t>(slot));
        packet.childIdentity=htole64(identity);
        output=packet;
        return 0;
    }
    static int matchCommandTerminal(const CommandTerminal& packet,
            const SupervisorStandardProtocol::Binding& parent,uint64_t issuer,uint64_t operation,
            pid_t child,uint64_t identity,int slot) noexcept {
        CommandTerminal expected{};
        if (int error=encodeCommandTerminal(parent,issuer,operation,child,identity,slot,expected)) return error;
        return std::memcmp(&packet,&expected,sizeof(expected)) ? -ESTALE : 0;
    }

    // An inherited process has no replacement image sequence. Correlate it
    // with the installed birth on its dedicated channel. No standard phase
    // can be encoded as an inherited request, or vice versa.
    struct InheritedParent {
        SupervisorCaptureBinding initial;
        uint64_t birthOperation;
    };
    struct InheritedFrame {
        uint32_t format;
        int32_t nativeProcess;
        uint64_t processIdentity, birthOperation, issuer, operation;
    };
    static_assert(sizeof(InheritedFrame)==sizeof(Frame) && offsetof(InheritedFrame,issuer)==24);
    static constexpr uint32_t inheritedTag=0x10000;
    static int encodeInherited(const InheritedParent& parent,pid_t native,
            uint64_t issuer,uint64_t operation,Phase phase,InheritedFrame& output) noexcept {
        switch (phase) {
            case Phase::Prepare: case Phase::Prepared: case Phase::ParentReady:
            case Phase::Birth: case Phase::Bound: case Phase::BoundAck: case Phase::Install:
            case Phase::Installed: case Phase::Finalized: case Phase::Cancel: break;
            default: return -EINVAL;
        }
        if (native<=1 || !parent.initial.initialFor(native) ||
                !(parent.birthOperation & selectedOperation) || operation<=parent.birthOperation ||
                operation==UINT64_MAX || !issuer || issuer==UINT64_MAX) return -EINVAL;
        output={htole32(inheritedTag | static_cast<uint32_t>(phase)),static_cast<int32_t>(htole32(native)),
                htole64(parent.initial.processIdentity),htole64(parent.birthOperation),
                htole64(issuer),htole64(operation)};
        return 0;
    }
    static int matchInherited(const InheritedFrame& request,const InheritedParent& parent,
            pid_t native,uint64_t issuer,uint64_t operation,Phase phase) noexcept {
        InheritedFrame expected{};
        if (int error=encodeInherited(parent,native,issuer,operation,phase,expected)) return error;
        return std::memcmp(&request,&expected,sizeof(expected)) ? -ESTALE : 0;
    }
    using InheritedPrepare = InheritedFrame;
    static constexpr uint32_t inheritedPrepareFormat=inheritedTag | static_cast<uint32_t>(Phase::Prepare);
    static int encodeInheritedPrepare(const InheritedParent& parent,pid_t native,
            uint64_t issuer,uint64_t operation,InheritedPrepare& output) noexcept {
        return encodeInherited(parent,native,issuer,operation,Phase::Prepare,output);
    }
    static int matchInheritedPrepare(const InheritedPrepare& request,const InheritedParent& parent,
            pid_t native,uint64_t issuer,uint64_t operation) noexcept {
        return matchInherited(request,parent,native,issuer,operation,Phase::Prepare);
    }
#endif
    static constexpr uint64_t selectedOperation = uint64_t{1} << 63;
    static bool validPhase(Phase phase) noexcept {
        switch (phase) {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
            case Phase::TerminalReceiver: case Phase::TerminalDelivered:
            case Phase::TerminalRestorePrepared: case Phase::TerminalRestored: case Phase::ConfirmRestoration: case Phase::CommandTerminal: case Phase::RequestCommandTerminal:
#endif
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
