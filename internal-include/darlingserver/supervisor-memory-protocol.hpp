// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/capture-policy.hpp>
#include <cstring>

namespace DarlingServer {
// Selected only by trusted startup configuration, never by a guest packet.
enum class SupervisorMemoryMode { WriteOnly, IndependentReadWrite };
struct SupervisorMemoryProtocol {
    // Formats 1/2 identify legacy captures, 3 standards, and 4 fork channels.
    // The access field describes two distinct rights, never an O_RDWR right.
    struct Pair {
        uint32_t format = 5;
        uint32_t access = 3;
        SupervisorCaptureBinding image;
    };
    static_assert(sizeof(Pair) == 32, "fixed paired capture packet");
    static bool valid(const SupervisorCaptureBinding& image) noexcept {
        return image.initialFor(image.nativeProcess) ||
            image.replacementFor(image.nativeProcess, image.processIdentity);
    }
    static int encode(const SupervisorCaptureBinding& image, Pair& output) noexcept {
        if (!valid(image)) return -EINVAL;
        output = {5, 3, image};
        return 0;
    }
    static int decode(const Pair& response, const Pair& expected) noexcept {
        if (response.format != 5 || response.access != 3 || !valid(response.image)) return -EPROTO;
        return std::memcmp(&response, &expected, sizeof(response)) ? -ESTALE : 0;
    }
};
}
