// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cerrno>
#include <cstdio>
#include <string>

namespace DarlingServer::PrefixSetup {

enum class OverlayIndex { Legacy, Required };

// Callers supply checked option paths or fixed fixture paths. Keep descriptor
// ownership and publication at the call site, independent of mount retries.
using MountCall = int (*)(const char*, const char*, const char*, unsigned long, const void*);

template<OverlayIndex policy>
int mountKernelOverlay(MountCall invoke, const char* target, const std::string& lower,
        const std::string& upper, const std::string& work, bool rootless = false) {
    const std::string layers = "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + work;
    auto request = [&](const std::string& options) {
        return invoke("overlay", target, "overlay", 0, options.c_str());
    };
    if constexpr (policy == OverlayIndex::Required) {
        // A retry with kernel defaults could split a lower hard-link group.
        return request(layers + ",index=on,nfs_export=off,uuid=on,metacopy=off,redirect_dir=on,xino=on");
    } else {
        static_assert(policy == OverlayIndex::Legacy);
        // Only a user namespace needs user.overlay.* marks. A root prefix
        // may already contain trusted.overlay.* marks that userxattr ignores.
        if (rootless) {
            int result = request(layers + ",index=off,userxattr");
            if (result == 0 || errno != EINVAL)
                return result;
        }
        int result = request(layers + ",index=off");
        if (result != 0 && errno == EINVAL)
            result = request(layers);
        if (rootless && result == 0)
            std::fprintf(stderr, "Mounted the overlay without userxattr: folder renames and re-creation will fail in this prefix\n");
        return result;
    }
}

}
