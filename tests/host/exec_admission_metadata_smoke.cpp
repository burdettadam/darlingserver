// SPDX-License-Identifier: GPL-3.0-or-later
// Source-built admission metadata controls. No guest, native credentials,
// selected executable or restricted runtime is created by this fixture.
#include <darlingserver/exec-admission.hpp>
#include <cstdint>
#include <cstdio>
#include <initializer_list>

using DarlingServer::ExecAdmission;
static unsigned checks = 0;
static bool require(bool condition, const char* label) {
    ++checks;
    if (!condition) std::fprintf(stderr, "FAIL: %s\n", label);
    return condition;
}
int main() {
    dtape_exec_credential_plan_t ordinary{{501, 502, 503, 504, 505, 506}, 501, 502, 0755,
        dtape_exec_credential_policy_ordinary, true};
    auto expected = ExecAdmission::prepare(17, 3, ordinary);
    if (!require(bool(expected) && expected->status(17, 3, ordinary,
            dserver_exec_startup_ordinary_restore) == 0,
            "ordinary distinct-ID admission preserves its own phase")) return 1;
    uint32_t dtape_credentials_t::* const fields[] = {
        &dtape_credentials_t::real_uid, &dtape_credentials_t::effective_uid,
        &dtape_credentials_t::saved_uid, &dtape_credentials_t::real_gid,
        &dtape_credentials_t::effective_gid, &dtape_credentials_t::saved_gid,
    };
    for (auto field : fields) {
        auto changed = ordinary;
        changed.before.*field = UINT32_MAX;
        if (!require(!ExecAdmission::prepare(17, 3, changed),
                "ordinary reserved credential baseline refused")) return 1;
        changed = ordinary;
        changed.before.*field = UINT32_MAX - 1;
        if (!require(bool(ExecAdmission::prepare(17, 3, changed)),
                "ordinary high unsigned nonreserved baseline remains supported")) return 1;
    }
    auto trusted = ordinary;
    trusted.policy = dtape_exec_credential_policy_trusted_set_id;
    if (!require(!ExecAdmission::prepare(17, 3, trusted),
            "trusted policy with no set-ID bits is refused")) return 1;
    for (uint32_t bits : {UINT32_C(04000), UINT32_C(02000), UINT32_C(06000)}) {
        trusted.executable_mode = (ordinary.executable_mode | bits);
        auto candidate = ExecAdmission::prepare(17, 3, trusted);
        if (!require(bool(candidate) &&
                candidate->observers() == ExecAdmission::Observers::ResetBeforeCredentials &&
                candidate->standardDescriptors() == ExecAdmission::StandardDescriptors::AuthoritativeSlots &&
                candidate->disposition() == dserver_exec_startup_restricted &&
                candidate->status(17, 3, trusted, dserver_exec_startup_restricted) == -EOPNOTSUPP,
                "trusted set-ID remains explicitly nonactivating")) return 1;
        for (auto field : fields) {
            auto changed = trusted;
            changed.before.*field = UINT32_MAX;
            if (!require(!ExecAdmission::prepare(17, 3, changed),
                    "restricted reserved credential baseline refused")) return 1;
        }
        auto changed = trusted;
        changed.before.saved_uid ^= 1;
        if (!require(candidate->status(17, 3, changed, dserver_exec_startup_restricted) == -ESTALE,
                "restricted admission baseline cannot be replayed")) return 1;
        changed = trusted;
        changed.executable_mode = ordinary.executable_mode;
        if (!require(candidate->status(17, 3, changed, dserver_exec_startup_restricted) == -ESTALE,
                "restricted executable metadata cannot change after prepare")) return 1;
    }
    std::printf("PASS exec admission metadata: %u source-bound controls (restricted startup remains disabled)\n", checks);
    return 0;
}
