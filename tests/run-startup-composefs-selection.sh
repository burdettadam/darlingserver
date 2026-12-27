#!/bin/sh
# Strict record format and ordinary/native-hash controls, not guest qualification.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-startup-composefs-selection.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
# An explicitly selected installation needs both kernel interfaces even
# without execution supervision. Ordinary builds retain the old-header path.
cat >"$work/missing.cpp" <<'EOF'
#include <darlingserver/native-statmount.hpp>
#if __has_include(<linux/fsverity.h>)
#include <linux/fsverity.h>
#endif
#undef STATMOUNT_MNT_OPTS
#undef FS_IOC_MEASURE_VERITY
#include <darlingserver/composefs-uapi.hpp>
EOF
check_headers() {
    "$compiler" -std=c++17 -fsyntax-only -I"$root/internal-include" \
        -DDARLING_COMPOSEFS_EXEC_SUPERVISOR=0 "$@" "$work/missing.cpp"
}
check_headers '-DDARLING_COMPOSEFS_INSTALLATION_ROOT=""'
if check_headers '-DDARLING_COMPOSEFS_INSTALLATION_ROOT="/selected"' 2>"$work/errors"; then
    exit 1
fi
grep -Fq 'requires the selected statmount UAPI' "$work/errors"
grep -Fq 'requires the selected fs-verity UAPI' "$work/errors"
# The fixture includes the coordinator with a refusing capture stub.
# Discard unused supervisor enrollment code that needs a real generation.
"$compiler" -std=c++17 -ffunction-sections -Wl,--gc-sections -g -O1 -Wall -Wextra -Werror -Wno-attributes \
    -I"$root/internal-include" -I"$root/include" -I"$root/duct-tape/include" \
    "$root/tests/host/startup_composefs_selection_test.cpp" "$root/src/startup-composefs-selection.cpp" \
    "$root/src/retained-image-memory.cpp" \
    "$root/src/utility.cpp" "$root/src/filesystem-object.cpp" "$root/src/protected-installation.cpp" \
    -lcrypto -o "$work/test"
"$work/test"
