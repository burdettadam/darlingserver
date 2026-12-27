#!/bin/sh
# Real fixed-exec/child mechanics with an explicit model capture refusal.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-startup-composefs-coordinator.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"${CC:-cc}" -std=c11 -g -O1 -Wall -Wextra -Werror -static \
    "$root/tests/host/startup_composefs_helper_test.c" -o "$work/helper"
# The fixture includes the coordinator with a refusing capture stub.
# Discard unused supervisor enrollment code that needs a real generation.
"$compiler" -std=c++17 -ffunction-sections -Wl,--gc-sections -g -O1 -Wall -Wextra -Werror -Wno-attributes \
    -I"$root/internal-include" -I"$root/include" -I"$root/duct-tape/include" \
    "$root/tests/host/startup_composefs_coordinator_test.cpp" \
    "$root/src/startup-composefs-selection.cpp" \
    "$root/src/retained-image-memory.cpp" \
    "$root/src/utility.cpp" "$root/src/filesystem-object.cpp" "$root/src/protected-installation.cpp" \
    -lcrypto -o "$work/test"
"$work/test" "$work/helper"
