#!/bin/sh
# Strict record format and ordinary/native-hash controls, not guest qualification.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-startup-composefs-selection.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror -Wno-attributes \
    -I"$root/internal-include" -I"$root/include" -I"$root/duct-tape/include" \
    "$root/tests/host/startup_composefs_selection_test.cpp" "$root/src/startup-composefs-selection.cpp" \
    "$root/src/retained-image-memory.cpp" \
    "$root/src/utility.cpp" "$root/src/filesystem-object.cpp" "$root/src/protected-installation.cpp" \
    -lcrypto -o "$work/test"
"$work/test"
