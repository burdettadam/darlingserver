#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-native-identity.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -Wall -Wextra -Werror -UNDEBUG \
    -I"$root/internal-include" "$root/tests/host/native_process_identity_test.cpp" \
    "$root/src/utility.cpp" -o "$work/test"
"$work/test"
