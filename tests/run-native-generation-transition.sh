#!/bin/sh
# Actual transaction ordering with explicit native-state model and real fd custody.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-native-generation-transition.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror \
    -I"$root/internal-include" "$root/tests/host/native_generation_transition_test.cpp" \
    -o "$work/test"
"$work/test"
