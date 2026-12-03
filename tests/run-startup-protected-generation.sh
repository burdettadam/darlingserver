#!/bin/sh
# Actual ownership helper/header, explicit model capsule, real ordinary host controls.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-startup-protected-generation.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror \
    -I"$root/internal-include" "$root/tests/host/startup_protected_generation_test.cpp" \
    -Wl,--wrap=prctl -o "$work/test"
"$work/test"
