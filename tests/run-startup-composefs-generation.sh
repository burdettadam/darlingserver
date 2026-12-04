#!/bin/sh
# Actual typed owner, explicit model capture/authority, ordinary native controls.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-startup-composefs-generation.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror \
    -I"$root/internal-include" "$root/tests/host/startup_composefs_generation_test.cpp" -o "$work/test"
"$work/test"
