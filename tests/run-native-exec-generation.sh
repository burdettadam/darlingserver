#!/bin/sh
# Kernel exec-event ownership only; no memory acquisition or guest authority.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-exec-generation.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror -UNDEBUG -pthread \
    -I"$root/internal-include" -I"$root/include" \
    "$root/tests/host/native_exec_generation_test.cpp" "$root/src/utility.cpp" \
    -Wl,--wrap=waitpid -o "$work/test"
"$work/test"
