#!/bin/sh
# Real native endpoints only; no selected-image or guest-ABI qualification.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-inert-pipe.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$root/internal-include" "$root/tests/host/inert_pipe_test.cpp" \
    "$root/src/utility.cpp" -o "$work/test"
"$work/test"
