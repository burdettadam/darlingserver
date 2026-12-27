#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-paired-capture.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror -UNDEBUG -pthread \
    -I"$root/internal-include" -I"$root/include" \
    "$root/tests/host/paired_image_capture_test.cpp" "$root/src/retained-image-memory.cpp" \
    "$root/src/utility.cpp" -Wl,--wrap=_Znwm -o "$work/test"
"$work/test"
