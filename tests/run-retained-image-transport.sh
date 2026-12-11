#!/bin/sh
# Existing private native transport only; no Process/guest authority inferred.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-retained-image-transport.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$root/internal-include" -I"$root/include" \
    "$root/tests/host/retained_image_transport_test.cpp" \
    "$root/src/retained-image-memory.cpp" "$root/src/utility.cpp" -o "$work/test"
"$work/test"
