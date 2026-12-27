#!/bin/sh
# Independent read capability only. No acquisition service or guest admission.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-image-read.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror -UNDEBUG -pthread \
    -I"$root/internal-include" -I"$root/include" \
    "$root/tests/host/retained_image_read_memory_test.cpp" "$root/src/utility.cpp" -o "$work/test"
"$work/test" --structural
