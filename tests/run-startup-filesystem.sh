#!/bin/sh
# Actual startup ownership and legacy reader controls; no admitted image model.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-startup-filesystem.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$root/internal-include" -I"$root/include" "$root/tests/host/startup_filesystem_test.cpp" \
    "$root/src/startup-filesystem.cpp" "$root/src/startup-composefs-generation.cpp" \
    "$root/src/startup-composefs-coordinator.cpp" "$root/src/startup-composefs-selection.cpp" \
    "$root/src/retained-image-memory.cpp" \
    "$root/src/filesystem-path-context.cpp" "$root/src/filesystem-authority.cpp" \
    "$root/src/filesystem-records.cpp" "$root/src/image-generation.cpp" \
    "$root/src/guest-metadata.cpp" "$root/src/startup-directories.cpp" \
    "$root/src/protected-installation.cpp" "$root/src/filesystem-object.cpp" \
    "$root/src/readable-object.cpp" "$root/src/utility.cpp" -lcrypto -lmount -o "$work/test"
mkdir "$work/fixture"
"$work/test" "$work/fixture"
