#!/bin/sh
# Actual startup ownership and legacy reader controls; no admitted image model.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
case "$compiler" in
    /*) ;;
    */*) compiler="$PWD/$compiler" ;;
esac
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-startup-filesystem.XXXXXX")
work=$(CDPATH= cd -- "$work" && pwd)
trap 'rm -rf "$work"' EXIT HUP INT TERM
set -- -std=c++17 -g1 -O0 -Wall -Wextra -Werror -pthread -I"$root/internal-include" -I"$root/include"
# Build the real child guard and its dependencies once for the three host tests.
cd "$work"
"$compiler" "$@" -c \
    "$root/src/startup-filesystem.cpp" "$root/src/startup-composefs-generation.cpp" \
    "$root/src/startup-composefs-coordinator.cpp" "$root/src/startup-composefs-selection.cpp" \
    "$root/src/retained-image-memory.cpp" "$root/src/external-supervisor.cpp" \
    "$root/src/filesystem-path-context.cpp" "$root/src/filesystem-authority.cpp" \
    "$root/src/filesystem-records.cpp" "$root/src/image-generation.cpp" \
    "$root/src/guest-metadata.cpp" "$root/src/startup-directories.cpp" \
    "$root/src/protected-installation.cpp" "$root/src/filesystem-object.cpp" \
    "$root/src/readable-object.cpp" "$root/src/utility.cpp"
for test in external_supervisor startup_readiness startup_filesystem; do
    "$compiler" "$@" "$root/tests/host/${test}_test.cpp" ./*.o -lcrypto -lmount -o "./$test"
done
./external_supervisor
./startup_readiness
mkdir fixture
./startup_filesystem "$PWD/fixture"
