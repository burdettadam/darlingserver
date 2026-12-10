#!/bin/sh
# Focused local controls for new access credential/final-link behavior only.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-path-queries.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"${CXX:-c++}" -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$root/internal-include" -I"$root/include" \
    "$here/host/filesystem_path_queries_test.cpp" "$root/src/filesystem-path-resolver.cpp" \
    "$root/src/filesystem-path-context.cpp" "$root/src/filesystem-authority.cpp" "$root/src/readable-object.cpp" \
    "$root/src/filesystem-object.cpp" "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" \
    -lcrypto -o "$work/queries"
mkdir "$work/fixture"
"$work/queries" "$work/fixture"
