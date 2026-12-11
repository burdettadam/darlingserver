#!/bin/sh
# Internal cancellation/deadline admission; no guest qualification inferred.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-native-work.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$root/internal-include" "$root/tests/host/native_work_test.cpp" -o "$work/test"
"$work/test"
