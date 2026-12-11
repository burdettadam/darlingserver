#!/bin/sh
# Native fixed-slot installation only; no guest or restricted startup claim.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CC:-cc}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-native-standard-descriptors.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
"$compiler" -std=c11 -g -O1 -Wall -Wextra -Werror \
    -I"$root/include" "$root/tests/host/native_standard_descriptors_test.c" -o "$work/test"
"$work/test"
