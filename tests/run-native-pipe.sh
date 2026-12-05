#!/bin/sh
# Actual native pipe endpoints and the production identity-only component.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-native-pipe.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread
if [ "${NATIVE_PIPE_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"$compiler" "$@" -I"$root/internal-include" "$root/tests/host/native_pipe_test.cpp" \
    "$root/src/utility.cpp" -Wl,--wrap=open -o "$work/test"
"$work/test"
