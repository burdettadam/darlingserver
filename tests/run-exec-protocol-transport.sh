#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CC_FOR_BUILD:-${CC:-cc}}}
source_root=${2:-$root}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-exec-wire.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
python3 -I "$source_root/scripts/generate-rpc-wrappers.py" \
    "$work/include/darlingserver/rpc.h" "$work/internal-include/darlingserver/rpc.internal.h" \
    "$work/src/rpc.c" '"rpc_hooks.h"'
protocol=0
if grep -q 'out_exec_protocol_version' "$work/include/darlingserver/rpc.h" &&
        grep -q 'out_exec_attempt' "$work/include/darlingserver/rpc.h" &&
        [ -f "$source_root/include/darlingserver/exec-transition.h" ]; then
    protocol=1
fi
set -- -D_GNU_SOURCE -std=gnu11 -g -O0 -Wall -Wextra -Werror \
    -Wno-unused-function -Wno-unused-label -Wno-sign-compare \
    -I"$work/include" -I"$work/internal-include" -I"$source_root/include" -I"$root/tests/host" \
    -DEXEC_PROTOCOL_V1="$protocol" -DRPC_GENERATED_SOURCE=\""$work/src/rpc.c"\"
if [ "${EXEC_PROTOCOL_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$root/tests/host/exec_protocol_transport_test.c" -o "$work/test"
"$work/test"
