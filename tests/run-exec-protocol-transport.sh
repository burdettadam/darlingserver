#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CC_FOR_BUILD:-${CC:-cc}}}
source_root=${2:-$root}
cxx=${3:-${CXX_FOR_BUILD:-${CXX:-c++}}}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-exec-wire.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
python3 -I "$source_root/scripts/generate-rpc-wrappers.py" \
    "$work/include/darlingserver/rpc.h" "$work/internal-include/darlingserver/rpc.internal.h" \
    "$work/src/rpc.c" '"rpc_hooks.h"'
protocol=0
image_protocol=0
cancel_protocol=0
startup_protocol=0
if grep -q 'out_exec_protocol_version' "$work/include/darlingserver/rpc.h" &&
        grep -q 'out_exec_attempt' "$work/include/darlingserver/rpc.h" &&
        [ -f "$source_root/include/darlingserver/exec-transition.h" ]; then
    protocol=1
fi
if grep -q 'dserver_rpc_checkout(.*image_fd' "$work/include/darlingserver/rpc.h"; then
    image_protocol=1
fi
if grep -q 'dserver_rpc_exec_cancel(' "$work/include/darlingserver/rpc.h"; then
    cancel_protocol=1
fi
if grep -q 'dserver_rpc_exec_startup(' "$work/include/darlingserver/rpc.h" &&
        [ -f "$source_root/include/darlingserver/exec-startup.h" ]; then
    startup_protocol=1
fi
set -- -DEXEC_CANCEL_PROTOCOL="$cancel_protocol" -DEXEC_STARTUP_PROTOCOL="$startup_protocol" \
    -D_GNU_SOURCE -std=gnu11 -g -O0 -Wall -Wextra -Werror \
    -Wno-unused-function -Wno-unused-label -Wno-sign-compare \
    -I"$work/include" -I"$work/internal-include" -I"$source_root/include" -I"$root/tests/host" \
    -DEXEC_PROTOCOL_V1="$protocol" -DEXEC_IMAGE_PROTOCOL="$image_protocol" \
    -DRPC_GENERATED_SOURCE=\""$work/src/rpc.c"\"
if [ "${EXEC_PROTOCOL_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$root/tests/host/exec_protocol_transport_test.c" -o "$work/test"
"$work/test"
python3 -I - "$work/internal-include/darlingserver/rpc.internal.h" "$work/checkout-constructor.inc" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1]).read_text().replace('\\\n', '\n')
start = source.index('class Call::Checkout:')
end = source.find('class Call::', start + 1)
block = source[start:end if end >= 0 else None]
def method(name):
    first = block.index(name + '(')
    opening = block.index('{', first)
    depth = 1
    last = opening + 1
    while depth:
        depth += (block[last] == '{') - (block[last] == '}')
        last += 1
    if block[last] != ';':
        raise SystemExit('generated method terminator changed')
    return block[first:last + 1]
Path(sys.argv[2]).write_text(method('Checkout') + '\n' + method('~Checkout') + '\n')
PY
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$work/include" -I"$source_root/internal-include" \
    -DEXEC_IMAGE_PROTOCOL="$image_protocol" \
    -DEXEC_CHECKOUT_CONSTRUCTOR_INC=\""$work/checkout-constructor.inc"\"
if [ "${EXEC_PROTOCOL_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
# MessageQueue has an existing size_t/int sendMany comparison. Scope its
# diagnostic accommodation to that unchanged production translation unit.
"$cxx" "$@" -Wno-sign-compare -c "$source_root/src/message.cpp" -o "$work/message.o"
# Linker wrapping belongs only to this final link, not the compile-only step.
"$cxx" "$@" "$root/tests/host/exec_request_constructor_test.cpp" \
    "$work/message.o" "$root/tests/host/log_stub.cpp" -Wl,--wrap=close -o "$work/constructor-test"
"$work/constructor-test"
