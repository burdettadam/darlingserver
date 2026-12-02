#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-process-info.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darlingserver"
python3 "$root/scripts/generate-rpc-wrappers.py" "$work/include/darlingserver/rpc.h" \
    "$work/rpc.internal.h" "$work/rpc.c" darlingserver/rpc.h
sh "$root/tests/host/extract-static.sh" "$root/src/process.cpp" \
    DarlingServer::Process::credentialSnapshot > "$work/snapshot.inc"
sh "$root/tests/host/extract-static.sh" "$root/src/call.cpp" \
    DarlingServer::Call::ProcessInfo::processCall > "$work/call.inc"
set -- -g -O1 -Wall -Wextra -Werror -Wno-attributes -pthread \
    -isystem "$work/include" -I"$root/tests/host/credentials-stubs" \
    -I"$root/duct-tape/include" -I"$root/include" -I"$root/internal-include"
if [ "${PROCESS_INFO_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"${CC:-cc}" "$@" -std=gnu11 -c "$root/duct-tape/src/task-credentials.c" -o "$work/task.o"
"${CXX:-c++}" "$@" -std=c++17 -Wno-missing-field-initializers \
    -DPROCESS_INFO_SNAPSHOT_INC=\""$work/snapshot.inc"\" \
    -DPROCESS_INFO_CALL_INC=\""$work/call.inc"\" \
    "$root/tests/host/process_info_test.cpp" "$root/src/utility.cpp" "$work/task.o" -o "$work/test"
"$work/test"
