#!/bin/sh
# Full ExecStartup body, actual native inputs, explicit admission/worker models.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-process-exec-startup.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darlingserver"
python3 "$root/scripts/generate-rpc-wrappers.py" "$work/include/darlingserver/rpc.h" \
    "$work/rpc.internal.h" "$work/rpc.c" darlingserver/rpc.h
python3 "$here/host/process-filesystem-declarations.py" "$root/internal-include/darlingserver/process.hpp" > "$work/declarations.inc"
python3 -I -B "$here/host/process-exec-startup-inc.py" \
    "${PROCESS_FILESYSTEM_EXEC_STARTUP_SOURCE:-$root/src/process.cpp}" \
    "$root/src/process-filesystem.cpp" "$here/host/exec_admission_test.cpp" "$work/exec-startup.inc"
set -- -g -O1 -Wall -Wextra -Werror -Wno-attributes -pthread \
    -isystem "$work/include" -I"$here/host/process-filesystem-stubs" -I"$root/tests/host/credentials-stubs" \
    -I"$root/duct-tape/include" -I"$root/include" -I"$root/internal-include"
if [ "${PROCESS_FILESYSTEM_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"${CXX:-c++}" "$@" -std=c++17 -Wno-missing-field-initializers \
    -DPROCESS_FILESYSTEM_CONTROLLED_WORKER=1 \
    -DPROCESS_FILESYSTEM_DECLARATIONS=\""$work/declarations.inc"\" \
    -DPROCESS_EXEC_STARTUP=\""$work/exec-startup.inc"\" \
    "$here/host/process_exec_startup_test.cpp" "$root/src/retained-image-memory.cpp" \
    "$root/src/filesystem-object.cpp" "$root/src/readable-object.cpp" "$root/src/utility.cpp" \
    -Wl,--wrap=pthread_rwlock_rdlock,--wrap=close,--wrap=fstat -o "$work/test"
"$work/test"
