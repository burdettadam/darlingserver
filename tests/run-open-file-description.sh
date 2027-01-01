#!/bin/sh
# Actual regular-file descriptions, Process operations and native filesystem controls.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-open-description.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darlingserver" "$work/fixture"
python3 "$root/scripts/generate-rpc-wrappers.py" "$work/include/darlingserver/rpc.h" \
    "$work/rpc.internal.h" "$work/rpc.c" darlingserver/rpc.h
python3 "$here/host/process-filesystem-declarations.py" "$root/internal-include/darlingserver/process.hpp" > "$work/declarations.inc"
sh "$here/host/extract-static.sh" "$root/src/process.cpp" \
    DarlingServer::Process::_nativeWorkStatus DarlingServer::Process::_blockingImageWorkCurrentLocked > "$work/native-work-status.inc"
set -- -g -O1 -Wall -Wextra -Werror -Wno-attributes -pthread -DPROCESS_FILESYSTEM_CONTROLLED_WORKER=1 \
    -isystem "$work/include" -I"$here/host/process-filesystem-stubs" -I"$root/tests/host/credentials-stubs" \
    -I"$root/duct-tape/include" -I"$root/include" -I"$root/internal-include"
if [ "${OPEN_DESCRIPTION_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"${CC:-cc}" "$@" -std=gnu11 -c "$root/duct-tape/src/task-credentials.c" -o "$work/task.o"
"${CC:-cc}" "$@" -std=gnu11 -c "$root/duct-tape/src/task-fork-credentials.c" -o "$work/fork-task.o"
"${CXX:-c++}" "$@" -std=c++17 -Wno-missing-field-initializers \
    -DPROCESS_FILESYSTEM_DECLARATIONS=\""$work/declarations.inc"\" \
    -DPROCESS_NATIVE_WORK_STATUS=\""$work/native-work-status.inc"\" \
    "$here/host/open_file_description_test.cpp" "$root/src/process-fork.cpp" "$root/src/process-filesystem.cpp" "$root/src/filesystem-process-state.cpp" \
    "$root/src/startup-filesystem.cpp" "$root/src/startup-composefs-generation.cpp" \
    "$root/src/startup-composefs-coordinator.cpp" "$root/src/startup-composefs-selection.cpp" \
    "$root/src/fork-reservation.cpp" \
    "$root/src/filesystem-open-description.cpp" \
    "$root/src/process-read-delivery.cpp" "$root/src/process-directory-delivery.cpp" "$root/src/retained-image-memory.cpp" \
    "$root/src/filesystem-path-resolver.cpp" "$root/src/filesystem-path-context.cpp" \
    "$root/src/filesystem-authority.cpp" "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" "$work/task.o" "$work/fork-task.o" \
    "$root/src/image-generation.cpp" "$root/src/guest-metadata.cpp" "$root/src/startup-directories.cpp" \
    "$root/src/protected-installation.cpp" "$root/src/filesystem-object.cpp" "$root/src/readable-object.cpp" \
    -Wl,--wrap=dtape_task_try_lock_credentials,--wrap=dtape_task_unlock_credentials,--wrap=dtape_task_wait_for_credentials \
    -Wl,--wrap=name_to_handle_at,--wrap=close,--wrap=pread,--wrap=pwrite -lcrypto -lmount -o "$work/test"
python3 -I -B "$here/process-filesystem-generation.py" "$work/test"
