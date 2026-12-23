#!/bin/sh
# Actual Process operation bodies and real filesystem/credential components.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
if [ "${PROCESS_FILESYSTEM_EXEC_STARTUP_ONLY:-0}" = 1 ]; then
    exec sh "$here/run-process-exec-startup.sh" "$root"
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-process-filesystem.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darlingserver" "$work/fixture"
python3 "$root/scripts/generate-rpc-wrappers.py" "$work/include/darlingserver/rpc.h" \
    "$work/rpc.internal.h" "$work/rpc.c" darlingserver/rpc.h
python3 "$here/host/process-filesystem-declarations.py" "$root/internal-include/darlingserver/process.hpp" > "$work/declarations.inc"
sh "$here/host/process-filesystem-lifecycle-inc.sh" "$root" "$work/lifecycle.inc"
set -- -g -O1 -Wall -Wextra -Werror -Wno-attributes -pthread \
    -isystem "$work/include" -I"$here/host/process-filesystem-stubs" -I"$root/tests/host/credentials-stubs" \
    -I"$root/duct-tape/include" -I"$root/include" -I"$root/internal-include"
if [ "${PROCESS_FILESYSTEM_PATH_QUERIES_ONLY:-0}" = 1 ]; then
    set -- "$@" -DPROCESS_FILESYSTEM_PATH_QUERIES_ONLY -Wno-unused-function
fi
if [ "${PROCESS_FILESYSTEM_WRITABLE_STAT_ONLY:-0}" = 1 ]; then
    PROCESS_FILESYSTEM_PATH_QUERIES_ONLY=1
    set -- "$@" -DPROCESS_FILESYSTEM_WRITABLE_STAT_ONLY -DDSERVER_TEST_WRITABLE_PUBLIC_STAT=1 -Wno-unused-function
fi
if [ "${PROCESS_FILESYSTEM_IMAGE_SEQUENCE_ONLY:-0}" = 1 ]; then
    set -- "$@" -DPROCESS_FILESYSTEM_IMAGE_SEQUENCE_ONLY -Wno-unused-function
fi
if [ "${PROCESS_FILESYSTEM_EXEC_STANDARDS_ONLY:-0}" = 1 ]; then
    set -- "$@" -DPROCESS_FILESYSTEM_EXEC_STANDARDS_ONLY -Wno-unused-function
fi
if [ "${PROCESS_FILESYSTEM_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
if [ "${PROCESS_FILESYSTEM_PATH_QUERIES_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_IMAGE_SEQUENCE_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_EXEC_STANDARDS_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_LOADER_DELIVERY_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_PREPARE_EXEC_ONLY:-0}" = 0 ]; then
    python3 -I -B "$here/host/process-initial-capture-inc.py" \
        "${PROCESS_FILESYSTEM_INITIAL_CAPTURE_SOURCE:-$root/src/process-startup-filesystem.cpp}" "$work/initial-capture.inc"
    sh "$here/host/extract-static.sh" "$root/src/process.cpp" \
        DarlingServer::Process::_nativeWorkStatus > "$work/native-work-status.inc"
    "${CXX:-c++}" "$@" -std=c++17 -Wno-missing-field-initializers \
        -DPROCESS_FILESYSTEM_CONTROLLED_WORKER=1 \
        -DPROCESS_FILESYSTEM_DECLARATIONS=\""$work/declarations.inc"\" \
        -DPROCESS_NATIVE_WORK_STATUS=\""$work/native-work-status.inc"\" \
        -DPROCESS_INITIAL_CAPTURE=\""$work/initial-capture.inc"\" \
        "$here/host/process_initial_capture_test.cpp" "$root/src/utility.cpp" \
        -Wl,--wrap=pthread_rwlock_rdlock,--wrap=close -o "$work/initial-capture-test"
    if [ "${PROCESS_FILESYSTEM_INITIAL_CAPTURE_ONLY:-0}" = 1 ]; then
        "$work/initial-capture-test"
        exit
    fi
fi
if [ "${PROCESS_FILESYSTEM_PATH_QUERIES_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_IMAGE_SEQUENCE_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_EXEC_STANDARDS_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_LOADER_DELIVERY_ONLY:-0}" = 0 ]; then
    python3 -I -B "$here/host/process-prepare-exec-inc.py" \
        "${PROCESS_FILESYSTEM_PREPARE_EXEC_SOURCE:-$root/src/process-readonly-filesystem.cpp}" "$work/prepare-exec.inc"
    sh "$here/host/extract-static.sh" "$root/src/process.cpp" \
        DarlingServer::Process::_nativeWorkStatus > "$work/native-work-status.inc"
    "${CXX:-c++}" "$@" -std=c++17 -Wno-missing-field-initializers \
        -DPROCESS_FILESYSTEM_CONTROLLED_WORKER=1 \
        -DPROCESS_FILESYSTEM_DECLARATIONS=\""$work/declarations.inc"\" \
        -DPROCESS_NATIVE_WORK_STATUS=\""$work/native-work-status.inc"\" \
        -DPROCESS_PREPARE_EXEC=\""$work/prepare-exec.inc"\" \
        "$here/host/process_prepare_exec_test.cpp" \
        "$root/src/filesystem-path-resolver.cpp" "$root/src/filesystem-path-context.cpp" \
        "$root/src/filesystem-authority.cpp" "$root/src/filesystem-records.cpp" \
        "$root/src/filesystem-object.cpp" "$root/src/readable-object.cpp" "$root/src/utility.cpp" \
        -lcrypto -Wl,--wrap=close -o "$work/prepare-exec-test"
    if [ "${PROCESS_FILESYSTEM_PREPARE_EXEC_ONLY:-0}" = 1 ]; then
        "$work/prepare-exec-test" "$work/fixture"
        exit
    fi
fi
if [ "${PROCESS_FILESYSTEM_PATH_QUERIES_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_IMAGE_SEQUENCE_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_EXEC_STANDARDS_ONLY:-0}" = 0 ]; then
    python3 -I -B "$here/host/process-loader-delivery-inc.py" \
        "$root/src/process-readonly-filesystem.cpp" "$work/loader-delivery.inc"
    "${CXX:-c++}" "$@" -std=c++17 -Wno-missing-field-initializers \
        -DPROCESS_FILESYSTEM_CONTROLLED_WORKER=1 \
        -DPROCESS_FILESYSTEM_DECLARATIONS=\""$work/declarations.inc"\" \
        -DPROCESS_LOADER_DELIVERY=\""$work/loader-delivery.inc"\" \
        "$here/host/process_loader_delivery_test.cpp" "$root/src/retained-image-memory.cpp" "$root/src/utility.cpp" \
        -Wl,--wrap=pwrite,--wrap=close -o "$work/loader-test"
    if [ "${PROCESS_FILESYSTEM_LOADER_DELIVERY_ONLY:-0}" = 1 ]; then
        "$work/loader-test"
        exit
    fi
fi
"${CC:-cc}" "$@" -std=gnu11 -c "$root/duct-tape/src/task-credentials.c" -o "$work/task.o"
"${CC:-cc}" "$@" -std=gnu11 -c "$root/duct-tape/src/task-fork-credentials.c" -o "$work/fork-task.o"
"${CXX:-c++}" "$@" -std=c++17 -Wno-missing-field-initializers \
    -DPROCESS_FILESYSTEM_DECLARATIONS=\""$work/declarations.inc"\" \
    -DPROCESS_FILESYSTEM_LIFECYCLE=\""$work/lifecycle.inc"\" \
    "$here/host/process_filesystem_test.cpp" "$root/src/process-filesystem.cpp" "$root/src/process-readonly-filesystem.cpp" \
    "$root/src/filesystem-process-state.cpp" \
    "$root/src/process-read-delivery.cpp" "$root/src/process-directory-delivery.cpp" "$root/src/retained-image-memory.cpp" \
    "$root/src/startup-filesystem.cpp" "$root/src/startup-composefs-generation.cpp" \
    "$root/src/startup-composefs-coordinator.cpp" "$root/src/startup-composefs-selection.cpp" \
    "${PROCESS_FILESYSTEM_FORK_SOURCE:-$root/src/process-fork.cpp}" "$root/src/fork-reservation.cpp" "$work/fork-task.o" \
    "$root/src/filesystem-open-description.cpp" \
    "$root/src/filesystem-path-resolver.cpp" "$root/src/filesystem-path-context.cpp" \
    "$root/src/filesystem-authority.cpp" "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" "$work/task.o" \
    "$root/src/image-generation.cpp" "$root/src/guest-metadata.cpp" "$root/src/startup-directories.cpp" \
    "$root/src/protected-installation.cpp" "$root/src/filesystem-object.cpp" "$root/src/readable-object.cpp" \
    -Wl,--wrap=dtape_task_try_lock_credentials,--wrap=dtape_task_unlock_credentials,--wrap=dtape_task_wait_for_credentials \
    -Wl,--wrap=name_to_handle_at,--wrap=close,--wrap=open -lcrypto -o "$work/test"
if [ "${PROCESS_FILESYSTEM_IMAGE_SEQUENCE_ONLY:-0}" = 1 ] || [ "${PROCESS_FILESYSTEM_EXEC_STANDARDS_ONLY:-0}" = 1 ] ||
    [ "${PROCESS_FILESYSTEM_WRITABLE_STAT_ONLY:-0}" = 1 ]; then
    # This case has no published-image input. Keep the existing full runner
    # unchanged and avoid unrelated publisher work for the focused selection.
    "$work/test" "$work/fixture" unused-generation unused-digest
else
    python3 -I -B "$here/process-filesystem-generation.py" "$work/test"
fi
if [ -x "$work/loader-test" ]; then
    # Run the handle-independent companion after both filesystem profiles so
    # its full report remains in the existing hosted runner's bounded tail.
    "$work/loader-test"
fi
if [ -x "$work/prepare-exec-test" ]; then
    "$work/prepare-exec-test" "$work/fixture"
fi
if [ -x "$work/initial-capture-test" ]; then
    "$work/initial-capture-test"
fi
if [ "${PROCESS_FILESYSTEM_PATH_QUERIES_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_IMAGE_SEQUENCE_ONLY:-0}" = 0 ] && \
    [ "${PROCESS_FILESYSTEM_EXEC_STANDARDS_ONLY:-0}" = 0 ]; then
    sh "$here/run-process-exec-startup.sh" "$root"
fi
