#!/bin/sh
# Build a typed immutable authority/path/description component with the existing
# bounded Process/Thread fixture. No native handle or backing syscall is mocked.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/.." && pwd)
profile=${1:?Pass erofs or composefs}
case "$profile" in erofs|composefs) ;; *) printf 'Unknown immutable authority profile\n' >&2; exit 2;; esac
output=${2:?Pass an absolute output executable outside the source checkout}
case "$output" in /*) ;; *) printf 'An absolute output path is required\n' >&2; exit 2;; esac
if [ "$profile" = composefs ]; then
    # The native consumer is compiled on the runner host before it enters the
    # pinned VM. Refuse missing build-time UAPI instead of silently compiling
    # the selected native profile into an unconditional unsupported result.
    "${CXX:-c++}" -I"$root/internal-include" -x c++ -fsyntax-only - <<'CPP'
#include <darlingserver/native-statmount.hpp>
#include <linux/stat.h>
#include <linux/fsverity.h>
#include <linux/magic.h>
#if !defined(SYS_statx) || !defined(SYS_statmount) || !defined(STATX_MNT_ID_UNIQUE) || !defined(STATMOUNT_MNT_BASIC) || !defined(STATMOUNT_SB_BASIC) || !defined(STATMOUNT_MNT_OPTS) || !defined(MNT_ID_REQ_SIZE_VER0) || !defined(MOUNT_ATTR_IDMAP) || !defined(OVERLAYFS_SUPER_MAGIC)
#error "Composefs native consumer requires the selected statmount UAPI"
#endif
#if !defined(FS_IOC_MEASURE_VERITY) || !defined(FS_IOC_READ_VERITY_METADATA) || !defined(FS_VERITY_METADATA_TYPE_DESCRIPTOR) || !defined(FS_VERITY_HASH_ALG_SHA256)
#error "Composefs native consumer requires the selected fs-verity UAPI"
#endif
CPP
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-immutable-authority-build.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darlingserver"
python3 -I -B "$root/scripts/generate-rpc-wrappers.py" "$work/include/darlingserver/rpc.h" \
    "$work/rpc.internal.h" "$work/rpc.c" darlingserver/rpc.h
python3 -I -B "$here/host/process-filesystem-declarations.py" "$root/internal-include/darlingserver/process.hpp" > "$work/declarations.inc"
sh "$here/host/extract-static.sh" "$root/src/process.cpp" \
    DarlingServer::Process::_nativeWorkStatus > "$work/native-work-status.inc"
# The guest consumes a bounded ELF. Unused debug sections can exceed its
# packaging limit even when the loaded code and data fit.
set -- -O1 -Wall -Wextra -Werror -Wno-attributes -pthread \
    -isystem "$work/include" -I"$here/host/process-filesystem-stubs" -I"$here/host/credentials-stubs" \
    -I"$root/duct-tape/include" -I"$root/include" -I"$root/internal-include"
"${CC:-cc}" "$@" -std=gnu11 -c "$root/duct-tape/src/task-credentials.c" -o "$work/task.o"
"${CC:-cc}" "$@" -std=gnu11 -c "$root/duct-tape/src/task-fork-credentials.c" -o "$work/fork-task.o"
if [ "$profile" = composefs ]; then
    set -- "$@" "$root/src/startup-composefs-generation.cpp" "$root/src/startup-composefs-coordinator.cpp" \
        "$root/src/retained-image-memory.cpp" \
        "$root/src/startup-composefs-selection.cpp" "$root/src/startup-filesystem.cpp" \
        "$root/src/process-startup-filesystem.cpp"
fi
"${CXX:-c++}" "$@" -std=c++17 -Wno-missing-field-initializers \
    -DPROCESS_FILESYSTEM_DECLARATIONS=\""$work/declarations.inc"\" \
    -DPROCESS_NATIVE_WORK_STATUS=\""$work/native-work-status.inc"\" \
    "$here/host/${profile}_authority_test.cpp" \
    "$root/src/process-filesystem.cpp" "$root/src/filesystem-process-state.cpp" "$root/src/fork-reservation.cpp" \
    "$root/src/filesystem-open-description.cpp" "$root/src/filesystem-path-resolver.cpp" \
    "$root/src/filesystem-path-context.cpp" "$root/src/filesystem-authority.cpp" \
    "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" "$work/task.o" "$work/fork-task.o" \
    "$root/src/image-generation.cpp" "$root/src/guest-metadata.cpp" "$root/src/startup-directories.cpp" \
    "$root/src/protected-installation.cpp" "$root/src/filesystem-object.cpp" "$root/src/readable-object.cpp" \
    -lcrypto -o "$output"
