#!/bin/sh
# Build the real EROFS authority/path/description component with the existing
# bounded Process/Thread fixture. No native handle or backing syscall is mocked.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/.." && pwd)
output=${1:?Pass an absolute output executable outside the source checkout}
case "$output" in /*) ;; *) printf 'An absolute output path is required\n' >&2; exit 2;; esac
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-erofs-authority-build.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darlingserver"
python3 -I -B "$root/scripts/generate-rpc-wrappers.py" "$work/include/darlingserver/rpc.h" \
    "$work/rpc.internal.h" "$work/rpc.c" darlingserver/rpc.h
python3 -I -B "$here/host/process-filesystem-declarations.py" "$root/internal-include/darlingserver/process.hpp" > "$work/declarations.inc"
set -- -g -O1 -Wall -Wextra -Werror -Wno-attributes -pthread \
    -isystem "$work/include" -I"$here/host/process-filesystem-stubs" -I"$here/host/credentials-stubs" \
    -I"$root/duct-tape/include" -I"$root/include" -I"$root/internal-include"
"${CC:-cc}" "$@" -std=gnu11 -c "$root/duct-tape/src/task-credentials.c" -o "$work/task.o"
"${CXX:-c++}" "$@" -std=c++17 -Wno-missing-field-initializers \
    -DPROCESS_FILESYSTEM_DECLARATIONS=\""$work/declarations.inc"\" \
    "$here/host/erofs_authority_test.cpp" \
    "$root/src/process-filesystem.cpp" "$root/src/filesystem-process-state.cpp" "$root/src/fork-reservation.cpp" \
    "$root/src/filesystem-open-description.cpp" "$root/src/filesystem-path-resolver.cpp" \
    "$root/src/filesystem-path-context.cpp" "$root/src/filesystem-authority.cpp" \
    "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" "$work/task.o" \
    "$root/src/image-generation.cpp" "$root/src/guest-metadata.cpp" "$root/src/startup-directories.cpp" \
    "$root/src/protected-installation.cpp" "$root/src/filesystem-object.cpp" "$root/src/readable-object.cpp" \
    -lcrypto -o "$output"
