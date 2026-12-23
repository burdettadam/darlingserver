#!/bin/sh
# Independent codec/graph and native record-publication controls.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
selection=${1:-both}
root=$(CDPATH= cd -- "${2:-$here/..}" && pwd)
case "$selection" in
    both) modes='codec store' ;;
    codec|store|all) modes=$selection ;;
    *) printf '%s\n' 'Expected both, codec, store or all' >&2; exit 2 ;;
esac
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-filesystem-records.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
compiler=${CXX:-c++}
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -I"$root/internal-include" -I"$root/include" -pthread
if [ "${FILESYSTEM_AUTHORITY_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"$compiler" "$@" "$here/host/filesystem_records_test.cpp" \
    "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" -lcrypto -o "$work/records"
for mode in $modes; do
    mkdir "$work/$mode"
    "$work/records" "$work/$mode" "$mode"
done
