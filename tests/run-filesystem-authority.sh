#!/bin/sh
# New internal component only: ordinary native operations, no mounts/elevation.
# No startup registration, guest qualification or identity stand-in fallback.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-filesystem-authority.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
compiler=${CXX:-c++}
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -I"$root/internal-include" -I"$root/include" -pthread
if [ "${FILESYSTEM_AUTHORITY_SANITIZE:-0}" = 1 ]; then
	set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"$compiler" "$@" "$here/host/filesystem_records_test.cpp" \
	"$root/src/filesystem-records.cpp" "$root/src/utility.cpp" -lcrypto -o "$work/records"
"$compiler" "$@" "$here/host/filesystem_account_test.cpp" \
	"$root/src/readable-object.cpp" "$root/src/filesystem-object.cpp" "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" -lcrypto -o "$work/account"
"$compiler" "$@" "$here/host/filesystem_authority_test.cpp" \
	"$root/src/filesystem-authority.cpp" "$root/src/readable-object.cpp" "$root/src/filesystem-object.cpp" "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" -lcrypto -o "$work/authority"
"$compiler" "$@" "$here/host/filesystem_path_bound_test.cpp" \
	"$root/src/filesystem-authority.cpp" "$root/src/readable-object.cpp" "$root/src/filesystem-object.cpp" "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" -lcrypto -o "$work/path-bound"
mkdir "$work/records-fixture" "$work/authority-fixture" "$work/path-fixture"
"$work/records" "$work/records-fixture"
"$work/account"
"$work/authority" "$work/authority-fixture"
"$work/path-bound" "$work/path-fixture"
