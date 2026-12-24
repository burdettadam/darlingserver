#!/bin/sh
# Explicit native handle requests on ordinary caller-owned files, no mounts.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-filesystem-profile.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
compiler=${CXX:-c++}
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -I"$root/internal-include" -I"$root/include" -pthread
if [ "${FILESYSTEM_IDENTITY_PROFILE_SANITIZE:-0}" = 1 ]; then
	set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"$compiler" "$@" "$here/host/filesystem_identity_profile_test.cpp" \
	"$root/src/filesystem-path-resolver.cpp" "$root/src/filesystem-path-context.cpp" \
	"$root/src/filesystem-authority.cpp" "$root/src/readable-object.cpp" "$root/src/filesystem-object.cpp" "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" \
	-lcrypto -lmount -Wl,--wrap=name_to_handle_at -o "$work/profile"
mkdir "$work/fixture"
"$work/profile" "$work/fixture"
