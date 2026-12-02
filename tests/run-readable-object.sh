#!/bin/sh
# Compile the production component and utility; exercise real native descriptors.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-readable-object.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
compiler=${CXX:-c++}
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread -I"$root/internal-include"
if [ "${READABLE_OBJECT_SANITIZE:-0}" = 1 ]; then
	set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"$compiler" "$@" "$here/host/readable_object_test.cpp" \
	"$root/src/readable-object.cpp" "$root/src/filesystem-object.cpp" \
	"$root/src/utility.cpp" -Wl,--wrap=pread -o "$work/test"
mkdir "$work/fixture"
"$work/test" "$work/fixture"
