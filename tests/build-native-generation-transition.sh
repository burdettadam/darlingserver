#!/bin/sh
# Build only the native factory fixture and its normal production dependencies.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/.." && pwd)
compiler=${CXX:-clang++}
output=${1:?Pass an absolute output executable outside the source checkout}
case "$output" in /*) ;; *) printf 'An absolute output path is required\n' >&2; exit 2;; esac
set -- "$root/tests/host/native_generation_native.cpp"
for unit in image-generation guest-metadata startup-directories protected-installation filesystem-object readable-object filesystem-authority filesystem-records filesystem-path-context filesystem-path-resolver utility; do
    set -- "$@" "$root/src/$unit.cpp"
done
"$compiler" -std=c++17 -O1 -Wall -Wextra -Werror -pthread -I"$root/internal-include" -I"$root/include" "$@" -lcrypto -o "$output"
