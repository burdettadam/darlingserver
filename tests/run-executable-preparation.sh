#!/bin/sh
# New preparation controls only; no runtime, mounted image, or privilege claim.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-executable-preparation.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
sh "$here/host/extract-static.sh" "$root/src/filesystem-authority.cpp" \
    member permission validCredentials executablePreparationPolicy executablePreparationHeader > "$work/policy.inc"
"${CXX:-c++}" -std=c++17 -O0 -Wall -Wextra -Werror -pthread \
    -I"$root/internal-include" -I"$root/include" \
    -DEXECUTABLE_PREPARATION_POLICY=\""$work/policy.inc"\" \
    "$here/host/executable_preparation_test.cpp" "$root/src/readable-object.cpp" \
    "$root/src/filesystem-authority.cpp" \
    "$root/src/filesystem-object.cpp" "$root/src/filesystem-records.cpp" "$root/src/utility.cpp" \
    -lcrypto -lmount -Wl,--wrap=pwrite -o "$work/preparation"
mkdir "$work/fixture"
"$work/preparation" "$work/fixture"
