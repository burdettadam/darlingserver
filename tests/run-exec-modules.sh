#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror -Wno-attributes \
    -I"$root/internal-include" -I"$root/include" -I"$root/duct-tape/include" \
    "$root/src/readable-object.cpp" "$root/src/filesystem-object.cpp" "$root/src/utility.cpp" \
    "$root/tests/host/exec_modules_test.cpp" -lcrypto -o "$work/check"
if [ "$#" -eq 0 ]; then
    set -- routing authority lifetime descriptors observers credentials coordinator
fi
status=0
for module in "$@"; do
    timeout 15 "$work/check" "$module" || status=1
done
exit "$status"
