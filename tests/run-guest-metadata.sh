#!/bin/sh
# Actual declaration reader/object bindings and ordinary CMake producer.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
cmake=${2:-${CMAKE:-cmake}}
selection=${3:-full}
case "$selection" in
    full|native) ;;
    *) printf '%s\n' 'Expected full or native' >&2; exit 2 ;;
esac
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-guest-metadata.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -I"$root/internal-include"
if [ "${GUEST_METADATA_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
"$compiler" "$@" "$root/tests/host/guest_metadata_test.cpp" \
    "$root/src/guest-metadata.cpp" "$root/src/startup-directories.cpp" \
    "$root/src/protected-installation.cpp" "$root/src/filesystem-object.cpp" "$root/src/readable-object.cpp" \
    "$root/src/utility.cpp" -lcrypto -Wl,--wrap=pwrite -o "$work/test"
if [ "$selection" = native ]; then
    mkdir "$work/schema" "$work/binding"
    "$work/test" "$work/schema" --schema-only
    "$work/test" "$work/binding" --binding-only
    exit 0
fi
mkdir "$work/fixture" "$work/producer"
python3 -B - "$root/../../../cmake/darling_guest_metadata.cmake" "$work/producer/CMakeLists.txt" <<'PY'
from pathlib import Path
import sys
module = str(Path(sys.argv[1]).resolve())
assert ']====]' not in module
Path(sys.argv[2]).write_text('''cmake_minimum_required(VERSION 3.14)
project(metadata_reader_fixture NONE)
include([====[''' + module + ''']====])
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/payload" "producer payload")
execute_process(COMMAND "${CMAKE_COMMAND}" -E create_symlink private/file "${CMAKE_CURRENT_BINARY_DIR}/link"
    RESULT_VARIABLE link_result)
if(NOT link_result EQUAL 0)
    message(FATAL_ERROR "Cannot create producer fixture symlink")
endif()
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/payload" DESTINATION libexec/darling/private RENAME file COMPONENT core)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/link" DESTINATION libexec/darling COMPONENT core)
darling_declare_guest_metadata(PATH private TYPE directory UID 0 GID 0 MODE 0755 COMPONENT core)
darling_declare_guest_metadata(PATH private/file TYPE file UID 123 GID 456 MODE 0600 COMPONENT core)
darling_declare_guest_metadata(PATH link TYPE symlink UID 0 GID 0 MODE 0777 COMPONENT core TARGET private/file)
darling_install_guest_metadata_declarations()
darling_install_guest_metadata_payloads()
''')
PY
"$cmake" -S "$work/producer" -B "$work/build" > "$work/configure.log" 2>&1 || { cat "$work/configure.log"; exit 1; }
"$cmake" --install "$work/build" --prefix "$work/installed" > "$work/install.log" 2>&1 || { cat "$work/install.log"; exit 1; }
"$work/test" "$work/fixture" "$work/build/guest-metadata/core.json" "$work/installed"
