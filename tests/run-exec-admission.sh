#!/bin/sh
# Bounded admission policy and actual Process phase-validation helper only.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "${1:-$here/..}" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-exec-admission.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
sh "$here/host/extract-static.sh" "$root/src/process.cpp" \
    DarlingServer::Process::_selectedExecStartupStatusLocked > "$work/process.inc"
"${CXX:-c++}" -std=c++17 -g -O1 -Wall -Wextra -Werror -Wno-attributes -Wno-unused-private-field -pthread \
    -I"$root/internal-include" -I"$root/include" -I"$root/duct-tape/include" \
    -DEXEC_ADMISSION_PROCESS_GATE=\""$work/process.inc"\" \
    "$here/host/exec_admission_test.cpp" -o "$work/test"
"$work/test"
