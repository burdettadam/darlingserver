#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
source_root=${2:-$root}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-vchroot-publication.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
sh "$root/tests/host/extract-static.sh" "$source_root/src/process.cpp" \
    DarlingServer::Process::vchrootPath DarlingServer::Process::setVchrootDirectory > "$work/process.inc"
sh "$root/tests/host/extract-static.sh" "$source_root/src/call.cpp" \
    DarlingServer::Call::Vchroot::processCall DarlingServer::Call::VchrootPath::processCall > "$work/call.inc"
python3 -B "$root/scripts/generate-rpc-wrappers.py" "$work/include/darlingserver/rpc.h" \
    "$work/rpc-internal.h" "$work/rpc.c" darlingserver/rpc.h
python3 -B - "$work/rpc-internal.h" "$work/destructor.inc" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1]).read_text().replace('\\\n', '\n')
start = source.index('~Vchroot() {')
opening = source.index('{', start)
depth = 0
for end in range(opening, len(source)):
    depth += (source[end] == '{') - (source[end] == '}')
    if depth == 0:
        Path(sys.argv[2]).write_text(source[start:end + 1] + '\n')
        break
else:
    raise ValueError('Generated Vchroot destructor is incomplete')
PY
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$work/include" -I"$root/include" -I"$root/internal-include" \
    -DVCHROOT_PROCESS_INC=\""$work/process.inc"\" -DVCHROOT_CALL_INC=\""$work/call.inc"\" \
    -DVCHROOT_DESTRUCTOR_INC=\""$work/destructor.inc"\" \
    -DVCHROOT_UTILITY_SOURCE=\""$root/src/utility.cpp"\"
if [ "${VCHROOT_PUBLICATION_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$root/tests/host/vchroot_publication_test.cpp" -o "$work/test"
"$work/test" "$work"
