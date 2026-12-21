#!/bin/sh
# Actual class defaults, selected complete Kqchan methods and MessageQueue.
# Registry, scheduler and monitor dispatch remain controlled fixture seams.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX_FOR_BUILD:-${CXX:-c++}}}
source_root=${2:-$root}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-kqchan-ordering.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/include/darlingserver"
cat > "$work/include/darlingserver/duct-tape.h" <<'EOF'
/* The actual Kqchan class only needs this opaque Mach-port member type. */
typedef struct dtape_kqchan_mach_port dtape_kqchan_mach_port_t;
EOF
python3 -B - "$source_root/src/kqchan.cpp" "$work/constructors.inc" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1]).read_text()
blocks = []
for signature in (
    'DarlingServer::Kqchan::Kqchan(',
    'DarlingServer::Kqchan::~Kqchan(',
    'DarlingServer::Kqchan::Process::Process(',
    'DarlingServer::Kqchan::Process::~Process(',
):
    start = source.index(signature)
    if start and source[start - 1] != '\n':
        raise SystemExit('constructor signature is not at file scope')
    end = source.index('\n};', start) + len('\n};')
    blocks.append(source[start:end])
Path(sys.argv[2]).write_text('\n'.join(blocks) + '\n')
PY
sh "$root/tests/host/extract-static.sh" "$source_root/src/kqchan.cpp" \
    DarlingServer::Kqchan::_sendNotification \
    DarlingServer::Kqchan::_sendDeferredNotification \
    DarlingServer::Kqchan::Process::_modify \
    DarlingServer::Kqchan::Process::_read \
    DarlingServer::Kqchan::Process::_notify \
    DarlingServer::Kqchan::Process::_checkForEventsAsync \
    DarlingServer::Kqchan::Process::_checkForEventsAsyncFactory \
    DarlingServer::Kqchan::Process::_idForProcess \
    DarlingServer::Kqchan::Process::sharedFromRoot > "$work/methods.inc"
sh "$root/tests/host/extract-static.sh" "$source_root/src/process.cpp" \
    DarlingServer::Process::registerListeningKqchan \
    DarlingServer::Process::unregisterListeningKqchan \
    DarlingServer::Process::_notifyListeningKqchannels >> "$work/methods.inc"
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -pthread \
    -I"$work/include" -I"$source_root/internal-include" -I"$source_root/include" \
    -DKQCHAN_CONSTRUCTORS_INC=\""$work/constructors.inc"\" \
    -DKQCHAN_METHODS_INC=\""$work/methods.inc"\"
if [ "${KQCHAN_ORDERING_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
fi
# Keep the existing MessageQueue signed-comparison accommodation in its own TU.
"$compiler" "$@" -Wno-sign-compare -c "$source_root/src/message.cpp" -o "$work/message.o"
"$compiler" "$@" "$root/tests/host/kqchan_ordering_test.cpp" \
    "$work/message.o" "$source_root/src/utility.cpp" "$root/tests/host/log_stub.cpp" \
    -o "$work/test"
"$work/test"
