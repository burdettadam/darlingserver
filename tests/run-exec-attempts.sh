#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX_FOR_BUILD:-${CXX:-c++}}}
source_root=${2:-$root}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-exec-attempts.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
# Feature probes and body extraction must use the same source, including
# for historical comparisons that predate the split.
process_source="$work/process-expanded.cpp"
python3 -IB - "$source_root/src/process.cpp" "$process_source" <<'PYTHON'
from pathlib import Path
import re
import sys

driver = Path(sys.argv[1])
expanded = re.sub(r'^#include "(process-[a-z]+\.inc)"$',
                  lambda match: (driver.parent / match[1]).read_text(),
                  driver.read_text(), flags=re.MULTILINE)
Path(sys.argv[2]).write_text(expanded)
PYTHON
sed -n '/^template<class Attempts, class Selected, class ID, class Reason>$/,/^}$/p' \
    "$process_source" > "$work/process.inc"
checkout_method=noteExecCheckout
renamed_checkout=0
if grep -q '^int DarlingServer::Process::noteSelectedExecCheckout(' "$process_source"; then
    checkout_method=noteSelectedExecCheckout
    renamed_checkout=1
fi
for method in notifyCheckin "$checkout_method" noteExecFailed notifyDead credentials setGroups _dispose; do
    sh "$root/tests/host/extract-static.sh" "$process_source" \
        "DarlingServer::Process::$method" >> "$work/process.inc"
done
if grep -q '^bool DarlingServer::Process::_publicationAcceptedLocked(' "$process_source"; then
    sh "$root/tests/host/extract-static.sh" "$process_source" \
        DarlingServer::Process::_publicationAcceptedLocked >> "$work/process.inc"
fi
if grep -q '^int DarlingServer::Process::_nativeWorkStatus(' "$process_source"; then
    sh "$root/tests/host/extract-static.sh" "$process_source" \
        DarlingServer::Process::_nativeWorkStatus >> "$work/process.inc"
fi
if [ -f "$source_root/src/process-filesystem.cpp" ] && \
        grep -q '^bool DarlingServer::Process::_filesystemThreadMatchesLocked(' "$source_root/src/process-filesystem.cpp"; then
    sh "$root/tests/host/extract-static.sh" "$source_root/src/process-filesystem.cpp" \
        sameThreadOwner DarlingServer::Process::_filesystemThreadMatchesLocked >> "$work/process.inc"
fi
if grep -q '^void DarlingServer::Process::_releasePrimaryResources(' "$process_source"; then
    sh "$root/tests/host/extract-static.sh" "$process_source" \
        DarlingServer::Process::_releasePrimaryResources >> "$work/process.inc"
fi
protocol=0
image_protocol=0
managed_checkout=0
authority_executable=0
readable_object=0
cancel_protocol=0
if grep -q 'int DarlingServer::Process::beginExecReplacement(' "$process_source"; then
    protocol=1
    for method in beginExecReplacement completeExecReplacement; do
        sh "$root/tests/host/extract-static.sh" "$process_source" \
            "DarlingServer::Process::$method" >> "$work/process.inc"
    done
    sh "$root/tests/host/extract-static.sh" "$source_root/src/thread.cpp" \
        DarlingServer::Thread::_dispose >> "$work/process.inc"
fi
if grep -q '_activeExecImage' "$process_source"; then
    image_protocol=1
fi
if grep -q 'int DarlingServer::Process::_noteSelectedExecCheckout(' "$process_source"; then
    managed_checkout=1
    if grep -q 'int DarlingServer::Process::_noteSelectedExecCheckout(.*bool[*] protect)' "$process_source"; then
        checkout_disposition=1
    fi
    sh "$root/tests/host/extract-static.sh" "$process_source" \
        DarlingServer::Process::_noteSelectedExecCheckout >> "$work/process.inc"
fi
if grep -Eq 'int DarlingServer::Process::_(selectedExec|exec)CompletionStatusLocked\(' "$process_source"; then
    authority_executable=1
fi
if grep -q 'int DarlingServer::Process::cancelExecCheckout(' "$process_source"; then
    cancel_protocol=1
    sh "$root/tests/host/extract-static.sh" "$process_source" \
        DarlingServer::Process::cancelExecCheckout >> "$work/process.inc"
fi
if [ -f "$source_root/internal-include/darlingserver/readable-object.hpp" ]; then
    readable_object=1
fi
if grep -q '^static bool execListenerFailed(' "$source_root/src/call.cpp"; then
    sh "$root/tests/host/extract-static.sh" "$source_root/src/call.cpp" execListenerFailed > "$work/checkout.inc"
fi
sh "$root/tests/host/extract-static.sh" "$source_root/src/call.cpp" \
    DarlingServer::Call::Checkout::processCall >> "$work/checkout.inc"
if [ "$protocol" = 1 ]; then
    for name in Checkin ExecCheckin ExecComplete; do
        sh "$root/tests/host/extract-static.sh" "$source_root/src/call.cpp" \
            "DarlingServer::Call::$name::processCall" >> "$work/checkout.inc"
    done
fi
replacement_capture=0
if grep -q 'struct CaptureOwners {' "$process_source"; then
    replacement_capture=1
    python3 -I -B "$root/tests/host/process-replacement-capture-inc.py" \
        "${EXEC_REPLACEMENT_CAPTURE_SOURCE:-$process_source}" "$work/replacement-capture.inc"
elif [ "${EXEC_REPLACEMENT_CAPTURE_ONLY:-0}" = 1 ]; then
    echo 'replacement capture controls require the retained capture body' >&2
    exit 1
fi
if [ "$cancel_protocol" = 1 ]; then
    sh "$root/tests/host/extract-static.sh" "$source_root/src/call.cpp" \
        DarlingServer::Call::ExecCancel::processCall >> "$work/checkout.inc"
fi
set -- -DEXEC_CANCEL_PROTOCOL="$cancel_protocol" -std=c++17 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter \
    -Wno-unused-function -pthread -DEXEC_PROCESS_INC=\""$work/process.inc"\" \
    -DEXEC_CHECKOUT_INC=\""$work/checkout.inc"\" -DEXEC_PROTOCOL="$protocol" \
    -DEXEC_IMAGE_PROTOCOL="$image_protocol" -DEXEC_READABLE_OBJECT="$readable_object" \
    -DEXEC_CHECKOUT_DISPOSITION="${checkout_disposition:-0}" -DEXEC_MANAGED_CHECKOUT="$managed_checkout" -DEXEC_AUTHORITY_EXECUTABLE="$authority_executable" \
    -DEXEC_SELECTED_CHECKOUT_RENAMED="$renamed_checkout"
# Keep historical comparisons on their original spawn interfaces.
if [ "$source_root" = "$root" ] || grep -q 'uint64_t& generation, SpawnPorts& actions)' "$source_root/src/call.cpp"; then
    sed -n '/struct SpawnExecOptions {/,/^[[:space:]]*};/p' \
        "$source_root/internal-include/darlingserver/process.hpp" > "$work/spawn-options.inc"
    for method in _discardSpawnExecOptionsLocked bindSpawnExecAttempt noteSpawnExecCheckout noteSpawnExecFailed cancelSpawnExec; do
        sh "$root/tests/host/extract-static.sh" "$process_source" "DarlingServer::Process::$method" >> "$work/process.inc"
    done
    grep '^using SpawnPorts =' "$source_root/src/call.cpp" >> "$work/checkout.inc"
    sh "$root/tests/host/extract-static.sh" "$source_root/src/call.cpp" watchExecCheckout >> "$work/checkout.inc"
    set -- "$@" -DEXEC_SPAWN_OPTIONS_INC=\""$work/spawn-options.inc"\"
fi
# Historical comparison sources can predate the shared fork check-in predicate.
header="$source_root/internal-include/darlingserver/process.hpp"
if [ "$source_root" = "$root" ] || grep -q 'bool _execForkCheckinCompleteLocked(' "$header"; then
    sed -n '/^[[:space:]]*bool _execForkCheckinCompleteLocked(/,/^[[:space:]]*}$/p' "$header" > "$work/fork-checkin.inc"
    set -- "$@" -DEXEC_FORK_CHECKIN_INC=\""$work/fork-checkin.inc"\"
fi
if [ "$replacement_capture" = 1 ]; then
    set -- "$@" -DEXEC_REPLACEMENT_CAPTURE_INC=\""$work/replacement-capture.inc"\"
fi
if [ "$readable_object" = 1 ]; then
    set -- "$@" -I"$source_root/internal-include" -I"$source_root/include" \
        "$source_root/src/readable-object.cpp" "$source_root/src/filesystem-object.cpp" \
        "$source_root/src/utility.cpp" -Wl,--wrap=close
fi
if [ "$renamed_checkout" = 0 ] && ! grep -q 'int DarlingServer::Process::noteExecCheckout(' "$process_source"; then
    # The historical API cannot carry the cancellation identity. Adapt only
    # its signature; the actual Process and Checkout bodies remain unchanged.
    set -- "$@" -DEXEC_ATTEMPTS_LEGACY=1
fi
if [ "${EXEC_ATTEMPTS_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
if [ "${EXEC_IMAGE_SEQUENCE_ONLY:-0}" = 1 ]; then
    set -- "$@" -DEXEC_IMAGE_SEQUENCE_ONLY
fi
if [ "${EXEC_REPLACEMENT_CAPTURE_ONLY:-0}" = 1 ]; then
    set -- "$@" -DEXEC_REPLACEMENT_CAPTURE_ONLY=1
fi
"$compiler" "$@" "$root/tests/host/exec_attempts_test.cpp" -o "$work/test"
"$work/test"
