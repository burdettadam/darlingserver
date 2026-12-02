#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
compiler=${1:-${CXX:-c++}}
source_root=${2:-$root}
work=$(mktemp -d "${TMPDIR:-/tmp}/darling-exec-attempts.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
for method in notifyCheckin noteExecCheckout noteExecFailed notifyDead; do
    sh "$root/tests/host/extract-static.sh" "$source_root/src/process.cpp" \
        "DarlingServer::Process::$method" >> "$work/process.inc"
done
sh "$root/tests/host/extract-static.sh" "$source_root/src/call.cpp" \
    DarlingServer::Call::Checkout::processCall > "$work/checkout.inc"
set -- -std=c++17 -g -O1 -Wall -Wextra -Werror -Wno-unused-parameter \
    -Wno-unused-function -pthread -DEXEC_PROCESS_INC=\""$work/process.inc"\" \
    -DEXEC_CHECKOUT_INC=\""$work/checkout.inc"\"
if ! grep -q 'int DarlingServer::Process::noteExecCheckout(' "$source_root/src/process.cpp"; then
    # The historical API cannot carry the cancellation identity. Adapt only
    # its signature; the actual Process and Checkout bodies remain unchanged.
    set -- "$@" -DEXEC_ATTEMPTS_LEGACY=1
fi
if [ "${EXEC_ATTEMPTS_SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-omit-frame-pointer
fi
"$compiler" "$@" "$root/tests/host/exec_attempts_test.cpp" -o "$work/test"
"$work/test"
