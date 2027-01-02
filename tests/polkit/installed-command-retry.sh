#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Disposable Noble VM only. The fixture supplies the ordinary account and
# starts the installed non-dispatching service. Never change its policy.
set -eu
unit=darling-exec-supervisor.service
prefix=/home/qual/selected-retry
test "$(id -u)" = 0
test -f /qualification/service-check
systemd-detect-virt --vm --quiet
test "$(systemctl show -p FragmentPath --value "$unit")" = "/usr/lib/systemd/system/$unit"
test -z "$(systemctl show -p DropInPaths --value "$unit")"
systemctl is-active --quiet "$unit"
test "$(systemctl show -p FreezerState --value "$unit")" = running
before=$(systemctl show -p MainPID --value "$unit")
instance=$(systemctl show -p InvocationID --value "$unit")
test "$before" -gt 1
test -n "$instance"

client() {
    setpriv --no-new-privs --reuid=qual --regid=1000 --init-groups \
        env HOME=/home/qual DARLING_NONROOT=1 DPREFIX="$prefix" \
        "$@" /usr/bin/darling --run-selected '/usr/bin/sudo -k -- /usr/bin/id'
}

refused() {
    rc=0
    message=$(client 2>&1) || rc=$?
    test "$rc" = 1
    test "$message" = 'The supervisor denied the Darling startup request'
    test ! -e "$prefix"
    test ! -L "$prefix"
}

refused
# Hold the listener still so the client deadline wins without changing the
# production timeouts. Always thaw the unit, including on an assertion failure.
trap 'systemctl thaw "$unit"' EXIT
systemctl freeze "$unit"
test "$(systemctl show -p FreezerState --value "$unit")" = frozen
rc=0
client timeout -k 2 1 >/dev/null 2>&1 || rc=$?
systemctl thaw "$unit"
trap - EXIT
test "$rc" = 124
refused
test "$(systemctl show -p MainPID --value "$unit")" = "$before"
test "$(systemctl show -p InvocationID --value "$unit")" = "$instance"
