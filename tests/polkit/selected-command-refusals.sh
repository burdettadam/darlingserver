#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Disposable observed VM only, before the authenticated pam-tty attempt.
set -eu
unit=darling-exec-supervisor.service
supervisor=$(systemctl show -p MainPID --value "$unit")
test "$supervisor" -gt 1
grep -qx 'darling-qual-supervisor (enforce)' "/proc/$supervisor/attr/apparmor/current"
refused() {
    expected=$1
    shift
    rc=0
    result=$(DARLING_NONROOT=1 DPREFIX=/trial/home/intake /usr/bin/setpriv --no-new-privs \
        --reuid=1000 --regid=1000 --groups=1000 /usr/bin/darling "$@" 2>&1) || rc=$?
    test "$rc" = 1
    test "$result" = "$expected"
    test ! -e /trial/home/intake
    test ! -e /var/lib/darling-owner/prefix
    test ! -e /ownership/bootstrap-store/records
    test "$(systemctl show -p MainPID --value "$unit")" = "$supervisor"
}
lost='The Darling startup request ended without a confirmed result'
refused "$lost" --authenticate-start
refused "$lost" --run-selected /usr/bin/pam-ttx
refused "$lost" --run-selected /usr/bin/pam-tty-extra
refused 'The supervisor denied the Darling startup request' --run-selected /usr/bin/pam-tty
