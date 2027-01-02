#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Run only inside the disposable observed-startup VM after enforcing its profiles.
set -eu
test "$#" -le 1 || exit 2
client=1
result=exit-code
selection='/usr/bin/sudo -k -- /usr/bin/id'
case "${1-held}" in
 held) expected=76;;
 sudo-exit) expected=80;;
 sudo-selected) expected=0; client=0; result=success;;
 sudo-selected-password-denied) expected=0; result=success;;
 sudo-selected-policy-denied) expected=0; result=success; selection="$selection -u";;
 sudo-password-denied) expected=81;;
 sudo-policy-denied) expected=82;;
 *) exit 2;;
esac
test -x /fixture1290/agent
scope=/proc/sys/kernel/yama/ptrace_scope
grep -qx 2 "$scope"
grep -qx Y /sys/module/apparmor/parameters/lock_policy
pkaction --action-id io.github.burdettadam.darling.prepare-restricted --verbose |grep -q 'implicit active: *no'
pkaction --action-id io.github.burdettadam.darling.qualify-held-credentials --verbose |grep -q 'implicit active: *no'
unit=darling-exec-supervisor.service
# ProtectHome skips absent paths. Make the mount point before the service
# takes its namespace, even when logind has not yet created a session.
mkdir -p -m 0755 /run/user
test -d /run/user && test ! -L /run/user || exit 1
systemctl start "$unit"
supervisor=$(systemctl show -p MainPID --value "$unit")
grep -qx 'darling-qual-supervisor (enforce)' /proc/$supervisor/attr/apparmor/current
# Check the service view before authorization. The supervisor independently
# checks the stopped init through its pinned proc directory.
view=/proc/$supervisor
usr_ro=0
etc_ro=0
while read -r mid parent device source target options rest;do
 case "$target" in
  /usr|/usr/*|/etc|/etc/*)
   case ",$options," in *,ro,*) :;; *) exit 1;; esac
   case "$target" in /usr) usr_ro=1;; /etc) etc_ro=1;; esac
   ;;
 esac
done <"$view/mountinfo"
test "$usr_ro$etc_ro" = 11
for path in home root run/user;do
 test -d "$view/root/$path"
 test "$(stat -c %a "$view/root/$path")" = 0
done
test -d "$view/root/usr/libexec/darling"
cg=$(systemctl show -p ControlGroup --value "$unit")
test "$cg" = /system.slice/darling-exec-supervisor.service
grep -qx 'populated 1' "/sys/fs/cgroup$cg/cgroup.events"
# Exercise the same request as the positive client under the denied identity.
if test "$result" = success; then
 set -- --run-selected "$selection"
else
 set -- --authenticate-start
fi
rc=0
denied=$(DARLING_NONROOT=1 DPREFIX=/trial/home/intake /usr/bin/setpriv --no-new-privs --reuid=1000 --regid=1000 --groups=1000 /usr/bin/darling "$@" 2>&1) || rc=$?
test "$rc" = 1
test "$denied" = 'The supervisor denied the Darling startup request'
test ! -e /trial/home/intake
test ! -e /var/lib/darling-owner/prefix
test ! -e /ownership/bootstrap-store/records
systemctl is-active --quiet "$unit"
systemctl start --no-block ordinary-start.service
sleep 1
pid=$(systemctl show -p MainPID --value ordinary-start.service)
(
 count=0;i=0;while test "$i" -lt 450;do i=$((i+1))
  if test -r "/sys/fs/cgroup$cg/cgroup.procs";then
   while read -r member;do
    test "$count" = 0 || break
    status=$(cat "/proc/$member/status" 2>/dev/null) || continue
    printf '%s\n' "$status" |grep -q "^TracerPid:[[:space:]]*$supervisor$" || continue
    printf '%s\n' "$status" |grep -q '^NSpid:[[:space:]]*[0-9][0-9]*[[:space:]]*1$' || continue
    for field in Uid Gid;do
     printf '%s\n' "$status" |grep -q "^$field:[[:space:]]*1000[[:space:]]*1000[[:space:]]*1000[[:space:]]*1000$" || continue 2
    done
    count=1
   done <"/sys/fs/cgroup$cg/cgroup.procs"
  fi
  test -e "/proc/$supervisor" || { test "$count" = 1 || exit 1; exit 0; }
  sleep 0.05
 done
 exit 1
) &
probe=$!
/fixture1290/agent "$pid"
wait "$probe"
test "$(systemctl show -p MainPID --value "$unit")" = 0
test "$(systemctl show -p ExecMainStatus --value ordinary-start.service)" = "$client"
test "$(systemctl show -p Result --value ordinary-start.service)" = success
test "$(systemctl show -p ExecMainStatus --value "$unit")" = "$expected"
for n in 1 2 3 4 5;do
 if test ! -e "/sys/fs/cgroup$cg/cgroup.events" || grep -qx 'populated 0' "/sys/fs/cgroup$cg/cgroup.events";then break;fi
 sleep 1
done
if test -e "/sys/fs/cgroup$cg"; then grep -qx 'populated 0' "/sys/fs/cgroup$cg/cgroup.events";fi
test "$(systemctl show -p Result --value "$unit")" = "$result"
test -s /ownership/bootstrap-store/records
grep -qx 2 "$scope"
if test "$result" = success; then
 systemctl is-active --quiet "$unit"
else
 systemctl is-failed --quiet "$unit"
fi
systemctl stop ordinary-start.service
systemctl stop "$unit"
test ! -e /run/darling
test ! -e /trial/home/intake
