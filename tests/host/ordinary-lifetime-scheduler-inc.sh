#!/bin/sh
# Actual scheduler/death/release/impersonation bodies with controlled dispatch.
set -eu
root=$1
out=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sh "$here/microthread-inc.sh" "$root" "$out"
awk '
	/^DarlingServer::Thread::Thread\(UninitializedKernelThreadConstructorTag/ ||
	/^DarlingServer::Thread::~Thread\(/ { on = 1 }
	on { print }
	on && /^};?$/ { on = 0 }
' "$root/src/thread.cpp" >> "$out"
sh "$here/extract-static.sh" "$root/src/thread.cpp" \
	DarlingServer::Thread::resume DarlingServer::Thread::notifyDead \
	DarlingServer::Thread::_dispose DarlingServer::Thread::_scheduleRelease \
	DarlingServer::Thread::_deferLocked DarlingServer::Thread::_undeferLocked \
	DarlingServer::Thread::defer DarlingServer::Thread::undefer \
	DarlingServer::Thread::impersonatingThread >> "$out"
if grep -q '^int DarlingServer::Thread::withImpersonation(' "$root/src/thread.cpp"; then
	awk '/^struct DarlingServer::ImpersonationWake / { on = 1 } on { print } on && /^};$/ { on = 0 }' "$root/src/thread.cpp" >> "$out"
	sh "$here/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::_dispatchImpersonationWork \
		DarlingServer::Thread::withImpersonation >> "$out"
else
	sh "$here/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::impersonate >> "$out"
fi
if grep -q '^void DarlingServer::Thread::_releasePrimaryResources(' "$root/src/thread.cpp"; then
	sh "$here/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::_releasePrimaryResources >> "$out"
fi

# The exact S2C pinning methods used by primary-resource retirement.
sh "$(dirname "$0")/extract-static.sh" "$root/src/thread.cpp" \
    DarlingServer::Thread::_s2cPin DarlingServer::Thread::_s2cUnpin \
    DarlingServer::Thread::_s2cRetire DarlingServer::Thread::_s2cWakeForDeath >> "$out"
