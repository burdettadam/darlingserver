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
	DarlingServer::Thread::impersonate DarlingServer::Thread::_deferLocked \
	DarlingServer::Thread::_undeferLocked >> "$out"
if grep -q '^void DarlingServer::Thread::_releasePrimaryResources(' "$root/src/thread.cpp"; then
	sh "$here/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::_releasePrimaryResources >> "$out"
fi
