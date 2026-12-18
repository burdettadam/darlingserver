#!/bin/sh
# Only the server MachPort native-reference callers and their memory-operation
# completion helpers. No Process-event or libkqueue implementation is used.
set -eu
root=$1
out=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
awk '/^static constexpr uint16_t kqchanEventVanished =/ { print }' "$root/src/kqchan.cpp" > "$out"
sh "$here/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::fillMachPortChannel >> "$out"
if grep -q '^static int kqchanMachPortWithThread(' "$root/src/kqchan.cpp"; then
	printf '%s\n' 'template<class Operation>' >> "$out"
	sh "$here/extract-static.sh" "$root/src/kqchan.cpp" kqchanMachPortWithThread >> "$out"
fi
sh "$here/extract-static.sh" "$root/src/kqchan.cpp" \
	kqchanMachPortReceive kqchanMachPortReadShared kqchanMachPortWriteShared \
	DarlingServer::Kqchan::MachPort::_modify DarlingServer::Kqchan::MachPort::_read \
	DarlingServer::Kqchan::MachPort::_processInline \
	DarlingServer::Kqchan::MachPort::_detach DarlingServer::Kqchan::MachPort::_finishMemoryOperation >> "$out"
