#!/bin/sh
# Whole registration guards, death and primary-resource release bodies.
set -eu
root=$1
out=$2
awk '
	/^DarlingServer::Process::PendingRegistration DarlingServer::Process::prepare\(/ ||
	/^void DarlingServer::Process::PendingRegistration::/ ||
	/^DarlingServer::Process::PendingRegistration::~PendingRegistration\(/ ||
	/^DarlingServer::Process::PendingRegistration& DarlingServer::Process::PendingRegistration::operator=/ ||
	/^DarlingServer::Process::~Process\(/ ||
	/^void DarlingServer::Process::notifyDead\(/ ||
	/^void DarlingServer::Process::_dispose\(/ ||
	/^void DarlingServer::Process::_releasePrimaryResources\(/ { on = 1 }
	on { print }
	on && /^};?$/ { on = 0 }
' "$root/src/process.cpp" > "$out"
awk '
	/^DarlingServer::Thread::PendingRegistration DarlingServer::Thread::prepare\(/ ||
	/^void DarlingServer::Thread::PendingRegistration::/ ||
	/^DarlingServer::Thread::PendingRegistration::~PendingRegistration\(/ ||
	/^DarlingServer::Thread::PendingRegistration& DarlingServer::Thread::PendingRegistration::operator=/ ||
	/^void DarlingServer::Thread::_initialize\(/ ||
	/^void DarlingServer::Thread::registerWithProcess\(/ ||
	/^DarlingServer::Thread::~Thread\(/ ||
	/^void DarlingServer::Thread::notifyDead\(/ ||
	/^void DarlingServer::Thread::_dispose\(/ ||
	/^void DarlingServer::Thread::_scheduleRelease\(/ ||
	/^void DarlingServer::Thread::_releasePrimaryResources\(/ { on = 1 }
	on { print }
	on && /^};?$/ { on = 0 }
' "$root/src/thread.cpp" >> "$out"
