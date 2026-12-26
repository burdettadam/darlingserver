// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/retained-image-memory.hpp>

namespace DarlingServer {
// Construct only from the supervisor's independent, single-use launch record.
// Never derive these fields from a request. The launcher and child lifetimes
// remain pinned for the entire session. Enrollment confers no guest authority.
class ExternalSupervisor final {
	using Enrollment = InitialImageMemoryCapture::Enrollment;
	const ucred _launcher;
	const Enrollment _expected;
	FD _parent, _child, _initial, _replacement;
	bool _spent = false;
public:
	ExternalSupervisor(ucred launcher, Enrollment expected, FD parent, FD child):
		_launcher(launcher), _expected(expected), _parent(std::move(parent)), _child(std::move(child)) {}
	ExternalSupervisor(const ExternalSupervisor&) = delete;
	ExternalSupervisor& operator=(const ExternalSupervisor&) = delete;
	int status() const;
	// Serialized by the service. Call on a readable accepted connection.
	// Enable SO_PASSCRED on the listener before accepting any connections.
	int enroll(FD connection);
	int initial() const { return _initial.fd(); }
	int replacement() const { return _replacement.fd(); }
};
}
