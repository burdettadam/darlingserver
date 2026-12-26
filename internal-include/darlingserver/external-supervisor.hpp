// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/native-work.hpp>
#include <darlingserver/capture-policy.hpp>
#include <optional>
#include <darlingserver/native-standard-snapshot.hpp>
#include <darlingserver/supervisor-packet.hpp>
#include <darlingserver/supervisor-standard-protocol.hpp>

namespace DarlingServer {
// A point-in-time observation for comparing with independent launch records.
// Never derive authorization, credentials or a manifest from this snapshot.
struct SupervisorDescendants {
	pid_t server = -1, child = -1;
	FD serverPin, childPin;
	static int observe(int callerPin, pid_t caller, int callerImage, int serverImage,
		SupervisorDescendants& output);
	// Compare both edges and executable pins with the service's independent
	// record. Owned handles can move above stdio even on failure. This does
	// not choose an installation, authorize a launcher or issue channels.
	static int verifyLaunch(pid_t caller, int callerPin, int callerImage,
		pid_t server, FD& launcherPin, pid_t child, FD& childPin, FD& serverImage);
};

// Construct only from the supervisor's independent, single-use launch record.
// Never derive these fields from a request. The launcher and child lifetimes
// remain pinned for the entire session. Enrollment confers no guest authority.
class ExternalSupervisor final {
public:
	struct LaunchCaller { pid_t pid; FD lifetime, image; };
private:
	std::optional<LaunchCaller> _caller;
	int callerFd() const { return _caller ? _caller->lifetime.fd() : -1; }
	int checkCaller() const;
	int enrollOnce(FD connection, const NativeWorkContext& context);
	const ucred _launcher;
	const SupervisorEnrollment _expected;
	FD _parent, _child, _serverImage, _initialLoader, _initial, _replacement;
	static int pinLoader(FD source, FD& target);
	const int _loaderStatus;
	bool _spent = false;
	std::optional<uint64_t> _initialIdentity;
	SupervisorStandardProtocol::Binding _last{};
	int retire(int error);
	int validateLaunch() const;
	int checkServerImages() const;
	template<class Read>
	int awaitInput(int fd, const NativeWorkContext& budget, Read read) const;
	template<class Validate, class Send>
	int sendReply(int fd, const NativeWorkContext& budget, Validate validate, Send send) const;
public:
	// Service side only. Use the manifest independently verified for this
	// launch, never one supplied by an enrollment packet or a guest. The
	// caller owns installation selection and must keep its launch pins alive.
	// An empty initialLoader permits enrollment only, never initial capture.
	static int prepareLaunch(const decltype(SupervisorEnrollment::manifest)& verifiedManifest,
		pid_t caller, int callerPin, int callerImage, ucred launcher, FD launcherPin,
		pid_t child, FD childPin, FD serverImage, std::optional<ExternalSupervisor>& session,
		FD initialLoader);
	ExternalSupervisor(ucred launcher, SupervisorEnrollment expected, FD parent, FD child, FD serverImage,
		std::optional<LaunchCaller> caller = std::nullopt, FD initialLoader = {}):
		_caller(std::move(caller)), _launcher(launcher), _expected(expected), _parent(std::move(parent)), _child(std::move(child)),
		_serverImage(std::move(serverImage)), _loaderStatus(pinLoader(std::move(initialLoader), _initialLoader)) {}
	ExternalSupervisor(const ExternalSupervisor&) = delete;
	ExternalSupervisor& operator=(const ExternalSupervisor&) = delete;
	int status() const;
	// Post-launch monitoring only. Never use this to admit a transaction.
	int runtimeStatus() const;
	// Serialized by the service. A dedicated listener and an already accepted
	// connection share one enrollment implementation and bounded wait.
	int acceptEnrollment(int listener, const NativeWorkContext& context = {});
	int enroll(FD connection, const NativeWorkContext& context = {});
	// Supply the independently pinned installed loader at construction for
	// this operation. Enrollment-only sessions may omit it.
	// Consume one initial request on a readable channel. The returned binding
	// correlates messages only. The service must separately validate the image
	// and authorize any reply, or destroy the session without replying.
	int receiveInitialRequest(SupervisorCaptureBinding& output, const NativeWorkContext& context = {});
	// For a service worker starting immediately after enrollment. Await
	// readiness and receive under one deadline, with the same reply rules.
	int awaitInitialRequest(SupervisorCaptureBinding& output, const NativeWorkContext& context = {});
	// The launch record selects this mode before the first request. An
	// observation never retains endpoints beyond its reply. Preservation
	// pairs Admit and Confirm on one bounded service worker.
	enum class StandardMode { ObserveOnly, PreserveExisting, RepairClosed };
	// Service-owned, nonblocking lookup of the exact issued descriptions.
	// Never populate this from the child, its Confirm packet or a new sample.
	// The owner must discard pending rights on terminal return, including
	// cancellation before take(). Only retry while the session remains open.
	struct IssuedStandards {
		virtual ~IssuedStandards() = default;
		virtual int take(const SupervisorStandardProtocol::Binding& admit,
			NativeStandardSnapshot& issued) noexcept = 0;
	};
	int respondStandards(SupervisorStandardProtocol::Binding admit, StandardMode mode,
		const NativeWorkContext& context = {}, IssuedStandards* authority = nullptr);
	int initial() const { return _initial.fd(); }
	int replacement() const { return _replacement.fd(); }
};
}
