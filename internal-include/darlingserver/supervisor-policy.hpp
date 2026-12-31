// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/supervisor-request-lifetime.hpp>
#include <darlingserver/startup-composefs-selection.hpp>
#include <darlingserver/supervisor-installation.hpp>
#include <systemd/sd-bus.h>
#include <limits>

namespace DarlingServer::SupervisorPolicy {
using Reply = std::unique_ptr<sd_bus_message, decltype(&sd_bus_message_unref)>;

inline constexpr auto window = std::chrono::seconds(3);
enum class Interaction { None, UserRequested };
inline constexpr auto authenticationWindow = SupervisorTransport::RequestLifetime::authenticationWindow;
// Only the start challenge on the dedicated request bus needs cancellation.
inline constexpr char cancellationId[] = "darling-start";

// Keep the reply alive until the owning thread has rechecked cancellation.
// Neither a method error nor an affirmative answer dispatches work here.
inline int receive(sd_bus_message* message, void* data, sd_bus_error*) {
	static_cast<Reply*>(data)->reset(sd_bus_message_ref(message));
	return 1;
}

// Shared by the event loop and the dedicated worker. A single pinned
// process is the subject. No client-supplied policy action or details.
inline int submit(sd_bus* bus, const SupervisorTransport::RequestLifetime& request,
		const StartupComposefsSelection& selected, const char* action,
		sd_bus_message_handler_t receive, void* data, sd_bus_slot** pending,
		Interaction interaction = Interaction::None,
		const SupervisorSelection* installed = nullptr) {
	const auto uid = selected.launcherUid;
	if (!StartupComposefsSelection::validInvokingIds(uid, selected.launcherGid) ||
			uid > std::numeric_limits<int32_t>::max()) return -EPERM;
	if (int error = request.checkOrdinary(uid, selected.launcherGid)) return error;
	if (NativeWorkContext::Clock::now() >= request.retainedAt() + window) return -ETIMEDOUT;
	const bool interactive = interaction == Interaction::UserRequested;
	if (interactive) {
		const auto timeout = std::chrono::duration_cast<std::chrono::microseconds>(authenticationWindow);
		if (int error = sd_bus_set_method_call_timeout(bus, timeout.count()); error < 0) return error;
	}
	auto check = [&](int count, auto... details) {
		return sd_bus_call_method_async(bus, pending, "org.freedesktop.PolicyKit1",
			"/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority",
			"CheckAuthorization", receive, data, "(sa{sv})sa{ss}us", "unix-process", 2,
			"pidfd", "h", request.process(), "uid", "i", static_cast<int32_t>(uid),
			action, count, details..., interactive ? 1U : 0U, interactive ? cancellationId : "");
	};
	if (installed && &installed->selection != &selected) return -ESTALE;
	if (!installed || !installed->privateCommand) return check(0);
	if (!installed->commandLine || !*installed->commandLine) return -ENODATA;
	const auto& command = *installed->privateCommand;
	// Only the installed supervisor supplies these details. The same immutable
	// selection remains pinned through dispatch. Startup is not a DTAPE grant.
	try {
		return check(8, "darling.command_line", installed->commandLine,
			"darling.generation", selected.generation.identifier.c_str(),
			"darling.manifest_sha256", StartupComposefsSelection::imageDigestText(selected.generation.manifestDigest).c_str(),
			"darling.command_sha256", StartupComposefsSelection::imageDigestText(command.digest).c_str(),
			"darling.command_size", std::to_string(command.size).c_str(),
			"darling.command_uid", std::to_string(command.uid).c_str(),
			"darling.command_gid", std::to_string(command.gid).c_str(),
			"darling.command_mode", std::to_string(command.mode).c_str());
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

// For a dedicated native worker bus. The caller supplies a fixed host action
// after checking the request packet. A completed query returns a message,
// never a launch decision. Do not dispatch the service event loop here.
inline int query(sd_bus* bus, const SupervisorTransport::RequestLifetime& request,
		const StartupComposefsSelection& selected, const char* action, Reply& output,
		const NativeWorkContext& parent = {}) {
	if (!bus || !action || !*action) return -EINVAL;
	if (output) return -EBUSY;
	const auto uid = selected.launcherUid;
	const auto gid = selected.launcherGid;
	// An outstanding policy call must not keep a disconnected request alive.
	// All queries for this request share the original absolute deadline.
	const auto budget = parent.withDeadline(request.retainedAt() + window);
	auto checkpoint = [&]() -> int {
		if (int error = request.checkOrdinary(uid, gid)) return error;
		const auto state = budget.checkpoint();
		if (state.stop == NativeWorkStop::Cancelled) return -ECANCELED;
		if (state.stop == NativeWorkStop::TimedOut) return -ETIMEDOUT;
		return state.error;
	};
	if (int error = checkpoint()) return error;

	Reply reply(nullptr, sd_bus_message_unref);
	sd_bus_slot* pending = nullptr;
	int status = submit(bus, request, selected, action, receive, &reply, &pending);
	if (status < 0) return status;
	// Destroy the slot before the callback's storage on every exit.
	std::unique_ptr<sd_bus_slot, decltype(&sd_bus_slot_unref)> slot(pending, sd_bus_slot_unref);
	for (;;) {
		if (int error = checkpoint()) return error;
		status = sd_bus_process(bus, nullptr);
		if (int error = checkpoint()) return error;
		if (status == -EINTR) continue;
		if (status < 0) return status;
		if (reply) {
			// The callback also receives remote errors and local bus failures.
			// Do not publish either as a policy response.
			const int error = sd_bus_message_get_errno(reply.get());
			if (error) return error > 0 ? -error : error;
			if (sd_bus_message_has_signature(reply.get(), "(bba{ss})") <= 0) return -EPROTO;
			output = std::move(reply);
			return 0;
		}
		if (status > 0) continue;
		status = sd_bus_wait(bus, budget.pollTimeoutMilliseconds() * 1000ULL);
		if (status < 0 && status != -EINTR) return status;
	}
}
}
