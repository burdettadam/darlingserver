#ifndef _DARLINGSERVER_FORK_RESERVATION_HPP_
#define _DARLINGSERVER_FORK_RESERVATION_HPP_

#include <darlingserver/duct-tape/fork-credentials.h>
#include <darlingserver/utility.hpp>
#include <darlingserver/inert-pipe.hpp>
#include <darlingserver/supervisor-memory-protocol.hpp>
#include <memory>
#include <mutex>
#include <optional>
#include <sys/types.h>
#include <vector>

namespace DarlingServer {
	class Process;
	namespace Filesystem { class ProcessState; }

	struct ForkCredentials {
		const dtape_fork_credentials_t values;
		const std::vector<uint32_t> groups;
		// Captured under the same task lock as IDs/tokens. Missing remains distinct
		// from false; this is stored sticky state, not complete exec provenance.
		const std::optional<bool> tainted;
		// The task deleter must schedule its release in a kernel microthread and
		// keep this Process context alive until that release has completed.
		// Release storage is prepared before retention; the deleter only posts
		// that owned job, including control-block allocation failure unwinding.
		const std::shared_ptr<dtape_task_t> parentTask;
		const std::shared_ptr<Process> parentProcess;
		// The explicit development attachment at capture time, if present.
		// The table/context are immutable; open descriptions retain their shared
		// cursors and status flags. No later parent lookup supplies this state.
		const std::shared_ptr<const Filesystem::ProcessState> filesystem = {};
		// Captured with the parent image. A child must not silently fall back
		// to ambient memory access when its owned capture is unavailable.
		const SupervisorMemoryMode memoryMode = SupervisorMemoryMode::WriteOnly;
	};

	// A private, deliberately delegable authority to instantiate captured guest
	// state once. FD possession does NOT prove native parentage. No RPC exposes
	// this foundation until the complete protocol in tests/fork-reservation.md
	// is implemented, including native-boundary ordering, authenticated child
	// binding and installation of all inherited state.
	class ForkReservation {
		struct State;

	public:
		enum class ConsumeResult {
			Success,
			InvalidDescriptor,
			InvalidProcess,
			AlreadyRegistered,
			AlreadyConsumed,
			Abandoned,
			IncompleteCredentials,
		};
		enum class Phase { Pending, Installing, Installed, Failed, Abandoned };
		struct CompletionStatus {
			Phase phase;
			pid_t child;
			// Zero for Installed; negative errno for Failed or Abandoned.
			// Pending/Installing are not successful completion.
			int error;
			// A terminal result remains recorded if notification fails. A waiter
			// must treat this transport error separately from child installation.
			int notificationError;
			bool installedAndNotified() const noexcept {
				return phase == Phase::Installed && error == 0 && notificationError == 0;
			}
		};

		// Server-private ownership of this operation's installation outcome.
		// Never serialized as a PID/FD/client token. Losing an unfinished handle
		// records cancellation, including construction/allocation unwinding.
		class Completion {
		public:
			Completion() noexcept = default;
			~Completion() noexcept;
			Completion(const Completion&) = delete;
			Completion& operator=(const Completion&) = delete;
			Completion(Completion&& other) noexcept;
			Completion& operator=(Completion&& other) noexcept;

			// Call installed only after complete child installation/publication.
			// fail takes a positive errno. These return zero when the terminal
			// result was recorded and notified, or a negative errno. A notification
			// error does not undo installation; status preserves both outcomes.
			int installed() noexcept;
			int fail(int error) noexcept;

		private:
			friend class ForkReservation;
			friend class Process;
			explicit Completion(std::shared_ptr<State> state,
				std::shared_ptr<const ForkCredentials> credentials) noexcept;
			// Preparation pins the exact snapshot without spending installation.
			// A busy child credential lock can therefore leave this operation
			// intact. Consume only after all fallible preparation has finished.
			int stateForInstallation(pid_t pid, const std::shared_ptr<Process>& child,
				std::shared_ptr<const ForkCredentials>& output) const;
			int consumeState(pid_t pid, const std::shared_ptr<Process>& child,
				const std::shared_ptr<const ForkCredentials>& expected);
			int finish(Phase phase, int error) noexcept;
			std::shared_ptr<State> _state;
			std::shared_ptr<const ForkCredentials> _credentials;
			bool _stateTaken = false;
		};
		struct Consumption {
			ConsumeResult result;
			std::shared_ptr<const ForkCredentials> credentials;
			Completion completion;
		};

		static std::shared_ptr<ForkReservation> create(std::shared_ptr<const ForkCredentials> credentials, FD& client);

		// Borrowed SCM_RIGHTS descriptor; its number or reported inode alone is
		// never authority. The caller pins it for the duration of this call.
		bool matches(int descriptor) const;

		// Caller must hold the process registry's registration lock or an exact
		// unpublished registry reservation, derive pid from kernel message
		// credentials, and determine alreadyRegistered from that registry.
		// No client may supply either authority decision.
		// Consumption spends the authority even if child construction fails.
		// Keep/move the completion handle through all construction paths; no
		// second operation may complete it using only the child's numeric PID.
		// Release a returned snapshot only after releasing native registry locks.
		// Bind the pending registry Process before installation. This is a
		// lifetime check only. It does not establish native parentage.
		Consumption consume(int descriptor, pid_t pid, bool alreadyRegistered, const std::shared_ptr<Process>& child);

		// Exact originating Process ownership, independent of snapshot transfer.
		// The server must derive issuer from its authenticated current Process.
		// The completion FD is server-only, nonblocking and CLOEXEC. Observe its
		// readiness without reading/writing it; it stays ready after completion.
		std::optional<CompletionStatus> completionStatus(const std::shared_ptr<Process>& issuer) const;
		std::shared_ptr<FD> completionDescriptor(const std::shared_ptr<Process>& issuer) const;

		// Invoke on the monitor's HUP event. The kernel counts duplicated,
		// inherited, and queued SCM_RIGHTS writers; no deadline or PID guess.
		bool abandonIfUnreferenced();
		std::shared_ptr<FD> monitorDescriptor() const;
		pid_t consumedBy() const;

	private:
		ForkReservation(std::shared_ptr<State> state, std::shared_ptr<InertPipe> pipe);
		std::shared_ptr<InertPipe> _pipe;
		std::shared_ptr<State> _state;
	};
}

#endif
