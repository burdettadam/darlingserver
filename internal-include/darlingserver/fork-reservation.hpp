#ifndef _DARLINGSERVER_FORK_RESERVATION_HPP_
#define _DARLINGSERVER_FORK_RESERVATION_HPP_

#include <darlingserver/duct-tape/fork-credentials.h>
#include <darlingserver/utility.hpp>
#include <memory>
#include <mutex>
#include <optional>
#include <sys/types.h>
#include <vector>

namespace DarlingServer {
	class Process;

	struct ForkCredentials {
		const dtape_fork_credentials_t values;
		const std::vector<uint32_t> groups;
		// Captured under the same task lock as IDs/tokens. Missing remains distinct
		// from false; this is stored sticky state, not complete exec provenance.
		const std::optional<bool> tainted;
		// The task deleter must schedule its release in a kernel microthread and
		// keep this Process context alive until that release has completed.
		const std::shared_ptr<dtape_task_t> parentTask;
		const std::shared_ptr<Process> parentProcess;
	};

	// A private, deliberately delegable authority to instantiate captured guest
	// state once. FD possession does NOT prove native parentage. No RPC exposes
	// this foundation until the complete protocol in tests/fork-reservation.md
	// is implemented, including child-state installation and per-reservation completion.
	class ForkReservation {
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
		struct Consumption {
			ConsumeResult result;
			std::shared_ptr<const ForkCredentials> credentials;
		};

		static std::shared_ptr<ForkReservation> create(std::shared_ptr<const ForkCredentials> credentials, FD& client);

		// Borrowed SCM_RIGHTS descriptor; its number or reported inode alone is
		// never authority. The caller pins it for the duration of this call.
		bool matches(int descriptor) const;

		// Caller must hold the process registry's registration lock, derive pid
		// from kernel message credentials, and determine alreadyRegistered from
		// that registry. No client may supply either authority decision.
		// Consumption is terminal even if subsequent child construction fails.
		// Release a returned snapshot only after releasing native registry locks.
		Consumption consume(int descriptor, pid_t pid, bool alreadyRegistered);

		// Invoke on the monitor's HUP event. The kernel counts duplicated,
		// inherited, and queued SCM_RIGHTS writers; no deadline or PID guess.
		bool abandonIfUnreferenced();
		std::shared_ptr<FD> monitorDescriptor() const;
		pid_t consumedBy() const;

	private:
		enum class State { Pending, Consumed, Abandoned };
		ForkReservation(std::shared_ptr<const ForkCredentials> credentials, std::shared_ptr<FD> reader);
		std::shared_ptr<FD> _reader;
		dev_t _device;
		ino_t _inode;
		mutable std::mutex _lock;
		State _state = State::Pending;
		pid_t _consumedBy = 0;
		std::shared_ptr<const ForkCredentials> _credentials;
	};
}

#endif
