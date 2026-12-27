#pragma once
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/fork-reservation.hpp>
#include <memory>
#include <shared_mutex>
#include <vector>

extern "C" {
void dtape_task_retain(dtape_task_t* task);
void dtape_task_release(dtape_task_t* task);
}

namespace DarlingServer {
	struct Thread;
	namespace Filesystem { class ProcessState; }
	struct ForkCredentials;
	struct Process: std::enable_shared_from_this<Process> {
		mutable std::shared_mutex _rwlock;
		bool _dead = false;
		SupervisorMemoryMode _memoryMode = SupervisorMemoryMode::WriteOnly;
		dtape_task_t* _dtapeTask = nullptr;
		std::vector<uint32_t> _groups;
		// Credential-only fixture. The composed Process filesystem suite links
		// the actual capture helper and reservation installation instead.
		int _filesystemAdmissionStatusLocked() const { return 0; }
		int _captureDevelopmentFilesystemForForkLocked(std::shared_ptr<const Filesystem::ProcessState>&,
			const std::shared_ptr<Thread>&) { return 0; }
		int tryCaptureForkCredentials(std::shared_ptr<const ForkCredentials>& output,
			const std::shared_ptr<Thread>& caller = {});
		// Completion-only fixture seam. The composed filesystem fixture calls
		// the actual initializer; this opaque Process exercises record ownership.
		static int consumeForkInstallationForFixture(ForkReservation::Completion& completion, pid_t pid,
			const std::shared_ptr<Process>& child, const std::shared_ptr<Process>& atCommit = {}) {
			std::shared_ptr<const ForkCredentials> captured;
			int error = completion.stateForInstallation(pid, child, captured);
			return error ? error : completion.consumeState(pid, atCommit ? atCommit : child, captured);
		}
	};
}
