/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _DARLINGSERVER_PROCESS_HPP_
#define _DARLINGSERVER_PROCESS_HPP_

#include <array>
#include <atomic>
#include <sys/types.h>
#include <memory>
#include <vector>
#include <mutex>
#include <string>
#include <optional>
#include <shared_mutex>
#include <unordered_map>
#include <unordered_set>

#include <darlingserver/duct-tape.h>
#include <darlingserver/utility.hpp>
#include <darlingserver/exec-registration.hpp>
#include <darlingserver/kqchan.hpp>
#include <darlingserver/rpc.h>
#include <darlingserver/logging.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/prepared-kernel-work.hpp>
#include <darlingserver/blocking-work.hpp>
#include <darlingserver/native-work.hpp>
#include <darlingserver/native-context-owners.hpp>
#include <darlingserver/filesystem-process-state.hpp>
#include <darlingserver/filesystem-descriptor-lease.hpp>
#include <darlingserver/recorded-regular-stat.h>
#include <darlingserver/fork-reservation.hpp>
#include <darlingserver/exec-admission.hpp>
#include <darlingserver/exec-supervisor.hpp>
#include <darlingserver/exec-transaction.hpp>
#include <darlingserver/exec-routing.hpp>
#include <darlingserver/exec-standard-descriptors.hpp>

struct DTapeHooks;

namespace DarlingServer {
	class Address;
	class Thread;

	namespace CodeSigning {
		struct Image;
	};
	namespace Filesystem {
		class ReadableObject;
	};
	class Server;
	class StartupFilesystem;
	class RetainedImageMemory;
	class InitialImageMemoryCapture;
	class NativeForkBirth;
	class ReplacementImageMemoryCapture;
	class SupervisedForkLease;
    class SupervisedForkReplyReceipt;
	class SupervisedForkFinalization;
	class SupervisorStandardObservation;
	class ExecStandardPlan;
	class RetainedImageMemoryFixture;
	class Call;
	struct ForkCredentials;

	class Process: public Loggable, public std::enable_shared_from_this<Process> {
		friend class Thread;
		friend class Server;
		friend class Call; // HACK; see Call.cpp
		friend class Kqchan;
		friend class Registry<Process>;
		friend class RetainedImageMemoryFixture;

	public:
		class PendingRegistration;
		using ExecAttemptID = uint64_t;
		struct SpawnExecOptions {
			std::optional<bool> datalessPolicy;
			dtape_spawn_port_actions_t* portActions = nullptr;
			std::vector<uint8_t> launchRequirement;
			// The new image answers for itself: it is its own responsible process, and that of what it starts.
			bool disclaimResponsibility = false;
		};

		enum class Architecture {
			Invalid = dserver_rpc_architecture_invalid,
			i386 = dserver_rpc_architecture_i386,
			x86_64 = dserver_rpc_architecture_x86_64,
			ARM32 = dserver_rpc_architecture_arm32,
			ARM64 = dserver_rpc_architecture_arm64,
			// a 32-bit big-endian task (run emulated); its messages to the server are little-endian like the others'
			PPC = dserver_rpc_architecture_ppc,
		};

		static constexpr const char* architectureToString(Architecture architecture) {
			switch (architecture) {
				case Architecture::i386:    return "i386";
				case Architecture::x86_64:  return "x86_64";
				case Architecture::ARM32:   return "ARM32";
				case Architecture::ARM64:   return "ARM64";
				case Architecture::PPC:     return "ppc";
				default: return "Unknown";
			}
		}

		struct MemoryInfo {
			uint64_t virtualSize;
			uint64_t residentSize;
			uint64_t pageSize;
			uint64_t regionCount;

			// highest resident size the process has reached (VmHWM, kept monotonic)
			uint64_t residentSizePeak;

			// Linux's closest analogues of the Mach task_vm_info breakdown, from the
			// Rss*/VmSwap lines of /proc/<pid>/status (see Process::memoryInfo())
			uint64_t internalSize; // anonymous and shmem pages (RssAnon + RssShmem)
			uint64_t externalSize; // file-backed pages (RssFile)
			uint64_t swappedSize; // pages that are only in swap (VmSwap)

			// internalSize + swappedSize: what the process costs the system
			uint64_t physFootprint;

			// highest physFootprint seen by any query of this process (sampled)
			uint64_t physFootprintPeak;
		};

		struct MemoryRegionInfo {
			uintptr_t startAddress;
			uint64_t pageCount;
			int protection;
			uint64_t mapOffset;
			uint64_t device;
			uint64_t inode;
			bool shared;
		};

	private:
		pid_t _pid;
		pid_t _nspid;
		EternalID _eid = EternalIDInvalid;
		std::shared_ptr<FD> _pidfd;
		// Immutable after registration. A lifetime pipe cannot inspect slots.
		std::shared_ptr<FD> _execPidfd;
		FD _procDirectory;
		mutable std::shared_mutex _rwlock;
		std::unordered_map<uint64_t, std::weak_ptr<Thread>> _threads;
		static std::string _nativeRootPath(const FD& directory);
		std::string _cachedVchrootPath;
		std::shared_ptr<FD> _vchrootDescriptor;
		dtape_task_t* _dtapeTask = nullptr;
		NativeContextOwners<dtape_task_t, Process> _nativeTaskContexts;

		// highest values returned by memoryInfo() so far, so that the peaks never decrease
		mutable std::atomic<uint64_t> _residentSizePeak{0};
		mutable std::atomic<uint64_t> _physFootprintPeak{0};

		// `/proc/<pid>/maps`, kept open for PROCMAP_QUERY region lookups; guarded by its own mutex
		// so a lookup never issues the ioctl on a descriptor that another thread closed.
		mutable std::timed_mutex _mapsMutex;
		mutable int _mapsFd = -1;
		// what a PROCMAP_QUERY lookup answered: a region, "no such region" (the kernel looked), or nothing (it could not be asked)
		enum class RegionQuery {
			found,
			absent,
			unavailable,
		};
		RegionQuery _queryRegion(const BlockingCancellation& cancellation, uintptr_t address,
			bool coveringOrNext, uintptr_t& start, uintptr_t& end, int& protection, bool& shared,
			uint64_t& offset, uint64_t* device = nullptr, uint64_t* inode = nullptr) const;
		void _closeMapsDescriptor();

		// `/proc/<pid>/smaps`, read front to back by regionResidency(). The kernel produces the text of one mapping
		// at a time, as the descriptor is read, so keeping the descriptor and its parse state between calls lets an
		// ascending walk over the mappings read the file once (instead of from its start for every mapping).
		struct SmapsCursor {
			int fd = -1;
			// text read from the descriptor that has not been parsed yet
			std::string pending;
			// the mapping whose header was parsed last
			bool haveRegion = false;
			uintptr_t regionStart = 0;
			uint64_t privateKiB = 0;
			uint64_t sharedKiB = 0;
			// all the counts of the mapping have been parsed
			bool regionComplete = false;
			// the mapping's counts were returned to a caller (a later query for it must read the file afresh)
			bool regionServed = false;
		};
		mutable std::timed_mutex _smapsMutex;
		mutable SmapsCursor _smaps;
		// set by an exec: `_smaps` reads the replaced address space
		mutable std::atomic<bool> _smapsStale{false};
		bool _scanSmaps(const BlockingCancellation& cancellation, uintptr_t startAddress,
			uint64_t& privateKiB, uint64_t& sharedKiB, bool& found) const;
		void _closeSmapsDescriptor();
		std::weak_ptr<Process> _parentProcess;
		bool _spawnPortsEligible = false;
		// what the parent's wait4/waitid has not been told yet of the stop at start-up and the resume from it
		bool _stopAtStartUnreported = false;
		bool _continuedFromStartUnreported = false;
		// Process-scoped I/O policy, inherited at fork and kept across exec.
		bool _materializeDatalessFiles = true;
		unsigned int _execsInFlight = 0;
		unsigned int _nativeExecsInFlight = 0;
		uint64_t _execGeneration = 0;
		std::optional<SpawnExecOptions> _execSpawnOptions;
		std::vector<uint8_t> _imageLaunchRequirement;
		ExecAttemptID _execSpawnAttempt = 0;
		void _completeSpawnExecCheckoutLocked(ExecAttemptID attempt);
		dtape_spawn_port_actions_t* _discardSpawnExecOptionsLocked();
		std::weak_ptr<Process> _responsibleProcess;
		// a fork child whose forking process was gone when it checked in; no one waits for it in fork()
		bool _forkParentGone = false;
		// Bind the legacy fork notification to the constructor's classification,
		// then consume it once. This is lifecycle state, not native birth proof.
		enum class ForkCheckinState { NotForkChild, Pending, Complete };
		ForkCheckinState _forkCheckinState = ForkCheckinState::NotForkChild;
		bool _startSuspended = false;
		bool _stoppedAtStart = false;
		// Managed checkouts belonging to the current image. IDs are never reused
		// within this Process, including after replacement; late pipe callbacks
		// must not cancel a later image's attempt. Protected by _rwlock.
		ExecAttemptID _lastExecAttempt = 0;
		// Identity of the current native address space. Issuing or cancelling
		// a checkout does not replace it; beginExecReplacement advances it at
		// the existing irreversible replacement-selection boundary.
		ExecAttemptID _execImageSequence = 0;
		// Aggregate enrolled callbacks for this exact native image across all
		// of its checkout generations, including failed/canceled admissions.
		// Transition attempts have independent domains below. Neither activity
		// nor cancellation is a native completion fence or capture-release grant.
		std::shared_ptr<BlockingCancellationDomain> _blockingImageLifetime =
			std::make_shared<BlockingCancellationDomain>();
		// Current admission epoch. Retained selections keep their own sibling
		// and the common image parent after this field rotates. Canceling one
		// epoch must not cancel a later epoch of the same native image.
		std::shared_ptr<BlockingCancellationDomain> _blockingImageDomain =
			std::make_shared<BlockingCancellationDomain>(_blockingImageLifetime);
		int _selectBlockingImageWork(BlockingWorkKind kind, BlockingWorkOptions& output) const;
		bool _blockingImageWorkCurrentLocked(const BlockingWorkProvenance& provenance) const noexcept;
		// Native helpers cannot choose a guest cancellation error. Resolve their
		// outcome only after the caller has rechecked its authoritative selection.
		static int _nativeWorkStatus(const NativeWorkOutcome& outcome, int publicationStatus) noexcept;
		// A direct Mach-O attempt retains its opened source. Null retains the
		// existing script/interpreter route without an image-identity claim.
		std::unordered_map<ExecAttemptID, std::shared_ptr<const Filesystem::ReadableObject>> _pendingExecAttempts;
		// A replacement has registered, but the loader has not completed its
		// existing image policy and startup work. No candidate privilege is
		// established here; ordinary saved-ID completion remains deferred.
		ExecAttemptID _activeExecAttempt = 0;
		std::shared_ptr<const Filesystem::ReadableObject> _activeExecImage;
		std::shared_ptr<const ExecPublication> _execPublication;
		bool _publicationAcceptedLocked() const;
		bool _execReplacementReady = false;
		std::unordered_map<uintptr_t, std::shared_ptr<Kqchan>> _kqchannels;
		struct ProcessWatch {
			std::weak_ptr<Kqchan::Process> channel;
			ExecAttemptID taskGeneration;
		};
		std::unordered_map<uintptr_t, ProcessWatch> _listeningKqchannels;
		// The initial semaphore has generation zero. Successful replacement
		// publishes its unique attempt ID with the new semaphore. A fork child
		// retains only the generation observed when selecting its parent task.
		ExecAttemptID _forkWaitGeneration = 0;
		uint64_t _ordinaryForkOperation = 0;
		std::shared_ptr<class OrdinaryForks> _ordinaryForks;
		struct SelectedForkChannels {
			uint64_t issuer;
			std::shared_ptr<FD> initial;
			std::shared_ptr<FD> replacement;
			std::shared_ptr<FD> parentLifetime;
			std::shared_ptr<ForkReservation> reservation;
#ifdef DARLING_TEST_FORK_BIRTH
			std::shared_ptr<class NativeForkBirth> birth;
#endif
			bool supervised = false;
			uint64_t operation = 0;
			std::shared_ptr<ReplacementImageMemoryCapture> parentCapture;
			std::shared_ptr<const RetainedImageMemory> parentImage;
			std::shared_ptr<const ForkCredentials> parentSnapshot;
			std::shared_ptr<const Filesystem::ProcessState> parentFilesystem;
			BlockingWorkProvenance parentWork;
			std::shared_ptr<FD> verifiedChild;
			std::shared_ptr<SupervisedForkLease> lease;
		};
		std::unordered_map<uint64_t, SelectedForkChannels> _selectedForkChannels;
		int _bindSelectedFork(const PendingRegistration& pending, uint64_t operation, int reservationDescriptor);
		int _prepareSelectedForkChannels(uint64_t issuer, int initial, int replacement,
			std::shared_ptr<ForkReservation> reservation, uint64_t& operation);
		struct SupervisedForkPrepareWork;
		int _prepareSupervisedFork(const std::shared_ptr<Thread>& thread, uint64_t& operation, FD& reservation,
            std::array<int, 3>* terminalSlots = nullptr);
		int _supervisedForkParentStep(const std::shared_ptr<Thread>& thread, uint64_t operation,
            std::shared_ptr<SupervisedForkLease>& replyLease,
            std::optional<std::array<FD, 2>> receiver = std::nullopt, struct ucred* sender = nullptr,
            std::shared_ptr<SupervisedForkReplyReceipt>* restoration = nullptr);
		int _supervisedForkRecordStatusLocked(const std::shared_ptr<const SelectedForkChannels>& record, bool installed) const;
        int _receiveForkCommandTerminal(const std::shared_ptr<Thread>& thread,uint64_t operation,FD& output);
		int _completeSupervisedForkInstallation(const std::shared_ptr<Thread>& thread, uint64_t operation,
            Architecture architecture, std::shared_ptr<SupervisedForkLease>& replyLease);
		int _cancelSelectedForkChannels(uint64_t issuer, uint64_t operation);
		void _retireSelectedForkChannels(uint64_t issuer) noexcept;
#ifdef DARLING_TEST_FORK_BIRTH
		int _armSelectedForkBirth(uint64_t issuer, uint64_t operation, std::shared_ptr<NativeForkBirth> birth);
		std::shared_ptr<NativeForkBirth> _selectedForkObserver(uint64_t issuer, uint64_t operation) const;
#endif
		int _bindOrdinaryFork(uint64_t operation);
		ExecAttemptID _forkParentWaitGeneration = 0;
		dtape_semaphore_t* _dtapeForkWaitSemaphore = nullptr;
		Architecture _architecture;
		std::weak_ptr<Process> _tracerProcess;
		// classic ptrace tracing (PT_ATTACH, PT_TRACE_ME), and the signal of the stop or of the resume from it
		bool _classicTraced = false;
		bool _classicStopped = false;
		int _classicResumeSignal = 0;
		std::string _executablePath;
		std::array<uint8_t, 16> _executableUuid = {};
		uint32_t _executablePlatform = 0;
		bool _dead = false;
		std::shared_ptr<Process> _selfReference = nullptr;
		// Weak-capturing primary release, prepared before acquisition and kept
		// through publication. Death or rollback supplies the strong owner.
		std::unique_ptr<PreparedKernelWork> _primaryRelease;
		std::vector<uint32_t> _groups;

		// Existing internal operation state, also used by the closed selected
		// startup join. Legacy startup remains unattached. Prepared development
		// inheritance is separate from native fork activation.
		std::shared_ptr<Filesystem::ProcessState> _developmentFilesystem;
		// Published atomically with the first selected filesystem attachment.
		// Accepted I/O retains its own reference; retirement removes this grant.
		std::shared_ptr<const RetainedImageMemory> _imageMemory;
        std::shared_ptr<const std::pair<FD,unsigned>> _terminalPin;

        uint64_t _terminalOwner=0;
        std::weak_ptr<const RetainedImageMemory> _terminalImage;
		SupervisorMemoryMode _memoryMode = SupervisorMemoryMode::WriteOnly;
		// Optional trusted startup channel bound to this Process's accepted
		// initial image. It never moves to a fork child or another Process.
		std::shared_ptr<ReplacementImageMemoryCapture> _replacementImageMemoryCapture;
		struct ExecStartup {
			std::shared_ptr<const Filesystem::ReadableObject> environment;
			std::optional<ExecAdmission> admission;
			std::shared_ptr<const Filesystem::ExecStandardDescriptors> standardDescriptors;
			std::string runtimeRoot;
			uint32_t version = 0, disposition = 0;
		};
		struct ExecStandardConfirmation {
			std::shared_ptr<const ExecStandardPlan> plan;
			std::shared_ptr<const Filesystem::ExecStandardDescriptors> standards;
			std::shared_ptr<const SupervisorStandardObservation> supervisor;
			std::shared_ptr<FD> lifetime;
		};
		// One authenticated native birth, observed without retaining its
		// parent's Process, image, reservation or supervisor channel owners.
		struct SupervisedForkOrigin {
			std::shared_ptr<const SupervisedForkFinalization> finalization;
			uint64_t childIdentity = 0;
            // Correlation copied from the checked installation record.
            // Weak owners cannot prolong an old image or supervisor session.
            uint64_t issuer = 0, operation = 0;
            SupervisorStandardProtocol::Binding terminalParent{};
            int commandFollowerSlot = -1;
            std::weak_ptr<Process> parent;
            std::weak_ptr<const RetainedImageMemory> parentImage;
            std::weak_ptr<ReplacementImageMemoryCapture> parentCapture;
            std::weak_ptr<FD> parentLifetime, childLifetime;
		};
		std::shared_ptr<const SupervisedForkOrigin> _supervisedForkOrigin;
		struct PreparedExec {
			std::shared_ptr<const Filesystem::ReadableObject> image;
			std::shared_ptr<const Filesystem::ExecutableImage> executable;
			std::shared_ptr<Filesystem::ProcessState> session;
			std::shared_ptr<const SupervisedForkOrigin> inheritedFork;
			std::string canonicalExecutablePath;
			std::weak_ptr<Thread> thread;
			Filesystem::OperationCredentials credentials{};
			uint64_t threadIdentity = 0, execSequence = 0, imageSequence = 0;
			ExecAttemptID attempt = 0;
			// Transition work belongs to this exact attempt, independently of
			// the predecessor image. Bind alone retires when replacement begins;
			// its child still observes later cancellation of the whole attempt.
			std::shared_ptr<BlockingCancellationDomain> blockingDomain =
				std::make_shared<BlockingCancellationDomain>();
			std::shared_ptr<BlockingCancellationDomain> bindBlockingDomain =
				std::make_shared<BlockingCancellationDomain>(blockingDomain);
			std::optional<dtape_exec_credential_plan_t> credentialPlan;
			std::weak_ptr<const CodeSigning::Image> registeredImage;
			uint64_t signingGeneration = 0;
			std::shared_ptr<const ExecStartup> startup;
			std::shared_ptr<const Filesystem::ExecStandardDescriptors> admittedStandardDescriptors;
			// Optional trusted supervisor sample for this exact admitted image.
			// It retains the capture and memory owners; the native lifetime owner
			// is kept alongside it. Neither record authorizes restricted startup.
			std::shared_ptr<const SupervisorStandardObservation> admittedSupervisorStandards;
			std::shared_ptr<FD> admittedSupervisorLifetime;
			// Optional ordinary preservation owns exact received sources until
			// this attempt retires. Confirm joins the same immutable plan and a
			// separate post-install observation; neither is restricted authority.
			std::shared_ptr<const ExecStandardPlan> standardPlan;
			std::shared_ptr<const ExecSupervisor> supervisor;
			std::optional<ExecAdmission> publishedAdmission;
			std::shared_ptr<const ExecStandardConfirmation> standardConfirmation;
			// Restricted replacement must retire the exact predecessor's IPC
			// space before credential publication; this receipt does not prove
			// retirement of in-flight native observers or descriptor disposition.
			bool predecessorIPCRetired = false;
			bool startupAdmitted = false;
		};
		// One unconsumed sealed source issued by this selected Process. A new
		// successful preparation supersedes it; checkout consumes it exactly.
		std::shared_ptr<PreparedExec> _preparedExec;
		// These phase owners retain the same preparation and the same source
		// already present in the existing pending/active image slots. There is
		// no second descriptor registry or replacement pathname lookup.
		std::shared_ptr<PreparedExec> _pendingSelectedExec, _activeSelectedExec, _publishedExec;
		int _noteSelectedExecCheckout(Thread* thread, ExecAttemptID& attempt, int imageFD, bool* protect);
		// Fork check-in completes before exec. The child keeps Complete until
		// the replacement takes over, including during the predecessor's bind.
		bool _execForkCheckinCompleteLocked() const {
			return _forkCheckinState == ForkCheckinState::NotForkChild ||
				_forkCheckinState == ForkCheckinState::Complete;
		}
		int _selectedExecAdmissionStatusLocked() const;
		int _inheritedExecSourceStatusLocked(const PreparedExec& selected) const;
		int _execPreparationStatusLocked(ExecAttemptID attempt) const;
		int _execCompletionStatusLocked(ExecAttemptID attempt) const;
		int _selectedExecStartupStatusLocked(const PreparedExec& selected) const;
		int _selectedExecStandardObservationStatusLocked(const PreparedExec& selected) const;
		int _selectedExecStandardPlanStatusLocked(const PreparedExec& selected, bool requireConfirmation) const;
		int _execStartupStatusLocked(const std::shared_ptr<Thread>& thread, uint64_t processIdentity,
			ExecAttemptID attempt, uint32_t phase, const std::shared_ptr<PreparedExec>& selected) const;
		int _execStartupCredentialsLocked(const PreparedExec& selected);
		int _captureExecStandardDescriptorsLocked(const Filesystem::ExecStandardDescriptors::Observation& observation,
			ExecAttemptID attempt, Filesystem::ExecStandardDescriptors& output) const noexcept;
		uint64_t _lastFilesystemAttachment = 0;
		bool _usesStartupFilesystemLocked(const StartupFilesystem& startup) const noexcept;
		int _attachStartupFilesystem(std::shared_ptr<Thread> thread, const StartupFilesystem& startup);
		const Filesystem::PathContext& _filesystemContextLocked(const std::shared_ptr<Thread>& caller) const;
		// Inert preparation only. No Process receives these channels, and
		// neither a prepared pair nor a reservation authenticates native birth.
		struct PreparedForkChannels {
			std::shared_ptr<const ForkCredentials> snapshot;
			std::weak_ptr<Process> child;
			std::shared_ptr<FD> lifetime;
			std::shared_ptr<InitialImageMemoryCapture> initial;
			std::shared_ptr<ReplacementImageMemoryCapture> replacement;
		};
		std::unique_ptr<const PreparedForkChannels> _selectedPreparedChannels;
		std::shared_ptr<const SelectedForkChannels> _selectedForkRecord;
		std::shared_ptr<ForkReservation::Completion> _selectedForkCompletion;
		std::weak_ptr<Process> _selectedForkParent;
		uint64_t _selectedForkIssuer = 0;
		void _cancelSelectedPendingFork() noexcept;
		int _prepareForkChannels(const PendingRegistration& pending,
			ForkReservation::Completion& completion, FD initial, FD replacement,
			std::unique_ptr<const PreparedForkChannels>& output,
			std::shared_ptr<FD> observedLifetime = {});
		int _captureDevelopmentFilesystemForForkLocked(std::shared_ptr<const Filesystem::ProcessState>& output,
			const std::shared_ptr<Thread>& caller = {});
		void _completeDevelopmentFilesystemExecLocked(Filesystem::ProcessState::RetiredEntries& retired) noexcept;
		int _filesystemAdmissionStatusLocked() const;
		int _detachDevelopmentFilesystemLocked(std::shared_ptr<Filesystem::ProcessState>& retired);
		bool _hasSelectedStartupFilesystemLocked() const noexcept;
		bool _filesystemThreadMatchesLocked(const std::shared_ptr<Thread>& thread, uint64_t identity) const;
		int _selectDevelopmentFilesystem(const std::shared_ptr<Thread>& thread,
			const Filesystem::DevelopmentHandle* handle, Filesystem::ProcessOperation& output,
			bool waitForCredentials = true);
		int _selectDevelopmentFilesystemAnchors(const std::shared_ptr<Thread>& thread,
			const std::array<const Filesystem::DevelopmentHandle*, 2>& handles, Filesystem::ProcessOperation& output,
			bool waitForCredentials = true);
		int _developmentStatus(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle* handle,
			const std::string* path, Filesystem::PathFinalSymlink finalSymlink,
			Filesystem::ProcessOperation& operation, Filesystem::RecordedStatus& output);
		int _projectDevelopmentStatus(const Filesystem::ProcessOperation& operation,
			const Filesystem::RecordedStatus& record, darling_recorded_path_stat& output);
		int _filesystemPublicationStatusLocked(const Filesystem::ProcessOperation& operation) const;
		int _readonlyFilesystemPublicationStatusLocked(const Filesystem::ProcessOperation& operation) const;
        bool _assignedTerminalLocked(const std::shared_ptr<Thread>& thread, const Filesystem::ProcessOperation& operation) const;
		using FilesystemPeer = ExecRouting::Peer;
		int _filesystemPeer(const std::shared_ptr<Thread>& thread,
			const StartupFilesystem& startup, FilesystemPeer& peer);
		int _readonlyFilesystemNamespace(const std::shared_ptr<Thread>& thread,
			const StartupFilesystem& startup, Filesystem::ReadonlyDescriptorDisposition& route);
		int _readonlyFilesystemOpen(const std::shared_ptr<Thread>& thread, const std::string& path,
			FD& writer, Filesystem::ReadonlyDescriptorMetadata& metadata,
			Filesystem::PathFinalSymlink finalSymlink, bool allowRelative);
		int _readonlyFilesystemPathStat(const std::shared_ptr<Thread>& thread,
			const std::string& path, Filesystem::PathFinalSymlink finalSymlink, bool regularOnly,
			darling_recorded_path_stat& output, bool allowRelative = false);
		int _readonlyFilesystemPathStatDispatch(const std::shared_ptr<Thread>& thread,
			const StartupFilesystem& startup, const std::string& path,
			Filesystem::PathFinalSymlink finalSymlink,
			Filesystem::ReadonlyDescriptorDisposition& route, darling_recorded_path_stat& output,
			bool allowRelative);
		int _changeFilesystemDirectory(const Filesystem::ProcessOperation& operation,
			const std::string& path, bool threadOnly, const Filesystem::RecordedReference* directory,
			bool readonly);
		int _clearFilesystemThreadDirectory(const Filesystem::ProcessOperation& operation, bool readonly);
		int _publishFilesystemDirectory(const Filesystem::ProcessOperation& operation,
			Filesystem::PathContext candidate, bool threadOnly, bool readonly);
		int _changeFilesystemDirectoryReference(const Filesystem::ProcessOperation& operation,
			bool threadOnly, bool readonly);
		int _selectReadonlyFilesystem(const std::shared_ptr<Thread>& thread,
			const InertPipe::WriterIdentity* writer, Filesystem::ProcessOperation& output,
			bool directoryProtocol = false, bool waitForCredentials = true);
		int _selectReadonlyFilesystemNode(const std::shared_ptr<Thread>& thread, int descriptor,
			FD& captured, Filesystem::ProcessOperation& output, bool requireDirectory = false,
			bool waitForCredentials = true);
		int _readonlyFilesystemOpenNode(const std::shared_ptr<Thread>& thread, const std::string& path,
			const int* directory, uint32_t options, Filesystem::PathFinalSymlink policy,
			FD& writer, Filesystem::ReadonlyDescriptorMetadata& metadata);
		int _selectReadonlyFilesystemPathQuery(const std::shared_ptr<Thread>& thread, const std::string& path,
			const int* directory, FD& captured, Filesystem::ProcessOperation& output, bool waitForCredentials = true);
		int _prepareReadonlyFilesystemLease(FD& writer,
			std::shared_ptr<Filesystem::ReadonlyDescriptorLease>& lease);
		int _inheritReadonlyFilesystemLease(const std::shared_ptr<Filesystem::ReadonlyDescriptorLease>& source,
			std::shared_ptr<Filesystem::ReadonlyDescriptorLease>& lease);
		int _selectReadonlyFilesystemDescriptor(const std::shared_ptr<Thread>& thread, int descriptor,
			FD& captured, Filesystem::ProcessOperation& output);
		int _commitReadonlyFilesystemDescription(const Filesystem::ProcessOperation& operation,
			Filesystem::RegularOpenDescription::PreparedOperation& prepared);
		// Dormant counted delivery consumer. Only the owned anonymous-memory
		// fixture can create a target; no guest/RPC or production capture route.
		int _readFilesystemToMemory(Filesystem::ProcessOperation operation,
			std::shared_ptr<const RetainedImageMemory> image, uintptr_t address,
			size_t requested, size_t& transferred, FD capturedWriter = FD());
		int _readFilesystemToMemory(Filesystem::ProcessOperation operation,
			std::shared_ptr<const RetainedImageMemory> image,
			std::vector<Filesystem::ReadDestination> destinations, bool positional, uint64_t offset,
			size_t& transferred, FD capturedWriter, bool publishedOwner);
		int _directoryFilesystemPublicationStatusLocked(const Filesystem::ProcessOperation& operation) const;
		int _enumerateFilesystemToMemory(Filesystem::ProcessOperation operation,
			std::shared_ptr<const RetainedImageMemory> image, uint64_t destination, uint64_t requested,
			uint64_t baseAddress, uint32_t layout, uint64_t& transferred, FD capturedDescriptor,
			bool publishedOwner);
		int _seekFilesystemDirectory(const Filesystem::ProcessOperation& operation, int64_t offset,
			Filesystem::SeekOrigin origin, uint64_t& position, bool publishedOwner);
		void _retireReadonlyFilesystemLease(const std::shared_ptr<Filesystem::ReadonlyDescriptorLease>& lease);
		int _prepareFilesystemOpen(const Filesystem::ProcessOperation& operation, const std::string& path,
			Filesystem::DataAccess access, const Filesystem::RecordedReference* directory,
			Filesystem::RecordedReference& object, std::shared_ptr<Filesystem::RegularOpenDescription>& description,
			Filesystem::PathFinalSymlink finalSymlink = Filesystem::PathFinalSymlink::Follow);
		int _reserveDevelopmentHandle(const Filesystem::ProcessOperation& operation, size_t& slot, uint64_t& serial);
		int _completeDevelopmentHandle(const Filesystem::ProcessOperation& operation, size_t slot, uint64_t serial,
			Filesystem::RecordedReference object, std::shared_ptr<Filesystem::RegularOpenDescription> description,
			bool closeOnExec, int status, Filesystem::DevelopmentHandle& output,
			std::shared_ptr<Filesystem::ReadonlyDescriptorLease> lease = {},
			std::shared_ptr<NativePipe> nativePipe = {},
			std::shared_ptr<Filesystem::DirectoryOpenDescription> directoryDescription = {});

		// code signing state; see `dserver_cs_state_t`
		dserver_cs_state_t _csState;
		ExecRegistration _registrationLocked() const;
		std::shared_ptr<const CodeSigning::Image> _csImage;
		bool _csMayRegister = false;
		void _resetCodeSigningState();

#if DSERVER_EXTENDED_DEBUG
		std::unordered_map<uint32_t, uintptr_t> _registeredNames;
		std::unordered_map<dtape_port_set_id_t, std::unordered_set<dtape_port_id_t>> _portSetMembers;
#endif

		struct KernelProcessConstructorTag {};

		friend struct ::DTapeHooks;

		bool _readOrWriteMemory(bool isWrite, uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode) const;

		void _notifyListeningKqchannels(uint32_t event, int64_t data, ExecAttemptID execGeneration = 0);
		int _exitWaitStatus() const;

#if DSERVER_EXTENDED_DEBUG
		void _registerName(uint32_t name, uintptr_t pointer);
		void _unregisterName(uint32_t name);
		void _addPortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID);
		void _removePortSetMember(dtape_port_set_id_t portSetID, dtape_port_id_t portID);
		void _clearPortSet(dtape_port_set_id_t portSetID);
#endif

		std::shared_ptr<Thread> _pickS2CThread(void) const;

		void _dispose(dtape_task_t* task);
		void _releasePrimaryResources();

		void _setEternalID(EternalID eid);

	public:
		using ID = pid_t;
		using NSID = ID;

		// A fork registration must never use the adopter as its task source.
		struct ForkParentGone final : std::exception {};

		class PendingRegistration {
			friend class Process;
			std::shared_ptr<Process> _process;
			bool _forkChild = false;
			NSID _forkParentNSID = 0;
			bool _initializationAttempted = false;
			bool _initializationComplete = false;
			bool _committed = false;
			void _rollback() noexcept;
		public:
			PendingRegistration() = default;
			PendingRegistration(PendingRegistration&&) noexcept = default;
			PendingRegistration& operator=(PendingRegistration&& other) noexcept;
			PendingRegistration(const PendingRegistration&) = delete;
			PendingRegistration& operator=(const PendingRegistration&) = delete;
			~PendingRegistration();
			const std::shared_ptr<Process>& process() const { return _process; }
			void initialize(EternalID reservedID);
			void commit() noexcept;
		};

		/**
		 * `forkParentNSID` is, for a fork child, the container PID of the process that called fork(), as the child saw it
		 * before the fork. The child may check in after that process has died, when the kernel has already made the
		 * child the reaper's, so the parent recorded here is the one the child names rather than the one the kernel
		 * reports. Zero means the caller does not know it.
		 * `pipe` transfers its native descriptor. An empty owner opens a pidfd;
		 * neither descriptor may become unowned if construction fails.
		 */
		static PendingRegistration prepare(ID id, NSID nsid, Architecture architecture, FD pipe = FD(), bool forkChild = false, NSID forkParentNSID = 0);
	private:
		Process(ID id, NSID nsid, Architecture architecture, FD pipe, bool forkChild, NSID forkParentNSID);
		void _initialize(bool forkChild, NSID forkParentNSID);
	public:
		Process(KernelProcessConstructorTag tag);
		~Process();

		Process(const Process&) = delete;
		Process& operator=(const Process&) = delete;
		Process(Process&&) = delete;
		Process& operator=(Process&&) = delete;

		/**
		 * The PID of this Process as seen from darlingserver's namespace.
		 */
		ID id() const;

		/**
		 * The PID of this Process as seen from within the container (i.e. launchd's namespace).
		 */
		NSID nsid() const;

		EternalID eternalID() const;

		// A borrowed descriptor for the original process, valid for this Process's lifetime.
		int procDirectory() const;

		std::vector<std::shared_ptr<Thread>> threads() const;

		std::string vchrootPath() const;
		// Prepare before publishing the descriptor/path pair under _rwlock.
		// Preparation failure leaves the previous pair and its ownership intact.
		void setVchrootDirectory(std::shared_ptr<FD> directoryDescriptor);

		std::shared_ptr<Process> parentProcess() const;

		NSID responsibleProcessID() const;
		bool setResponsibleProcess(const std::shared_ptr<Process>& responsible);
		bool maySetProcessResponsibility() const;

		bool startSuspended() const;
		void setStartSuspended(bool startSuspended);
		bool stoppedAtStart() const;
		void setStoppedAtStart(bool stoppedAtStart);

		// A process started suspended waits without being stopped by Linux, so its parent's wait4/waitid gets the
		// stop (and the resume after it) from here rather than from Linux.
		enum class StartStopEvent {
			None = 0,
			Stopped = 1,
			Continued = 2,
		};
		// The event a wait for stopped (`stopped`) and/or continued (`continued`) children would report for this
		// process; `consume` marks it as reported.
		StartStopEvent startStopEvent(bool stopped, bool continued, bool consume);
		// Whether such an event may still come: the process is about to stop at its start, or is stopped there.
		bool startStopPending(bool stopped, bool continued) const;
		bool datalessMaterialization() const;
		void setDatalessMaterialization(bool allowed);

		// True only after transferring all requested bytes. Failure may follow a
		// partial transfer; neither the local nor remote buffer is rolled back.
		bool readMemory(uintptr_t remoteAddress, void* localBuffer, size_t length, int* errorCode = nullptr) const;
		bool writeMemory(uintptr_t remoteAddress, const void* localBuffer, size_t length, int* errorCode = nullptr) const;
		bool readProtectedMemory(uintptr_t remoteAddress, void* localBuffer, size_t length) const;

		/**
		 * Handles an initial, fork or worker check-in. A Process constructed as a fork
		 * child may notify its parent once, from its main thread. Repeating that
		 * check-in is harmless; ordinary registration or a worker cannot claim it.
		 * Managed image replacement uses beginExecReplacement instead.
		 */
		int notifyCheckin(Architecture architecture, bool isFork, bool fromMainThread);
		// Exact matched-runtime replacement entry. Invalid identities leave all
		// pending attempts, task/thread state and committed credentials unchanged.
		int beginExecReplacement(Architecture architecture, bool fromMainThread,
			uint64_t processIdentity, ExecAttemptID attempt, int imageFD = -1);
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
		int dispatchExecCompletion(std::shared_ptr<Thread> thread, uint64_t processIdentity, ExecAttemptID attempt, const Address& sender);
#else
		int dispatchExecCompletion(std::shared_ptr<Thread> thread, uint64_t processIdentity, ExecAttemptID attempt);
#endif
	private:
		struct ExecRepairWork;
		int completeExecReplacement(uint64_t processIdentity, ExecAttemptID attempt, ExecRepairWork* repair = nullptr);
	public:
		int execStartup(std::shared_ptr<Thread> thread, uint64_t processIdentity, ExecAttemptID attempt,
			int imageFD, int environmentFD, const std::array<int, 3>& standardDescriptors,
			const std::array<uint32_t, 3>& standardFlags, uint32_t phase, uint32_t rootCapacity,
			uint32_t& version, uint32_t& disposition, std::string& runtimeRoot,
			uint32_t& standardPlanKind, uint32_t& standardPlanMask, std::array<FD, 3>& standardPlanDescriptors);
		// Record a managed checkout before replying. On failure return a negative
		// Linux errno and leave attempt unchanged. A successful ID is Process-local.
		int noteSelectedExecCheckout(ExecAttemptID& attempt, int imageFD = -1, Thread* selectedThread = nullptr,
			bool* protect = nullptr);
		std::optional<uint64_t> noteSpawnExecCheckout(bool managed, std::optional<SpawnExecOptions> options);
		void noteSpawnExecFailed(uint64_t generation, bool managed);
		void cancelSpawnExec(uint64_t generation);
		bool bindSpawnExecAttempt(uint64_t generation, ExecAttemptID attempt);
		// Retire only this checkout; an unknown, completed or duplicate ID is harmless.
		void noteExecFailed(ExecAttemptID attempt);
		// Acknowledge that an issued checkout is no longer pending. This is
		// idempotent after pipe cancellation, but cannot cancel an active native
		// replacement or undo a completed image. Releases its pending image
		// ownership before return; other in-flight pins can retain the object.
		int cancelExecCheckout(uint64_t processIdentity, ExecAttemptID attempt);

		void registerKqchan(std::shared_ptr<Kqchan> kqchan);
		void unregisterKqchan(std::shared_ptr<Kqchan> kqchan);

		bool registerListeningKqchan(std::shared_ptr<Kqchan::Process> kqchan);
		void unregisterListeningKqchan(uintptr_t kqchanID);

		/**
		 * Waits until a forked child has checked in.
		 * Returns `false` if the wait was interrupted (e.g. by a signal) before that.
		 */
		bool waitForChildAfterFork();

		bool is64Bit() const;
		Architecture architecture() const;

		// CPU time of the threads of the process, in nanoseconds (Linux counts it in clock ticks)
		struct CPUTimes {
			// threads that have exited
			uint64_t terminatedUserNs;
			uint64_t terminatedSystemNs;
			// threads that are still running
			uint64_t liveUserNs;
			uint64_t liveSystemNs;
		};

		// counters of events Linux keeps for the process
		struct EventCounts {
			uint64_t faults;
			uint64_t pageins;
			// of the threads that still exist
			uint64_t contextSwitches;
		};

		// the host process whose statistics describe this task (the server itself for the kernel task)
		pid_t statisticsPID() const;

		// false if the process is gone
		bool cpuTimes(CPUTimes& times) const;
		bool eventCounts(EventCounts& counts) const;

		MemoryInfo memoryInfo() const;
		// whether any of its memory is locked, or that can't be found out
		bool hasLockedMemory() const;
		MemoryRegionInfo memoryRegionInfo(uintptr_t address) const;
		/**
		 * Opens the file or shared memory object that has the identity `device` and `inode` (in the form of MemoryRegionInfo) through
		 * a descriptor this process has open for it (`/proc/<pid>/fd`), and returns the new descriptor, or -1 if the process has none.
		 * `size` receives the size of the object.
		 */
		int openMappedFile(uint64_t device, uint64_t inode, bool writable, uint64_t& size) const;
		// counts the resident pages of the mapping that starts at `startAddress`, split into pages only this process
		// maps and pages shared with other mappings (from `/proc/<pid>/smaps`); false if there is no such mapping
		bool regionResidency(uintptr_t startAddress, uint64_t& privatePages, uint64_t& sharedPages) const;

		std::shared_ptr<Process> tracerProcess() const;
		bool setTracerProcess(std::shared_ptr<Process> tracerProcess);
		/**
		 * `reaper` has waited for its child `nsid`, which is gone now. If another process traces the child, its wait
		 * status is kept for that one.
		 */
		static void noteTraceeStatus(NSID nsid, const std::shared_ptr<Process>& reaper, int status);
		/** The status noted for the process `nsid`, once, if `tracer` traced it. */
		static std::optional<int> takeTraceeStatus(NSID nsid, const std::shared_ptr<Process>& tracer);

		void setClassicTraced();
		bool classicTraced() const;
		enum class ClassicStop {
			/** The process isn't traced the classic way: the signal is taken as usual. */
			None,
			/** The process is held for this signal: wait, then take classicResumeSignal(). */
			Stopped,
			/** The process is held for another thread's signal: wait, then try again. */
			Busy,
		};
		/** Holds the process for its tracer because the calling thread is about to take `bsdSignal`. */
		ClassicStop beginClassicStop(int bsdSignal);
		int classicResumeSignal() const;
		/** Returns 0, or EBUSY if the process is not stopped. */
		int resumeClassicStop(int bsdSignal, bool detach);
		/**
		 * Forgets the tracer, but only if it is `tracerProcess`. Returns whether the process has no tracer afterwards.
		 */
		bool clearTracerProcess(std::shared_ptr<Process> tracerProcess);
		/**
		 * Whether signals sent to the process are reported to a debugger as exceptions.
		 */
		bool signalsReported() const;

		// Read the current effective guest UID through the credential boundary.
		// Returns zero or negative host errno; uid is written only on success.
		// May suspend on contention; callers must hold no native server locks.
		int guestUID(uint32_t& uid);

		// Called in a managed RPC's microthread. Returns zero or a negative host
		// errno, with the complete resulting state supplied by the task operation.
		// Optional taint is written only on success, from that same locked snapshot.
		int credentials(uint32_t operation, uint32_t first, uint32_t second, dtape_credentials_t& result, bool* tainted = nullptr);

		// Current task IDs and Process groups are captured together. May suspend
		// only after releasing native locks, and reselects the task after waiting.
		// No output is published on error; callers must hold no native locks.
		int credentialSnapshot(dserver_process_info_t& result);

		// Internal development filesystem operations. They require an explicit
		// attachment and an exact registered Thread, sample current task IDs,
		// and never accept externally supplied credentials or native FDs.
		// These opaque handles and internal flags are not a guest descriptor ABI.
#ifdef DSERVER_TEST_ATTACHED_STAT
		int attachStatFixture(const std::shared_ptr<Thread>& thread, const StartupFilesystem& startup, bool resume);
		int finishStatFixture(const std::shared_ptr<Thread>& thread);
#endif
		int attachDevelopmentFilesystem(Filesystem::PathContext context, uint16_t mask,
			size_t handleLimit = 256, size_t threadDirectoryLimit = 64);
		int detachDevelopmentFilesystem();
		// Bounded selected-root transport, not a Darwin descriptor ABI. The
		// request owns capturedWriter for the entire operation. Only the exact
		// startup attachment and original supported image may use these calls.
		// Outputs are unchanged on failure; native errors are returned negative.
		int readonlyFilesystemStatus(const std::shared_ptr<Thread>& thread);
		int readonlyFilesystemCapabilities(const std::shared_ptr<Thread>& thread,
			const StartupFilesystem& startup, uint32_t& capabilities);
		int readonlyFilesystemOpen(const std::shared_ptr<Thread>& thread, const std::string& absolutePath,
			FD& writer, Filesystem::ReadonlyDescriptorMetadata& metadata,
			Filesystem::PathFinalSymlink finalSymlink = Filesystem::PathFinalSymlink::Follow);
		int readonlyFilesystemOpenCwd(const std::shared_ptr<Thread>& thread, const std::string& path,
			FD& writer, Filesystem::ReadonlyDescriptorMetadata& metadata,
			Filesystem::PathFinalSymlink finalSymlink);
		int readonlyFilesystemReadAt(const std::shared_ptr<Thread>& thread, int capturedWriter,
			uint64_t offset, size_t requested, std::vector<uint8_t>& output);
		int readonlyFilesystemClassify(const std::shared_ptr<Thread>& thread, int descriptor,
			Filesystem::ReadonlyDescriptorDisposition& output);
		int readonlyFilesystemClassifyDispatch(const std::shared_ptr<Thread>& thread,
			const StartupFilesystem& startup, int descriptor,
			Filesystem::ReadonlyDescriptorDisposition& output);
		int readonlyFilesystemClassifyOwnedPipe(const std::shared_ptr<Thread>& thread,
			const StartupFilesystem& startup, int descriptor,
			Filesystem::ReadonlyDescriptorDisposition& output, uint32_t& access);
		int readonlyFilesystemRead(const std::shared_ptr<Thread>& thread, int capturedWriter,
			size_t requested, std::vector<uint8_t>& output);
		int readonlyFilesystemReadGuest(const std::shared_ptr<Thread>& thread, int capturedWriter,
			std::vector<Filesystem::ReadDestination> destinations, uint32_t operation, int64_t offset,
			uint64_t& transferred);
		int readonlyFilesystemSeek(const std::shared_ptr<Thread>& thread, int capturedWriter,
			int64_t offset, Filesystem::SeekOrigin origin, uint64_t& output);
		int readonlyFilesystemDescriptionStatus(const std::shared_ptr<Thread>& thread, int capturedWriter,
			Filesystem::ReadonlyDescriptorMetadata& metadata, Filesystem::OpenDescriptionStatus& status);
		int readonlyFilesystemRegularStat(const std::shared_ptr<Thread>& thread, int capturedWriter,
			darling_recorded_regular_stat& output);
		int readonlyFilesystemPathStat(const std::shared_ptr<Thread>& thread,
			const std::string& absolutePath, Filesystem::PathFinalSymlink finalSymlink,
			darling_recorded_path_stat& output);
		int readonlyFilesystemRegularPathStat(const std::shared_ptr<Thread>& thread,
			const std::string& absolutePath, darling_recorded_regular_stat& output);
		int readonlyFilesystemPathStatDispatch(const std::shared_ptr<Thread>& thread,
			const StartupFilesystem& startup, const std::string& path,
			Filesystem::PathFinalSymlink finalSymlink,
			Filesystem::ReadonlyDescriptorDisposition& route, darling_recorded_path_stat& output);
		int readonlyFilesystemPathStatCwd(const std::shared_ptr<Thread>& thread,
			const StartupFilesystem& startup, const std::string& path,
			Filesystem::PathFinalSymlink finalSymlink,
			Filesystem::ReadonlyDescriptorDisposition& route, darling_recorded_path_stat& output);
		int readonlyFilesystemCwd(const std::shared_ptr<Thread>& thread,
			const StartupFilesystem& startup, uint32_t operation, const std::string& path,
			Filesystem::ReadonlyDescriptorDisposition& route);
		int readonlyFilesystemSetStatusFlags(const std::shared_ptr<Thread>& thread, int capturedWriter,
			Filesystem::DescriptionFlags flags);
		int readonlyFilesystemOpenPath(const std::shared_ptr<Thread>& thread, const std::string& path,
			uint32_t options, Filesystem::PathFinalSymlink policy, FD& writer,
			Filesystem::ReadonlyDescriptorMetadata& metadata);
		int readonlyFilesystemOpenAt(const std::shared_ptr<Thread>& thread, int directory, const std::string& path,
			uint32_t options, Filesystem::PathFinalSymlink policy, FD& writer,
			Filesystem::ReadonlyDescriptorMetadata& metadata);
		int readonlyFilesystemStatAt(const std::shared_ptr<Thread>& thread, int directory, const std::string& path,
			Filesystem::PathFinalSymlink policy, darling_recorded_path_stat& output);
		int legacyHeldOwner(const std::shared_ptr<Thread>& thread, const StartupFilesystem& startup,
			int descriptor, uint32_t& bound, uint32_t& uid, uint32_t& gid, uint32_t& permissions);
		int readonlyFilesystemDescriptorStat(const std::shared_ptr<Thread>& thread, int descriptor,
			darling_recorded_path_stat& output);
		int readonlyFilesystemDescriptorCwd(const std::shared_ptr<Thread>& thread, int descriptor, uint32_t operation);
		int readonlyFilesystemDescriptorPath(const std::shared_ptr<Thread>& thread, int descriptor,
			uint32_t capacity, std::string& output);
		int readonlyFilesystemClassifyNode(const std::shared_ptr<Thread>& thread, const StartupFilesystem& startup,
			int descriptor, Filesystem::ReadonlyDescriptorDisposition& route, uint32_t& kind, uint32_t& access);
		int readonlyFilesystemDescriptorFlags(const std::shared_ptr<Thread>& thread, int descriptor,
			uint32_t operation, uint32_t flags, uint32_t& kind, uint32_t& access, uint32_t& output);
		int readonlyFilesystemDirectoryRead(const std::shared_ptr<Thread>& thread, int descriptor,
			uint64_t destination, uint64_t requested, uint64_t baseAddress, uint32_t layout, uint64_t& actual);
		int readonlyFilesystemDirectorySeek(const std::shared_ptr<Thread>& thread, int descriptor,
			int64_t offset, Filesystem::SeekOrigin origin, uint64_t& position);
		int readonlyFilesystemStatfsPath(const std::shared_ptr<Thread>& thread, const std::string& path,
			darling_recorded_statfs& output);
		int readonlyFilesystemStatfsDescriptor(const std::shared_ptr<Thread>& thread, int descriptor,
			darling_recorded_statfs& output);
		int readonlyFilesystemReadlink(const std::shared_ptr<Thread>& thread, const std::string& path,
			const int* directory, uint32_t requested, std::string& output);
		int readonlyFilesystemAccess(const std::shared_ptr<Thread>& thread, const std::string& path,
			const int* directory, int mask, Filesystem::CredentialBasis basis, Filesystem::PathFinalSymlink policy);
		int readonlyFilesystemPrepareExec(std::shared_ptr<Thread> thread, std::string&& path,
			FD& image, uint64_t& imageSize);
		int readonlyFilesystemMldrPath(std::shared_ptr<Thread> thread, std::string&& path,
			uint64_t destination, uint64_t capacity);
		// Server-created blocking native pipe, with CLOEXEC endpoint ownership
		// published together. One existing bounded table slot retains an O_PATH
		// identity until Process retirement, including across selected exec;
		// endpoint close does not reclaim
		// that slot. No client-supplied import or fork inheritance is admitted.
		int createNativePipe(const std::shared_ptr<Thread>& thread, FD& reader, FD& writer);
		int openSessionPty(const std::shared_ptr<Thread>& thread, uint32_t number, bool metadataOnly, FD& output,
            uint32_t* guestUid = nullptr, uint64_t device = 0, uint64_t inode = 0,
            uint32_t requestedUid = UINT32_MAX, uint32_t requestedGid = UINT32_MAX);
		int openSessionAccounting(const std::shared_ptr<Thread>& thread, bool writable, FD& output);
		int developmentFilesystemUmask(const std::shared_ptr<Thread>& thread, uint16_t mask, uint16_t& previous);
		int developmentFilesystemChdir(const std::shared_ptr<Thread>& thread, const std::string& path,
			bool threadOnly = false, const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemClearThreadDirectory(const std::shared_ptr<Thread>& thread);
		int developmentFilesystemOpen(const std::shared_ptr<Thread>& thread, const std::string& path,
			Filesystem::DataAccess access, bool closeOnExec, Filesystem::DevelopmentHandle& output,
			const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemOpenDirectory(const std::shared_ptr<Thread>& thread, const std::string& path,
			bool closeOnExec, Filesystem::DevelopmentHandle& output, const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemCreate(const std::shared_ptr<Thread>& thread, const std::string& path,
			uint16_t mode, Filesystem::DataAccess access, bool closeOnExec, Filesystem::DevelopmentHandle& output,
			const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemRead(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			uint64_t offset, size_t size, std::vector<uint8_t>& output);
		int developmentFilesystemWrite(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			uint64_t offset, const std::vector<uint8_t>& bytes);
		int developmentFilesystemReadSequential(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			size_t size, std::vector<uint8_t>& output);
		Filesystem::CountedWriteOutcome developmentFilesystemWriteSequential(const std::shared_ptr<Thread>& thread,
			const Filesystem::DevelopmentHandle& handle, const std::vector<uint8_t>& bytes);
		Filesystem::CountedWriteOutcome developmentFilesystemWriteCounted(const std::shared_ptr<Thread>& thread,
			const Filesystem::DevelopmentHandle& handle, uint64_t offset, const std::vector<uint8_t>& bytes);
		int developmentFilesystemSeek(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			int64_t offset, Filesystem::SeekOrigin origin, uint64_t& output);
		int developmentFilesystemDescriptionStatus(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			Filesystem::OpenDescriptionStatus& output);
		int developmentFilesystemSetStatusFlags(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			Filesystem::DescriptionFlags flags);
		int developmentFilesystemGetCloseOnExec(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			bool& output);
		int developmentFilesystemSetCloseOnExec(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			bool closeOnExec);
		// Internal observations for explicitly numbered writable development volumes.
		// No startup attachment, guest descriptor import or RPC dispatch.
		int developmentFilesystemStat(const std::shared_ptr<Thread>& thread,
			const Filesystem::DevelopmentHandle& handle, darling_recorded_path_stat& output);
		int developmentFilesystemPathStat(const std::shared_ptr<Thread>& thread, const std::string& path,
			Filesystem::PathFinalSymlink finalSymlink, darling_recorded_path_stat& output,
			const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemSyncFile(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle);
		int developmentFilesystemStatus(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			Filesystem::RecordedStatus& output);
		// Existing resolver/authority consumers with one current credential and
		// path-context selection. Each absolute operand ignores its directory.
		// An admitted mutation may finish after close, death or exec checkout;
		// its native effects are not rolled back by later Process state changes.
		int developmentFilesystemPathStatus(const std::shared_ptr<Thread>& thread, const std::string& path,
			Filesystem::PathFinalSymlink finalSymlink, Filesystem::RecordedStatus& output,
			const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemReadlink(const std::shared_ptr<Thread>& thread, const std::string& path,
			std::string& output, const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemAccess(const std::shared_ptr<Thread>& thread, const std::string& path,
			int mask, const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemPathChmod(const std::shared_ptr<Thread>& thread, const std::string& path,
			uint16_t mode, Filesystem::PathFinalSymlink finalSymlink, const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemPathChown(const std::shared_ptr<Thread>& thread, const std::string& path,
			std::optional<uint32_t> uid, std::optional<uint32_t> gid, Filesystem::PathFinalSymlink finalSymlink,
			const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemPathTruncate(const std::shared_ptr<Thread>& thread, const std::string& path,
			uint64_t size, Filesystem::PathFinalSymlink finalSymlink, const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemChmod(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			uint16_t mode);
		int developmentFilesystemChown(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			std::optional<uint32_t> uid, std::optional<uint32_t> gid);
		int developmentFilesystemTruncate(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle,
			uint64_t size);
		// Namespace-only creation does not allocate a Process table entry.
		int developmentFilesystemMkdir(const std::shared_ptr<Thread>& thread, const std::string& path,
			uint16_t mode, const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemSymlink(const std::shared_ptr<Thread>& thread, const std::string& target,
			const std::string& path, const Filesystem::DevelopmentHandle* directory = nullptr);
		int developmentFilesystemLink(const std::shared_ptr<Thread>& thread,
			const std::string& source, const Filesystem::DevelopmentHandle* sourceDirectory,
			const std::string& target, const Filesystem::DevelopmentHandle* targetDirectory,
			Filesystem::PathFinalSymlink sourceSymlink);
		int developmentFilesystemRename(const std::shared_ptr<Thread>& thread,
			const std::string& source, const Filesystem::DevelopmentHandle* sourceDirectory,
			const std::string& target, const Filesystem::DevelopmentHandle* targetDirectory);
		int developmentFilesystemRemove(const std::shared_ptr<Thread>& thread, const std::string& path,
			bool removeDirectory, const Filesystem::DevelopmentHandle* directory = nullptr);
		// Like the descriptor flag rule of dup, the new entry starts without
		// CLOEXEC. Regular data entries share their description, cursor and flags.
		int developmentFilesystemDuplicate(const std::shared_ptr<Thread>& thread,
			const Filesystem::DevelopmentHandle& handle, Filesystem::DevelopmentHandle& output);
		int developmentFilesystemClose(const std::shared_ptr<Thread>& thread, const Filesystem::DevelopmentHandle& handle);
		// Server-private prepared-state installation, before child publication.
		// Completion binds the exact consumed child PID and allows one install.
		// Installs captured IDs, tokens, taint and groups with the filesystem
		// table. Returned handles use the child's identity/attachment; serials
		// identify their captured parent entries. EAGAIN preserves this completion
		// for retry; other failures preserve output and cancel it. This does not
		// activate selected native fork checkin.
		int installDevelopmentForkFilesystem(ForkReservation::Completion& completion,
			std::vector<Filesystem::DevelopmentHandle>& inherited);
		// Capture the available fork credential state without suspending while
		// holding a native Process lock. -EAGAIN means retry after dropping locks.
		// An explicit filesystem attachment joins the snapshot. Reserved entries
		// return -EAGAIN. A registered caller selects its own working directory.
		// Without a caller, a live override still returns -EOPNOTSUPP.
		// Stored taint is captured; the child registration handshake remains inactive.
		int tryCaptureForkCredentials(std::shared_ptr<const ForkCredentials>& output,
			const std::shared_ptr<Thread>& caller = {});

		/**
		 * The process's code signing state.
		 */
		dserver_cs_state_t codeSigningState() const;

		/**
		 * The image the process registered, if a signed one was.
		 */
		std::shared_ptr<const CodeSigning::Image> codeSigningImage() const;
	bool codeSigningImageForAuditVersion(uint32_t version, std::shared_ptr<const CodeSigning::Image>& image) const;

		struct SigningRequest {
			ExecRegistration registration;
			std::vector<uint8_t> requirement;
		};
		SigningRequest signingRequest() const;
		bool registerCodeSigningImage(std::shared_ptr<const CodeSigning::Image> image,
			int sourceFD, uint64_t imageOffset, const SigningRequest& request);

		/**
		 * Sets and clears `CS_*` flags; the caller decides which ones may be changed.
		 *
		 * @returns The new flags.
		 */
		uint32_t updateCodeSigningFlags(uint32_t set, uint32_t clear);

		/**
		 * Records that the process called ptrace(PT_DENY_ATTACH).
		 */
		void denyAttach();

		/**
		 * Records that the process applied a sandbox profile. This cannot be undone; the
		 * process's forked children and the images it execs stay marked.
		 */
		void markSandboxed();

		std::string executablePath() const;
		void setExecutablePath(std::string path);

		/**
		 * The LC_UUID of the main executable (all zeros when it has none).
		 */
		std::array<uint8_t, 16> executableUuid() const;
		void setExecutableUuid(const std::array<uint8_t, 16>& uuid);
		uint32_t executablePlatform() const;
		void setExecutablePlatform(uint32_t platform);

		uintptr_t allocatePages(size_t pageCount, int protection, uintptr_t addressHint, bool fixed, bool overwrite);
		void freePages(uintptr_t address, size_t pageCount);
		uintptr_t mapFile(int fd, size_t pageCount, int protection, uintptr_t addressHint, size_t pageOffset, bool fixed, bool overwrite, bool copyOnWrite = false);
		// keepExecutable: pages that are executable now stay executable (only as far as PROCMAP_QUERY can tell)
		void changeProtection(uintptr_t address, size_t pageCount, int protection, bool keepExecutable = false);
		void syncMemory(uintptr_t address, size_t size, int sync_flags);

		uintptr_t getNextRegion(uintptr_t address) const;

		/**
		 * Informs this Process instance that the process it was managing has died.
		 */
		void notifyDead();
		bool isDead() const;

		static std::shared_ptr<Process> currentProcess();
		static std::shared_ptr<Process> kernelProcess();

		void logToStream(Log::Stream& stream) const;

		std::vector<uint32_t> groups() const;
		int setGroups(std::vector<uint32_t> groups);
	};
};

#endif // _DARLINGSERVER_PROCESS_HPP_
