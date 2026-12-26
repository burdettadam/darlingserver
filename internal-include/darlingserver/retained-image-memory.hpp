#ifndef _DARLINGSERVER_RETAINED_IMAGE_MEMORY_HPP_
#define _DARLINGSERVER_RETAINED_IMAGE_MEMORY_HPP_

#include <darlingserver/utility.hpp>
#include <darlingserver/native-work.hpp>
#include <darlingserver/supervisor-standard-observation.hpp>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <sys/socket.h>
#include <utility>
#include <vector>

namespace DarlingServer {
class Process;
class RetainedImageMemoryFixture;
class StartupComposefsChild;
class InitialImageMemoryCapture;
class ReplacementImageMemoryCapture;

// One kernel-retained native address space. Initial startup admission uses the
// explicitly configured, one-shot native capture below. Neither a guest address
// nor an incoming RPC descriptor creates or replaces this owner.
class RetainedImageMemory {
public:
	// Shared native startup/fixture envelope. The trusted supervisor echoes
	// the entire selected binding; it cannot choose a different Process image.
	struct CaptureBinding {
		uint32_t format = 1;
		int32_t nativeProcess = -1;
		uint64_t processIdentity = UINT64_MAX;
		uint64_t imageSequence = 0;
	};
	static_assert(sizeof(CaptureBinding) == 24, "fixed supervisor capture binding");
private:
	friend class Process;
	friend class RetainedImageMemoryFixture;
	friend class InitialImageMemoryCapture;
	friend class ReplacementImageMemoryCapture;
	struct Delivery {
		size_t transferred = 0;
		int error = 0;
	};
	FD _memory;
	const uint64_t _processIdentity;
	const uint64_t _imageSequence;
	RetainedImageMemory(FD memory, uint64_t processIdentity, uint64_t imageSequence):
		_memory(std::move(memory)), _processIdentity(processIdentity), _imageSequence(imageSequence) {}
	bool matches(uint64_t processIdentity, uint64_t imageSequence) const noexcept {
		return _memory.fd() >= 0 && _processIdentity == processIdentity && _imageSequence == imageSequence;
	}
	// The caller retains this immutable, private source until the single native
	// transfer returns. No automatic retry or numeric-PID reopening is allowed.
	Delivery deliver(uintptr_t address, const std::vector<uint8_t>& bytes) const noexcept;
	Delivery deliver(uintptr_t address, const uint8_t* bytes, size_t length) const noexcept;
	static int validateMemory(int descriptor);
	static int exchangeCapture(FD channel, const struct ucred& supervisor,
		const CaptureBinding& selected, int lifetimeDescriptor, FD& output);
	static int exchangeCaptureOnChannel(int channel, const struct ucred& supervisor,
		const CaptureBinding& selected, int lifetimeDescriptor, FD& output);
	static NativeWorkOutcome exchangeCaptureOnChannel(const NativeWorkContext& context,
		int channel, const struct ucred& supervisor, const CaptureBinding& selected,
		int lifetimeDescriptor, FD& output, bool& exchangeStarted);
	static int exchangeStandardsOnChannel(int channel, const struct ucred& supervisor,
		const SupervisorStandardObservation::Binding& selected, int lifetimeDescriptor,
		SupervisorStandardObservation::Slots& output, bool& exchangeStarted);
	static NativeWorkOutcome exchangeStandardsOnChannel(const NativeWorkContext& context,
		int channel, const struct ucred& supervisor,
		const SupervisorStandardObservation::Binding& selected, int lifetimeDescriptor,
		SupervisorStandardObservation::Slots& output, bool& exchangeStarted, FD& supervisorLifetime);

public:
	~RetainedImageMemory() = default;
	RetainedImageMemory(const RetainedImageMemory&) = delete;
	RetainedImageMemory& operator=(const RetainedImageMemory&) = delete;
};

// Optional native startup authority for one original child after its loader
// exec. The source-bound supervisor independently holds that child and its
// expected loader. This is not a guest-facing capture service or FD importer.
class InitialImageMemoryCapture {
	friend class StartupComposefsChild;
	friend class Process;
	std::timed_mutex _mutex;
	const pid_t _nativeProcess;
	FD _channel;
	const struct ucred _supervisor;
	bool _attempted = false;
	int _error = 0;
	RetainedImageMemory::CaptureBinding _binding;
	std::weak_ptr<const RetainedImageMemory> _image;
	InitialImageMemoryCapture(pid_t process, FD channel, const struct ucred& supervisor):
		_nativeProcess(process), _channel(std::move(channel)), _supervisor(supervisor) {}
	static int prepare(pid_t process, FD channel, const struct ucred& supervisor,
		std::shared_ptr<InitialImageMemoryCapture>& output);
	int capture(const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
		std::shared_ptr<const RetainedImageMemory>& output);
	NativeWorkOutcome capture(const NativeWorkContext& context,
		const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
		std::shared_ptr<const RetainedImageMemory>& output);
public:
	// Native startup only. The caller authenticates the installed supervisor
	// and pins the waiting direct child. No guest-provided channel enters here.
	struct Enrollment {
		uint32_t format = 4;
		int32_t nativeProcess = -1;
		std::array<uint8_t, 32> manifest{};
	};
	static_assert(sizeof(Enrollment) == 40 && offsetof(Enrollment, manifest) == 8);
	static int enroll(int control, const struct ucred& supervisor, const Enrollment& request,
		int childLifetime, FD& initial, FD& replacement);
	// Call before clone/helper exec when a channel was inherited across native
	// exec. The original child closes its copy. No capture occurs at this step.
	static int prepareChannel(int channel, const struct ucred& supervisor);
	// Caller owns both endpoints and, for fork, holds the parent channel lock.
	static int prepareChannelPair(int initial, int replacement, const struct ucred& supervisor,
		int parent = -1);
	InitialImageMemoryCapture(const InitialImageMemoryCapture&) = delete;
	InitialImageMemoryCapture& operator=(const InitialImageMemoryCapture&) = delete;
};

// A separately configured startup channel for later images of the same child.
// It is bound to the accepted initial owner before Process publication. Each
// successful replacement obtains a fresh kernel owner; an old owner is never
// relabelled, and no guest request can supply this channel or a memory FD.
class ReplacementImageMemoryCapture: public std::enable_shared_from_this<ReplacementImageMemoryCapture> {
	friend class StartupComposefsChild;
	friend class Process;
	friend class RetainedImageMemoryFixture;
	std::timed_mutex _mutex;
	const pid_t _nativeProcess;
	FD _channel;
	const struct ucred _supervisor;
	const bool _standardObservationEnabled;
	const bool _standardDispositionEnabled;
	uint64_t _processIdentity = 0;
	bool _attempted = false;
	int _error = 0;
	// Transport retirement is independent of a completed memory result.
	int _channelError = 0;
	RetainedImageMemory::CaptureBinding _binding;
	std::weak_ptr<const RetainedImageMemory> _image;
	struct StandardPhase {
		bool attempted = false;
		SupervisorStandardObservation::Binding binding;
		std::weak_ptr<const SupervisorStandardObservation> observation;
	};
	// Admit and Confirm each consume one exact tuple. Neither phase may
	// resample after its receipt expires or replace the other phase's cache.
	std::array<StandardPhase, 2> _standardPhases;
	ReplacementImageMemoryCapture(pid_t process, FD channel, const struct ucred& supervisor,
		bool observeStandardDescriptors = false, bool disposeStandardDescriptors = false):
		_nativeProcess(process), _channel(std::move(channel)), _supervisor(supervisor),
		_standardObservationEnabled(observeStandardDescriptors),
		_standardDispositionEnabled(disposeStandardDescriptors) {}
	static int prepare(pid_t process, FD channel, const struct ucred& supervisor,
		std::shared_ptr<ReplacementImageMemoryCapture>& output, bool observeStandardDescriptors = false,
		bool disposeStandardDescriptors = false);
	int bindInitial(const std::shared_ptr<const RetainedImageMemory>& image);
	int capture(const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
		std::shared_ptr<const RetainedImageMemory>& output);
	NativeWorkOutcome capture(const NativeWorkContext& context,
		const RetainedImageMemory::CaptureBinding& selected, int lifetimeDescriptor,
		std::shared_ptr<const RetainedImageMemory>& output);
public:
	bool standardObservationEnabled() const noexcept { return _standardObservationEnabled; }
	bool standardDispositionEnabled() const noexcept { return _standardDispositionEnabled; }
	// Blocking-lane only. A local preflight refusal sends nothing; uncertain
	// exchanges retire this shared channel for memory and metadata operations.
	int observeStandards(const SupervisorStandardObservation::Binding& selected,
		const std::shared_ptr<const RetainedImageMemory>& image, int lifetimeDescriptor,
		std::shared_ptr<const SupervisorStandardObservation>& output);
	NativeWorkOutcome observeStandards(const NativeWorkContext& context,
		const SupervisorStandardObservation::Binding& selected,
		const std::shared_ptr<const RetainedImageMemory>& image, int lifetimeDescriptor,
		std::shared_ptr<const SupervisorStandardObservation>& output);
	ReplacementImageMemoryCapture(const ReplacementImageMemoryCapture&) = delete;
	ReplacementImageMemoryCapture& operator=(const ReplacementImageMemoryCapture&) = delete;
};
}
#endif
