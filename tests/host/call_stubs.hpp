// Stand-in types for Call::callFromMessage (included by call_*_test.cpp before the extracted function).
// Message, Process, Thread and the registries record what the real function does to them.
// Descriptor ownership uses the production FD class.
#pragma once
#include <darlingserver/utility.hpp>
#include <darlingserver/rpc-ring.h>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <fcntl.h>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <atomic>
#include <optional>
#include <ostream>
#include <shared_mutex>
#include <queue>
#include <stack>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

#define DSERVER_CALL_UNMANAGED_FLAG 0x80000000U
enum : uint32_t { dserver_callnum_fork_checkin = 88, dserver_callnum_fork_checkin_selected = 89, dserver_callnum_checkin = 1, dserver_callnum_dummy = 2, dserver_callnum_host_self_trap = 3, dserver_callnum_sigprocess = 4, dserver_callnum_exec_checkin = 5, dserver_callnum_s2c = 0xdead, dserver_callnum_push_reply = 0xbadca11, dserver_callnum_dbg = 0x80000003U };
#define DSERVER_VALID_CALLNUM_CASES case dserver_callnum_fork_checkin: case dserver_callnum_fork_checkin_selected: case dserver_callnum_checkin: case dserver_callnum_dummy: case dserver_callnum_host_self_trap: case dserver_callnum_sigprocess: case dserver_callnum_exec_checkin: case dserver_callnum_dbg:
#define DSERVER_CONSTRUCT_CASES CALL_CASE(fork_checkin, ForkCheckinCall) CALL_CASE(fork_checkin_selected, ForkCheckinSelectedCall) CALL_CASE(checkin, CheckinCall) CALL_CASE(dummy, DummyCall) CALL_CASE(host_self_trap, HostSelfCall) CALL_CASE(sigprocess, SigprocessCall) CALL_CASE(exec_checkin, ExecCheckinCall) CALL_CASE(dbg, DbgCall)

typedef struct { uint32_t number; pid_t pid; pid_t tid; uint32_t architecture; } dserver_rpc_callhdr_t;
typedef struct { dserver_rpc_callhdr_t header; struct { int lifetime_listener_pipe; uint64_t stack_hint; bool is_fork; int parent_pid; } body; } dserver_rpc_call_checkin_t;
typedef struct { dserver_rpc_callhdr_t header; struct { int32_t parent_pid; uint64_t operation, stack_hint; int lifetime_listener_pipe; } body; } dserver_rpc_call_fork_checkin_t;
typedef struct { dserver_rpc_callhdr_t header; struct { int32_t parent_pid; uint64_t operation; int reservation_fd; uint64_t stack_hint; int lifetime_listener_pipe; } body; } dserver_rpc_call_fork_checkin_selected_t;
typedef struct { dserver_rpc_callhdr_t header; struct { uint64_t process_identity, exec_attempt, stack_hint; int image_fd; } body; } dserver_rpc_call_exec_checkin_t;
typedef struct { dserver_rpc_callhdr_t header; } dserver_rpc_call_dummy_t;
typedef struct { dserver_rpc_callhdr_t header; } dserver_rpc_call_host_self_trap_t;
typedef struct { dserver_rpc_callhdr_t header; } dserver_rpc_call_dbg_t;
// the sigprocess call as scripts/generate-rpc-wrappers.py lays it out
typedef struct { dserver_rpc_callhdr_t header; struct {
	int32_t bsd_signal_number, linux_signal_number, sender_pid, code;
	uint64_t signal_address __attribute__((aligned(8)));
	uint64_t thread_state __attribute__((aligned(8)));
	uint64_t float_state __attribute__((aligned(8)));
	uint64_t exception_fault_address __attribute__((aligned(8)));
	uint32_t exception_trapno, exception_err;
	bool has_exception_state;
} body; } dserver_rpc_call_sigprocess_t;
typedef struct { dserver_rpc_callhdr_t header; uint32_t s2c_number; uint32_t sequence; } dserver_s2c_replyhdr_t;
typedef struct { uint32_t number; int code; } dserver_rpc_replyhdr_t;
typedef struct { dserver_rpc_callhdr_t header; uint64_t reply; uint64_t reply_size; } dserver_rpc_call_push_reply_t;

static const char* dserver_callnum_to_string(uint32_t) { return "call"; }
// This fixture models the preexisting call schemas. Separate bounded-protocol
// controls compile the actual generated wire validator; these hooks expose
// its ordering relative to the actual Call::callFromMessage registry changes.
static bool boundedCallControl = false;
static bool boundedRequestControl = false;
static unsigned boundedRequestValidations = 0;
static bool dserver_rpc_is_bounded_call(uint32_t) { return boundedCallControl; }
static bool dserver_rpc_bounded_request_valid(uint32_t, const void*, size_t, size_t) {
	++boundedRequestValidations;
	return boundedRequestControl;
}
static void dtape_semaphore_up(void*) {}

struct NullBuf : std::streambuf { int overflow(int c) override { return c; } };
static NullBuf nullBuf;
static std::ostream nullStream(&nullBuf);
namespace DarlingServer {
	namespace Filesystem { struct DevelopmentHandle {}; }
	struct Log {
		enum class Type { Debug = 1, Info = 2, Warning = 3, Error = 4 };
	};
};
struct LogStub {
	bool enabled(DarlingServer::Log::Type) const { return true; }
	std::ostream& debug() const { return nullStream; }
	std::ostream& error() const { return nullStream; }
	static constexpr const char* endLog = "";
};
static LogStub callLog;

namespace DarlingServer {
	using Address = std::string;
	using EternalID = uint64_t;

	struct Message {
		inline static size_t extractedDescriptors = 0;
		inline static std::function<void(int)> afterDescriptorExtract;
		std::vector<char> bytes;
		std::vector<int> fds;
		pid_t kernelPid = -1;
		uid_t kernelUid = getuid();
		Address addr;
		Message() = default;
		Message(size_t size, size_t): bytes(size) {}
		Message(Message&& o): bytes(std::move(o.bytes)), fds(std::move(o.fds)), kernelPid(o.kernelPid), addr(o.addr), kernelUid(o.kernelUid) { o.fds.clear(); }
		Message& operator=(Message&& o) { cleanup(); bytes = std::move(o.bytes); fds = std::move(o.fds); o.fds.clear(); kernelPid = o.kernelPid; kernelUid = o.kernelUid; addr = o.addr; return *this; }
		~Message() { cleanup(); }
		void cleanup() { for (int fd : fds) if (fd != -1) close(fd); fds.clear(); }
		std::vector<char>& data() { return bytes; }
		pid_t pid() const { return kernelPid; }
		uid_t uid() const { return kernelUid; }
		const Address& address() const { return addr; }
		void setAddress(Address a) { addr = a; }
		std::vector<int> descriptors() const { std::vector<int> r; for (int fd : fds) if (fd != -1) r.push_back(fd); return r; }
		int extractDescriptorAtIndex(size_t index) {
			for (size_t i = 0, present = 0; i < fds.size(); ++i) {
				if (fds[i] == -1) continue;
				if (present++ != index) continue;
				int fd = fds[i]; fds[i] = -1; ++extractedDescriptors;
				if (afterDescriptorExtract) afterDescriptorExtract(fd);
				return fd;
			}
			return -1;
		}
		int extractDescriptorAtSlot(size_t slot) {
			if (slot >= fds.size() || fds[slot] == -1) return -1;
			int fd = fds[slot];
			fds[slot] = -1;
			if (afterDescriptorExtract) afterDescriptorExtract(fd);
			return fd;
		}
		void replaceDescriptors(const std::vector<int>& n) { fds = n; }
	};

	struct Process {
		class PendingRegistration;
		struct ForkParentGone : std::exception {};
		inline static bool missingForkParent = false;
		inline static unsigned selectedBindAttempts = 0;
		inline static bool allowSelectedInstall = false;
		inline static bool failSelectedInstall = false;
		inline static unsigned selectedInstalls = 0, selectedRollbacks = 0;
		enum class Architecture { x86_64 };
		pid_t _id, _nsid;
		bool _forkChild;
		pid_t _forkParentNSID;
		struct Completion { int installed() { return 0; } };
		struct SelectedForkChannels { bool supervised = false; };
		std::shared_ptr<const SelectedForkChannels> _selectedForkRecord;
		int _bindOrdinaryFork(uint64_t operation) { return operation ? 0 : -EINVAL; }
		int _bindSelectedFork(const PendingRegistration&, uint64_t, int descriptor) {
			++selectedBindAttempts;
			if (descriptor < 0) return -EBADF;
			if (!allowSelectedInstall) return -EOPNOTSUPP;
			_selectedForkCompletion = std::make_shared<Completion>();
			_selectedForkRecord = std::make_shared<SelectedForkChannels>();
			_selectedPreparedChannels = std::make_shared<int>(1);
			return 0;
		}
		std::shared_ptr<Completion> _selectedForkCompletion;
		std::shared_ptr<void> _selectedPreparedChannels;
		void _cancelSelectedPendingFork() noexcept { ++selectedRollbacks; }
		int installDevelopmentForkFilesystem(Completion&, std::vector<Filesystem::DevelopmentHandle>&) {
			++selectedInstalls; return allowSelectedInstall && !failSelectedInstall ? 0 : -EOPNOTSUPP;
		}
		FD lifetime;
		inline static bool failConstruction = false;
		inline static bool constructionFailureObserved = false;
		inline static bool failInitialization = false;
		inline static unsigned preparations = 0, initializations = 0, commits = 0, rollbacks = 0;
		EternalID reservedIdentity = UINT64_MAX;
		bool initialized = false;
		using NSID = pid_t;
		Process(pid_t id, pid_t nsid, Architecture, FD pipe, bool forkChild = false, pid_t forkParentNSID = 0):
			_id(id), _nsid(nsid), _forkChild(forkChild), _forkParentNSID(forkParentNSID), lifetime(std::move(pipe)) {
			if (failConstruction) { constructionFailureObserved = true; throw std::system_error(ESRCH, std::generic_category()); }
		}
		class PendingRegistration {
			std::shared_ptr<Process> _process;
			bool armed = true;
		public:
			PendingRegistration() = default;
			explicit PendingRegistration(std::shared_ptr<Process> process): _process(std::move(process)) {}
			PendingRegistration(PendingRegistration&&) noexcept = default;
			PendingRegistration& operator=(PendingRegistration&&) noexcept = default;
			~PendingRegistration() { if (_process && armed) ++rollbacks; }
			const std::shared_ptr<Process>& process() const { return _process; }
			void initialize(EternalID reservedID) {
				++initializations;
				if (missingForkParent) throw ForkParentGone{};
				_process->reservedIdentity = reservedID;
				if (failInitialization) throw std::system_error(ENOMEM, std::generic_category());
				_process->initialized = true;
			}
			void commit() noexcept { if (_process) { ++commits; armed = false; } }
		};
		static PendingRegistration prepare(pid_t id, pid_t nsid, Architecture architecture, FD pipe, bool forkChild, pid_t parent) {
			++preparations;
			return PendingRegistration(std::make_shared<Process>(id, nsid, architecture, std::move(pipe), forkChild, parent));
		}
		pid_t id() const { return _id; }
		pid_t nsid() const { return _nsid; }
		bool readMemory(uint64_t, void*, uint64_t) { return true; }
		bool dead = false;
		bool isDead() const { return dead; }
	};

	struct Call;
	struct Thread {
		struct Interrupt { std::deque<Message> savedReplies; };
		std::shared_ptr<Process> _process; pid_t _nsid; Address address;
		void* observedStackHint = nullptr;
		std::shared_mutex _rwlock;
		std::optional<Message> _s2cReply;
		std::deque<Message> _pendingSavedReplies;
		void* _s2cReplySempahore = nullptr;
		bool _s2cCallInFlight = false;
		uint32_t _s2cSequence = 0;
		struct S2CStaleCall { uint32_t sequence; bool usedInterrupt; size_t mappingLength; bool mappingReusable; };
		std::vector<S2CStaleCall> _s2cStaleCalls;
		size_t _s2cInterruptAbandoned = 0;
		bool _s2cInterruptEntered = false;
		void* _s2cInterruptEnterSemaphore = nullptr;
		void* _s2cInterruptExitSemaphore = nullptr;
		std::shared_ptr<Call> _pendingCall;
		std::stack<Interrupt> _interrupts;
		std::queue<std::shared_ptr<Call>> _pendingInterrupts;
		inline static bool failPreparation = false, failInitialization = false, failAddress = false;
		inline static unsigned preparations = 0, initializations = 0, commits = 0, rollbacks = 0, processRegistrations = 0;
		EternalID reservedIdentity = UINT64_MAX;
		bool initialized = false;
		Thread(std::shared_ptr<Process> p, pid_t nsid, void* hint): _process(p), _nsid(nsid), observedStackHint(hint) {}
		class PendingRegistration {
			std::shared_ptr<Thread> _thread;
			bool armed = true;
		public:
			PendingRegistration() = default;
			explicit PendingRegistration(std::shared_ptr<Thread> thread): _thread(std::move(thread)) {}
			PendingRegistration(PendingRegistration&&) noexcept = default;
			PendingRegistration& operator=(PendingRegistration&&) noexcept = default;
			~PendingRegistration() { if (_thread && armed) ++rollbacks; }
			const std::shared_ptr<Thread>& thread() const { return _thread; }
			void initialize(EternalID reservedID) {
				++initializations;
				_thread->reservedIdentity = reservedID;
				if (failInitialization) throw std::system_error(ENOMEM, std::generic_category());
				_thread->initialized = true;
				_thread->registerWithProcess();
			}
			void commit() noexcept { if (_thread) { ++commits; armed = false; } }
		};
		static PendingRegistration prepare(std::shared_ptr<Process> process, pid_t nsid, void* hint) {
			++preparations;
			if (failPreparation) throw std::system_error(ESRCH, std::generic_category());
			return PendingRegistration(std::make_shared<Thread>(std::move(process), nsid, hint));
		}
		std::shared_ptr<Process> process() const { return _process; }
		pid_t id() const { return _nsid; }
		pid_t nsid() const { return _nsid; }
		void setAddress(Address a) { if (failAddress) throw std::bad_alloc(); address = std::move(a); }
		void registerWithProcess() { ++processRegistrations; }
		bool dead = false;
		void notifyDead() { dead = true; }
		bool rejectPendingCall = false; // as when a competing call is already pending
		void setPendingCall(std::shared_ptr<Call> c) {
			if (rejectPendingCall) throw std::runtime_error("a call is already pending");
			_pendingCall = c;
		}
		void _s2cNoteStaleMapping(const Message&, size_t, bool) {}
		static void kernelAsync(std::function<void()>) {}
	};
	inline std::ostream& operator<<(std::ostream& o, const Thread&) { return o; }

	template<class T> struct Registry {
		std::map<pid_t, std::shared_ptr<T>> m;
		bool failPublication = false;
		EternalID nextIdentity = 1;
		std::shared_ptr<T> registerIfAbsent(pid_t id, std::function<std::shared_ptr<T>()> make,
			std::function<void(const std::shared_ptr<T>&, EternalID)> beforePublication = {}) {
			if (m.count(id)) return m[id];
			auto t = make();
			if (t) {
				if (failPublication) throw std::bad_alloc();
				auto slot = m.emplace(id, nullptr).first;
				try { if (beforePublication) beforePublication(t, nextIdentity++); }
				catch (...) { m.erase(slot); throw; }
				slot->second = t;
			}
			return t;
		}
		std::shared_ptr<T> registerPreparedIfAbsent(pid_t id, std::function<std::shared_ptr<T>()> make,
			std::function<void(const std::shared_ptr<T>&, EternalID)> prepare) {
			return registerIfAbsent(id, std::move(make), std::move(prepare));
		}
	};
	static Registry<Process> procs;
	static Registry<Thread> threads;
	static Registry<Process>& processRegistry() { return procs; }
	static Registry<Thread>& threadRegistry() { return threads; }

	struct Server {
		inline static bool failMonitoring = false;
		inline static bool monitoringFailureObserved = false;
		inline static unsigned monitorCalls = 0;
		static Server& sharedInstance() { static Server s; return s; }
		std::deque<Message> sent;
		void sendMessage(Message&& message) { sent.push_back(std::move(message)); }
		void monitorProcess(std::shared_ptr<Process>) {
			++monitorCalls;
			if (failMonitoring) { monitoringFailureObserved = true; throw std::runtime_error("injected monitor registration failure"); }
		}
	};

	struct CheckinCall;
	struct ForkCheckinCall;
	struct ForkCheckinSelectedCall;
	struct Call {
		uint32_t _rpcRingOffer = 0;
		using Checkin = CheckinCall;
		using ForkCheckin = ForkCheckinCall;
		using ForkCheckinSelected = ForkCheckinSelectedCall;
		enum class Number { InterruptEnter, Other };
		virtual ~Call() = default;
		Number number() const { return Number::Other; }
		void processCall() {}
		// the reply sent to a call refused before it entered a thread slot
		inline static bool armingRefused = false;
		inline static int basicReply = 0;
		void markArmingRefused() { armingRefused = true; }
		void sendBasicReply(int code) { basicReply = code; }
		static std::shared_ptr<Call> callFromMessage(Message&& requestMessage);
	};
	struct HostSelfCall : Call {
		HostSelfCall(std::shared_ptr<Thread>, dserver_rpc_call_host_self_trap_t*, Message&&) {}
	};
	struct DbgCall : Call {
		DbgCall(std::shared_ptr<Thread>, dserver_rpc_call_dbg_t*, Message&&) {}
	};
	struct ForkCheckinCall : Call {
		ForkCheckinCall(std::shared_ptr<Thread>, dserver_rpc_call_fork_checkin_t*, Message&&) {}
	};
	struct ForkCheckinSelectedCall : Call {
		ForkCheckinSelectedCall(std::shared_ptr<Thread>, dserver_rpc_call_fork_checkin_selected_t*, Message&&) {}
	};
	struct CheckinCall : Call {
		CheckinCall(std::shared_ptr<Thread>, dserver_rpc_call_checkin_t*, Message&&) {}
	};
	struct ExecCheckinCall : Call {
		ExecCheckinCall(std::shared_ptr<Thread>, dserver_rpc_call_exec_checkin_t*, Message&&) {}
	};
	struct DummyCall : Call {
		DummyCall(std::shared_ptr<Thread>, dserver_rpc_call_dummy_t*, Message&&) {}
	};
	struct SigprocessCall : Call {
		dserver_rpc_call_sigprocess_t call;
		SigprocessCall(std::shared_ptr<Thread>, dserver_rpc_call_sigprocess_t* c, Message&&): call(*c) {}
	};
}

