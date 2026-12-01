// Actual UID consumers and existing access rules, with controlled identity
// lookup failures and inert configuration/memory hooks. The separate Process
// fixture tests the actual credential lock, selection and UID reader.
#include <darlingserver/code-signing.hpp>
#include <darlingserver/duct-tape/csr.h>
#include <kern/cs_blobs.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>

struct Log {
	int endLog = 0;
	Log& info() { return *this; }
	Log& warning() { return *this; }
	template<class T> Log& operator<<(const T&) { return *this; }
};
static Log systemConfigLog, codeSigningLog;

// Only the public hook flavor is needed; no task or lock implementation is
// substituted into the production Process test by these call-site stand-ins.
enum dtape_task_port_flavor_t {
	dtape_task_port_flavor_control, dtape_task_port_flavor_read,
	dtape_task_port_flavor_inspect, dtape_task_port_flavor_name,
};

namespace DarlingServer {
struct Process {
	uint32_t uid = 0;
	int status = 0, pid = 10;
	unsigned queries = 0, memoryReads = 0;
	void* _dtapeTask = this;
	dserver_cs_state_t state{};
	int guestUID(uint32_t& value) { ++queries; if (status == 0) value = uid; return status; }
	// This overload and the legacy hook below permit an actual pre-fix control.
	uint32_t guestUID() { ++queries; return uid; }
	int nsid() const { return pid; }
	int id() const { return pid; }
	dserver_cs_state_t codeSigningState() const { return state; }
	bool readMemory(uintptr_t, void* value, size_t size, int*) {
		++memoryReads; std::memset(value, 0, size); return true;
	}
	static std::shared_ptr<Process> kernelProcess() {
		static auto kernel = std::make_shared<Process>(); return kernel;
	}
};
struct Thread {
	std::shared_ptr<Process> owner;
	std::shared_ptr<Process> process() { return owner; }
};
struct SystemConfig {
	unsigned applies = 0;
	static SystemConfig& sharedInstance() { static SystemConfig value; return value; }
	dserver_system_config_t current() const { return {}; }
	int apply(const dserver_system_config_t&, bool& first) { ++applies; first = false; return 0; }
};
struct PlatformIdentity {
	unsigned applies = 0;
	static PlatformIdentity& sharedInstance() { static PlatformIdentity value; return value; }
	template<class F> int apply(const dserver_platform_identity_t& value, F changed) {
		++applies; changed(value); return 0;
	}
};
struct Registry {
	std::shared_ptr<Process> target;
	std::optional<std::shared_ptr<Process>> lookupEntryByNSID(int pid) {
		if (target && target->pid == pid) return target;
		return std::nullopt;
	}
};
static Registry& processRegistry() { static Registry value; return value; }
struct Call {
	std::weak_ptr<Thread> _thread;
	int code = 1;
	unsigned replies = 0;
	void _sendReply(int value) { code = value; ++replies; }
	int _mediateAttach(std::shared_ptr<Process>, std::shared_ptr<Process>);
	struct SetSystemConfig;
	struct SetPlatformIdentity;
};
struct Call::SetSystemConfig : Call {
	struct { uintptr_t config = 0; size_t config_size = sizeof(dserver_system_config_t); } _body;
	void processCall();
};
struct Call::SetPlatformIdentity : Call {
	struct { uintptr_t identity = 0; size_t identity_size = sizeof(dserver_platform_identity_t); } _body;
	void processCall();
};
}

static int* systemConfigLatch(void*) { static int latch; return &latch; }
static void dtape_semaphore_up(int*) {}
static void dtape_host_set_memory_size(uint64_t) {}
static void dtape_task_uidgid(void* task, int, int, int* uid, int*) {
	*uid = static_cast<int>(static_cast<DarlingServer::Process*>(task)->uid);
}

#include IDENTITY_READERS_INC

static unsigned checks, failures;
static void check(bool value, const char* message) {
	++checks;
	if (!value) { ++failures; std::printf("FAIL: %s\n", message); }
}

int main() {
	using namespace DarlingServer;
	auto caller = std::make_shared<Process>();
	auto target = std::make_shared<Process>();
	target->pid = 20;
	target->uid = 501;
	target->state.flags = CS_GET_TASK_ALLOW;
	processRegistry().target = target;
	auto thread = std::make_shared<Thread>();
	thread->owner = caller;
	Call::SetSystemConfig config;
	Call::SetPlatformIdentity identity;
	config._thread = identity._thread = thread;
	for (int status : {-ESRCH, -EIO}) {
		caller->status = status;
		unsigned before = config.replies;
		config.processCall();
		check(config.code == status && config.replies == before + 1,
			"system configuration preserves the identity error in exactly one reply");
		before = identity.replies;
		identity.processCall();
		check(identity.code == status && identity.replies == before + 1,
			"platform identity preserves the identity error in exactly one reply");
	}
	check(caller->memoryReads == 0 && SystemConfig::sharedInstance().applies == 0 &&
		PlatformIdentity::sharedInstance().applies == 0, "identity failure precedes memory access and global updates");
	caller->memoryReads = 0;
	SystemConfig::sharedInstance().applies = PlatformIdentity::sharedInstance().applies = 0;
	caller->status = 0;
	caller->uid = 501;
	config.processCall(); identity.processCall();
	check(config.code == -EPERM && identity.code == -EPERM && caller->memoryReads == 0,
		"a known nonroot caller remains denied before memory access");
	caller->uid = 0;
	config.processCall(); identity.processCall();
	check(config.code == 0 && identity.code == 0 && caller->memoryReads == 2,
		"a known root caller still reaches the existing configuration paths");

	std::shared_ptr<Process> selected;
	caller->status = -ESRCH;
	check(lookUpCodeSigningTarget(caller, target->pid, true, selected) == -ESRCH,
		"cross-process code-signing modification propagates the negative lookup error");
	unsigned before = caller->queries;
	check(lookUpCodeSigningTarget(caller, 0, true, selected) == 0 && selected == caller && caller->queries == before,
		"the existing self-target selection remains unchanged");
	check(lookUpCodeSigningTarget(caller, target->pid, false, selected) == 0 && caller->queries == before,
		"the existing read-only target selection does not query a UID");
	caller->status = 0;
	caller->uid = 501;
	check(lookUpCodeSigningTarget(caller, target->pid, true, selected) == -EPERM,
		"a known nonroot caller cannot modify another process's code-signing state");
	caller->uid = 0;
	check(lookUpCodeSigningTarget(caller, target->pid, true, selected) == 0,
		"a known root caller retains cross-process modification permission");

	Call attach;
	attach._thread = thread;
	for (uint32_t policy : {dserver_code_signing_policy_enforce, dserver_code_signing_policy_warn}) {
		target->state.code_signing_policy = policy;
		caller->status = -ESRCH;
		target->status = 0;
		check(attach._mediateAttach(target, caller) == ESRCH,
			"attach preserves a failed caller lookup as positive errno, including warning mode");
		check(!dtape_hook_task_port_allowed(caller.get(), target.get(), dtape_task_port_flavor_control),
			"task-port mediation rejects a failed caller lookup even in warning mode");
		caller->status = 0;
		target->status = -EIO;
		check(attach._mediateAttach(target, caller) == EIO,
			"attach preserves a failed target lookup as positive errno");
		check(!dtape_hook_task_port_allowed(caller.get(), target.get(), dtape_task_port_flavor_control),
			"task-port mediation rejects a failed target lookup even in warning mode");
	}
	target->status = caller->status = 0;
	caller->uid = target->uid = 501;
	target->state.code_signing_policy = dserver_code_signing_policy_enforce;
	check(attach._mediateAttach(target, caller) == 0 &&
		dtape_hook_task_port_allowed(caller.get(), target.get(), dtape_task_port_flavor_control),
		"known same-user debugging still uses the existing allowance");
	caller->uid = 502;
	check(attach._mediateAttach(target, caller) == EPERM &&
		!dtape_hook_task_port_allowed(caller.get(), target.get(), dtape_task_port_flavor_control),
		"known different-user identities retain the enforcing denial");
	target->state.code_signing_policy = dserver_code_signing_policy_warn;
	check(attach._mediateAttach(target, caller) == 0 &&
		dtape_hook_task_port_allowed(caller.get(), target.get(), dtape_task_port_flavor_control),
		"warning policy still permits a rule denial when both identities are known");
	target->state.code_signing_policy = dserver_code_signing_policy_off;
	caller->status = target->status = -ESRCH;
	before = caller->queries + target->queries;
	check(attach._mediateAttach(target, caller) == 0 &&
		dtape_hook_task_port_allowed(caller.get(), target.get(), dtape_task_port_flavor_control) &&
		caller->queries + target->queries == before, "policy-off paths retain their existing no-query behavior");
	target->state.code_signing_policy = dserver_code_signing_policy_enforce;
	before = target->queries;
	check(dtape_hook_task_port_allowed(target.get(), target.get(), dtape_task_port_flavor_control) &&
		target->queries == before, "task-port self access retains its existing no-query behavior");
	target->status = 0;
	thread->owner = target;
	target->state.darling_flags = DSERVER_CS_DENY_ATTACH;
	check(attach._mediateAttach(target, target) == EBUSY,
		"the existing deny-attach rule still applies to a self-attachment request");
	std::printf("%u of %u checks passed\n", checks - failures, checks);
	return failures ? 1 : 0;
}
