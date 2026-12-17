// A process first seen through a fork child's check-in must be created as a fork child, so that its
// task keeps the parent's architecture whatever architecture the child reports in the call header.
// Body of Call::callFromMessage is the real one (extracted from src/call.cpp); the types are stand-ins.
#include "call_stubs.hpp"
#include <cstdlib>
#include <new>

static bool failNextAllocation = false;
static bool allocationFailureObserved = false;
void* operator new(std::size_t length) {
	if (failNextAllocation) { failNextAllocation = false; allocationFailureObserved = true; throw std::bad_alloc(); }
	if (void* memory = std::malloc(length ? length : 1)) return memory;
	throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

#include CALL_FROM_MESSAGE_INC

using namespace DarlingServer;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static Message checkin(pid_t pid, bool isFork, pid_t parentPid = 1) {
	Message m;
	m.bytes.resize(sizeof(dserver_rpc_call_checkin_t));
	auto call = reinterpret_cast<dserver_rpc_call_checkin_t*>(m.bytes.data());
	call->header.number = dserver_callnum_checkin;
	call->header.pid = pid;
	call->header.tid = pid;
	call->body.lifetime_listener_pipe = -1;
	call->body.is_fork = isFork;
	call->body.parent_pid = parentPid;
	m.kernelPid = pid + 400; m.addr = "sender";
	return m;
}

static Message dummy(pid_t pid) {
	Message m;
	m.bytes.resize(64);
	auto h = reinterpret_cast<dserver_rpc_callhdr_t*>(m.bytes.data());
	h->number = dserver_callnum_dummy; h->pid = pid; h->tid = pid;
	m.kernelPid = pid + 400; m.addr = "sender";
	return m;
}

static void send(Message m) {
	try { Call::callFromMessage(std::move(m)); } catch (const std::exception&) {}
}

static void lifetimeOwnership() {
	procs.m.clear(); threads.m.clear();
	Call::basicReply = 0;
	send(checkin(699, true, 0));
	CHECK(Call::basicReply == -ESRCH && !procs.m.count(699) && !threads.m.count(699),
		"a fork check-in without its parent identity is refused before registration");
	int nativePipe[2];
	if (pipe(nativePipe) != 0) throw std::runtime_error("native lifetime pipe");
	FD reader(nativePipe[0]), writer(nativePipe[1]);
	auto withLifetime = [&](pid_t pid, int& submitted) {
		auto message = checkin(pid, true);
		submitted = dup(reader.fd());
		if (submitted < 0) throw std::runtime_error("duplicate caller lifetime descriptor");
		message.fds.push_back(submitted);
		reinterpret_cast<dserver_rpc_call_checkin_t*>(message.bytes.data())->body.lifetime_listener_pipe = 0;
		return message;
	};
	int submitted = -1;
	const auto monitorsBefore = Server::monitorCalls;
	Process::missingForkParent = true;
	Call::basicReply = 0;
	auto orphan = withLifetime(700, submitted);
	reinterpret_cast<dserver_rpc_call_checkin_t*>(orphan.bytes.data())->body.parent_pid = 77;
	send(std::move(orphan));
	Process::missingForkParent = false;
	CHECK(Call::basicReply == -ESRCH && !procs.m.count(700) && !threads.m.count(700) &&
		Server::monitorCalls == monitorsBefore, "the missing parent gets an explicit refusal before publication or monitoring");
	CHECK(fcntl(submitted, F_GETFD) < 0 && errno == EBADF, "the refused child releases its submitted descriptor");
	Call::basicReply = 0;
	send(withLifetime(701, submitted));
	CHECK(procs.m.count(701) && procs.m[701]->lifetime.fd() == submitted && fcntl(submitted, F_GETFD) >= 0,
		"the actual Call factory transfers its extracted lifetime descriptor into the Process owner");
	threads.m.clear(); procs.m.clear();
	CHECK(fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"removing the constructed Process closes the transferred lifetime descriptor");

	allocationFailureObserved = false;
	Message::afterDescriptorExtract = [](int) { failNextAllocation = true; };
	send(withLifetime(702, submitted));
	Message::afterDescriptorExtract = nullptr;
	failNextAllocation = false;
	bool closed = fcntl(submitted, F_GETFD) < 0 && errno == EBADF;
	CHECK(allocationFailureObserved && !procs.m.count(702) && closed, "Process allocation failure after Message extraction closes the transferred descriptor");
	if (!closed) close(submitted); // isolate the unchanged historical factory's leak

	Process::constructionFailureObserved = false;
	Process::failConstruction = true;
	send(withLifetime(703, submitted));
	Process::failConstruction = false;
	CHECK(Process::constructionFailureObserved && !procs.m.count(703) && fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"the existing constructor-error path releases the supplied lifetime owner");
	Server::monitoringFailureObserved = false;
	Server::failMonitoring = true;
	send(withLifetime(704, submitted));
	Server::failMonitoring = false;
	CHECK(Server::monitoringFailureObserved && !procs.m.count(704) && fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"monitor setup failure releases the completed lifetime owner");
	CHECK(fcntl(reader.fd(), F_GETFD) >= 0 && fcntl(writer.fd(), F_GETFD) >= 0,
		"all failure paths preserve the independent native pipe endpoints");

	const auto initialized = Process::initializations;
	const auto monitored = Server::monitorCalls;
	const auto discarded = Process::rollbacks;
	procs.failPublication = true;
	send(withLifetime(705, submitted));
	procs.failPublication = false;
	CHECK(!procs.m.count(705) && Process::initializations == initialized && Server::monitorCalls == monitored,
		"registry-slot failure happens before task initialization or monitor installation");
	CHECK(Process::rollbacks == discarded + 1 && fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"registry publication failure keeps the pending guard responsible for descriptor ownership");

	Process::failInitialization = true;
	send(withLifetime(706, submitted));
	Process::failInitialization = false;
	CHECK(!procs.m.count(706) && Server::monitorCalls == monitored && fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"initialization failure cannot publish a Process or install its monitor");

	const auto committed = Process::commits;
	send(withLifetime(707, submitted));
	CHECK(procs.m.count(707) && procs.m[707]->initialized && procs.m[707]->reservedIdentity != UINT64_MAX && Process::commits == committed + 1,
		"successful registration supplies the reserved identity and commits after initialization and monitoring");
	const auto prepared = Process::preparations;
	const auto nowInitialized = Process::initializations;
	const auto nowMonitored = Server::monitorCalls;
	send(dummy(707));
	CHECK(Process::preparations == prepared && Process::initializations == nowInitialized && Server::monitorCalls == nowMonitored,
		"an existing registered Process bypasses every new initialization and monitoring phase");
	threads.m.clear(); procs.m.clear();
}

int main(int, char**) {
	procs.m.clear(); threads.m.clear();

	send(checkin(100, true));
	CHECK(procs.m.count(100) && procs.m[100]->_forkChild, "a fork child's check-in creates the process as a fork child");

	send(checkin(200, false));
	CHECK(procs.m.count(200) && !procs.m[200]->_forkChild, "a check-in after exec creates the process as no fork child");

	send(checkin(400, true, 100));
	CHECK(procs.m.count(400) && procs.m[400]->_forkParentNSID == 100, "a fork child's check-in hands the process the parent it names");

	send(dummy(300));
	CHECK(procs.m.count(300) && !procs.m[300]->_forkChild, "another first call creates the process as no fork child");

	Message managed(sizeof(dserver_rpc_call_exec_checkin_t), 0);
	auto exec = reinterpret_cast<dserver_rpc_call_exec_checkin_t*>(managed.bytes.data());
	exec->header = {dserver_callnum_exec_checkin, 500, 500, 0};
	exec->body = {99, 101, 0x12000, -1};
	managed.kernelPid = 900; managed.addr = "loader";
	send(std::move(managed));
	CHECK(procs.m.count(500) && !procs.m[500]->_forkChild && procs.m[500]->_forkParentNSID == 0,
		"managed exec registration does not interpret its tuple as a fork-parent request");
	CHECK(threads.m.count(500) && threads.m[500]->observedStackHint == reinterpret_cast<void*>(0x12000),
		"managed exec registration supplies its actual stack hint to thread discovery");
	auto correlated = [](int pid, uint64_t operation) {
		Message m(sizeof(dserver_rpc_call_fork_checkin_t), 0);
		auto call = reinterpret_cast<dserver_rpc_call_fork_checkin_t*>(m.bytes.data());
		call->header = {dserver_callnum_fork_checkin, pid, pid, 0};
		call->body = {100, operation, 0x24000, -1};
		m.kernelPid = pid + 400;
		m.addr = "fork-child";
		return m;
	};
	send(correlated(501, 19));
	CHECK(procs.m.count(501) && procs.m[501]->_forkChild && procs.m[501]->_forkParentNSID == 100 &&
		threads.m.count(501) && threads.m[501]->observedStackHint == reinterpret_cast<void*>(0x24000),
		"correlated child registration uses its own envelope and main thread hint");
	Call::basicReply = 0;
	send(correlated(501, 19));
	CHECK(Call::basicReply == -ESRCH && procs.m.count(501), "a repeated registration cannot claim an existing child");
	Call::basicReply = 0;
	send(correlated(502, 0));
	CHECK(Call::basicReply == -ESRCH && !procs.m.count(502), "a missing operation is rejected before registration");
	Call::basicReply = 0;
	Process::failInitialization = true;
	send(correlated(503, 21));
	Process::failInitialization = false;
	CHECK(Call::basicReply == -ESRCH && !procs.m.count(503), "failed initial registration explicitly refuses the child");
	int selectedPipe[2];
	if (pipe(selectedPipe)) throw std::runtime_error("selected reservation pipe");
	Message selected(sizeof(dserver_rpc_call_fork_checkin_selected_t), 0);
	auto selectedBody = reinterpret_cast<dserver_rpc_call_fork_checkin_selected_t*>(selected.bytes.data());
	selectedBody->header = {dserver_callnum_fork_checkin_selected, 504, 504, 0};
	selectedBody->body = {100, 22, 0, 0x24000, -1};
	selected.kernelPid = 904;
	selected.addr = "selected-child";
	selected.fds.push_back(selectedPipe[0]);
	Call::basicReply = 0;
	const auto binds = Process::selectedBindAttempts;
	send(std::move(selected));
	CHECK(Process::selectedBindAttempts == binds + 1 && Call::basicReply == -ESRCH &&
		!procs.m.count(504) && !threads.m.count(504),
		"selected check-in binds its extracted reservation before refusing publication");
	CHECK(fcntl(selectedPipe[0], F_GETFD) < 0 && errno == EBADF,
		"selected rollback closes its extracted reservation descriptor");
	close(selectedPipe[1]);
	auto selectedCheckin = [](int pid, uint64_t operation) {
		int pair[2];
		if (pipe(pair)) throw std::runtime_error("selected reservation pipe");
		Message message(sizeof(dserver_rpc_call_fork_checkin_selected_t), 0);
		auto body = reinterpret_cast<dserver_rpc_call_fork_checkin_selected_t*>(message.bytes.data());
		body->header = {dserver_callnum_fork_checkin_selected, pid, pid, 0};
		body->body = {100, operation, 0, 0x25000, -1};
		message.kernelPid = pid + 400;
		message.addr = "selected-child";
		message.fds.push_back(pair[0]);
		close(pair[1]);
		return message;
	};
	Process::allowSelectedInstall = true;
	Call::basicReply = 0;
	const auto installs = Process::selectedInstalls;
	send(selectedCheckin(505, 23));
	CHECK(procs.m.count(505) && threads.m.count(505) &&
		threads.m[505]->observedStackHint == reinterpret_cast<void*>(0x25000) &&
		Process::selectedInstalls == installs + 1,
		"selected check-in installs before publishing its process and main thread");
	Process::failSelectedInstall = true;
	Call::basicReply = 0;
	const auto rollbacks = Process::selectedRollbacks;
	send(selectedCheckin(506, 24));
	CHECK(Call::basicReply == -ESRCH && !procs.m.count(506) && !threads.m.count(506) &&
		Process::selectedRollbacks == rollbacks + 1,
		"failed selected install rolls back without publishing a process or thread");
	Process::failSelectedInstall = false;
	Process::allowSelectedInstall = false;
	lifetimeOwnership();

	std::printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
	return fails != 0;
}
