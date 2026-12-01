// The actual attachment handler, with stand-ins for its surrounding types.
// The resource hooks also let this test run against the former allocating
// handler: a refusal must precede allocation and installation of any region.
#include <darlingserver/mach-sq.h>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <memory>

struct Task { bool attached = false; };
namespace DarlingServer {
struct Process { Task* _dtapeTask; };
struct Thread {
	std::shared_ptr<Process> owner;
	std::shared_ptr<Process> process() { return owner; }
};
struct Call {
	struct MachSqAttach {
		std::weak_ptr<Thread> _thread;
		unsigned replies = 0;
		int code = 1, sFD = 1, qFD = 1;
		void _sendReply(int result, int serverFD, int sharedFD) {
			++replies; code = result; sFD = serverFD; qFD = sharedFD;
		}
		void processCall();
	};
};
}

static unsigned allocations, attachments, cleanups;
static int makeSharedQueueObject(const char*, size_t, unsigned int, void** map) {
	static char storage;
	*map = &storage;
	return 100 + ++allocations;
}
static bool dtape_sq_attach(Task* task, void*, void*) {
	++attachments;
	if (task->attached) return false;
	task->attached = true;
	return true;
}
static int releaseMapping(void*, size_t) { ++cleanups; return 0; }
static int closeDescriptor(int) { ++cleanups; return 0; }

// The old handler's synthetic descriptors and mappings must never reach the OS.
#define munmap releaseMapping
#define close closeDescriptor
#include MACH_SQ_ATTACH_INC
#undef close
#undef munmap

static unsigned checks, failures;
static void check(bool passed, const char* description) {
	++checks;
	if (!passed) {
		++failures;
		std::printf("FAIL: %s\n", description);
	}
}

int main() {
	for (unsigned caller = 0; caller < 2; ++caller) {
		Task task;
		auto thread = std::make_shared<DarlingServer::Thread>();
		thread->owner = std::make_shared<DarlingServer::Process>();
		thread->owner->_dtapeTask = &task;
		DarlingServer::Call::MachSqAttach call;
		call._thread = thread;
		for (unsigned attempt = 1; attempt <= 2; ++attempt) {
			call.processCall();
			check(call.replies == attempt && call.code == -EOPNOTSUPP,
				"every caller and repeated attach request receives one capability refusal");
			check(call.sFD == -1 && call.qFD == -1,
				"a refused attachment never transfers a shared-memory descriptor");
			check(!task.attached && allocations == 0 && attachments == 0 && cleanups == 0,
				"refusal precedes all resource creation and task-region installation");
		}
	}
	std::printf("%u of %u checks passed\n", checks - failures, checks);
	return failures ? 1 : 0;
}
