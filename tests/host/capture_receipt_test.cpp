// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise both production caches without starting a loader or transferring
// a memory right. Inert descriptors stand in only for a completed receipt.
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/supervisor-transport.hpp>
#include <cstdlib>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <type_traits>

namespace DarlingServer {
static void check(bool ok) { if (!ok) std::abort(); }

static FD pin(pid_t pid) {
	FD result(syscall(SYS_pidfd_open, pid, 0));
	check(result.fd() >= 0);
	return result;
}

class Process {
	using Binding = SupervisorCaptureBinding;
	using Image = std::shared_ptr<const RetainedImageMemory>;

	static Image receipt(const Binding& binding, pid_t supervisor) {
		FD inert(open("/dev/null", O_RDONLY | O_CLOEXEC));
		check(inert.fd() >= 0);
		return Image(new RetainedImageMemory(std::move(inert), pin(supervisor),
			binding.processIdentity, binding.imageSequence));
	}

	template<class Capture>
	static void bind(Capture& owner, const Binding& binding) {
		if constexpr (std::is_same_v<Capture, ReplacementImageMemoryCapture>)
			owner._processIdentity = binding.processIdentity;
	}

public:
	template<class Capture>
	static void replay(Binding binding, bool retireSupervisor) {
		int gate[2];
		check(!pipe2(gate, O_CLOEXEC));
		FD reader(gate[0]), writer(gate[1]);
		const auto child = fork();
		check(child >= 0);
		if (!child) {
			close(writer.fd());
			char c;
			_exit(read(reader.fd(), &c, 1) == 0 ? 0 : 1);
		}
		const auto supervisor = retireSupervisor ? child : getpid();
		binding.nativeProcess = retireSupervisor ? getpid() : child;
		auto lifetime = pin(binding.nativeProcess);
		auto image = receipt(binding, supervisor);
		Capture owner(binding.nativeProcess, FD(), {supervisor, getuid(), getgid()});
		bind(owner, binding);
		owner._capture.binding = binding;
		owner._capture.image = image;

		// A closed socket is harmless for an exact, live receipt.
		Image output;
		check(!owner.capture(binding, lifetime.fd(), output) && output == image);
		check(image->matches(binding.processIdentity, binding.imageSequence));
		if constexpr (std::is_same_v<Capture, ReplacementImageMemoryCapture>) {
			// Metadata failure poisons future exchanges without erasing
			// a live receipt for the completed image.
			owner._capture.channelError = -EPROTO;
			auto newer = binding;
			++newer.imageSequence;
			check(owner.capture(newer, lifetime.fd(), output) == -EPROTO && output == image);
			output.reset();
			check(!owner.capture(binding, lifetime.fd(), output) && output == image);
		}
		auto sentinel = receipt(binding, getpid());
		output = sentinel;
		auto stale = binding;
		++stale.processIdentity;
		check(owner.capture(stale, lifetime.fd(), output) == -ESTALE && output == sentinel);
		check(owner.capture(binding, -1, output) == -EBADF && output == sentinel);
		writer = FD();
		int status;
		check(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
		check(owner.capture(binding, lifetime.fd(), output) == (retireSupervisor ? -EPIPE : -ESRCH));
		check(output == sentinel);
		if (retireSupervisor) check(!image->matches(binding.processIdentity, binding.imageSequence));
		image.reset();
		check(owner.capture(binding, lifetime.fd(), output) == -ESTALE && output == sentinel);
	}

	template<class Capture>
	static void cancellation(const Binding& binding) {
		int pair[2];
		check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
		Capture owner(getpid(), FD(pair[0]), {getpid(), getuid(), getgid()});
		FD service(pair[1]);
		bind(owner, binding);
		auto lifetime = pin(getpid());
		auto sentinel = receipt(binding, getpid());
		Image output = sentinel;
		auto cancel = [&](NativeWorkContext context) {
			auto result = owner.capture(context, binding, lifetime.fd(), output);
			check(result.stop == NativeWorkStop::Cancelled && output == sentinel);
		};
		cancel(NativeWorkContext([] { return true; }));
		check(!owner._capture.binding && owner._channel.fd() == pair[0]);
		char byte;
		check(recv(service.fd(), &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
		cancel(NativeWorkContext([&] {
			return recv(service.fd(), &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 1;
		}));
		check(owner._channel.fd() < 0 && owner._capture.binding);
		check(owner.capture(binding, lifetime.fd(), output) == -EPIPE && output == sentinel);
		if constexpr (std::is_same_v<Capture, ReplacementImageMemoryCapture>) {
			auto newer = binding;
			++newer.imageSequence;
			check(owner.capture(newer, lifetime.fd(), output) == -EPIPE && output == sentinel);
		}
		Binding packet{};
		check(recv(service.fd(), &packet, sizeof(packet), MSG_DONTWAIT) == sizeof(packet));
		check(!std::memcmp(&packet, &binding, sizeof(binding)));
		check(recv(service.fd(), &byte, 1, MSG_DONTWAIT) == 0);
	}

	static void forkChannels() {
		int parent[2], initial[2], replacement[2];
		for (auto pair : {parent, initial, replacement})
			check(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
		FD server(parent[1]), first(initial[0]), otherFirst(initial[1]),
			second(replacement[0]), otherSecond(replacement[1]);
		ReplacementImageMemoryCapture owner(getpid(), FD(parent[0]), {getpid(), getuid(), getgid()});
		auto prepare = [&](pid_t process, uint64_t identity) {
			return owner.prepareForkChannels(process, identity, first.fd(), second.fd());
		};
		check(prepare(getpid(), 0) == -ESTALE);
		auto initialImage = receipt({1, getpid(), 17, 0}, getpid());
		check(!owner.bindInitial(initialImage));
		check(prepare(getpid(), 18) == -ESTALE && prepare(0, 17) == -ESTALE);
		{
			std::lock_guard lock(owner._mutex);
			std::thread competing([&] { check(prepare(getpid(), 17) == -EAGAIN); });
			competing.join();
		}
		check(!prepare(getpid(), 17));
		check(owner.prepareForkChannels(getpid(), 17, first.fd(), parent[0]) == -EINVAL);
		owner._capture.channelError = -EPIPE;
		check(prepare(getpid(), 17) == -ESTALE);
	}

	template<class Capture>
	static void exercise(Binding binding) {
		replay<Capture>(binding, false);
		replay<Capture>(binding, true);
		cancellation<Capture>(binding);
	}
};
}

int main() {
	using namespace DarlingServer;
	alarm(10);
	Process::forkChannels();
	Process::exercise<InitialImageMemoryCapture>({1, getpid(), 17, 0});
	Process::exercise<ReplacementImageMemoryCapture>({2, getpid(), 17, 2});
}
