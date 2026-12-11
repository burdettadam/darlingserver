// SPDX-License-Identifier: GPL-3.0-or-later
// Real private-channel mechanics with this fixture's own native memory FD.
// Synthetic Process labels/metadata are transport inputs, never guest proof.
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/exec-startup.h>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <endian.h>
#include <fcntl.h>
#include <functional>
#include <future>
#include <iostream>
#include <poll.h>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

using namespace DarlingServer;
using Observation = SupervisorStandardObservation;
using Binding = Observation::Binding;
using Slots = Observation::Slots;
using MemoryBinding = RetainedImageMemory::CaptureBinding;

namespace DarlingServer {
// Same existing test-only friend seam. This standalone executable does not
// include the Process fixture or introduce a production capture/import API.
class RetainedImageMemoryFixture {
public:
	static int memory(FD channel, const ucred& peer, const MemoryBinding& selected, int lifetime, FD& output) {
		return RetainedImageMemory::exchangeCapture(std::move(channel), peer, selected, lifetime, output);
	}
	static int standards(int channel, const ucred& peer, const Binding& selected, int lifetime,
		Slots& output, bool& started) {
		return RetainedImageMemory::exchangeStandardsOnChannel(channel, peer, selected, lifetime, output, started);
	}
	static std::shared_ptr<const RetainedImageMemory> image(FD memory, uint64_t identity, uint64_t sequence) {
		if (int error = RetainedImageMemory::validateMemory(memory.fd()))
			throw std::runtime_error("fixture memory validation: " + std::to_string(error));
		return std::shared_ptr<const RetainedImageMemory>(new RetainedImageMemory(std::move(memory), identity, sequence));
	}
	static std::shared_ptr<ReplacementImageMemoryCapture> replacement(FD channel, const ucred& peer,
		bool enabled, const std::shared_ptr<const RetainedImageMemory>& initial, bool disposition = false) {
		auto owner = std::shared_ptr<ReplacementImageMemoryCapture>(
			new ReplacementImageMemoryCapture(getpid(), std::move(channel), peer, enabled, disposition));
		if (owner->bindInitial(initial)) throw std::runtime_error("fixture initial binding");
		return owner;
	}
	static int capture(const std::shared_ptr<ReplacementImageMemoryCapture>& owner,
		const MemoryBinding& selected, int lifetime, std::shared_ptr<const RetainedImageMemory>& output) {
		return owner->capture(selected, lifetime, output);
	}
	static NativeWorkOutcome capture(const NativeWorkContext& context,
		const std::shared_ptr<ReplacementImageMemoryCapture>& owner,
		const MemoryBinding& selected, int lifetime, std::shared_ptr<const RetainedImageMemory>& output) {
		return owner->capture(context, selected, lifetime, output);
	}
	static std::unique_lock<std::timed_mutex> holdCapture(ReplacementImageMemoryCapture& owner) {
		return std::unique_lock<std::timed_mutex>(owner._mutex);
	}
	static bool retired(const ReplacementImageMemoryCapture& owner) { return owner._channel.fd() == -1; }
};
}

namespace {
unsigned controls = 0;
void require(bool condition, const char* message) {
	if (!condition) throw std::runtime_error(std::string(message) + " (errno=" + std::to_string(errno) + ')');
}
size_t descriptors() {
	DIR* directory = opendir("/proc/self/fd");
	require(directory, "descriptor inventory");
	size_t count = 0;
	while (auto entry = readdir(directory)) if (entry->d_name[0] != '.') ++count;
	closedir(directory); return count;
}
ucred supervisor() { return {getpid(), getuid(), getgid()}; }
Binding binding() { return {3, getpid(), 0x1234, 7, 7, dserver_exec_startup_admit, 0}; }
MemoryBinding memoryBinding(uint32_t format) { return {format, getpid(), 0x1234, format == 1 ? 0u : 7u}; }
FD ownMemory() { FD result(open("/proc/self/mem", O_WRONLY | O_CLOEXEC)); require(result.fd() >= 0, "open own memory"); return result; }
FD lifetime() { FD result(syscall(SYS_pidfd_open, getpid(), 0)); require(result.fd() >= 0, "retain own native lifetime"); return result; }
struct Pair { FD client, peer; };
Pair channel() {
	int pair[2]; require(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0, "native seqpacket pair");
	return {FD(pair[0]), FD(pair[1])};
}
void put32(uint8_t* bytes, uint32_t value) { value = htole32(value); std::memcpy(bytes, &value, sizeof(value)); }
void put64(uint8_t* bytes, uint64_t value) { value = htole64(value); std::memcpy(bytes, &value, sizeof(value)); }
std::array<uint8_t, 40> requestBytes(const Binding& value) {
	std::array<uint8_t, 40> result{};
	put32(result.data(), value.format); put32(result.data() + 4, value.nativeProcess);
	put64(result.data() + 8, value.processIdentity); put64(result.data() + 16, value.imageSequence);
	put64(result.data() + 24, value.attempt); put32(result.data() + 32, value.phase); put32(result.data() + 36, value.reserved);
	return result;
}
Slots rows() {
	// O_PATH and an unrelated native object kind remain observations.
	return {{{1, DSERVER_EXEC_STANDARD_CLOEXEC, O_PATH | O_DIRECTORY, S_IFDIR | 0755, 1, 2, 0},
		{}, {1, 0, O_RDWR | O_NONBLOCK, S_IFSOCK | 0600, 3, 4, 0}}};
}
std::array<uint8_t, 161> replyBytes(const Binding& selected, const Slots& slots) {
	std::array<uint8_t, 161> result{};
	auto prefix = requestBytes(selected); std::memcpy(result.data(), prefix.data(), prefix.size());
	for (size_t index = 0; index < slots.size(); ++index) {
		auto* row = result.data() + 40 + index * 40; const auto& value = slots[index];
		put32(row, value.present); put32(row + 4, value.descriptorFlags); put32(row + 8, value.statusFlags);
		put32(row + 12, value.mode); put64(row + 16, value.device); put64(row + 24, value.inode); put64(row + 32, value.specialDevice);
	}
	return result;
}
bool equal(const Slots& left, const Slots& right) { return std::memcmp(left.data(), right.data(), sizeof(left)) == 0; }
bool receiveExact(int descriptor, const void* expected, size_t length) {
	std::array<uint8_t, 41> request{};
	ssize_t count = recv(descriptor, request.data(), request.size(), 0);
	return count == static_cast<ssize_t>(length) && !std::memcmp(request.data(), expected, length);
}
bool sendReply(int descriptor, const void* bytes, size_t length, int right = -1, unsigned count = 0) {
	struct iovec payload{const_cast<void*>(bytes), length};
	alignas(cmsghdr) char ancillary[CMSG_SPACE(4 * sizeof(int))]{};
	struct msghdr message{}; message.msg_iov = &payload; message.msg_iovlen = 1;
	if (count) {
		message.msg_control = ancillary; message.msg_controllen = CMSG_SPACE(count * sizeof(int));
		auto header = CMSG_FIRSTHDR(&message); header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
		header->cmsg_len = CMSG_LEN(count * sizeof(int));
		for (unsigned index = 0; index < count; ++index) std::memcpy(CMSG_DATA(header) + index * sizeof(int), &right, sizeof(right));
	}
	return sendmsg(descriptor, &message, MSG_NOSIGNAL) == static_cast<ssize_t>(length);
}
bool noPacket(int descriptor) {
	char byte; errno = 0;
	return recv(descriptor, &byte, 1, MSG_DONTWAIT) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK);
}
void control(const char* name, const std::function<void()>& run) {
	const auto before = descriptors(); run();
	require(descriptors() == before, "every control restores native descriptor inventory");
	++controls; std::cout << "PASS " << name << '\n';
}

enum class Variant { Good, Process, Image, Attempt, Phase, Reserved, Short, Long,
	OneRight, PaddingRights, TruncatedRights, Eof, Empty, Present, ClosedDirty, DescriptorFlags, StatusOverflow, StatusCloexec };
void metadata(Variant variant) {
	auto pair = channel(); auto live = lifetime(); auto extra = ownMemory(); const auto selected = binding();
	auto expected = requestBytes(selected); auto slots = rows(); auto reply = replyBytes(selected, slots);
	size_t length = 160; unsigned rights = 0;
	switch (variant) {
		case Variant::Process: reply[8] ^= 1; break;
		case Variant::Image: reply[16] ^= 1; break;
		case Variant::Attempt: reply[24] ^= 1; break;
		case Variant::Phase: put32(reply.data() + 32, 1); break;
		case Variant::Reserved: put32(reply.data() + 36, 1); break;
		case Variant::Short: length = 159; break;
		case Variant::Long: length = 161; break;
		case Variant::OneRight: rights = 1; break;
		case Variant::PaddingRights: rights = 2; break;
		case Variant::TruncatedRights: rights = 4; break;
		case Variant::Empty: length = 0; break;
		case Variant::Present: put32(reply.data() + 40, 2); break;
		case Variant::ClosedDirty: put32(reply.data() + 80 + 12, 1); break;
		case Variant::DescriptorFlags: put32(reply.data() + 44, 2); break;
		case Variant::StatusOverflow: put32(reply.data() + 48, UINT32_C(0x80000000)); break;
		case Variant::StatusCloexec: put32(reply.data() + 48, O_CLOEXEC); break;
		default: break;
	}
	bool served = false;
	std::thread broker([&] {
		if (!receiveExact(pair.peer.fd(), expected.data(), expected.size())) return;
		if (variant == Variant::Eof) { pair.peer = FD(); served = true; return; }
		served = sendReply(pair.peer.fd(), reply.data(), length, extra.fd(), rights);
	});
	Slots output{}; output[2].inode = 99; const auto before = output; bool started = false;
	int error = RetainedImageMemoryFixture::standards(pair.client.fd(), supervisor(), selected, live.fd(), output, started);
	broker.join(); require(served && started, "exact metadata request and native response");
	if (variant == Variant::Good) require(error == 0 && equal(output, slots), "canonical observations accepted without a type allowlist");
	else require(error == -EPROTO && equal(output, before), "malformed response preserves output");
}
void legacy(uint32_t format, unsigned rights = 1) {
	auto pair = channel(); auto live = lifetime(); auto memory = ownMemory(); auto selected = memoryBinding(format);
	const int nativeChannel = pair.client.fd(); bool served = false;
	std::thread broker([&] {
		if (!receiveExact(pair.peer.fd(), &selected, sizeof(selected))) return;
		served = sendReply(pair.peer.fd(), &selected, sizeof(selected), memory.fd(), rights);
	});
	FD output; const int error = RetainedImageMemoryFixture::memory(std::move(pair.client), supervisor(), selected, live.fd(), output);
	broker.join(); require(served, "legacy24-byte request unchanged");
	if (rights == 1) require(error == 0 && output.fd() >= 0 && (fcntl(output.fd(), F_GETFD) & FD_CLOEXEC), "legacy memory owner accepted");
	else require(error == -EPROTO && output.fd() == -1, "legacy rejects wrong right count");
	errno = 0; require(fcntl(nativeChannel, F_GETFD) < 0 && errno == EBADF, "one-shot channel consumed on every return");
}
void wrongSender() {
	auto pair = channel(); auto live = lifetime(); auto selected = binding(); auto expected = requestBytes(selected);
	auto reply = replyBytes(selected, rows());
	const ucred expectedSender = supervisor();
	pid_t child = fork(); require(child >= 0, "fork inherited-socket sender");
	if (!child) {
		close(pair.client.fd()); alarm(5);
		_exit(receiveExact(pair.peer.fd(), expected.data(), expected.size()) && sendReply(pair.peer.fd(), reply.data(), 160) ? 0 : 1);
	}
	pair.peer = FD(); Slots output{}; output[0].inode = 99; const auto before = output; bool started = false;
	const int error = RetainedImageMemoryFixture::standards(pair.client.fd(), expectedSender, selected, live.fd(), output, started);
	int status = 0; require(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status), "reap actual changed sender");
	require(error == -EPROTO && started && equal(output, before), "message credentials cannot inherit the socket creator identity");
}
void localRefusals() {
	auto pair = channel(); auto live = lifetime(); auto selected = binding(); Slots output{}; output[0].inode = 99;
	const auto before = output; bool started = true; auto wrong = supervisor(); ++wrong.pid;
	require(RetainedImageMemoryFixture::standards(pair.client.fd(), wrong, selected, live.fd(), output, started) == -EPERM &&
		!started && equal(output, before) && noPacket(pair.peer.fd()), "wrong peer refuses before send");
	selected.phase = 1; started = true;
	require(RetainedImageMemoryFixture::standards(pair.client.fd(), supervisor(), selected, live.fd(), output, started) == -EINVAL &&
		!started && equal(output, before) && noPacket(pair.peer.fd()), "Bind observation is not provisioned");
}
struct OwnerFixture {
	Pair pair = channel(); FD live = lifetime(), memory = ownMemory();
	std::shared_ptr<const RetainedImageMemory> initial = RetainedImageMemoryFixture::image(
		FD(fcntl(memory.fd(), F_DUPFD_CLOEXEC, 3)), binding().processIdentity, 0);
	std::shared_ptr<ReplacementImageMemoryCapture> owner;
	std::shared_ptr<const RetainedImageMemory> image;
	explicit OwnerFixture(bool enabled = true, bool disposition = false): owner(RetainedImageMemoryFixture::replacement(
		std::move(pair.client), supervisor(), enabled, initial, disposition)) {}
	void capture() {
		auto selected = memoryBinding(2); bool served = false;
		std::thread broker([&] { served = receiveExact(pair.peer.fd(), &selected, sizeof(selected)) &&
			sendReply(pair.peer.fd(), &selected, sizeof(selected), memory.fd(), 1); });
		int error = RetainedImageMemoryFixture::capture(owner, selected, live.fd(), image);
		broker.join(); require(served && !error && image, "actual successful format2 capture precedes metadata");
	}
};
void cacheAndOwners() {
	OwnerFixture fixture; fixture.capture(); auto selected = binding(); auto expected = requestBytes(selected);
	auto reply = replyBytes(selected, rows()); bool served = false;
	std::thread broker([&] { served = receiveExact(fixture.pair.peer.fd(), expected.data(), expected.size()) &&
		sendReply(fixture.pair.peer.fd(), reply.data(), 160); });
	std::shared_ptr<const Observation> accepted;
	int error = fixture.owner->observeStandards(selected, fixture.image, fixture.live.fd(), accepted);
	broker.join(); require(served && !error && accepted && accepted->matches(fixture.owner, fixture.image, selected), "typed receipt retains exact provenance");
	auto repeated = accepted;
	require(fixture.owner->observeStandards(selected, fixture.image, fixture.live.fd(), repeated) == 0 && repeated == accepted &&
		noPacket(fixture.pair.peer.fd()), "exact retry returns cached receipt without send");
	auto wrong = RetainedImageMemoryFixture::image(ownMemory(), selected.processIdentity, selected.imageSequence);
	require(fixture.owner->observeStandards(selected, wrong, fixture.live.fd(), repeated) == -ESTALE && repeated == accepted &&
		noPacket(fixture.pair.peer.fd()), "same labels cannot replace the accepted memory owner");
	std::weak_ptr<const Observation> expired = accepted; accepted.reset(); repeated.reset(); require(expired.expired(), "cache owns no receipt cycle");
	require(fixture.owner->observeStandards(selected, fixture.image, fixture.live.fd(), repeated) == -ESTALE && !repeated &&
		noPacket(fixture.pair.peer.fd()), "expired receipt never resamples native slot state");
	std::shared_ptr<const RetainedImageMemory> cached;
	require(RetainedImageMemoryFixture::capture(fixture.owner, memoryBinding(2), fixture.live.fd(), cached) == 0 && cached == fixture.image &&
		noPacket(fixture.pair.peer.fd()), "metadata cache leaves format2 memory state unchanged");
}
void concurrentCache() {
	OwnerFixture fixture; fixture.capture(); auto selected = binding(); auto expected = requestBytes(selected);
	auto reply = replyBytes(selected, rows()); bool served = false;
	std::thread broker([&] { served = receiveExact(fixture.pair.peer.fd(), expected.data(), expected.size()) &&
		sendReply(fixture.pair.peer.fd(), reply.data(), 160); });
	std::shared_ptr<const Observation> left, right; int leftError = 99, rightError = 99;
	std::atomic<unsigned> ready{0}; std::atomic<bool> start{false};
	auto run = [&](int& error, std::shared_ptr<const Observation>& output) {
		++ready; while (!start.load()) std::this_thread::yield();
		error = fixture.owner->observeStandards(selected, fixture.image, fixture.live.fd(), output);
	};
	std::thread one(run, std::ref(leftError), std::ref(left)), two(run, std::ref(rightError), std::ref(right));
	while (ready.load() != 2) std::this_thread::yield();
	start = true;
	one.join(); two.join(); broker.join();
	require(served && !leftError && !rightError && left == right && noPacket(fixture.pair.peer.fd()), "shared mutex serializes one exchange and one cached retry");
	std::weak_ptr<ReplacementImageMemoryCapture> ownerLifetime = fixture.owner;
	std::weak_ptr<const RetainedImageMemory> imageLifetime = fixture.image;
	fixture.owner.reset(); fixture.image.reset();
	require(!ownerLifetime.expired() && !imageLifetime.expired(), "receipt retains source capability and memory provenance");
	left.reset(); right.reset(); require(ownerLifetime.expired() && imageLifetime.expired(), "last receipt retires both provenance owners without a cycle");
}
void ownerRefusals() {
	OwnerFixture disabled(false); disabled.capture(); std::shared_ptr<const Observation> output;
	require(!disabled.owner->standardObservationEnabled() &&
		disabled.owner->observeStandards(binding(), disabled.image, disabled.live.fd(), output) == -EOPNOTSUPP &&
		!output && noPacket(disabled.pair.peer.fd()), "default memory-only owner never probes metadata support");
	OwnerFixture enabled; enabled.capture(); auto selected = binding(); selected.attempt = selected.imageSequence + 1;
	require(enabled.owner->observeStandards(selected, enabled.image, enabled.live.fd(), output) == -EINVAL && !output &&
		!RetainedImageMemoryFixture::retired(*enabled.owner) && noPacket(enabled.pair.peer.fd()), "local tuple refusal leaves shared channel intact");
	require(enabled.owner->observeStandards(binding(), enabled.image, -1, output) == -EBADF && !output &&
		!RetainedImageMemoryFixture::retired(*enabled.owner) && noPacket(enabled.pair.peer.fd()), "local missing-lifetime refusal sends nothing");
}
void terminalFailure() {
	OwnerFixture fixture; fixture.capture(); auto selected = binding(); auto expected = requestBytes(selected);
	auto reply = replyBytes(selected, rows()); reply[24] ^= 1; bool served = false;
	std::thread broker([&] { served = receiveExact(fixture.pair.peer.fd(), expected.data(), expected.size()) &&
		sendReply(fixture.pair.peer.fd(), reply.data(), 160); });
	std::shared_ptr<const Observation> output;
	int error = fixture.owner->observeStandards(selected, fixture.image, fixture.live.fd(), output);
	broker.join(); require(served && error == -EPROTO && !output && RetainedImageMemoryFixture::retired(*fixture.owner), "uncertain metadata exchange retires shared channel");
	std::shared_ptr<const RetainedImageMemory> memory = fixture.image;
	require(RetainedImageMemoryFixture::capture(fixture.owner, memoryBinding(2), fixture.live.fd(), memory) == 0 && memory == fixture.image,
		"failed metadata preserves the completed memory capture result");
	auto fresh = memoryBinding(2); ++fresh.imageSequence;
	require(RetainedImageMemoryFixture::capture(fixture.owner, fresh, fixture.live.fd(), memory) == -EPROTO && memory == fixture.image,
		"retired metadata channel refuses a fresh memory exchange");
	require(RetainedImageMemoryFixture::capture(fixture.owner, memoryBinding(2), fixture.live.fd(), memory) == 0 && memory == fixture.image,
		"fresh-exchange refusal leaves the original format2 cache unchanged");
	require(fixture.owner->observeStandards(selected, fixture.image, fixture.live.fd(), output) == -EPROTO && !output,
		"failed observation cannot be retried");
	char byte; require(recv(fixture.pair.peer.fd(), &byte, 1, 0) == 0, "retired shared channel reaches native EOF");
}
void retiredLifetime() {
	OwnerFixture fixture; fixture.capture(); int signal[2]; require(pipe2(signal, O_CLOEXEC) == 0, "retirement control pipe");
	FD readEnd(signal[0]), writeEnd(signal[1]); auto selected = binding(); auto expected = requestBytes(selected);
	bool served = false;
	std::thread broker([&] { served = receiveExact(fixture.pair.peer.fd(), expected.data(), expected.size()) && write(writeEnd.fd(), "x", 1) == 1; });
	std::shared_ptr<const Observation> output;
	int error = fixture.owner->observeStandards(selected, fixture.image, readEnd.fd(), output);
	broker.join(); require(served && error == -ESRCH && !output && RetainedImageMemoryFixture::retired(*fixture.owner),
		"lifetime readiness during an outstanding exchange retires the channel");
}

std::shared_ptr<const Observation> observePhase(OwnerFixture& fixture, const Binding& selected,
	const Slots& slots) {
	auto expected = requestBytes(selected);
	auto response = replyBytes(selected, slots);
	bool served = false;
	std::thread broker([&] {
		served = receiveExact(fixture.pair.peer.fd(), expected.data(), expected.size()) &&
			sendReply(fixture.pair.peer.fd(), response.data(), 160);
	});
	std::shared_ptr<const Observation> result;
	int error = fixture.owner->observeStandards(selected, fixture.image, fixture.live.fd(), result);
	broker.join();
	require(served && !error && result && result->matches(fixture.owner, fixture.image, selected),
		"each phase obtains its own exact native-channel receipt");
	return result;
}

void confirmationPrerequisites() {
	auto confirm = binding(); confirm.phase = dserver_exec_startup_confirm;
	OwnerFixture observationOnly; observationOnly.capture();
	std::shared_ptr<const Observation> output;
	require(!observationOnly.owner->standardDispositionEnabled() &&
		observationOnly.owner->observeStandards(confirm, observationOnly.image, observationOnly.live.fd(), output) == -EOPNOTSUPP &&
		!output && noPacket(observationOnly.pair.peer.fd()), "observe-only startup cannot issue Confirm");
	OwnerFixture disposition(true, true); disposition.capture();
	require(disposition.owner->standardDispositionEnabled() &&
		disposition.owner->observeStandards(confirm, disposition.image, disposition.live.fd(), output) == -ESTALE &&
		!output && noPacket(disposition.pair.peer.fd()) && !RetainedImageMemoryFixture::retired(*disposition.owner),
		"Confirm before a completed Admit sends nothing and preserves the channel");
	observePhase(disposition, binding(), rows()).reset();
	require(disposition.owner->observeStandards(confirm, disposition.image, disposition.live.fd(), output) == -ESTALE &&
		!output && noPacket(disposition.pair.peer.fd()), "expired Admit cannot authorize a fresh Confirm");
}

void confirmationCache() {
	OwnerFixture fixture(true, true); fixture.capture();
	auto before = observePhase(fixture, binding(), rows());
	auto confirm = binding(); confirm.phase = dserver_exec_startup_confirm;
	Slots changed{};
	// The transport preserves observed facts. Process owns comparison to the
	// accepted ordinary plan, so changed rows must not be silently copied from Admit.
	auto after = observePhase(fixture, confirm, changed);
	require(before != after && equal(before->slots(), rows()) && equal(after->slots(), changed),
		"Confirm has an independent response and leaves the Admit receipt immutable");
	std::shared_ptr<const Observation> repeated;
	require(fixture.owner->observeStandards(binding(), fixture.image, fixture.live.fd(), repeated) == 0 && repeated == before,
		"Admit can retrieve its original receipt after Confirm");
	require(fixture.owner->observeStandards(confirm, fixture.image, fixture.live.fd(), repeated) == 0 && repeated == after &&
		noPacket(fixture.pair.peer.fd()), "Confirm repeats return the exact accepted receipt without resampling");
	std::weak_ptr<const Observation> retired = after; after.reset(); repeated.reset();
	require(retired.expired() && fixture.owner->observeStandards(confirm, fixture.image, fixture.live.fd(), repeated) == -ESTALE &&
		!repeated && noPacket(fixture.pair.peer.fd()), "expired Confirm is consumed independently of live Admit");
}

void confirmationFailure() {
	OwnerFixture fixture(true, true); fixture.capture();
	auto before = observePhase(fixture, binding(), rows());
	auto confirm = binding(); confirm.phase = dserver_exec_startup_confirm;
	auto expected = requestBytes(confirm); auto response = replyBytes(confirm, rows());
	response[32] = dserver_exec_startup_admit;
	bool served = false;
	std::thread broker([&] {
		served = receiveExact(fixture.pair.peer.fd(), expected.data(), expected.size()) &&
			sendReply(fixture.pair.peer.fd(), response.data(), 160);
	});
	std::shared_ptr<const Observation> output;
	int error = fixture.owner->observeStandards(confirm, fixture.image, fixture.live.fd(), output);
	broker.join();
	require(served && error == -EPROTO && !output && RetainedImageMemoryFixture::retired(*fixture.owner) &&
		before->matches(fixture.owner, fixture.image, binding()), "wrong-phase Confirm retires transport without rewriting Admit");
	std::shared_ptr<const RetainedImageMemory> memory;
	require(!RetainedImageMemoryFixture::capture(fixture.owner, memoryBinding(2), fixture.live.fd(), memory) &&
		memory == fixture.image, "failed Confirm preserves the original successful memory owner");
}

void confirmationPrerequisiteLifetime() {
	OwnerFixture fixture(true, true); fixture.capture();
	auto before = observePhase(fixture, binding(), rows());
	std::weak_ptr<const Observation> retained = before;
	auto confirm = binding(); confirm.phase = dserver_exec_startup_confirm;
	auto expected = requestBytes(confirm); auto response = replyBytes(confirm, rows());
	std::shared_ptr<const Observation> after;
	int error = -1;
	std::thread caller([&] {
		error = fixture.owner->observeStandards(confirm, fixture.image, fixture.live.fd(), after);
	});
	const bool requested = receiveExact(fixture.pair.peer.fd(), expected.data(), expected.size());
	before.reset();
	const bool pinned = !retained.expired();
	const bool replied = sendReply(fixture.pair.peer.fd(), response.data(), 160);
	caller.join();
	require(requested && pinned && replied && !error && after && retained.expired(),
		"Confirm pins Admit until completion without adding a cache ownership cycle");
}

void canceledBeforeSend() {
	OwnerFixture fixture;
	NativeWorkContext stopped([]() noexcept { return true; });
	auto memory = fixture.initial;
	const auto capture = RetainedImageMemoryFixture::capture(stopped, fixture.owner,
		memoryBinding(2), fixture.live.fd(), memory);
	require(capture.error == 0 && capture.stop == NativeWorkStop::Cancelled && memory == fixture.initial &&
		!RetainedImageMemoryFixture::retired(*fixture.owner) && noPacket(fixture.pair.peer.fd()),
		"pre-send cancellation preserves capture output and the unused channel");
	fixture.capture();
	std::shared_ptr<const Observation> output;
	const auto observation = fixture.owner->observeStandards(stopped, binding(), fixture.image, fixture.live.fd(), output);
	require(observation.error == 0 && observation.stop == NativeWorkStop::Cancelled && !output &&
		!RetainedImageMemoryFixture::retired(*fixture.owner) && noPacket(fixture.pair.peer.fd()),
		"pre-send cancellation preserves the unused observation phase");
	auto accepted = observePhase(fixture, binding(), rows());
	require(accepted && accepted->matches(fixture.owner, fixture.image, binding()),
		"an admitted retry can use a transaction that never sent");
}

void canceledAfterSend() {
	OwnerFixture fixture; fixture.capture();
	auto selected = binding(); auto expected = requestBytes(selected);
	std::atomic<bool> cancel{false}; bool received = false;
	std::thread broker([&] {
		received = receiveExact(fixture.pair.peer.fd(), expected.data(), expected.size());
		cancel.store(true, std::memory_order_release);
	});
	NativeWorkContext context([&]() noexcept { return cancel.load(std::memory_order_acquire); });
	std::shared_ptr<const Observation> output;
	const auto outcome = fixture.owner->observeStandards(context, selected, fixture.image, fixture.live.fd(), output);
	broker.join();
	require(received && outcome.error == 0 && outcome.stop == NativeWorkStop::Cancelled && !output &&
		RetainedImageMemoryFixture::retired(*fixture.owner), "cancellation after a real request retires the uncertain exchange");
	require(fixture.owner->observeStandards(selected, fixture.image, fixture.live.fd(), output) == -EPIPE && !output,
		"a canceled exchange cannot be cached as success or retried on its channel");
	std::shared_ptr<const RetainedImageMemory> memory;
	require(!RetainedImageMemoryFixture::capture(fixture.owner, memoryBinding(2), fixture.live.fd(), memory) && memory == fixture.image,
		"later cancellation leaves an already completed memory capture intact");
	char byte; require(recv(fixture.pair.peer.fd(), &byte, 1, 0) == 0, "canceled transaction closes its native channel");
}

void deadlineBeforeAdmission() {
	using namespace std::chrono_literals;
	OwnerFixture fixture; fixture.capture();
	auto held = RetainedImageMemoryFixture::holdCapture(*fixture.owner);
	const auto context = NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + 30ms);
	auto result = std::async(std::launch::async, [&] {
		std::shared_ptr<const Observation> output;
		auto outcome = fixture.owner->observeStandards(context, binding(), fixture.image, fixture.live.fd(), output);
		return std::make_pair(outcome, std::move(output));
	});
	const bool stoppedWhileHeld = result.wait_for(2s) == std::future_status::ready;
	held.unlock();
	const auto outcome = result.get();
	require(stoppedWhileHeld && outcome.first.error == 0 && outcome.first.stop == NativeWorkStop::TimedOut &&
		!outcome.second && !RetainedImageMemoryFixture::retired(*fixture.owner) && noPacket(fixture.pair.peer.fd()),
		"a caller's earlier transport budget includes capture-mutex admission without consuming a phase");
	require(bool(observePhase(fixture, binding(), rows())), "timed-out admission preserves a later valid transaction");
}

void deadlineAfterSend() {
	using namespace std::chrono_literals;
	OwnerFixture fixture; fixture.capture();
	auto selected = binding(); auto expected = requestBytes(selected);
	bool received = false;
	std::thread broker([&] { received = receiveExact(fixture.pair.peer.fd(), expected.data(), expected.size()); });
	const auto context = NativeWorkContext{}.withDeadline(NativeWorkContext::Clock::now() + 100ms);
	std::shared_ptr<const Observation> output;
	const auto outcome = fixture.owner->observeStandards(context, selected, fixture.image, fixture.live.fd(), output);
	broker.join();
	require(received && outcome.error == 0 && outcome.stop == NativeWorkStop::TimedOut && !output &&
		RetainedImageMemoryFixture::retired(*fixture.owner), "poll retries preserve one budget and retire an unanswered request");
	require(fixture.owner->observeStandards(selected, fixture.image, fixture.live.fd(), output) == -ETIMEDOUT && !output,
		"a consumed timed-out phase retains its timeout cause");
}
}

int main() {
	alarm(45);
	try {
		control("legacy format1 exact owner reply", [] { legacy(1); });
		control("legacy format2 exact owner reply", [] { legacy(2); });
		control("legacy padding right refusal", [] { legacy(1, 2); });
		control("legacy truncated rights retirement", [] { legacy(1, 4); });
		const std::pair<const char*, Variant> cases[] = {
			{"canonical zero-right metadata including O_PATH and unknown type", Variant::Good},
			{"changed Process binding", Variant::Process}, {"changed image binding", Variant::Image},
			{"changed attempt binding", Variant::Attempt}, {"changed phase binding", Variant::Phase},
			{"nonzero reserved binding", Variant::Reserved}, {"short reply", Variant::Short}, {"oversized reply", Variant::Long},
			{"unexpected single right", Variant::OneRight}, {"unexpected padding rights", Variant::PaddingRights},
			{"truncated unexpected rights", Variant::TruncatedRights}, {"EOF cannot replace a reply", Variant::Eof},
			{"empty credentialed packet cannot replace a reply", Variant::Empty}, {"noncanonical presence", Variant::Present},
			{"closed row must be entirely zero", Variant::ClosedDirty}, {"unknown alias flags", Variant::DescriptorFlags},
			{"status flags exceed native signed range", Variant::StatusOverflow}, {"CLOEXEC is separate from status flags", Variant::StatusCloexec},
		};
		for (const auto& entry : cases) control(entry.first, [&] { metadata(entry.second); });
		control("actual inherited-socket sender credentials", wrongSender);
		control("local peer and phase refusals", localRefusals);
		control("exact memory owner, cache and no resampling", cacheAndOwners);
		control("concurrent exchange serialization and provenance retirement", concurrentCache);
		control("default-off provisioning and local owner refusals", ownerRefusals);
		control("uncertain metadata failure poisons shared transport", terminalFailure);
		control("outstanding exchange lifetime retirement", retiredLifetime);
		control("Confirm requires trusted opt-in and live Admit", confirmationPrerequisites);
		control("separate immutable Admit and Confirm caches", confirmationCache);
		control("failed Confirm retires channel but preserves prior owners", confirmationFailure);
		control("Confirm retains Admit throughout its blocking exchange", confirmationPrerequisiteLifetime);
		control("canceled pre-send capture and observation remain reusable", canceledBeforeSend);
		control("canceled post-send observation retires its exact exchange", canceledAfterSend);
		control("transport budget includes capture-mutex admission", deadlineBeforeAdmission);
		control("transport polling does not restart an outstanding budget", deadlineAfterSend);
		std::cout << controls << " retained-image native transport controls passed\n";
		return 0;
	} catch (const std::exception& error) { std::cerr << "FAIL " << error.what() << '\n'; return 1; }
}
