#pragma once

#include <atomic>
#ifdef DARLING_TEST_FORK_BIRTH
#include <darlingserver/native-fork-birth.hpp>
#endif
#include <sys/statfs.h>
#include <sys/stat.h>
#include <linux/magic.h>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <unordered_map>

namespace DarlingServer {

// Completion only. This table grants neither child registration nor inherited
// credentials. Its owner serializes every access with the Process lock.
class OrdinaryForks {
public:
	struct Witness {
		uint64_t device;
		uint64_t inode;
		std::shared_ptr<void> pin;
		// Anonymous-inode pidfds do not provide unique file identities.
		// Keep each file pinned through comparison, even after child exit.
		static int identity(int fd, struct stat& st) {
#ifdef PID_FS_MAGIC
			constexpr unsigned long pidfsMagic = PID_FS_MAGIC;
#else
			constexpr unsigned long pidfsMagic = 0x50494446;
#endif
			if (fd < 0) return -EBADF;
			struct statfs fs{};
			if (fstatfs(fd, &fs) || fstat(fd, &st)) return -errno;
			if (static_cast<unsigned long>(fs.f_type) != pidfsMagic) return -EOPNOTSUPP;
			return 0;
		}
		int capture(int fd, const std::shared_ptr<void>& owner) {
			if (!owner) return -EBADF;
			struct stat st{};
			if (int err = identity(fd, st)) return err;
			*this = {uint64_t(st.st_dev), uint64_t(st.st_ino), owner};
			return 0;
		}
		bool matches(const Witness& other) const {
			return pin && other.pin && device == other.device && inode == other.inode;
		}
	};
	struct Wake {
		virtual void signal() noexcept = 0;
		virtual ~Wake() = default;
	};
private:
	struct Entry {
		uint64_t issuer = 0;
#ifdef DARLING_TEST_FORK_BIRTH
		std::shared_ptr<NativeForkBirth> birth;
#endif
		int child = 0;
		int expected = 0;
		Witness witness{};
		bool checkedIn = false;
		bool waiting = false;
		std::weak_ptr<Wake> wake;
		void notify() noexcept { if (auto w = wake.lock()) w->signal(); }
		void revoke() noexcept {
#ifdef DARLING_TEST_FORK_BIRTH
			if (birth) birth->cancel();
#endif
		}
		void retire() noexcept {
			revoke();
			notify();
		}
	};
	std::unordered_map<uint64_t, Entry> entries;
	inline static std::atomic<uint64_t> next{1};

public:
	OrdinaryForks() = default;
	OrdinaryForks(const OrdinaryForks&) = delete;
	~OrdinaryForks() { for (auto& pair : entries) pair.second.retire(); }

	// Completion bookkeeping only. The supervisor independently verifies
	// native birth before any child can be bound to this operation.
	int adoptSupervised(uint64_t issuer, uint64_t operation) {
		if (!issuer || !(operation & (uint64_t{1} << 63))) return -EINVAL;
		if (entries.size() >= 1024) return -EAGAIN;
		auto [it, inserted] = entries.try_emplace(operation);
		if (!inserted) return -EALREADY;
		it->second.issuer = issuer;
		return 0;
	}
	int prepare(uint64_t issuer, uint64_t& operation) {
		if (entries.size() >= 1024) return -EAGAIN;
		uint64_t id = next.load();
		do {
			if (!id) return -EOVERFLOW;
		} while (!next.compare_exchange_weak(id, id + 1));
		entries.try_emplace(id).first->second.issuer = issuer;
		operation = id;
		return 0;
	}
#ifdef DARLING_TEST_FORK_BIRTH
	int adoptSelected(uint64_t issuer, uint64_t id, std::shared_ptr<NativeForkBirth> birth) {
		if (!issuer || !(id & (uint64_t{1} << 63)) || !birth || entries.size() >= 1024)
			return -EINVAL;
		auto [it, inserted] = entries.try_emplace(id);
		if (!inserted) return -EALREADY;
		it->second.issuer = issuer;
		it->second.birth = std::move(birth);
		return 0;
	}
	int arm(uint64_t issuer, uint64_t id, std::shared_ptr<NativeForkBirth> birth) {
		auto it = entries.find(id);
		if (it == entries.end() || it->second.issuer != issuer || !birth || it->second.birth)
			return -ESRCH;
		it->second.birth = std::move(birth);
		return 0;
	}
	std::shared_ptr<NativeForkBirth> observer(uint64_t issuer, uint64_t id) const {
		auto it = entries.find(id);
		return it == entries.end() || it->second.issuer != issuer ? nullptr : it->second.birth;
	}
	bool observedChild(uint64_t id, pid_t child, int fd) const {
		auto it = entries.find(id);
		return it != entries.end() && it->second.birth && it->second.birth->matches(child, fd);
	}
#endif
	int bind(uint64_t id, int child, const Witness& witness) {
		auto it = entries.find(id);
		if (it == entries.end()) return -ESRCH;
		auto& e = it->second;
		if (e.child || child <= 0 || !witness.pin) return -EINVAL;
		if (e.waiting && !e.witness.matches(witness)) return -ESRCH;
		if (e.waiting && e.expected != child) return -ESRCH;
		e.child = child;
		e.witness = witness;
		return 0;
	}
	int complete(uint64_t id, int child) {
		auto it = entries.find(id);
		if (it == entries.end() || !it->second.child || it->second.child != child) return -ESRCH;
		auto& e = it->second;
		if (e.checkedIn) return -EALREADY;
		e.checkedIn = true;
		e.notify();
		return 0;
	}
	// -EINPROGRESS arms this particular wait. A retried interrupted wait
	// must present the same native lifetime and namespace PID.
	int wait(uint64_t issuer, uint64_t id, int child, const Witness& witness,
		const std::shared_ptr<Wake>& wake) {
		auto it = entries.find(id);
		if (it == entries.end() || it->second.issuer != issuer) return -ESRCH;
		auto& e = it->second;
		if (child <= 0 || !witness.pin || !wake) return -EINVAL;
		if ((e.child && e.child != child) || (e.waiting && e.expected != child) ||
			(e.witness.pin && !e.witness.matches(witness))) return -ESRCH;
		if (e.checkedIn) { e.revoke(); entries.erase(it); return 0; }
		if (!e.wake.expired()) return -EBUSY;
		e.expected = child;
		e.witness = witness;
		e.waiting = true;
		e.wake = wake;
		return -EINPROGRESS;
	}
	int finish(uint64_t issuer, uint64_t id, const std::shared_ptr<Wake>& wake, bool interrupted) {
		auto it = entries.find(id);
		if (it == entries.end() || it->second.issuer != issuer ||
			!wake || it->second.wake.lock() != wake) return -ESRCH;
		if (interrupted) { it->second.wake.reset(); return -EINTR; }
		int result = it->second.checkedIn ? 0 : -ESRCH;
		it->second.revoke();
		entries.erase(it);
		return result;
	}
	int cancel(uint64_t issuer, uint64_t id) {
		auto it = entries.find(id);
		if (it == entries.end() || it->second.issuer != issuer) return -ESRCH;
		it->second.retire();
		entries.erase(it);
		return 0;
	}
};

}
