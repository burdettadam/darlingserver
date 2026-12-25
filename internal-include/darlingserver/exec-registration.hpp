// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/readable-object.hpp>
#include <darlingserver/exec-publication.hpp>
#include <darlingserver/file-digest.hpp>
#include <fcntl.h>
#include <memory>
#include <cerrno>
#include <cstring>
#include <unistd.h>

namespace DarlingServer {

// Captured under the Process lock before verification. Neither the descriptor
// lookup nor the potentially expensive signature check needs the lock.
struct ExecRegistration {
	uint64_t generation, attempt, sequence;
	uint32_t policy;
	bool selected, ready;
	std::shared_ptr<const Filesystem::ReadableObject> source;
	std::shared_ptr<const ExecPublication> publication{};

	bool current(const ExecRegistration& now) const noexcept {
		return generation == now.generation && policy == now.policy &&
			attempt == now.attempt && sequence == now.sequence &&
			ready == now.ready && selected == now.selected && source == now.source &&
			!source.owner_before(now.source) && !now.source.owner_before(source) &&
			ExecPublication::sameOwner(publication, now.publication) &&
			(!attempt || (ready && sequence == attempt));
	}

	bool accepts(int fd, uint64_t offset, bool enforce, bool launch) const {
		if (fd < 0) return false;
		if (publication && (!attempt || !source || selected || !enforce || offset)) return false;
		if (!attempt) return !source;
		if (!ready || sequence != attempt) return false;
		if (selected && (!source || !enforce || offset || launch)) return false;
		if (!source) return true; // Descriptor-free native checkout.
		if (!selected && (enforce || launch)) {
			// Native mldr copies the whole file to a separate sealed memfd.
			// Compare bytes without moving either file offset. Never treat this
			// route as proof of the selected executable or guest ownership.
#if defined(F_GET_SEALS) && defined(F_SEAL_WRITE) && defined(F_SEAL_GROW) && defined(F_SEAL_SHRINK) && defined(F_SEAL_SEAL)
			constexpr int required = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
			int seals = fcntl(fd, F_GET_SEALS);
			Filesystem::NativeMetadata held{}, copy{};
			Filesystem::Object snapshot;
			return seals >= 0 && (seals & required) == required &&
				!source->nativeMetadata(held) && !Filesystem::Object::pin(fd, snapshot) &&
				!snapshot.metadata(copy) && held.size == copy.size && offset < copy.size &&
				copy.size <= (2ull << 30) && sameBytes(source->descriptor(), fd, copy.size) &&
				matchesPublication(fd, copy.size);
#else
			return false;
#endif
		}
		bool same = false;
		return !source->matches(fd, same) && same;
	}
private:
	bool matchesPublication(int fd, uint64_t size) const {
		if (!publication) return true;
		if (size != publication->size) return false;
		std::array<uint8_t, 32> actual{};
		return !Filesystem::fileDigest(fd, size, actual) && actual == publication->digest;
	}

	static bool sameBytes(int original, int snapshot, uint64_t size) {
		constexpr size_t chunk = 16384;
		std::unique_ptr<char[]> data(new (std::nothrow) char[2 * chunk]);
		if (!data) return false;
		for (uint64_t pos = 0; pos < size;) {
			const size_t length = size - pos < chunk ? size - pos : chunk;
			auto readChunk = [&](int file, char* buffer) {
				for (size_t n = 0; n < length;) {
					ssize_t count = pread(file, buffer + n, length - n, pos + n);
					if (count < 0 && errno == EINTR) continue;
					if (count <= 0) return false;
					n += count;
				}
				return true;
			};
			if (!readChunk(original, data.get()) || !readChunk(snapshot, data.get() + chunk) ||
				std::memcmp(data.get(), data.get() + chunk, length)) return false;
			pos += length;
		}
		return true;
	}
};
}
