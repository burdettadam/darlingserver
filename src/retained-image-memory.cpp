#include <darlingserver/retained-image-memory.hpp>
#include <cerrno>
#include <limits>
#include <unistd.h>

DarlingServer::RetainedImageMemory::Delivery DarlingServer::RetainedImageMemory::deliver(
	uintptr_t address, const std::vector<uint8_t>& bytes) const noexcept {
	if (bytes.empty()) return {};
	constexpr uint64_t maximum = static_cast<uint64_t>(std::numeric_limits<off_t>::max());
	if (address > maximum || bytes.size() > maximum - address ||
		bytes.size() > static_cast<size_t>(std::numeric_limits<ssize_t>::max()))
		return {0, -EOVERFLOW};
	const ssize_t count = pwrite(_memory.fd(), bytes.data(), bytes.size(), static_cast<off_t>(address));
	if (count < 0) {
		const int error = errno;
		// This descriptor names memory, not file data. An unavailable first
		// destination is EIO on this native interface and a guest memory fault.
		return {0, error == EIO ? -EFAULT : -error};
	}
	// A nonempty transfer into a retained address space with no remaining
	// users returns zero. It is not source-file EOF and must not be accepted.
	if (count == 0) return {0, -ESRCH};
	if (static_cast<size_t>(count) > bytes.size()) return {0, -EIO};
	return {static_cast<size_t>(count), 0};
}
