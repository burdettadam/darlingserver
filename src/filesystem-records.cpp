#include <darlingserver/filesystem-records.hpp>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <map>
#include <set>
#include <new>
#include <openssl/evp.h>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace DarlingServer::Filesystem::Records {

// Keep the historical build input for native test drivers and consumers.
// These implementations share the public Records API, not mutable storage.
#include "filesystem-records-model.inc"

int captureKey(int fd, const VolumeId& volume, const GenerationId& generation, Key& output, uint64_t& liveMountId) {
	return captureKey(fd, volume, generation, NativeHandleProfile::Export, output, liveMountId);
}
int captureKey(int fd, const VolumeId& volume, const GenerationId& generation,
	NativeHandleProfile profile, Key& output, uint64_t& liveMountId) {
	try {
		if (!validNativeHandleProfile(profile) || !nonzero(volume) || !nonzero(generation)) return -EINVAL;
#ifndef MAX_HANDLE_SZ
		// Bionic has no name_to_handle_at interface. A path or inode
		// number cannot substitute for an opaque filesystem identity.
		return -EOPNOTSUPP;
#else
		int flags = AT_EMPTY_PATH;
		if (profile == NativeHandleProfile::IdentityOnly) {
#ifdef AT_HANDLE_FID
			static_assert(AT_HANDLE_FID == 0x200, "public Linux identity-only request bit");
			flags |= AT_HANDLE_FID;
#else
			return -EOPNOTSUPP;
#endif
		}
		constexpr size_t capacity = MAX_HANDLE_SZ < maxHandleBytes ? MAX_HANDLE_SZ : maxHandleBytes;
		static_assert(capacity > 0, "positive native opaque-handle capacity");
		alignas(struct file_handle) uint8_t storage[sizeof(struct file_handle) + capacity]{};
		auto* handle = reinterpret_cast<struct file_handle*>(storage);
		handle->handle_bytes = capacity;
		int mount = 0;
		if (name_to_handle_at(fd, "", handle, &mount, flags) < 0) return -errno;
		if (!handle->handle_bytes || handle->handle_bytes > capacity || mount <= 0) return -EOVERFLOW;
		Key candidate{volume, generation, handle->handle_type,
			std::vector<uint8_t>(handle->f_handle, handle->f_handle + handle->handle_bytes), profile};
		output = std::move(candidate); liveMountId = mount; return 0;
#endif
	} catch (const std::bad_alloc&) { return -ENOMEM; }
}

#include "filesystem-records-codec.inc"
#include "filesystem-records-store.inc"

}
