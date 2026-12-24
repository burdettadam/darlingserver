#ifndef DARLING_FILESYSTEM_MOUNT_TEST_SUPPORT
#define DARLING_FILESYSTEM_MOUNT_TEST_SUPPORT
#include "filesystem_authority_support.hpp"

namespace ComponentTest {
inline int admitWritable(Fixture& f, FilesystemAuthority& authority, uint8_t volumeId,
	bool resume = false) {
	auto config = volume();
	config.volume[0] = volumeId;
	config.writableFileNumbers = true;
	const int32_t device = INT32_MAX - volumeId;
	if (int error = FilesystemAuthority::validateReadonlyGuestDevice(device)) return error;
	config.writableReporting = GuestReportingSelection{device, {GuestStatSource::BackingObservation, 0, 7}};
	WritableObjectPins pins;
	for (const auto& item : f.seed)
		pins[item.path] = retainObject(f.root.fd(), item.path.empty() ? "." : item.path.c_str());
	if (resume)
		return FilesystemAuthority::resumeDevelopment(f.root.fd(), f.stage.fd(), f.store.fd(), config, {}, authority, &pins);
	return FilesystemAuthority::seedDevelopment(f.root.fd(), f.stage.fd(), f.store.fd(), config, f.seed, {}, authority, &pins);
}
}
#endif
