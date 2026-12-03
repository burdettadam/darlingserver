#pragma once
#include <cstdint>
#include <darlingserver/observed-lock.hpp>
namespace DarlingServer {
class Thread {
public:
	mutable ObservedMutex _rwlock{true};
	bool _dead = false, _releaseScheduled = false;
	void* _dtapeThread = this;
	uint64_t nativeNamespaceID = 1, identity = 11;
	uint64_t nsid() const { return nativeNamespaceID; }
	uint64_t eternalID() const { return identity; }
};
}
