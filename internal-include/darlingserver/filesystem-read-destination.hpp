#ifndef _DARLINGSERVER_FILESYSTEM_READ_DESTINATION_HPP_
#define _DARLINGSERVER_FILESYSTEM_READ_DESTINATION_HPP_

#include <stdint.h>

namespace DarlingServer::Filesystem {
// Captured request values, not native pointers or delivery acknowledgments.
struct ReadDestination {
	uint64_t address = 0, length = 0;
};
}

#endif
