#pragma once

// Ordinary component fixtures provision no trusted native loader override.
namespace DarlingServer::Config {
inline bool hasMldrPathOverride() { return false; }
}
