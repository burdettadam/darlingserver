#ifndef _DARLINGSERVER_CONFIG_HPP_
#define _DARLINGSERVER_CONFIG_HPP_

#include <darling-config.h>
#include <string>
#include <utility>

namespace DarlingServer {
	namespace Config {
		// NOTE: you should not rely on these values being `constexpr`;
		//       they may be changed during startup.

		// The directory holding the read-only system image. It is LIBEXEC_PATH unless main() sets another one
		// before any thread is started (see RunMode::resolveLibexecPath for when that is allowed).
		inline std::string& libexecPathStorage() {
			static std::string path = LIBEXEC_PATH;
			return path;
		};

		inline const std::string& libexecPath() {
			return libexecPathStorage();
		};

		// Package layout selects the ordinary loader only. It does not establish
		// a source-bound loader for managed execution.
		inline std::string& packagedMldrPath() {
			static std::string path;
			return path;
		};

		inline void setLibexecPath(std::string path, std::string loader = {}) {
			libexecPathStorage() = std::move(path);
			packagedMldrPath() = std::move(loader);
		};

		// Optional source-bound native loader supplied by trusted startup
		// before any thread is started. Keep its location independent of the
		// system-image root, which also selects other installation resources.
		// This setter is internal startup configuration, never guest input.
		inline std::string& mldrPathOverrideStorage() {
			static std::string path;
			return path;
		};

		inline void setMldrPath(std::string path) {
			mldrPathOverrideStorage() = std::move(path);
		};

		inline bool hasMldrPathOverride() {
			return !mldrPathOverrideStorage().empty();
		};

		inline std::string defaultMldrPath() {
			if (hasMldrPathOverride()) return mldrPathOverrideStorage();
			if (!packagedMldrPath().empty()) return packagedMldrPath();
			return libexecPath() + "/usr/libexec/darling/mldr";
		};

		// this would actually probably be better as a workqueue construction parameter
		constexpr bool singleThreadedWorkQueue = DSERVER_SINGLE_THREADED;
	};
};

#endif // _DARLINGSERVER_CONFIG_HPP_
