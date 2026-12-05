#pragma once
#include <darlingserver/monitor.hpp>
#include <cstdlib>
#include <stdexcept>

namespace DarlingServer {
class Server {
public:
	static Server& sharedInstance() {
		throw std::logic_error("ordinary Process fixture has no selected Server owner");
	}
	void addMonitor(std::shared_ptr<Monitor>) { std::abort(); }
	void retireMonitor(std::shared_ptr<Monitor>) noexcept { std::abort(); }
};
}
