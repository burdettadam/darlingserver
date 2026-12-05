#pragma once
// This ordinary Process fixture can never create a selected startup owner.
// Any monitor construction would mean the production admission guard failed.
// Real epoll registration/retirement is tested by monitor_registration_test.
#include <darlingserver/utility.hpp>
#include <functional>
#include <memory>
#include <stdexcept>

namespace DarlingServer {
class Monitor {
public:
	enum class Event: unsigned { HangUp = 1 };
	Monitor(std::shared_ptr<FD>, Event, bool, bool,
		std::function<void(std::shared_ptr<Monitor>, Event)>) {
		throw std::logic_error("ordinary Process fixture reached selected lease registration");
	}
};
inline Monitor::Event operator&(Monitor::Event a, Monitor::Event b) {
	return static_cast<Monitor::Event>(static_cast<unsigned>(a) & static_cast<unsigned>(b));
}
inline bool operator!(Monitor::Event value) { return static_cast<unsigned>(value) == 0; }
}
