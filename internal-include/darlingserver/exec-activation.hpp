// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <darlingserver/blocking-work.hpp>
#include <cerrno>

namespace DarlingServer {
// One gate per supervisor, independent of the Process's replaceable callback
// domains. A failed preparation is retryable. A committed attempt is spent
// even if the process dies before the publication callback returns.
class ExecActivation final {
	enum class State { Idle, Preparing, Committed };
public:
	class Gate final {
		friend class ExecActivation;
		mutable std::atomic<State> _state{State::Idle};
	public:
		const bool requiresRepairStop;
		explicit Gate(bool supervised = false) : requiresRepairStop(supervised) {}
	};
private:
	std::shared_ptr<const Gate> _gate;
	BlockingCancellationDomain::Pause _image, _attempt;
public:
	ExecActivation() = default;
	ExecActivation(const ExecActivation&) = delete;
	ExecActivation& operator=(const ExecActivation&) = delete;
	~ExecActivation() { finish(false); }

	template<class Supervisor>
	int begin(const std::shared_ptr<Supervisor>& supervisor, const std::shared_ptr<const BlockingCancellationDomain>& image,
		const std::shared_ptr<const BlockingCancellationDomain>& attempt) noexcept {
		if (_gate) return -EBUSY;
		if (!supervisor || !image || !attempt) return -ESTALE;
		const Gate& gate = supervisor->gate;
		State idle = State::Idle;
		if (!gate._state.compare_exchange_strong(idle, State::Preparing))
			return idle == State::Committed ? -ESTALE : -EBUSY;
		_gate = std::shared_ptr<const Gate>(supervisor, &gate);
		if (_image.acquire(image) && _attempt.acquire(attempt)) return 0;
		finish(false);
		return -EBUSY;
	}
	bool owns(const Gate& gate) const noexcept {
		return _gate.get() == &gate && gate._state.load() == State::Preparing;
	}
	bool holds(const Gate& gate, const std::shared_ptr<const BlockingCancellationDomain>& image,
		const std::shared_ptr<const BlockingCancellationDomain>& attempt) const noexcept {
		return owns(gate) && _image.holds(image) && _attempt.holds(attempt);
	}
	// A spent gate cannot authorize preparation, even while its owner
	// retains both pauses through publication.
	bool holdsPublication(const Gate& gate, const std::shared_ptr<const BlockingCancellationDomain>& image,
		const std::shared_ptr<const BlockingCancellationDomain>& attempt) const noexcept {
		return _gate.get() == &gate && gate._state.load() == State::Committed &&
			_image.holds(image) && _attempt.holds(attempt);
	}
	void committed() noexcept {
		if (!_gate || !owns(*_gate)) std::terminate();
		_gate->_state.store(State::Committed);
	}
	// A terminal publication has no successor callbacks. Keep both
	// domains closed on every exit, including a lost publication reply.
	void committedTerminal() noexcept {
		committed();
		_image.seal();
		_attempt.seal();
	}
	// Only the Process owner, after the publication exchange and the final
	// locked task/attempt checks, may open the replacement image to work.
	void finishPublication() noexcept {
		if (_gate && _gate->_state.load() == State::Committed) finish(true);
	}
private:
	void finish(bool acknowledged) noexcept {
		if (!_gate) return;
		if (_gate->_state.load() == State::Committed) {
			// A spent attempt cannot accept work. Without an acknowledgment
			// its image cannot either, even through a retained descendant.
			_attempt.seal();
			if (acknowledged) _image.release();
			else _image.seal();
		} else {
			_attempt.release();
			_image.release();
		}
		State pending = State::Preparing;
		_gate->_state.compare_exchange_strong(pending, State::Idle);
		_gate = nullptr;
	}
};
}
