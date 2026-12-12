#ifndef _DARLINGSERVER_NATIVE_CONTEXT_OWNERS_HPP_
#define _DARLINGSERVER_NATIVE_CONTEXT_OWNERS_HPP_

#include <exception>
#include <memory>
#include <utility>

namespace DarlingServer {
// A native context can survive replacement of the current Task/Thread. Keep
// its C++ callback recipient until that exact native object's disposal, without
// retaining the native object or waiting for any other context to complete.
// The recipient's native lock protects this list. Prepare entries before native
// acquisition; binding and detaching do not allocate. Destroy a detached entry
// only after releasing that lock, because it can own the last C++ reference.
template<class Native, class Context>
class NativeContextOwners {
public:
	struct Entry {
		const std::shared_ptr<Context> context;
		explicit Entry(std::shared_ptr<Context> owner) noexcept: context(std::move(owner)) {}
	private:
		friend class NativeContextOwners;
		Native* native = nullptr;
		std::unique_ptr<Entry> next;
	};
private:
	std::unique_ptr<Entry> _head;
public:
	// A predecessor may already have been registered as a previous candidate.
	// In that case leave the unused prepared owner with the caller so its
	// destruction still occurs outside the native lock.
	void bind(std::unique_ptr<Entry>& prepared, Native* native) noexcept {
		if (!native || !prepared || !prepared->context || prepared->native) std::terminate();
		for (auto* entry = _head.get(); entry; entry = entry->next.get()) {
			if (entry->native == native) return;
		}
		prepared->native = native;
		prepared->next = std::move(_head);
		_head = std::move(prepared);
	}
	std::unique_ptr<Entry> detach(Native* native) noexcept {
		for (auto* slot = &_head; *slot; slot = &(*slot)->next) {
			if ((*slot)->native != native) continue;
			auto entry = std::move(*slot);
			*slot = std::move(entry->next);
			return entry;
		}
		return {};
	}
};
}
#endif
