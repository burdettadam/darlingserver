/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _DARLINGSERVER_REGISTRY_HPP_
#define _DARLINGSERVER_REGISTRY_HPP_

#include <limits>
#include <vector>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <shared_mutex>
#include <optional>
#include <functional>
#include <array>
#include <tuple>
#include <stdexcept>
#include <unordered_set>
#include <condition_variable>

#include <sys/types.h>

#include <darlingserver/message.hpp>

namespace DarlingServer {
	// for our purposes, a simple uint64_t is good enough
	using EternalID = uint64_t;
	static constexpr EternalID EternalIDInvalid = std::numeric_limits<EternalID>::max();

	template<class Entry>
	class Registry {
	private:
		std::unordered_map<typename Entry::ID, std::shared_ptr<Entry>> _map;
		std::unordered_map<typename Entry::NSID, std::shared_ptr<Entry>> _nsmap;
		std::unordered_map<EternalID, std::shared_ptr<Entry>> _emap;
		// this is only accessed with the lock held, so no need for atomics
		uint64_t _eternalCounter = 0;
		mutable std::shared_mutex _rwlock;
		std::unordered_set<typename Entry::ID> _pendingIDs;
		std::unordered_set<typename Entry::NSID> _pendingNSIDs;
		std::condition_variable_any _pendingChanged;

		// sometimes, the factory used with registerIfAbsent needs to be able to look up other entries
		// (and the factory is called with the lock held, so trying to acquire the lock again would be a deadlock)
		struct FactoryScope;
		static thread_local const FactoryScope* _factoryScope;
		struct FactoryScope {
			const Registry* registry;
			const FactoryScope* previous;
			explicit FactoryScope(const Registry* owner): registry(owner), previous(_factoryScope) {
				_factoryScope = this;
			}
			~FactoryScope() { _factoryScope = previous; }
			FactoryScope(const FactoryScope&) = delete;
			FactoryScope& operator=(const FactoryScope&) = delete;
		};

		bool _factoryOwnsLock() const {
			for (auto scope = _factoryScope; scope; scope = scope->previous) {
				if (scope->registry == this) return true;
			}
			return false;
		}

		using RetiredEntries = std::array<std::shared_ptr<Entry>, 3>;
		using BeforePublication = std::function<void(const std::shared_ptr<Entry>&, EternalID)>;
		void _publishEntry(const std::shared_ptr<Entry>& entry, RetiredEntries& retired,
			const BeforePublication& beforePublication = {},
			std::optional<EternalID> preparedIdentity = std::nullopt) {
			if (!preparedIdentity && _eternalCounter == EternalIDInvalid)
				throw std::overflow_error("Registry eternal IDs exhausted");
			const EternalID reservedID = preparedIdentity ? *preparedIdentity : _eternalCounter;
			auto byID = _map.end();
			auto byNSID = _nsmap.end();
			auto byEternalID = _emap.end();
			bool addedID = false, addedNSID = false, addedEternalID = false;
			try {
				// Prepare every potentially allocating slot before changing an old
				// value or the entry's identity. No lookup can observe these empty
				// slots while the caller holds the registry's exclusive lock.
				std::tie(byID, addedID) = _map.try_emplace(entry->id(), nullptr);
				std::tie(byNSID, addedNSID) = _nsmap.try_emplace(entry->nsid(), nullptr);
				std::tie(byEternalID, addedEternalID) = _emap.try_emplace(reservedID, nullptr);
				if (beforePublication) {
					// Initialization may need parent lookups in this same registry.
					// Once handed to initialization, an ID must not be reused even
					// if an unpublished native context survives asynchronous rollback.
					if (!preparedIdentity) ++_eternalCounter;
					FactoryScope initialization(this);
					beforePublication(entry, reservedID);
				}
			} catch (...) {
				if (addedEternalID) _emap.erase(byEternalID);
				if (addedNSID) _nsmap.erase(byNSID);
				if (addedID) _map.erase(byID);
				throw;
			}

			// Process and Thread identity setters are scalar assignments. The
			// remaining pointer moves/copies cannot allocate. Keep any displaced
			// owners alive until the caller has released the registry lock.
			entry->_setEternalID(reservedID);
			if (!beforePublication && !preparedIdentity) ++_eternalCounter;
			retired = {std::move(byID->second), std::move(byNSID->second), std::move(byEternalID->second)};
			byID->second = entry;
			byNSID->second = entry;
			byEternalID->second = entry;
		}

	public:
		using ID = typename Entry::ID;
		using NSID = typename Entry::NSID;

		// Reserve identity and both names while lengthy, fallible preparation runs
		// without the registry lock. The entry remains invisible until commit.
		std::shared_ptr<Entry> registerPreparedIfAbsent(NSID nsid,
			std::function<std::shared_ptr<Entry>()> entryFactory,
			BeforePublication prepareOutsideLock) {
			std::shared_ptr<Entry> entry;
			EternalID reservedID;
			{
				std::unique_lock lock(_rwlock);
				for (;;) {
					_pendingChanged.wait(lock, [&] { return !_pendingNSIDs.count(nsid); });
					if (auto it = _nsmap.find(nsid); it != _nsmap.end()) return it->second;
					{
						FactoryScope scope(this);
						entry = entryFactory();
					}
					if (!entry) return nullptr;
					if (!_pendingIDs.count(entry->id())) break;
					_pendingChanged.wait(lock, [&] { return !_pendingIDs.count(entry->id()); });
				}
				if (_map.count(entry->id()) || _nsmap.count(entry->nsid())) return nullptr;
				if (_eternalCounter == EternalIDInvalid) throw std::overflow_error("Registry eternal IDs exhausted");
				_pendingIDs.insert(entry->id());
				try { _pendingNSIDs.insert(entry->nsid()); }
				catch (...) { _pendingIDs.erase(entry->id()); throw; }
				reservedID = _eternalCounter;
				bool idAdded = false, nsidAdded = false, eternalAdded = false;
				try {
					idAdded = _map.try_emplace(entry->id(), nullptr).second;
					nsidAdded = _nsmap.try_emplace(entry->nsid(), nullptr).second;
					eternalAdded = _emap.try_emplace(reservedID, nullptr).second;
					if (!idAdded || !nsidAdded || !eternalAdded)
						throw std::runtime_error("Prepared registry slot collision");
					++_eternalCounter;
				} catch (...) {
					if (eternalAdded) _emap.erase(reservedID);
					if (nsidAdded) _nsmap.erase(entry->nsid());
					if (idAdded) _map.erase(entry->id());
					_pendingNSIDs.erase(entry->nsid());
					_pendingIDs.erase(entry->id());
					throw;
				}
			}
			auto clearPending = [&] {
				std::unique_lock lock(_rwlock);
				_map.erase(entry->id());
				_nsmap.erase(entry->nsid());
				_emap.erase(reservedID);
				_pendingIDs.erase(entry->id());
				_pendingNSIDs.erase(entry->nsid());
				lock.unlock();
				_pendingChanged.notify_all();
			};
			try {
				prepareOutsideLock(entry, reservedID);
				std::unique_lock lock(_rwlock);
				auto idSlot = _map.find(entry->id());
				auto nsidSlot = _nsmap.find(entry->nsid());
				auto eternalSlot = _emap.find(reservedID);
				if (idSlot == _map.end() || nsidSlot == _nsmap.end() || eternalSlot == _emap.end() ||
					idSlot->second || nsidSlot->second || eternalSlot->second)
					throw std::runtime_error("Prepared registry slot was replaced");
				entry->_setEternalID(reservedID);
				idSlot->second = entry;
				nsidSlot->second = entry;
				eternalSlot->second = entry;
				_pendingIDs.erase(entry->id());
				_pendingNSIDs.erase(entry->nsid());
				lock.unlock();
				_pendingChanged.notify_all();
				return entry;
			} catch (...) { clearPending(); throw; }
		}

		std::shared_ptr<Entry> registerIfAbsent(NSID nsid, std::function<std::shared_ptr<Entry>()> entryFactory,
			BeforePublication beforePublication = {}) {
			std::shared_ptr<Entry> entry;
			RetiredEntries retired;
			std::unique_lock lock(_rwlock);
			bool waitedForID = false;
			for (;;) {
				_pendingChanged.wait(lock, [&] { return !_pendingNSIDs.count(nsid); });
				if (auto it = _nsmap.find(nsid); it != _nsmap.end()) return it->second;
				{
					FactoryScope registration(this);
					entry = entryFactory();
				}
				if (!entry) return nullptr;
				if (waitedForID && _map.count(entry->id())) return nullptr;
				if (!_pendingIDs.count(entry->id())) break;
				_pendingChanged.wait(lock, [&] { return !_pendingIDs.count(entry->id()); });
				waitedForID = true;
				// The pending owner may have published while this lock was
				// released. Repeat the namespace lookup and factory selection.
			}

			_publishEntry(entry, retired, beforePublication);

			return entry;
		};

		bool registerEntry(std::shared_ptr<Entry> entry, bool replace = false) {
			RetiredEntries retired;
			std::unique_lock lock(_rwlock);

			if (_pendingIDs.count(entry->id()) || _pendingNSIDs.count(entry->nsid()) ||
				(!replace && (_map.find(entry->id()) != _map.end() || _nsmap.find(entry->nsid()) != _nsmap.end()))) {
				return false;
			}

			_publishEntry(entry, retired);
			return true;
		};

		bool unregisterEntryByID(ID id) {
			std::unique_lock lock(_rwlock);

			auto it = _map.find(id);

			if (it == _map.end() || !it->second) {
				return false;
			}

			std::shared_ptr<Entry> entry = (*it).second;
			auto it2 = _nsmap.find(entry->nsid());

			if (it2 == _nsmap.end() || !it2->second) {
				return false;
			}

			auto it3 = _emap.find(entry->eternalID());

			if (it3 == _emap.end() || !it3->second) {
				return false;
			}

			_map.erase(it);
			_nsmap.erase(it2);
			_emap.erase(it3);
			return true;
		};

		bool unregisterEntryByNSID(NSID nsid) {
			std::unique_lock lock(_rwlock);

			auto it2 = _nsmap.find(nsid);

			if (it2 == _nsmap.end() || !it2->second) {
				return false;
			}

			std::shared_ptr<Entry> entry = (*it2).second;
			auto it = _map.find(entry->id());

			if (it == _map.end()) {
				return false;
			}

			auto it3 = _emap.find(entry->eternalID());

			if (it3 == _emap.end() || !it3->second) {
				return false;
			}

			_map.erase(it);
			_nsmap.erase(it2);
			_emap.erase(it3);
			return true;
		};

		bool unregistryEntryByEternalID(EternalID eid) {
			std::unique_lock lock(_rwlock);

			auto it3 = _emap.find(eid);

			if (it3 == _emap.end() || !it3->second) {
				return false;
			}

			std::shared_ptr<Entry> entry = (*it3).second;
			auto it2 = _nsmap.find(entry->nsid());

			if (it2 == _nsmap.end() || !it2->second) {
				return false;
			}

			auto it = _map.find(entry->id());

			if (it == _map.end()) {
				return false;
			}

			_map.erase(it);
			_nsmap.erase(it2);
			_emap.erase(it3);
			return true;
		};

		/**
		 * Unregisters the given entry from this Registry.
		 *
		 * This is the recommended method for unregistering entries as it will
		 * actually compare pointers to ensure the entry being unregistered is
		 * the same as the one currently registered with the same IDs.
		 */
		bool unregisterEntry(std::shared_ptr<Entry> entry) {
			std::unique_lock lock(_rwlock);

			auto it = _map.find(entry->id());
			auto it2 = _nsmap.find(entry->nsid());
			auto it3 = _emap.find(entry->eternalID());

			if (it == _map.end() || it2 == _nsmap.end() || it3 == _emap.end()) {
				return false;
			}

			// note that we *want* pointer-to-pointer comparison
			if ((*it).second != entry || (*it2).second != entry || (*it3).second != entry) {
				return false;
			}

			_map.erase(it);
			_nsmap.erase(it2);
			_emap.erase(it3);
			return true;
		};

		std::optional<std::shared_ptr<Entry>> lookupEntryByID(ID id) {
			std::shared_lock lock(_rwlock, std::defer_lock);

			if (!_factoryOwnsLock()) {
				lock.lock();
			}

			auto it = _map.find(id);
			if (it == _map.end() || !it->second) {
				return std::nullopt;
			}

			return (*it).second;
		};

		std::optional<std::shared_ptr<Entry>> lookupEntryByNSID(ID nsid) {
			std::shared_lock lock(_rwlock, std::defer_lock);

			if (!_factoryOwnsLock()) {
				lock.lock();
			}

			auto it2 = _nsmap.find(nsid);
			if (it2 == _nsmap.end() || !it2->second) {
				return std::nullopt;
			}

			return (*it2).second;
		};

		std::optional<std::shared_ptr<Entry>> lookupEntryByEternalID(EternalID eid) {
			std::shared_lock lock(_rwlock, std::defer_lock);

			if (!_factoryOwnsLock()) {
				lock.lock();
			}

			auto it3 = _emap.find(eid);
			if (it3 == _emap.end() || !it3->second) {
				return std::nullopt;
			}

			return (*it3).second;
		};

		std::vector<std::shared_ptr<Entry>> copyEntries() {
			std::shared_lock lock(_rwlock, std::defer_lock);
			if (!_factoryOwnsLock()) lock.lock();
			std::vector<std::shared_ptr<Entry>> entries;

			for (const auto& [eid, entry]: _emap) {
				if (entry) entries.push_back(entry);
			}

			return entries;
		};

		/**
		 * Locks the registry, preventing new entries from being added and old ones from being removed.
		 *
		 * This should be used very sparingly; you almost certainly don't want to use this.
		 * The primary use case for this is preventing an entry from being removed while it is being used
		 * in a situation where taking its shared_ptr is not possible.
		 *
		 * Every call to this method MUST be balanced with a call to unlock().
		 */
		void lock() const {
			_rwlock.lock();
		};

		void unlock() const {
			_rwlock.unlock();
		};

		using ScopedLock = std::unique_lock<std::shared_mutex>;

		/**
		 * Locks the registry like lock(), but employs the RAII idiom to automatically unlock it at the end of the scope.
		 *
		 * Scoped locks can also be manually unlocked earlier.
		 */
		ScopedLock scopedLock() const {
			return ScopedLock(_rwlock);
		};

		size_t size() const {
			std::shared_lock lock(_rwlock, std::defer_lock);
			if (_factoryOwnsLock()) {
				size_t result = 0;
				for (const auto& [id, entry]: _map) if (entry) ++result;
				return result;
			}
			lock.lock();
			size_t result = 0;
			for (const auto& [id, entry]: _map) if (entry) ++result;
			return result;
		};
	};
};

template<class T>
thread_local const typename DarlingServer::Registry<T>::FactoryScope* DarlingServer::Registry<T>::_factoryScope = nullptr;

#include <darlingserver/process.hpp>
#include <darlingserver/thread.hpp>

namespace DarlingServer {
	Registry<Process>& processRegistry();
	Registry<Thread>& threadRegistry();
};

#endif // _DARLINGSERVER_REGISTRY_HPP_
