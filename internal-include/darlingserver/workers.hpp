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

#ifndef _DARLINGSERVER_WORKERS_HPP_
#define _DARLINGSERVER_WORKERS_HPP_

#include <queue>
#include <functional>
#include <thread>
#include <vector>
#include <mutex>
#include <condition_variable>
#include <unordered_map>
#include <chrono>
#include <optional>
#include <memory>
#include <type_traits>

#include <darlingserver/config.hpp>

namespace DarlingServer {
	template<class WorkItem>
	class WorkQueue {
	public:
		// A reusable slot for work whose wakeup must not allocate. The queue
		// keeps a shared owner while the slot is pending; repeated wakeups of
		// that same slot coalesce until a worker takes it.
		class PreparedItem {
			friend class WorkQueue;
			WorkQueue* const _owner;
			const WorkItem _item;
			std::shared_ptr<PreparedItem> _next;
			bool _queued = false;
			PreparedItem(WorkQueue* owner, WorkItem item): _owner(owner), _item(std::move(item)) {}
		public:
			PreparedItem(const PreparedItem&) = delete;
			PreparedItem& operator=(const PreparedItem&) = delete;
		};

	private:
		std::mutex _queueMutex;
		std::queue<WorkItem> _workItems;
		std::shared_ptr<PreparedItem> _preparedHead;
		std::shared_ptr<PreparedItem> _preparedTail;
		std::function<void(WorkItem)> _workerFunction;
		std::unordered_map<std::thread::id, std::thread> _workerThreads;
		size_t _threadsAvailable = 0;
		std::condition_variable _cv;
		bool _dying = false;
		bool _inlineActive = false;
		bool _preferPrepared = true;

		bool _hasWork() const { return _preparedHead || !_workItems.empty(); }
		WorkItem _takeWork() {
			// Both lanes must make progress even if a prepared callback keeps
			// reposting itself. Alternate while both have work; preserve FIFO
			// within each lane without allocating an ordinary queue node.
			if (_preparedHead && (_workItems.empty() || _preferPrepared)) {
				_preferPrepared = false;
				auto slot = std::move(_preparedHead);
				_preparedHead = std::move(slot->_next);
				if (!_preparedHead) _preparedTail.reset();
				slot->_queued = false;
				return slot->_item;
			}
			_preferPrepared = true;
			auto item = std::move(_workItems.front());
			_workItems.pop();
			return item;
		}
		bool _unlimitedThreads = false;

		static constexpr unsigned int minimumThreads() {
			return (Config::singleThreadedWorkQueue) ? 1 : 2;
		};

		static unsigned int maximumThreads() {
			if (!Config::singleThreadedWorkQueue) {
				unsigned int hw = std::thread::hardware_concurrency();
				if (hw > 0 && hw > minimumThreads()) {
					// we used to take the main thread into account by doing `hw - 1`,
					// but we no longer do that because the main thread is going to be sleeping most of the time.
					// therefore, it makes sense to create as many worker threads as there are CPUs/cores.
					return hw;
				}
			}

			return minimumThreads();
		};

		static constexpr std::chrono::seconds temporaryWorkerWaitPeriod() {
			return std::chrono::seconds(15);
		};

		void worker(bool permanent) {
			std::optional<WorkItem> workItem = std::nullopt;
			std::unique_lock lock(_queueMutex, std::defer_lock);

			while (true) {
				// acquire the lock for the condition variable
				lock.lock();

				// we're going to wait for work, so we're available
				++_threadsAvailable;

				bool waitResult;
				auto predicate = [&, this]() {
					// if we're dying, stop waiting
					if (_dying) {
						--_threadsAvailable;
						return true;
					}

					// if we have a work item ready, take it and stop waiting
					// (unless the work is currently being run inline; items queued meanwhile wait for it to finish)
					if (!_inlineActive && _hasWork()) {
						workItem = _takeWork();
						--_threadsAvailable;
						return true;
					}

					// otherwise, let's keep waiting
					return false;
				};

				if (permanent) {
					// permanent workers just wait until there's work available (or the queue is being destroyed)
					_cv.wait(lock, predicate);
					waitResult = true;
				} else {
					// temporary workers wait for a certain period of time for work; if there's no work available after that period, they die
					waitResult = _cv.wait_for(lock, temporaryWorkerWaitPeriod(), predicate);
				}

				// if the queue is being destroyed, let the thread die
				if (_dying) {
					return;
				}

				// if we failed to find any work items, let's die
				if (!waitResult) {
					auto thisThread = std::move(_workerThreads[std::this_thread::get_id()]);
					_workerThreads.erase(thisThread.get_id());
					thisThread.detach();
					return;
				}

				// drop the lock to perform the work
				lock.unlock();

				// perform the work
				_workerFunction(std::move(workItem.value()));
				workItem = std::nullopt;
			}
		};

	public:
		/**
		 * With `unlimitedThreads`, a temporary worker is started whenever no worker is free, however many there are
		 * already. This is for work that can wait for a long time (such as reading a file served by a guest process),
		 * where a limit would leave new work waiting behind work that is stuck.
		 */
		WorkQueue(std::function<void(WorkItem)> workerFunction, bool unlimitedThreads = false):
			_workerFunction(workerFunction),
			_unlimitedThreads(unlimitedThreads)
		{
			std::scoped_lock lock(_queueMutex);

			// start the permanent worker threads
			for (size_t i = 0; i < minimumThreads(); ++i) {
				std::thread worker = std::thread(&WorkQueue::worker, this, true);
				_workerThreads[worker.get_id()] = std::move(worker);
			}
		};
		~WorkQueue() {
			// tell all the threads that we're being destroyed
			std::unique_lock lock(_queueMutex);
			_dying = true;
			lock.unlock();
			_cv.notify_all();

			// now wait for all of the threads to die
			for (auto& [id, thread]: _workerThreads) {
				thread.join();
			}
		};

		WorkQueue(const WorkQueue&) = delete;
		WorkQueue& operator=(const WorkQueue&) = delete;
		WorkQueue(WorkQueue&&) = delete;
		WorkQueue& operator=(WorkQueue&&) = delete;

		std::shared_ptr<PreparedItem> prepare(WorkItem item) {
			static_assert(std::is_nothrow_copy_constructible_v<WorkItem>,
				"Prepared work must be copyable without allocation or exceptions");
			auto slot = std::shared_ptr<PreparedItem>(new PreparedItem(this, std::move(item)));
			if (_unlimitedThreads) {
				// Offloaded calls may block one another. Grow before admission so
				// pushPrepared remains allocation-free and cannot fail on release.
				std::scoped_lock lock(_queueMutex);
				if (!_dying && _threadsAvailable == 0) {
					// Reserve the map entry before constructing a joinable thread.
					auto entry = _workerThreads.try_emplace(std::thread::id{}).first;
					auto node = _workerThreads.extract(entry);
					node.mapped() = std::thread(&WorkQueue::worker, this, false);
					node.key() = node.mapped().get_id();
					_workerThreads.insert(std::move(node));
				}
			}
			return slot;
		}

		void pushPrepared(const std::shared_ptr<PreparedItem>& slot) noexcept {
			// A prepared slot belongs to this queue for its entire lifetime.
			// Queue shutdown is not a supported source of new wakeups.
			if (!slot || slot->_owner != this) std::terminate();
			{
				std::lock_guard lock(_queueMutex);
				if (_dying) std::terminate();
				if (slot->_queued) return;
				slot->_queued = true;
				if (_preparedTail) _preparedTail->_next = slot;
				else _preparedHead = slot;
				_preparedTail = slot;
			}
			// Permanent native workers already exist. This path never creates
			// a worker, a queue node, or a new shared_ptr control block.
			_cv.notify_one();
		}

		/**
		 * Runs the work item on the calling thread if a worker is idle and nothing is queued.
		 *
		 * Only available for the single-threaded work queue. While the item runs, workers don't take
		 * new items, so items are still processed one at a time, in order.
		 *
		 * @returns `true` if the item was run; `false` if the caller still has to push it.
		 */
		bool tryRunInline(WorkItem& workItem) {
			if (!Config::singleThreadedWorkQueue) {
				return false;
			}

			{
				std::scoped_lock lock(_queueMutex);
				if (_dying || _inlineActive || _hasWork() || _threadsAvailable < minimumThreads()) {
					return false;
				}
				_inlineActive = true;
			}

			_workerFunction(std::move(workItem));

			// items queued while we ran (e.g. a thread woken by this call) are run here too,
			// which spares a cross-thread wakeup on the way to the reply
			std::unique_lock lock(_queueMutex);
			while (_hasWork() && !_dying) {
				WorkItem next = _takeWork();
				lock.unlock();
				_workerFunction(std::move(next));
				lock.lock();
			}
			_inlineActive = false;
			bool pending = _hasWork();
			lock.unlock();

			if (pending) {
				_cv.notify_one();
			}

			return true;
		};

		void push(WorkItem workItem) {
			std::unique_lock lock(_queueMutex);
			_workItems.push(std::move(workItem));

			// an inline run hands the queue back to the workers when it finishes
			if (_inlineActive) {
				return;
			}

			// if there are no threads available to perform the work AND we have less than the
			// maximum number of worker threads currently active, spawn a temporary worker thread.
			if (_threadsAvailable == 0 && (_unlimitedThreads || _workerThreads.size() < maximumThreads())) {
				std::thread worker = std::thread(&WorkQueue::worker, this, false);
				_workerThreads[worker.get_id()] = std::move(worker);

				// note that we don't need to notify anyone in this case, since we want the new worker thread
				// to take care of the new work item (it's not a problem if another thread gets to it first, though).
			} else {
				// otherwise, notify one of the available threads that there's work available
				lock.unlock();
				_cv.notify_one();
			}
		};
	};
};

#endif // _DARLINGSERVER_WORKERS_HPP_
