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

// Private Process implementation, included by process.cpp.
int DarlingServer::Process::notifyCheckin(Architecture architecture, bool isFork, bool fromMainThread) {
	{
		std::unique_lock lock(_rwlock);
		if (_dead) return -ESRCH;
		// Initial/fork/thread registration cannot select a pending managed
		// exec. A matched replacement must carry its exact attempt identity.
		if ((isFork || fromMainThread) &&
			(!_pendingExecAttempts.empty() || _activeExecAttempt != 0)) return -EPROTO;
		if (isFork) {
			if (!fromMainThread || _forkCheckinState == ForkCheckinState::NotForkChild) return -EPROTO;
			if (_forkCheckinState == ForkCheckinState::Complete) return 0;
			// Consume the constructor-bound transition before releasing the lock.
			// Duplicate or concurrent requests must not wake a later fork waiter.
			_forkCheckinState = ForkCheckinState::Complete;
		}
	}
	if (isFork) {
		// only a fork child's check-in: its parent waits in fork() for exactly this one. a check-in
		// from an exec'd image whose exec has not been reported yet must not wake the parent, or the
		// parent's next fork() returns before that child has checked in and inherited its ports.
		// notify the parent process (if we have one) that we've arrived
		if (auto parent = _parentProcess.lock()) {
			// when the forking process was gone, the process above is only the reaper that inherited this child;
			// it did not fork it and does not wait for it, so it must not be woken for it (its next fork() would
			// return before that child has checked in and inherited its ports)
			if (!_forkParentGone) {
				{
					// the parent may have died (or be dying) before we checked in;
					// its fork-wait semaphore is gone then and there's no one left to wake up
					std::shared_lock parentLock(parent->_rwlock);
					// A delayed child belongs to the old task's waiter. Never
					// leave a credit for the next fork after a parent exec.
					if (!_ordinaryForkOperation && parent->_dtapeForkWaitSemaphore &&
						parent->_forkWaitGeneration == _forkParentWaitGeneration) {
						dtape_semaphore_up(parent->_dtapeForkWaitSemaphore);
					}
				}
				parent->_notifyListeningKqchannels(NOTE_FORK, nsid());
			}
		}
	}
	return 0;
};

bool DarlingServer::Process::waitForChildAfterFork() {
	// this function is always called within a microthread
	return dtape_semaphore_down_simple(_dtapeForkWaitSemaphore);
};
