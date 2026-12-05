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

#ifndef _DARLINGSERVER_SERVER_HPP_
#define _DARLINGSERVER_SERVER_HPP_

#include <string>
#include <sys/epoll.h>
#include <thread>

#include <darlingserver/message.hpp>
#include <darlingserver/workers.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/utility.hpp>
#include <darlingserver/monitor.hpp>
#include <darlingserver/startup-directories.hpp>
#include <darlingserver/guest-metadata.hpp>
#include <darlingserver/startup-filesystem.hpp>

namespace DarlingServer {
	// NOTE: server instances MUST be created with `new` rather than as a normal local/stack variable
	class Server {
		friend class Monitor;

	private:
		int _listenerSocket;
		std::string _prefix;
		StartupFilesystem _startupFilesystem;
		std::string _socketPath;
		int _epollFD;
		MessageQueue _inbox;
		MessageQueue _outbox;
		WorkQueue<std::shared_ptr<Thread>> _workQueue;
		bool _canRead = false;
		bool _canWrite = true;
		int _wakeupFD;
		bool _wakeupArmed = true;
		int _timerFD;
		uint64_t _currentTimerDeadline = 0;
		std::mutex _timerLock;
		std::vector<std::shared_ptr<Monitor>> _monitors;
		std::vector<std::shared_ptr<Monitor>> _monitorsWaitingToDie;
		std::mutex _monitorsLock;

		void _worker(std::shared_ptr<Thread> thread);

		friend struct ::DTapeHooks;

	public:
		Server(std::string prefix, Filesystem::StartupDirectories startupDirectories,
			StartupProtectedGeneration&& protectedGeneration = {}, StartupComposefsGeneration&& composefsGeneration = {},
			const StartupComposefsChild* startupChild = nullptr);
		~Server();

		Server(const Server&) = delete;
		Server& operator=(const Server&) = delete;
		Server(Server&&) = delete;
		Server& operator=(Server&&) = delete;

		void start();

		void monitorProcess(std::shared_ptr<Process> process);

		std::string prefix() const;
		const Filesystem::StartupDirectories& startupDirectories() const;
		const Filesystem::InstallationDeclarations& installationDeclarations() const;
		int protectedGeneration(const Filesystem::ProtectedGeneration*& output) const;
		const StartupFilesystem& startupFilesystem() const noexcept;
		int attachStartupFilesystem(const std::shared_ptr<Thread>& thread);

		static Server& sharedInstance();

		void scheduleThread(std::shared_ptr<Thread> thread);
		using PreparedThread = WorkQueue<std::shared_ptr<Thread>>::PreparedItem;
		std::shared_ptr<PreparedThread> prepareThread(std::shared_ptr<Thread> thread);
		std::shared_ptr<PreparedThread> prepareThreadWake(std::shared_ptr<Thread> thread);
		void postThreadWake(const std::shared_ptr<PreparedThread>& wake) noexcept;

		void addMonitor(std::shared_ptr<Monitor> monitor);
		void removeMonitor(std::shared_ptr<Monitor> monitor);
		// RAII retirement after native Process/Thread locks have been released.
		// Unexpected native removal failure is fatal; keeping an authority
		// reader alive after its Process retired is not a successful cleanup.
		void retireMonitor(std::shared_ptr<Monitor> monitor) noexcept;

		void sendMessage(Message&& message);
	};
};

#endif // _DARLINGSERVER_SERVER_HPP_
