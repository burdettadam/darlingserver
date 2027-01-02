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

#define _GNU_SOURCE 1
#include <darlingserver/launch-requirement.h>
#include <signal.h>
#include <darlingserver/call.hpp>
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
#include <darlingserver/supervisor-channel.hpp>
#endif
#include <algorithm>
#include <darlingserver/exec-transition.h>
#include <darlingserver/exec-routing.hpp>
#include <darlingserver/exec-startup.h>
#include <darlingserver/readonly-filesystem-protocol.h>
#include <darlingserver/recorded-regular-stat.h>
#include <darlingserver/filesystem-descriptor-lease.hpp>
#include <darlingserver/server.hpp>
#include <sys/uio.h>
#include <darlingserver/ordinary-fork.hpp>
#include <darlingserver/retained-image-memory.hpp>
#include <darlingserver/native-pidfd.hpp>
#include <darlingserver/exec-native-observers.hpp>
#include <darlingserver/rpc-ring.h>
#include <cstddef>
#include <cstring>
#include <atomic>
#include <cstdio>

#include <darlingserver/logging.hpp>
#include <darlingserver/duct-tape.h>
#include <darlingserver/config.hpp>
#include <sys/fcntl.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <darlingserver/mach-sq.h>
#include <darlingserver/rpc-ring-lane.hpp>
#include <darlingserver/kernel-control.hpp>
#include <darlingserver/necp.hpp>
#include <darlingserver/route-socket.hpp>
#include <darlingserver/kqchan.hpp>
#include <darlingserver/system-config.hpp>
#include <darlingserver/platform-identity.hpp>
#include <darlingserver/iosurface.hpp>
#include <darlingserver/code-signing.hpp>
#include <darlingserver/trust-store.hpp>
#include <darling-config.h>
#include <kern/cs_blobs.h>
#include <limits.h>
#include <endian.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <list>
#include <optional>
#include <map>
#include <mutex>
#include <sys/stat.h>
#include <algorithm>
#include <tuple>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#ifndef F_SEAL_FUTURE_WRITE
	#define F_SEAL_FUTURE_WRITE 0x0010 // Linux 5.1; older C libraries do not name it
#endif

static DarlingServer::Log callLog("calls");

DarlingServer::Log DarlingServer::Call::rpcReplyLog("replies");

std::shared_ptr<DarlingServer::Call> DarlingServer::Call::callFromMessage(Message&& requestMessage) {
	if (requestMessage.data().size() < sizeof(dserver_rpc_callhdr_t)) {
		throw std::invalid_argument("Message buffer was too small for call header");
	}

	dserver_rpc_callhdr_t* header = reinterpret_cast<dserver_rpc_callhdr_t*>(requestMessage.data().data());
	std::shared_ptr<Call> result = nullptr;
	std::shared_ptr<Process> process = nullptr;
	std::shared_ptr<Thread> thread = nullptr;

	static const uid_t serverUid = getuid();

	// first, make sure we know this call number
	switch (header->number) {
		case dserver_callnum_s2c:
		case dserver_callnum_push_reply:
		DSERVER_VALID_CALLNUM_CASES
			break;

		default: {
			if (requestMessage.uid() != serverUid) {
				throw std::invalid_argument("Invalid call number");
			}
			// a client built for a newer server: it gets an error for this call instead of waiting for ever
			Message reply(sizeof(dserver_rpc_replyhdr_t), 0);
			reply.setAddress(requestMessage.address());
			auto replyHeader = reinterpret_cast<dserver_rpc_replyhdr_t*>(reply.data().data());
			replyHeader->number = header->number;
			replyHeader->code = -ENOSYS;
			callLog.error() << "Unknown call number " << static_cast<uint32_t>(header->number) << " from PID " << requestMessage.pid() << ", answered with ENOSYS" << callLog.endLog;
			Server::sharedInstance().sendMessage(std::move(reply));
			return nullptr;
		}
	}

	if (requestMessage.uid() != serverUid) {
		throw std::runtime_error("System-reported message UID != darlingserver UID");
	}

	// Preserve the supported legacy sigprocess envelope before checking the
	// fixed body sizes. Resizing can invalidate the header pointer.
	if (header->number == dserver_callnum_sigprocess && requestMessage.data().size() == offsetof(dserver_rpc_call_sigprocess_t, body.exception_fault_address)) {
		requestMessage.data().resize(sizeof(dserver_rpc_call_sigprocess_t), 0);
		header = reinterpret_cast<dserver_rpc_callhdr_t*>(requestMessage.data().data());
	}

	uint32_t rpcRingOffer = 0;
	if (header->number == dserver_callnum_host_self_trap &&
		requestMessage.data().size() == sizeof(dserver_rpc_call_host_self_trap_t) + sizeof(dserver_rpc_ring_offer) &&
		requestMessage.descriptors().empty()) {
		dserver_rpc_ring_offer offer;
		memcpy(&offer, requestMessage.data().data() + sizeof(dserver_rpc_call_host_self_trap_t), sizeof(offer));
		if (offer.magic == DSERVER_RPC_RING_MAGIC &&
			(offer.version == DSERVER_RPC_RING_VERSION || offer.version == DSERVER_RPC_RING_FUTEX_VERSION))
			rpcRingOffer = offer.version;
	}

	// Registration reads checkin fields and may consume descriptors. Validate
	// every fixed request body before that or any existing thread is changed.
	// Reuse the generated call list so new calls receive the same check.
	#define CALL_CASE(_callName, _className) \
		case dserver_callnum_ ## _callName: { \
			if (requestMessage.data().size() < sizeof(dserver_rpc_call_ ## _callName ## _t)) { \
				throw std::invalid_argument("Message buffer was too small for dserver_call_" #_callName "_t"); \
			} \
		} break;

	switch (header->number) {
		case dserver_callnum_s2c:
			break;
		CALL_CASE(push_reply, unused)
		DSERVER_CONSTRUCT_CASES
		default:
			throw std::invalid_argument("Invalid call number");
	}

	#undef CALL_CASE

	// New bounded operations have exact bodies, canonical zero tails/padding,
	// and mandatory ancillary indices. Reject malformed envelopes before any
	// registry publication, reply-address update, or descriptor ownership move.
	if (dserver_rpc_is_bounded_call(header->number) &&
		!dserver_rpc_bounded_request_valid(header->number, requestMessage.data().data(),
			requestMessage.data().size(), requestMessage.descriptors().size())) {
		throw std::invalid_argument("Invalid bounded RPC request envelope");
	}
#if !defined(DARLING_TEST_FORK_BIRTH) && \
	(!defined(DARLING_COMPOSEFS_EXEC_SUPERVISOR) || !DARLING_COMPOSEFS_EXEC_SUPERVISOR)
	if (header->number == dserver_callnum_fork_checkin_selected)
		throw std::invalid_argument("Selected fork is disabled");
#endif

	if ((header->number & DSERVER_CALL_UNMANAGED_FLAG) == 0) {
		// now let's lookup (and possibly create) the process and thread making this call
		Process::PendingRegistration pendingProcess;
		auto correlated = header->number == dserver_callnum_fork_checkin ?
			reinterpret_cast<dserver_rpc_call_fork_checkin_t*>(header) : nullptr;
		auto selectedCorrelated = header->number == dserver_callnum_fork_checkin_selected ?
			reinterpret_cast<dserver_rpc_call_fork_checkin_selected_t*>(header) : nullptr;
		FD selectedReservation;
		bool preparedFork = false;
		try {
			auto createPending = [&]() {
				std::shared_ptr<Process> tmp = nullptr;

				FD lifetimePipe;
				bool forkChild = false;
				Process::NSID forkParentNSID = 0;

				if (header->number == dserver_callnum_checkin) {
					auto checkinCall = reinterpret_cast<dserver_rpc_call_checkin_t*>(header);
					if (checkinCall->body.lifetime_listener_pipe != -1) {
						lifetimePipe = FD(requestMessage.extractDescriptorAtIndex(checkinCall->body.lifetime_listener_pipe));
						checkinCall->body.lifetime_listener_pipe = -1;
					}
					forkChild = checkinCall->body.is_fork;
					forkParentNSID = checkinCall->body.parent_pid;
				} else if (correlated) {
					auto& args = correlated->body;
					forkChild = true;
					forkParentNSID = args.parent_pid;
					if (args.lifetime_listener_pipe != -1) {
						lifetimePipe = FD(requestMessage.extractDescriptorAtSlot(args.lifetime_listener_pipe));
						args.lifetime_listener_pipe = -1;
					}
					if (!args.operation || header->pid != header->tid) throw Process::ForkParentGone{};
				} else if (selectedCorrelated) {
					auto& args = selectedCorrelated->body;
					forkChild = true;
					forkParentNSID = args.parent_pid;
					selectedReservation = FD(requestMessage.extractDescriptorAtSlot(args.reservation_fd));
					args.reservation_fd = -1;
					if (args.lifetime_listener_pipe != -1) {
						lifetimePipe = FD(requestMessage.extractDescriptorAtSlot(args.lifetime_listener_pipe));
						args.lifetime_listener_pipe = -1;
					}
					if (!args.operation || header->pid != header->tid || selectedReservation.fd() < 0)
						throw Process::ForkParentGone{};
				}
				if (forkChild && forkParentNSID <= 0) throw Process::ForkParentGone{};

				try {
					pendingProcess = Process::prepare(requestMessage.pid(), header->pid, static_cast<Process::Architecture>(header->architecture), std::move(lifetimePipe), forkChild, forkParentNSID);
					tmp = pendingProcess.process();
				} catch (std::system_error e) {
					return tmp;
				}

				return tmp;
			};
			auto preparePending = [&](const std::shared_ptr<Process>& pending, EternalID reservedID) {
				// All registry map allocations have succeeded. Task initialization
				// caches the reserved identity before the monitor is installed, and
				// no allocating operation follows a successful monitor registration.
				try {
					if (selectedCorrelated && pending->_bindSelectedFork(pendingProcess,
						selectedCorrelated->body.operation, selectedReservation.fd()))
						throw Process::ForkParentGone{};
					pendingProcess.initialize(reservedID);
					if (selectedCorrelated) {
						std::vector<Filesystem::DevelopmentHandle> inherited;
						if (!pending->_selectedForkCompletion ||
							pending->installDevelopmentForkFilesystem(*pending->_selectedForkCompletion, inherited))
							throw Process::ForkParentGone{};
					}
					if (correlated && pending->_bindOrdinaryFork(correlated->body.operation))
						throw Process::ForkParentGone{};
					Server::sharedInstance().monitorProcess(pending);
					if (selectedCorrelated) {
						if (pending->_selectedForkCompletion->installed()) throw Process::ForkParentGone{};
						if (!pending->_selectedForkRecord || !pending->_selectedForkRecord->supervised) {
							pending->_selectedPreparedChannels.reset();
							pending->_selectedForkCompletion.reset();
						}
					}
					preparedFork = true;
				} catch (const std::system_error&) {
				if (selectedCorrelated) pending->_cancelSelectedPendingFork();
					if (correlated || selectedCorrelated) throw Process::ForkParentGone{};
					throw;
				} catch (...) {
					if (selectedCorrelated) pending->_cancelSelectedPendingFork();
					throw;
				}
			};
			process = selectedCorrelated ?
				processRegistry().registerPreparedIfAbsent(header->pid, createPending, preparePending) :
				processRegistry().registerIfAbsent(header->pid, createPending, preparePending);
			// The correlated envelope is valid only for a new main thread.
			if ((correlated || selectedCorrelated) && !preparedFork) throw Process::ForkParentGone{};
		} catch (const Process::ForkParentGone&) {
			// The registry rolled back the unpublished child. No Thread exists
			// to deliver a reply, so use the generated direct check-in reply.
			// The lifetime descriptor has already moved out of the message.
			if (correlated) {
				auto refused = std::make_shared<ForkCheckin>(nullptr, correlated, std::move(requestMessage));
				refused->sendBasicReply(-ESRCH);
				return nullptr;
			}
			if (selectedCorrelated) {
				auto refused = std::make_shared<ForkCheckinSelected>(nullptr, selectedCorrelated, std::move(requestMessage));
				refused->sendBasicReply(-ESRCH);
				return nullptr;
			}
			if (header->number != dserver_callnum_checkin) throw;
			auto checkin = reinterpret_cast<dserver_rpc_call_checkin_t*>(header);
			auto refused = std::make_shared<Checkin>(nullptr, checkin, std::move(requestMessage));
			refused->sendBasicReply(-ESRCH);
			return nullptr;
		}
		pendingProcess.commit();

		if (!process) {
			static std::atomic<uint64_t> unanswered_process{0};
			callLog.error() << "Received call from non-existent process? Its client gets no reply (" << ++unanswered_process << " so far)" << callLog.endLog;

			// ignore this call
			// TODO: instead of ignoring it, we should return a generic reply indicating `-ESRCH` or something like that.
			return nullptr;
		}

		// checked before thread registration so a rejected message cannot change a thread's reply address
		if (process->id() != requestMessage.pid()) {
			throw std::runtime_error("System-reported message PID != darlingserver-recorded PID");
		}

		Thread::PendingRegistration pendingThread;
		bool newThread = false;
		thread = threadRegistry().registerIfAbsent(header->tid, [&]() {
			std::shared_ptr<Thread> tmp = nullptr;

			void* stackHint = nullptr;

			if (header->number == dserver_callnum_checkin) {
				auto checkinCall = reinterpret_cast<dserver_rpc_call_checkin_t*>(header);
				stackHint = reinterpret_cast<void*>(checkinCall->body.stack_hint);
			} else if (correlated) {
				stackHint = reinterpret_cast<void*>(correlated->body.stack_hint);
			} else if (selectedCorrelated) {
				stackHint = reinterpret_cast<void*>(selectedCorrelated->body.stack_hint);
			} else if (header->number == dserver_callnum_exec_checkin) {
				auto checkinCall = reinterpret_cast<dserver_rpc_call_exec_checkin_t*>(header);
				stackHint = reinterpret_cast<void*>(checkinCall->body.stack_hint);
			}

			try {
				pendingThread = Thread::prepare(process, header->tid, stackHint);
				tmp = pendingThread.thread();
			} catch (std::system_error e) {
				return tmp;
			}

			tmp->setAddress(requestMessage.address());
			newThread = true;
			return tmp;
		}, [&](const std::shared_ptr<Thread>&, EternalID reservedID) {
			pendingThread.initialize(reservedID);
		});
		pendingThread.commit();

		if (thread && newThread && process->isDead()) {
			// the process died before the thread was registered with it, so its death did not reach the thread
			thread->notifyDead();
			return nullptr;
		}

		if (!thread) {
			if (correlated || selectedCorrelated) {
				// The waiting parent independently observes this child's exit.
				if (correlated) {
					auto refused = std::make_shared<ForkCheckin>(nullptr, correlated, std::move(requestMessage));
					refused->sendBasicReply(-ESRCH);
				} else {
					auto refused = std::make_shared<ForkCheckinSelected>(nullptr, selectedCorrelated, std::move(requestMessage));
					refused->sendBasicReply(-ESRCH);
				}
				return nullptr;
			}
			static std::atomic<uint64_t> unanswered_thread{0};
			callLog.error() << "Received call from non-existent thread? Its client gets no reply (" << ++unanswered_thread << " so far)" << callLog.endLog;

			// ignore this call
			// TODO: instead of ignoring it, we should return a generic reply indicating `-ESRCH` or something like that.
			return nullptr;
		}

		if (thread->process() != process) {
			throw std::runtime_error("Message TID belongs to a different process");
		}

		thread->setAddress(requestMessage.address());
	}

	if (callLog.enabled(Log::Type::Debug)) {
		auto pidString = (process) ? (std::to_string(process->id()) + " (" + std::to_string(process->nsid()) + ")") : (std::to_string(header->pid) + " (-1)");
		auto tidString = (thread) ? (std::to_string(thread->id()) + " (" + std::to_string(thread->nsid()) + ")") : (std::to_string(header->tid) + " (-1)");
		callLog.debug() << "Received call #" << header->number << " (" << dserver_callnum_to_string(header->number) << ") from PID " << pidString << ", TID " << tidString << callLog.endLog;
	}

	if (header->number == dserver_callnum_s2c) {
		// this is an S2C reply

		std::optional<Thread::S2CStaleCall> stale = std::nullopt;
		bool accepted = false;

		if (requestMessage.data().size() >= sizeof(dserver_s2c_replyhdr_t)) {
			const uint32_t sequence = reinterpret_cast<const dserver_s2c_replyhdr_t*>(requestMessage.data().data())->sequence;
			std::unique_lock lock(thread->_rwlock);

			if (thread->_s2cCallInFlight && !thread->_s2cReply && sequence == thread->_s2cSequence) {
				thread->_s2cReply = std::move(requestMessage);
				accepted = true;
			} else {
				// a call whose wait was interrupted; nobody is waiting for its reply any more
				auto& calls = thread->_s2cStaleCalls;
				auto it = std::find_if(calls.begin(), calls.end(), [&](const auto& call) { return call.sequence == sequence; });
				if (it != calls.end()) {
					stale = *it;
					calls.erase(it);
				}
			}
		}

		if (accepted) {
			dtape_semaphore_up(thread->_s2cReplySempahore);
		} else if (stale) {
			callLog.debug() << "Discarding reply to an abandoned S2C call" << callLog.endLog;
			if (stale->mappingLength > 0) {
				// nobody will use the memory the abandoned mmap call mapped; it is unmapped before the next S2C call
				thread->_s2cNoteStaleMapping(requestMessage, stale->mappingLength, stale->mappingReusable);
			}
			if (stale->usedInterrupt) {
				// the client's S2C interrupt handler is waiting for us to let it go
				dtape_semaphore_up(thread->_s2cInterruptExitSemaphore);
			}
		} else {
			// a misbehaving client can send a reply nobody asked for; dropping it is the only safe thing to do
			callLog.error() << "Received unexpected S2C reply; ignoring it" << callLog.endLog;
		}

		return nullptr;
	} else if (header->number == dserver_callnum_push_reply) {
		// this is a reply push
		// (used to send interrupted replies back to the server)

		auto pushReplyCall = reinterpret_cast<const dserver_rpc_call_push_reply_t*>(requestMessage.data().data());
		Message replyToSave(pushReplyCall->reply_size, 0);

		// extract the reply-push synchronization pipe
		// owned here so it is closed on every exit; the client is blocked on the read end and EOF releases it
		FD pipeDesc(requestMessage.extractDescriptorAtIndex(requestMessage.descriptors().size() - 1));
		char tmp = 1;

		if (!pipeDesc) {
			throw std::runtime_error("Failed to extract reply-push synchronization pipe");
		}

		if (!process->readMemory(pushReplyCall->reply, replyToSave.data().data(), pushReplyCall->reply_size)) {
			throw std::runtime_error("Failed to read client-pushed reply body");
		}

		replyToSave.replaceDescriptors(requestMessage.descriptors());
		requestMessage.replaceDescriptors({});

		replyToSave.setAddress(requestMessage.address());

		bool pending = false;
		{
			std::unique_lock lock(thread->_rwlock);
			// the client can push more than one reply: e.g. when a signal arrives while it waits for the reply to
			// interrupt_exit, the new interrupt_enter sees both that reply and the reply to the call the first signal
			// interrupted (sent after interrupt_exit). all of them are kept, in order.
			// the client pushes replies only while it waits for the reply to its latest interrupt_enter, so they belong to
			// that interrupt. if we haven't started handling it yet, keep them for it.
			if ((thread->_pendingCall && thread->_pendingCall->number() == Call::Number::InterruptEnter) || !thread->_pendingInterrupts.empty()) {
				// this means the client got interrupted after we had already sent a reply for the interrupted call,
				// the client saw this unexpected reply while waiting for interrupt_enter to respond and sent it back to us,
				// and we received both calls (interrupt_enter and push_reply) at the same time.
				// the interrupt_enter can also still be queued behind the call that sent the reply (see `Thread::setPendingCall`):
				// the call has replied, but the interrupt is only scheduled once the call's microthread returns. the reply must
				// not go to an interrupt that is already being handled: with none, it would be dropped (and the client would
				// wait for it forever); for a nested interrupt, it would only be sent once the outer interrupt exits.
				thread->_pendingSavedReplies.push_back(std::move(replyToSave));
				pending = true;
			} else {
				if (thread->_interrupts.empty()) {
					throw std::runtime_error("Client tried to push reply outside of interrupt");
				}
				thread->_interrupts.top().savedReplies.push_back(std::move(replyToSave));
			}
		}

		callLog.debug() << *thread << ": Saved client-pushed reply (" << (pending ? "pending" : "normal") << ")" << callLog.endLog;

		// write a byte to the pipe so the caller can continue
		write(pipeDesc.fd(), &tmp, sizeof(tmp));

		return nullptr;
	}

	// finally, let's construct the call class

	#define CALL_CASE(_callName, _className) \
		case dserver_callnum_ ## _callName: { \
			result = std::make_shared<_className>(thread, reinterpret_cast<dserver_rpc_call_ ## _callName ## _t*>(header), std::move(requestMessage)); \
		} break;

	switch (header->number) {
		DSERVER_CONSTRUCT_CASES

		default:
			throw std::invalid_argument("Invalid call number");
	}

	#undef CALL_CASE

	result->_rpcRingOffer = rpcRingOffer;

	if (thread) {
		try {
			thread->setPendingCall(result);
		} catch (const std::exception& ex) {
			// A competing call was rejected before it entered a thread slot. Reply -EAGAIN so the
			// guest can retry instead of unwinding to the server's top-level guard and dying.
			callLog.error() << "setPendingCall rejected call (number " << header->number
				<< "): " << ex.what() << "; replying -EAGAIN instead of dropping" << callLog.endLog;
			result->markArmingRefused();
			result->sendBasicReply(-EAGAIN);
			return nullptr;
		}
		return result;
	} else {
		Thread::kernelAsync([result]() {
			result->processCall();
		});
		return nullptr;
	}
};

bool DarlingServer::Call::submitRingRequest(const std::shared_ptr<Thread>& thread,
	const std::shared_ptr<RpcRingLane>& lane, dserver_rpc_callhdr_t header)
{
	auto process = thread->process();
	if (!process) {
		return false;
	}
	header.pid = process->nsid();
	header.tid = thread->nsid();
	header.architecture = static_cast<dserver_rpc_architecture_t>(process->architecture());

	std::shared_ptr<Call> call;
	switch (header.number) {
		case dserver_callnum_host_self_trap: {
			dserver_rpc_call_host_self_trap_t request{};
			request.header = header;
			call = std::make_shared<HostSelfTrap>(thread, &request, Message(0, 0));
			break;
		}
		case dserver_callnum_thread_self_trap: {
			dserver_rpc_call_thread_self_trap_t request{};
			request.header = header;
			call = std::make_shared<ThreadSelfTrap>(thread, &request, Message(0, 0));
			break;
		}
		default:
			return false;
	}
	call->_rpcRingReply = lane;
	if (!thread->armRingCall(call, lane)) {
		return false;
	}
	Server::sharedInstance().dispatchRingCall(thread);
	return true;
}

DarlingServer::Call::Call(std::shared_ptr<Thread> thread, Address replyAddress, dserver_rpc_callhdr_t* callHeader):
	_thread(thread),
	_replyAddress(replyAddress),
	_header(*callHeader)
	{};

DarlingServer::Call::~Call() {};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Call::thread() const {
	return _thread.lock();
};

void DarlingServer::Call::sendBasicReply(int resultCode) {
	throw std::runtime_error("This call cannot send a basic reply");
};

void DarlingServer::Call::sendBSDReply(int resultCode, uint32_t returnValue) {
	throw std::runtime_error("This call cannot send a BSD reply");
};

bool DarlingServer::Call::isXNUTrap() const {
	return false;
};

bool DarlingServer::Call::isBSDTrap() const {
	return false;
};

void DarlingServer::Call::_attachSupervisedForkReply(Message& reply, int resultCode) {
	if (!_supervisedForkReply) return;
	if (resultCode) { _supervisedForkReply->failed(); _supervisedForkReply.reset(); return; }
	auto receipt = _supervisedForkReply;
	reply.setSendNotificationCallback([receipt] { receipt->sent(); });
	reply.setSendFailureCallback([receipt](int) { receipt->failed(); });
	_supervisedForkReply.reset();
}

void DarlingServer::Call::sendReply(Message&& reply) {
	Server::sharedInstance().sendMessage(std::move(reply));
};

void DarlingServer::Call::publishFinalReply(Message&& reply) {
	sendReply(std::move(reply));
};

//
// call processing
//

/*
 *
 * A note about RPC wrappers:
 *
 * The auto-generated RPC wrappers provide both client-side wrappers as well as server-side wrappers.
 * The server-side wrappers automatically handle a few things like replies and descriptors.
 *
 * Replies:
 * The RPC wrappers provide a custom `_sendReply` method specific to each call class.
 * This method takes the result/status code as its first parameter followed by the return parameters
 * specified in the call interface. When a call is done processing, it simply calls `_sendReply` with the necessary
 * parameters and the RPC wrappers will take care of setting up the message and loading it onto the reply queue
 * for the server to send it out.
 *
 * Descriptors:
 * The RPC wrappers automatically handle ownership of descriptors, both incoming and outgoing.
 *
 * Incoming descriptors are extracted from the message and ownership is moved into the call instance.
 * The call processing code can use the descriptor however it likes while the call instance is still alive.
 * If it would like to move ownership out of the call instance, it can set the descriptor in the `_body` to `-1`.
 * Descriptors still left in the `_body` when the call instance is destroyed are automatically closed.
 *
 * Ownership of outgoing descriptors is passed into the reply message. In other words, when a descriptor
 * is given to `_sendReply`, the call instance loses ownership of that descriptor. If the call instance
 * would like to retain ownership, it should `dup()` the descriptor and pass the `dup()`ed descriptor to `_sendReply` instead.
 *
 */

void DarlingServer::Call::Checkin::processCall() {
	// the Call instance creation already took care of registering the process and thread.

	int code = 0;

	if (auto* thread = _thread.lock().get()) {
		// As in ExecCheckin, the scheduler owns the active Thread. Initial
		// capture may discard this stack, so pass its temporary owner onward
		// without keeping a Thread or Process reference in this Call frame.
		// Refusal still precedes consuming a fork check-in or waking its parent.
		code = Server::sharedInstance().attachStartupFilesystem(thread->shared_from_this());
		if (code == 0) {
			if (auto process = thread->process()) {
				code = process->notifyCheckin(static_cast<Process::Architecture>(_header.architecture),
					_body.is_fork, thread->nsid() == process->nsid());
			} else {
				code = -ESRCH;
			}
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

namespace DarlingServer {

int Process::_bindSelectedFork(const PendingRegistration& pending, uint64_t operation,
	int reservationDescriptor) {
	if (!operation || reservationDescriptor < 0 || pending._process.get() != this ||
		!pending._forkChild || pending._initializationAttempted || pending._committed) return -EINVAL;
	auto selected = processRegistry().lookupEntryByNSID(pending._forkParentNSID);
	auto parent = selected ? *selected : nullptr;
	if (!parent || parent.get() == this) return -ESRCH;
	auto supervisedStatus = [&](const SelectedForkChannels& record) -> int {
		if (!record.supervised || !record.lease || !record.lease->active() || !record.verifiedChild ||
			!record.parentCapture || !record.parentImage || !record.parentSnapshot || !record.parentFilesystem ||
			!(operation & (uint64_t{1} << 63)) || !parent->_ordinaryForks) return -ESTALE;
		if (int error = parent->_filesystemAdmissionStatusLocked()) return error;
		if (parent->_execPidfd != record.parentLifetime || parent->_imageMemory != record.parentImage ||
			parent->_replacementImageMemoryCapture != record.parentCapture ||
			parent->_developmentFilesystem != record.parentFilesystem ||
			parent->_dtapeTask != record.parentSnapshot->parentTask.get() ||
			record.parentSnapshot->parentProcess != parent || record.parentWork.threadIdentity != record.issuer ||
			!parent->_blockingImageWorkCurrentLocked(record.parentWork)) return -ESTALE;
		return 0;
	};
	SelectedForkChannels staged;
	{
		std::shared_lock lock(parent->_rwlock);
		auto it = parent->_selectedForkChannels.find(operation);
		if (it == parent->_selectedForkChannels.end() || !it->second.reservation ||
			!it->second.initial || !it->second.replacement) return -ESRCH;
		if (it->second.supervised) {
			if (int error = supervisedStatus(it->second)) return error;
		} else if (it->second.parentLifetime != parent->_pidfd) return -ESRCH;
		staged = it->second;
	}
	auto retireSelected = [parent, issuer = staged.issuer, operation](Process*) {
		std::unique_lock lock(parent->_rwlock);
		parent->_cancelSelectedForkChannels(issuer, operation);
	};
	// A provisional sender cannot retire another operation. The supervised
	// child owns rollback only after both native pins and its one-use claim match.
	std::unique_ptr<Process, decltype(retireSelected)> retire(staged.supervised ? nullptr : this, retireSelected);
	// A check-in lifetime listener can be a pipe. Birth identity always uses a
	// fresh kernel pidfd, as the ordinary fork binder does.
	FD observed(syscall(SYS_pidfd_open, id(), 0));
	if (observed.fd() < 0) return -errno;
	auto observedOwner = std::make_shared<FD>(std::move(observed));
#ifdef DARLING_TEST_FORK_BIRTH
	if (!staged.supervised && (!staged.birth || !staged.birth->matches(id(), observedOwner->fd()))) return -ESRCH;
#else
	if (!staged.supervised) return -EOPNOTSUPP;
#endif
	if (staged.supervised) {
		int actual = -1;
		if (int error = NativePidfd::query(observedOwner->fd(), actual, parent->id())) return error;
		if (actual != id()) return -ESTALE;
		if (int error = ExecNativeObservers::matchProcessPins(staged.verifiedChild->fd(), observedOwner->fd(), id()))
			return error;
	}
	if (!staged.reservation->matches(reservationDescriptor)) return -EPERM;
	auto consumed = staged.reservation->consume(reservationDescriptor, id(), false, pending._process);
	if (consumed.result != ForkReservation::ConsumeResult::Success) return -ESRCH;
	if (staged.supervised) {
		retire.reset(this);
		_selectedForkRecord = std::make_shared<const SelectedForkChannels>(staged);
	}
	FD initial(fcntl(staged.initial->fd(), F_DUPFD_CLOEXEC, 0));
	if (initial.fd() < 0) return -errno;
	FD replacement(fcntl(staged.replacement->fd(), F_DUPFD_CLOEXEC, 0));
	if (replacement.fd() < 0) return -errno;
	std::unique_ptr<const PreparedForkChannels> prepared;
	if (int error = _prepareForkChannels(pending, consumed.completion,
		std::move(initial), std::move(replacement), prepared, observedOwner)) return error;
	auto completionOwner = std::make_shared<ForkReservation::Completion>(std::move(consumed.completion));
	{
		std::unique_lock lock(parent->_rwlock);
		auto it = parent->_selectedForkChannels.find(operation);
		if (it == parent->_selectedForkChannels.end() || it->second.reservation != staged.reservation)
			return -ESTALE;
		if (staged.supervised) {
			const auto& current = it->second;
			if (int error = supervisedStatus(current)) return error;
			if (current.issuer != staged.issuer || current.initial != staged.initial || current.replacement != staged.replacement ||
				current.verifiedChild != staged.verifiedChild || current.parentCapture != staged.parentCapture ||
				current.parentImage != staged.parentImage || current.parentSnapshot != staged.parentSnapshot ||
				current.parentFilesystem != staged.parentFilesystem || current.lease != staged.lease) return -ESTALE;
			int actual = -1;
			if (int error = NativePidfd::query(observedOwner->fd(), actual, parent->id())) return error;
			if (actual != id()) return -ESTALE;
			if (int error = ExecNativeObservers::matchProcessPins(staged.verifiedChild->fd(), observedOwner->fd(), id()))
				return error;
			OrdinaryForks::Witness witness{};
			if (int error = witness.capture(observedOwner->fd(), observedOwner)) return error;
			if (int error = parent->_ordinaryForks->bind(operation, nsid(), witness)) return error;
			_ordinaryForkOperation = operation;
			_forkParentWaitGeneration = parent->_forkWaitGeneration;
		} else {
#ifdef DARLING_TEST_FORK_BIRTH
		if (!staged.birth->matches(id(), observedOwner->fd())) return -ESRCH;
		OrdinaryForks::Witness witness{};
		if (int error = witness.capture(observedOwner->fd(), observedOwner)) return error;
		if (!parent->_ordinaryForks || parent->_ordinaryForks->bind(operation, nsid(), witness))
			return -ESRCH;
		_ordinaryForkOperation = operation;
		_forkParentWaitGeneration = parent->_forkWaitGeneration;
#endif
		}
		parent->_selectedForkChannels.erase(it);
	}
	_selectedPreparedChannels = std::move(prepared);
	_selectedForkCompletion = std::move(completionOwner);
	_selectedForkParent = parent;
	_selectedForkIssuer = staged.issuer;
	return 0;
}

int Process::_bindOrdinaryFork(uint64_t operation) {
	auto parent = _parentProcess.lock();
	if (!parent || !operation) return -ESRCH;
	// The Process lifetime descriptor may be a pipe. Always obtain a real
	// pidfd for the kernel-reported child, independently of the wait RPC.
	FD child(syscall(SYS_pidfd_open, id(), 0));
	if (child.fd() < 0) return -errno;
	OrdinaryForks::Witness witness{};
	auto owner = std::make_shared<FD>(std::move(child));
	if (int error = witness.capture(owner->fd(), owner)) return error;
	std::unique_lock lock(parent->_rwlock);
	if (parent->_dead || parent->_forkWaitGeneration != _forkParentWaitGeneration ||
		!parent->_ordinaryForks || parent->_developmentFilesystem) return -ESRCH;
#ifdef DARLING_TEST_FORK_BIRTH
	if (!parent->_ordinaryForks->observedChild(operation, id(), owner->fd())) return -ESRCH;
#endif
	if (int error = parent->_ordinaryForks->bind(operation, nsid(), witness)) return error;
	_ordinaryForkOperation = operation;
	return 0;
}

void Call::ForkPrepare::processCall() {
	int code = -ESRCH;
	uint64_t operation = 0;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				// Decline unsupported kernels before creating an operation or a child.
				FD probe(syscall(SYS_pidfd_open, process->id(), 0));
				OrdinaryForks::Witness candidate{};
				code = probe.fd() < 0 ? -errno : candidate.capture(probe.fd(), process);
				std::unique_lock lock(process->_rwlock);
				if (!code) code = process->_filesystemAdmissionStatusLocked();
				if (!code && process->_developmentFilesystem) code = -EOPNOTSUPP;
				if (!code) {
					if (!process->_ordinaryForks) process->_ordinaryForks = std::make_shared<OrdinaryForks>();
					code = process->_ordinaryForks->prepare(thread->eternalID(), operation);
				}
#ifdef DARLING_TEST_FORK_BIRTH
				if (!code) {
					// Attach only to this registered, kernel-discovered caller while
					// it waits for our prepare reply. Never use a stack-hint guess.
					const auto issuer = thread->eternalID();
					const auto creator = thread->id();
					lock.unlock();
					std::shared_ptr<NativeForkBirth> birth;
					code = NativeForkBirth::arm(process->id(), creator, thread->_registeredCreator.fd(), birth);
					std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
					std::lock(lock, threadLock);
					if (!code) code = process->_filesystemAdmissionStatusLocked();
					if (!code && (!process->_ordinaryForks || process->_developmentFilesystem ||
						thread->id() != creator || !process->_filesystemThreadMatchesLocked(thread, issuer)))
						code = -ESRCH;
					if (!code) code = process->_ordinaryForks->arm(issuer, operation, birth);
					if (code && process->_ordinaryForks) process->_ordinaryForks->cancel(issuer, operation);
					threadLock.unlock();
					lock.unlock();
				}
#endif
			}
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	_sendReply(code, operation);
}

void Call::ForkPrepareSupervised::processCall() {
	int code = -ESRCH;
	uint64_t operation = 0;
	FD reservation;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->_prepareSupervisedFork(thread, operation, reservation);
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	_sendReply(code, operation, std::move(reservation));
}

void Call::ForkPrepareTerminal::processCall() {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
	int code = -ESRCH;
	uint64_t operation = 0;
	FD reservation;
	std::array<int, 3> slots{};
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->_prepareSupervisedFork(thread, operation, reservation, &slots);
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	_sendReply(code, operation, std::move(reservation), slots[0], slots[1], slots[2]);
#else
	_sendReply(-EOPNOTSUPP, 0, FD{}, 0, 0, 0);
#endif
}

void Call::ForkPrepareSelected::processCall() {
	#ifndef DARLING_TEST_FORK_BIRTH
	_sendReply(-EOPNOTSUPP, 0, FD{});
	return;
	#endif
	int code = -ESRCH;
	uint64_t operation = 0;
	FD reservationClient;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			const auto issuer = thread->eternalID();
			const auto creator = thread->id();
			std::shared_ptr<const ForkCredentials> snapshot;
			std::shared_ptr<ForkReservation> reservation;
			code = process->tryCaptureForkCredentials(snapshot, thread);
			if (!code && (!snapshot || !snapshot->filesystem)) {
#ifdef DARLING_TEST_FORK_BIRTH
				std::fprintf(stderr, "Selected fork Server prepare snapshot: present=%d filesystem=%d\n",
					static_cast<bool>(snapshot), snapshot && static_cast<bool>(snapshot->filesystem));
				code = -ENOLINK;
#else
				code = -EOPNOTSUPP;
#endif
			}
			if (!code) {
				try { reservation = ForkReservation::create(snapshot, reservationClient); }
				catch (const std::bad_alloc&) { code = -ENOMEM; }
				if (!code && (!reservation || reservationClient.fd() < 0)) code = -EIO;
			}
			if (!code) {
			{
				std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
				std::unique_lock lock(process->_rwlock, std::defer_lock);
				std::lock(lock, threadLock);
				code = process->_filesystemAdmissionStatusLocked();
				if (!code && !process->_filesystemThreadMatchesLocked(thread, issuer)) code = -ESRCH;
				if (!code) code = process->_prepareSelectedForkChannels(issuer,
					_body.initial_fd, _body.replacement_fd, reservation, operation);
			}
			}
#ifdef DARLING_TEST_FORK_BIRTH
			if (!code) {
				std::shared_ptr<NativeForkBirth> birth;
				code = NativeForkBirth::arm(process->id(), creator, thread->_registeredCreator.fd(), birth);
				std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
				std::unique_lock lock(process->_rwlock, std::defer_lock);
				std::lock(lock, threadLock);
				if (!code && (process->_filesystemAdmissionStatusLocked() ||
					!process->_filesystemThreadMatchesLocked(thread, issuer) || thread->id() != creator)) code = -ESRCH;
				if (!code) code = process->_armSelectedForkBirth(issuer, operation, birth);
				if (code) process->_cancelSelectedForkChannels(issuer, operation);
			}
#endif
		}
	}
	_sendReply(code, operation, std::move(reservationClient));
}

void Call::ForkCancelSelected::processCall() {
	int code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::unique_lock lock(process->_rwlock);
			if (process->_filesystemThreadMatchesLocked(thread, thread->eternalID()))
				code = process->_cancelSelectedForkChannels(thread->eternalID(), _body.operation);
		}
	}
	_sendReply(code);
}

void Call::ForkCheckinSelected::processCall() {
	int code = -ESRCH;
	try {
		if (auto thread = _thread.lock()) {
			if (auto child = thread->process()) {
				bool supervised = false;
				{
					std::shared_lock lock(child->_rwlock);
					supervised = child->_selectedForkRecord && child->_selectedForkRecord->supervised;
				}
				if (supervised) {
					std::shared_ptr<SupervisedForkLease> lease;
					code = child->_completeSupervisedForkInstallation(thread, _body.operation,
						static_cast<Process::Architecture>(_header.architecture), lease);
					if (!code) code = SupervisedForkReplyReceipt::create(lease,
						SupervisedForkReplyReceipt::Role::Checkin, _supervisedForkReply);
					_sendReply(code);
					return;
				}
			}
		}
	} catch (const std::bad_alloc&) {
		_sendReply(-ENOMEM);
		return;
	}
#ifdef DARLING_TEST_FORK_BIRTH
	if (auto thread = _thread.lock()) {
		if (auto child = thread->process()) {
			if (auto parent = child->_parentProcess.lock()) {
				code = child->notifyCheckin(static_cast<Process::Architecture>(_header.architecture),
					true, thread->nsid() == child->nsid());
				if (!code) {
					std::unique_lock lock(parent->_rwlock);
					code = parent->_ordinaryForks &&
						parent->_forkWaitGeneration == child->_forkParentWaitGeneration &&
						child->_ordinaryForkOperation == _body.operation &&
						child->_developmentFilesystem && child->_imageMemory ?
						parent->_ordinaryForks->complete(_body.operation, child->nsid()) : -ESRCH;
				}
			}
		}
	}
#endif
	_sendReply(code);
}

void Call::ForkCheckin::processCall() {
	int code = -ESRCH;
	if (auto* thread = _thread.lock().get()) {
		code = Server::sharedInstance().attachStartupFilesystem(thread->shared_from_this());
		if (!code) {
			code = -ESRCH;
			if (auto child = thread->process()) {
				if (auto parent = child->_parentProcess.lock()) {
					code = child->notifyCheckin(static_cast<Process::Architecture>(_header.architecture),
						true, thread->nsid() == child->nsid());
					if (!code) {
						std::unique_lock lock(parent->_rwlock);
						code = parent->_ordinaryForks && parent->_forkWaitGeneration == child->_forkParentWaitGeneration &&
							child->_ordinaryForkOperation == _body.operation ?
							parent->_ordinaryForks->complete(_body.operation, child->nsid()) : -ESRCH;
					}
				}
			}
		}
	}
	_sendReply(code);
}

void Call::ForkTerminalReceiver::processCall() {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    int code = -ESRCH;
    ucred supervisor{};
    uint64_t cookie{};
    try {
        if (auto thread = _thread.lock()) {
            if (auto process = thread->process()) {
                if (_body.sender_fd < 3 || _body.receiver_fd < 3 || _body.sender_fd == _body.receiver_fd) {
                    _sendReply(-EBADF, 0, 0, 0);
                    return;
                }
                std::array<FD, 2> ends{FD(_body.sender_fd), FD(_body.receiver_fd)};
                _body.sender_fd = _body.receiver_fd = -1;
                std::shared_ptr<SupervisedForkLease> lease;
                code = SupervisorTransport::socketCookie(ends[1].fd(), cookie);
                if (!code) code = process->_supervisedForkParentStep(thread, _body.operation, lease, std::move(ends), &supervisor);
                if (!code) code = SupervisedForkReplyReceipt::create(lease,
                    SupervisedForkReplyReceipt::Role::TerminalReceiver, _supervisedForkReply);
            }
        }
    } catch (const std::bad_alloc&) { code = -ENOMEM; }
    _sendReply(code, cookie, supervisor.uid, supervisor.gid);
#else
    _sendReply(-EOPNOTSUPP, 0, 0, 0);
#endif
}

void Call::ForkCommandTerminal::processCall() {
    FD terminal;
    int code=-EOPNOTSUPP;
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    try {
        if (auto thread=_thread.lock())
            if (auto process=thread->process())
                code=process->_receiveForkCommandTerminal(thread,_body.operation,terminal);
    } catch (const std::bad_alloc&) { code=-ENOMEM; }
#endif
    if (code) terminal={};
    _sendReply(code,terminal.extract());
}

void Call::ForkConfirmRestoration::processCall() {
#ifdef DSERVER_QUALIFY_SUDO_TERMINAL
    int code = -ESRCH;
    try {
        if (auto thread = _thread.lock()) {
            if (auto process = thread->process()) {
                std::shared_ptr<SupervisedForkLease> lease;
                code = process->_supervisedForkParentStep(thread, _body.operation, lease,
                    std::nullopt, nullptr, &_supervisedForkReply);
            }
        }
    } catch (const std::bad_alloc&) { code = -ENOMEM; }
    _sendReply(code);
#else
    _sendReply(-EOPNOTSUPP);
#endif
}

void Call::ForkParentReady::processCall() {
	int code = -EOPNOTSUPP;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				bool supervised = false;
				{
					std::shared_lock lock(process->_rwlock);
					auto found = process->_selectedForkChannels.find(_body.operation);
					supervised = found != process->_selectedForkChannels.end() && found->second.supervised;
				}
				if (supervised) {
					std::shared_ptr<SupervisedForkLease> lease;
					code = process->_supervisedForkParentStep(thread, _body.operation, lease);
					if (!code) code = SupervisedForkReplyReceipt::create(lease,
						SupervisedForkReplyReceipt::Role::ParentReady, _supervisedForkReply);
					_sendReply(code);
					return;
				}
			}
		}
	} catch (const std::bad_alloc&) {
		_sendReply(-ENOMEM);
		return;
	}
#ifdef DARLING_TEST_FORK_BIRTH
	code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<NativeForkBirth> birth;
			{
				std::shared_lock lock(process->_rwlock, std::defer_lock);
				std::shared_lock threadLock(thread->_rwlock, std::defer_lock);
				std::lock(lock, threadLock);
				if (process->_ordinaryForks && !process->_developmentFilesystem &&
					!process->_filesystemAdmissionStatusLocked() &&
					process->_filesystemThreadMatchesLocked(thread, thread->eternalID()))
					birth = process->_ordinaryForks->observer(thread->eternalID(), _body.operation);
				if (!birth && !process->_filesystemAdmissionStatusLocked() &&
					process->_filesystemThreadMatchesLocked(thread, thread->eternalID()))
					birth = process->_selectedForkObserver(thread->eternalID(), _body.operation);
			}
			if (birth) code = birth->parentReady();
		}
	}
#endif
	_sendReply(code);
}

void Call::ForkCancel::processCall() {
	int code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::unique_lock lock(process->_rwlock);
			if (process->_ordinaryForks) code = process->_ordinaryForks->cancel(thread->eternalID(), _body.operation);
			const int selected = process->_cancelSelectedForkChannels(thread->eternalID(), _body.operation);
			if (code == -ESRCH) code = selected;
		}
	}
	_sendReply(code);
}

// Either pidfd readiness or successful check-in releases this one wait.
// The monitor runs on the native loop. Post its semaphore signal and final
// destruction through the existing kernel cleanup queue.
class OrdinaryForkWake final : public OrdinaryForks::Wake {
	std::mutex mutex;
	std::shared_ptr<Monitor> monitor;
	std::unique_ptr<PreparedKernelWork> post;
	std::shared_ptr<dtape_semaphore_t> semaphore;

public:
	explicit OrdinaryForkWake(dtape_task_t* task) {
		auto holder = std::make_shared<dtape_semaphore_t*>(nullptr);
		auto dispose = Thread::prepareKernelCleanup([holder] { dtape_semaphore_destroy(*holder); });
		*holder = dtape_semaphore_create(task, 0);
		if (!*holder) throw std::bad_alloc();
		semaphore = std::shared_ptr<dtape_semaphore_t>(*holder,
			[work = std::move(dispose)](auto*) mutable { Thread::postKernelCleanup(std::move(work)); });
		post = Thread::prepareKernelCleanup([s = semaphore] { dtape_semaphore_up(s.get()); });
	}
	~OrdinaryForkWake() {
		if (monitor) Server::sharedInstance().retireMonitor(std::move(monitor));
	}
	void arm(const std::shared_ptr<FD>& fd, std::weak_ptr<OrdinaryForkWake> weak) {
		monitor = std::make_shared<Monitor>(fd, Monitor::Event::Readable | Monitor::Event::HangUp,
			false, true, [weak](const std::shared_ptr<Monitor>&, Monitor::Event) {
				if (auto owner = weak.lock()) owner->signal();
			});
		Server::sharedInstance().addMonitor(monitor);
	}
	void signal() noexcept override {
		std::lock_guard lock(mutex);
		if (post) Thread::postKernelCleanup(std::move(post));
	}
	bool down() { return dtape_semaphore_down_simple(semaphore.get()); }
};

void Call::ForkWait::processCall() {
	int code = -ESRCH;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				FD descriptor(std::exchange(_body.child_pidfd, -1));
				auto fd = std::make_shared<FD>(std::move(descriptor));
				OrdinaryForks::Witness witness{};
				code = witness.capture(fd->fd(), fd);
				if (!code) {
					_ordinaryForkWake = std::make_shared<OrdinaryForkWake>(Process::kernelProcess()->_dtapeTask);
					_ordinaryForkWake->arm(fd, _ordinaryForkWake);
					std::unique_lock lock(process->_rwlock);
					code = process->_ordinaryForks ? process->_ordinaryForks->wait(thread->eternalID(),
						_body.operation, _body.child_pid, witness, _ordinaryForkWake) : -ESRCH;
				}
			}
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& e) { code = -e.code().value(); }
	if (code == -EINPROGRESS) {
		bool interrupted = !_ordinaryForkWake->down();
		code = -ESRCH;
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				std::unique_lock lock(process->_rwlock);
				if (process->_ordinaryForks) code = process->_ordinaryForks->finish(thread->eternalID(),
					_body.operation, _ordinaryForkWake, interrupted);
			}
		}
	}
	_ordinaryForkWake.reset();
	_sendReply(code);
}

} // namespace DarlingServer

// Hangup monitors are removed before reading. Retry interruptions here so
// a failure byte cannot be lost and EOF still means successful replacement.
static bool execListenerFailed(int fd) {
	char failure;
	ssize_t result;
	do { result = read(fd, &failure, sizeof(failure)); } while (result < 0 && errno == EINTR);
	if (result < 0)
		throw std::system_error(errno, std::generic_category(), "Failed to read from exec listener pipe");
	return result > 0;
}

using SpawnPorts = std::unique_ptr<dtape_spawn_port_actions_t, decltype(&dtape_spawn_port_actions_destroy)>;

// Both spawn RPCs have already prepared an exact Mach-O attempt. Keep
// allocation and registration inside one rollback boundary until binding.
static int watchExecCheckout(const std::shared_ptr<DarlingServer::Process>& process, int& pipe,
		DarlingServer::Process::ExecAttemptID attempt, DarlingServer::Process::SpawnExecOptions&& options,
		uint64_t& generation, SpawnPorts& actions) {
	using namespace DarlingServer;

	std::optional<uint64_t> checkout;
	std::shared_ptr<Monitor> monitor;
	auto install = [&]() -> int {
		int flags = fcntl(pipe, F_GETFL);
		if (flags < 0 || fcntl(pipe, F_SETFL, flags | O_NONBLOCK) < 0) return -errno;

		auto fd = std::make_shared<FD>(pipe);
		pipe = -1;
		checkout = process->noteSpawnExecCheckout(true, std::move(options));
		if (!checkout) return -EBUSY;
		actions.release(); // The checkout now owns the prepared port actions.
		generation = *checkout;

		// A successful replacement can check in before the hangup callback.
		std::weak_ptr<Process> weakProcess = process;
		auto onHangUp = [fd, weakProcess, generation](std::shared_ptr<Monitor> monitor, Monitor::Event) {
			Server::sharedInstance().removeMonitor(monitor);
			auto process = weakProcess.lock();
			if (!process) return;

			if (execListenerFailed(fd->fd())) process->noteSpawnExecFailed(generation, true);
		};
		monitor = std::make_shared<Monitor>(fd, Monitor::Event::HangUp, false, true, onHangUp);
		Server::sharedInstance().addMonitor(monitor);
		return process->bindSpawnExecAttempt(generation, attempt) ? 0 : -ESTALE;
	};

	int error;
	try {
		error = install();
	} catch (const std::system_error& failure) {
		error = -failure.code().value();
	} catch (const std::bad_alloc&) {
		error = -ENOMEM;
	} catch (const std::length_error&) {
		error = -ENOMEM;
	}
	if (error) {
		// A failed bind must not wait for the remote writer to close.
		if (monitor) Server::sharedInstance().retireMonitor(std::move(monitor));
		if (checkout) process->cancelSpawnExec(*checkout);
		process->noteExecFailed(attempt);
	}
	return error;
}

void DarlingServer::Call::SpawnExecCheckout::processCall() {
	uint64_t generation = 0;
	Process::ExecAttemptID attempt = 0;
	uint64_t identity = 0;
	auto checkout = [&]() -> int {
		if (_body.dataless_policy < -1 || _body.dataless_policy > 1 ||
				(_body.dataless_policy == -1 && !_body.ports_ticket && !_body.requirement_size && !_body.disclaim)) {
			return -EINVAL;
		}
		if (_body.requirement_size &&
				(_body.requirement_size < 2 || _body.requirement_size > DSERVER_LAUNCH_REQUIREMENT_MAX)) {
			return -EINVAL;
		}
		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (!process) {
			return -ESRCH;
		}

		Process::SpawnExecOptions options;
		if (_body.requirement_size) {
			std::vector<uint8_t> bytes(_body.requirement_size);
			int error = 0;
			if (!process->readMemory(static_cast<uintptr_t>(_body.requirement), bytes.data(), bytes.size(), &error))
				return -error;
			options.launchRequirement = std::move(bytes);
		}
		if (_body.dataless_policy != -1) {
			options.datalessPolicy = _body.dataless_policy == 1;
		}
		// This only affects the caller itself, and only once its next image runs.
		options.disclaimResponsibility = _body.disclaim;
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		if (_body.ports_ticket) {
			std::unique_lock lock(thread->_rwlock);
			if (thread->_dead) {
				return -ESRCH;
			}
			if (!thread->_spawnPorts || thread->_spawnPorts->ticket != _body.ports_ticket) {
				return -ENOENT;
			}
			actions.reset(thread->_takeSpawnPortsLocked());
			options.portActions = actions.get();
		}

		int code = process->noteSelectedExecCheckout(attempt);
		if (code != 0) return code;
		identity = process->eternalID();
		code = watchExecCheckout(process, _body.exec_listener_pipe, attempt, std::move(options), generation, actions);
		if (code == 0) {
			std::unique_lock lock(thread->_rwlock);
			actions.reset(thread->_takeSpawnPortsLocked());
		}
		return code;
	};
	int code = checkout();
	_sendReply(code, code == 0 ? generation : 0, code == 0 ? attempt : 0,
		code == 0 ? identity : 0);
};

void DarlingServer::Call::SelectedSpawnExecCheckout::processCall() {
	uint64_t generation = 0;
	Process::ExecAttemptID attempt = 0;
	uint64_t identity = 0;
	auto checkout = [&]() -> int {
		if (_body.image_fd < 0 || _body.exec_listener_pipe < 0 || _body.dataless_policy < -1 || _body.dataless_policy > 1 ||
				(_body.dataless_policy == -1 && !_body.ports_ticket && !_body.requirement_size)) {
			return -EINVAL;
		}
		if (_body.requirement_size &&
				(_body.requirement_size < 2 || _body.requirement_size > DSERVER_LAUNCH_REQUIREMENT_MAX)) {
			return -EINVAL;
		}
		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (!process) {
			return -ESRCH;
		}

		Process::SpawnExecOptions options;
		if (_body.requirement_size) {
			std::vector<uint8_t> bytes(_body.requirement_size);
			int error = 0;
			if (!process->readMemory(static_cast<uintptr_t>(_body.requirement), bytes.data(), bytes.size(), &error))
				return -error;
			options.launchRequirement = std::move(bytes);
		}
		if (_body.dataless_policy != -1) {
			options.datalessPolicy = _body.dataless_policy == 1;
		}
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		if (_body.ports_ticket) {
			std::unique_lock lock(thread->_rwlock);
			if (thread->_dead) {
				return -ESRCH;
			}
			if (!thread->_spawnPorts || thread->_spawnPorts->ticket != _body.ports_ticket) {
				return -ENOENT;
			}
			actions.reset(thread->_takeSpawnPortsLocked());
			options.portActions = actions.get();
		}

		// Match ordinary Checkout. The startup source determines whether this
		// descriptor must match a prepared image on the authenticated thread.
		ExecRouting::Peer route{};
		int code = ExecRouting::checkout(Server::sharedInstance().startupFilesystem().source(),
			true, _body.image_fd, route);
		if (code != 0) return code;
		code = process->noteSelectedExecCheckout(attempt, _body.image_fd,
			route == ExecRouting::Peer::Managed ? thread.get() : nullptr);
		if (code != 0) return code;
		identity = process->eternalID();
		code = watchExecCheckout(process, _body.exec_listener_pipe, attempt, std::move(options), generation, actions);
		if (code == 0) {
			std::unique_lock lock(thread->_rwlock);
			actions.reset(thread->_takeSpawnPortsLocked());
		}
		return code;
	};
	int code = checkout();
	_sendReply(code, code == 0 ? attempt : 0, code == 0 ? identity : 0,
		code == 0 ? generation : 0);
};

void DarlingServer::Call::SpawnExecCancel::processCall() {
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->cancelSpawnExec(_body.generation);
			_sendReply(0);
			return;
		}
	}
	_sendReply(-ESRCH);
};

// Read through the recorded proc directory rather than reopening a numeric PID or TID.
// The directory continues to refer to the same Linux task if its ID is reused.
static std::optional<pid_t> liveProcParent(int procDirectory) {
	if (procDirectory < 0) {
		return std::nullopt;
	}
	DarlingServer::FD stat(openat(procDirectory, "stat", O_RDONLY | O_CLOEXEC));
	if (!stat) {
		return std::nullopt;
	}

	char buffer[512];
	ssize_t bytes;
	do {
		bytes = read(stat.fd(), buffer, sizeof(buffer) - 1);
	} while (bytes < 0 && errno == EINTR);
	if (bytes <= 0) {
		return std::nullopt;
	}
	buffer[bytes] = '\0';

	// comm is parenthesized and can itself contain parentheses.
	const char* fields = std::strrchr(buffer, ')');
	char state;
	pid_t parent;
	if (!fields || std::sscanf(fields + 1, " %c %d", &state, &parent) != 2 ||
	    state == 'Z' || state == 'X' || state == 'x') {
		return std::nullopt;
	}
	return parent;
}

void DarlingServer::Call::SpawnPortsPrepare::processCall() {
	uint64_t ticket = 0;
	auto prepare = [&]() -> int {
		// A 16 KiB Darwin port-action block holds at most 682 action records.
		std::array<uint32_t, 682> names;
		if (_body.bootstrap_count > names.size() || _body.registered_count > names.size() - _body.bootstrap_count) {
			return -EINVAL;
		}
		const uint32_t count = _body.bootstrap_count + _body.registered_count;
		const size_t size = count * sizeof(names[0]);
		if (count != 0 && (_body.names == 0 || _body.names > UINTPTR_MAX - (size - 1))) {
			return -EFAULT;
		}

		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (!process || process->isDead() || thread->id() <= 0 || process->procDirectory() < 0) {
			return -ESRCH;
		}
		auto threadPath = "task/" + std::to_string(thread->id());
		FD origin(openat(process->procDirectory(), threadPath.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
		if (!liveProcParent(origin.fd())) {
			return -ESRCH;
		}

		int transferError = 0;
		if (!process->readMemory(static_cast<uintptr_t>(_body.names), names.data(), size, &transferError))
			return -transferError;
		const bool bigEndian = process->architecture() == Process::Architecture::PPC;
		for (uint32_t i = 0; i < count; ++i) {
			names[i] = bigEndian ? be32toh(names[i]) : le32toh(names[i]);
		}

		dtape_spawn_port_actions_t* actions;
		int code = dtape_spawn_port_actions_prepare(names.data(), _body.bootstrap_count,
			_body.registered_count, &actions);
		if (code != 0) {
			return code;
		}
		SpawnPorts prepared(actions, dtape_spawn_port_actions_destroy);

		uint64_t candidate;
		ssize_t bytes;
		do {
			do {
				bytes = getrandom(&candidate, sizeof(candidate), 0);
			} while (bytes < 0 && errno == EINTR);
			if (bytes != static_cast<ssize_t>(sizeof(candidate))) {
				return bytes < 0 ? -errno : -EIO;
			}
		} while (candidate == 0);

		std::unique_lock lock(thread->_rwlock);
		if (thread->_dead) {
			return -ESRCH;
		}
		if (thread->_spawnPorts) {
			return -EBUSY;
		}
		thread->_spawnPorts.emplace(Thread::PendingSpawnPorts{
			candidate, prepared.release(), process->id(), std::move(origin),
		});
		ticket = candidate;
		return 0;
	};
	int result = prepare();
	_sendReply(result, ticket);
};

void DarlingServer::Call::SpawnPortsAddException::processCall() {
	auto add = [&]() -> int {
		auto thread = _thread.lock();
		if (!thread) {
			return -ESRCH;
		}
		// Copying a right can suspend this thread, which takes its lock, so the actions are taken out meanwhile.
		std::optional<Thread::PendingSpawnPorts> pending;
		{
			std::unique_lock lock(thread->_rwlock);
			if (!thread->_spawnPorts || thread->_spawnPorts->ticket != _body.ticket) {
				return -ENOENT;
			}
			pending.swap(thread->_spawnPorts);
		}
		SpawnPorts actions(pending->actions, dtape_spawn_port_actions_destroy);
		int result = dtape_spawn_port_actions_add_exception(actions.get(), _body.mask, _body.port, _body.behavior, _body.flavor);

		std::unique_lock lock(thread->_rwlock);
		if (thread->_dead) {
			return -ESRCH;
		}
		actions.release();
		thread->_spawnPorts.swap(pending);
		return result;
	};
	_sendReply(add());
};

void DarlingServer::Call::SpawnPortsApply::processCall() {
	auto apply = [&]() -> int {
		if (_body.parent_tid <= 0 || _body.ticket == 0) {
			return -EINVAL;
		}
		auto childThread = _thread.lock();
		auto child = childThread ? childThread->process() : nullptr;
		auto maybeOrigin = threadRegistry().lookupEntryByNSID(_body.parent_tid);
		auto origin = maybeOrigin ? *maybeOrigin : nullptr;
		if (!child || !origin) {
			return -ESRCH;
		}
		if (childThread->nsid() != child->nsid()) {
			return -EPERM;
		}
		const auto reportedParent = liveProcParent(child->procDirectory());
		if (!reportedParent) {
			return -ESRCH;
		}
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		std::unique_lock childLock(child->_rwlock);
		if (child->_dead) {
			return -ESRCH;
		}
		if (!child->_spawnPortsEligible) {
			return -EPERM;
		}
		{
			std::unique_lock originLock(origin->_rwlock);
			if (origin->_dead) {
				return -ESRCH;
			}
			auto& prepared = origin->_spawnPorts;
			if (!prepared || prepared->ticket != _body.ticket) {
				return -ENOENT;
			}
			if (*reportedParent != prepared->originPID) {
				return -EPERM;
			}
			if (!liveProcParent(prepared->origin.fd())) {
				return -ESRCH;
			}
			actions.reset(origin->_takeSpawnPortsLocked());
		}

		child->_spawnPortsEligible = false;
		auto* task = child->_dtapeTask;
		dtape_task_retain(task);
		// Setting a port can suspend this thread, which must not hold the lock then.
		childLock.unlock();
		int result = dtape_spawn_port_actions_apply(task, actions.get());
		dtape_task_release(task);
		return result;
	};
	_sendReply(apply());
};

void DarlingServer::Call::SpawnPortsCancel::processCall() {
	auto cancel = [&]() -> int {
		if (_body.ticket == 0) {
			return -EINVAL;
		}
		auto thread = _thread.lock();
		if (!thread) {
			return -ESRCH;
		}
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		{
			std::unique_lock lock(thread->_rwlock);
			if (!thread->_spawnPorts) {
				return 0; // the child already consumed it, or teardown discarded it
			}
			if (thread->_spawnPorts->ticket != _body.ticket) {
				return -ENOENT;
			}
			actions.reset(thread->_takeSpawnPortsLocked());
		}
		return 0;
	};
	_sendReply(cancel());
};


void DarlingServer::Call::Checkout::processCall() {
	int code = 0;
	bool protect = false;
	Process::ExecAttemptID execAttempt = 0;
	uint64_t processIdentity = 0;
	bool threadDied = false;
	ExecRouting::Peer route{};
	if (_body.exec_listener_pipe >= 0) {
		code = ExecRouting::checkout(Server::sharedInstance().startupFilesystem().source(),
			_body.executing_macho, _body.image_fd, route);
	} else if (_body.image_fd != -1) {
		code = -EINVAL;
	}
	if (code) {
		_sendReply(code, 0, 0);
		return;
	}

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.exec_listener_pipe >= 0) {
				// this is actually an execve;
				// let's monitor the FD we got

				// make it non-blocking
				int flags = fcntl(_body.exec_listener_pipe, F_GETFL);
				if (flags < 0) {
					code = -errno;
				} else {
					flags |= O_NONBLOCK;
					if (fcntl(_body.exec_listener_pipe, F_SETFL, flags) < 0) {
						code = -errno;
					} else {
						// now monitor it
						auto fd = std::make_shared<FD>(_body.exec_listener_pipe);
						_body.exec_listener_pipe = -1; // the FD instance now owns the descriptor

						auto replacingWithDarlingProcess = _body.executing_macho;

						// record it before the reply lets the client exec: the new image's main-thread check-in
						// then always finds it, however late the pipe's hangup is handled (Process::notifyCheckin)
						if (replacingWithDarlingProcess) {
							code = process->noteSelectedExecCheckout(execAttempt, _body.image_fd,
								route == ExecRouting::Peer::Managed ? thread.get() : nullptr, &protect);
							if (code == 0) processIdentity = process->eternalID();
						}

						if (code == 0) {
							try {
								std::weak_ptr<Process> weakProcess = process;
								Server::sharedInstance().addMonitor(std::make_shared<Monitor>(fd, Monitor::Event::HangUp, false, true, [fd, weakProcess, replacingWithDarlingProcess, execAttempt](std::shared_ptr<Monitor> monitor, Monitor::Event events) {
									Server::sharedInstance().removeMonitor(monitor);

									auto process = weakProcess.lock();

									if (!process) {
										// the process died...
										return;
									}

									if (!execListenerFailed(fd->fd())) {
										// the execve succeeded
										if (!replacingWithDarlingProcess) {
											// the Darling process was replaced with a non-Darling process
											// treat it like death
											process->notifyDead();
										}
										// a Darling image's exec was recorded at the checkout; its main-thread check-in
										// completes it (it may have done so already)
									} else {
										// the execve failed (the old image goes on)
										if (replacingWithDarlingProcess) {
											process->noteExecFailed(execAttempt);
										}
									}
								}));
							} catch (...) {
								// Monitor construction or registration did not complete.
								// Its checkout must not survive as a phantom replacement.
								if (replacingWithDarlingProcess) process->noteExecFailed(execAttempt);
								throw;
							}
						}
					}
				}
			} else {
				thread->notifyDead();
				threadDied = true;

				// if this was the last thread in the process, it'll be automatically unregistered
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	if (threadDied) {
		// A dead thread cannot send its reply, so reproduce the active-call cleanup
		// normally performed by Thread::pushCallReply before replying directly.
		auto self = shared_from_this();
		if (auto thread = _thread.lock()) {
			thread->deactivateCall(self);
		}
		_thread.reset();
		_sendReply(code, code == 0 ? execAttempt : 0, code == 0 ? processIdentity : 0);
		return;
	}

	// A failed monitor installation cancels the attempt and carries no marker.
	_sendReply(!code && protect ? DSERVER_EXEC_CHECKOUT_PROTECT : code,
		code == 0 ? execAttempt : 0, code == 0 ? processIdentity : 0);
};

void DarlingServer::Call::ExecCheckin::processCall() {
	int code = -ESRCH;
	try {
		// The scheduler owns the active Thread and its Process while this
		// call runs. Keep no additional owning locals on the discardable
		// stack: begin transfers its retained owners to the blocking work.
		if (auto* thread = _thread.lock().get()) {
			if (auto* process = thread->process().get()) {
				code = process->beginExecReplacement(static_cast<Process::Architecture>(_header.architecture),
					thread->nsid() == process->nsid(), _body.process_identity, _body.exec_attempt, _body.image_fd);
			}
		}
	} catch (const std::bad_alloc&) {
		code = -ENOMEM;
	} catch (const std::system_error& error) {
		code = error.code().value() > 0 ? -error.code().value() : -EIO;
	} catch (...) {
		code = -EIO;
	}
	_sendReply(code);
};

void DarlingServer::Call::ExecComplete::processCall() {
	int code = -ESRCH;
	try {
		if (auto thread = _thread.lock()) {
			// Transfer the Thread into the submission before the stack can retire.
			if (auto* process = thread->process().get())
#ifdef DSERVER_OBSERVED_RESTRICTED_PREPARATION
				code = process->dispatchExecCompletion(std::move(thread), _body.process_identity, _body.exec_attempt, _replyAddress);
#else
				code = process->dispatchExecCompletion(std::move(thread), _body.process_identity, _body.exec_attempt);
#endif
		}
	} catch (const std::bad_alloc&) {
		code = -ENOMEM;
	} catch (const std::system_error& error) {
		code = error.code().value() > 0 ? -error.code().value() : -EIO;
	} catch (...) {
		code = -EIO;
	}
	_sendReply(code);
};

void DarlingServer::Call::ExecCancel::processCall() {
	int code = -ESRCH;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				// An exec can return failure to any calling thread. The ordinary
				// RPC envelope selects that thread's authenticated Process, not
				// a Process looked up from the supplied operation identity.
				code = process->cancelExecCheckout(_body.process_identity, _body.exec_attempt);
			}
		}
	} catch (const std::bad_alloc&) {
		code = -ENOMEM;
	} catch (const std::system_error& error) {
		code = error.code().value() > 0 ? -error.code().value() : -EIO;
	} catch (...) {
		code = -EIO;
	}
	_sendReply(code);
};

void DarlingServer::Call::ExecStartup::processCall() {
	int code = -ESRCH;
	uint32_t version = 0, disposition = 0, planKind = 0, planMask = 0;
	std::array<FD, 3> planDescriptors;
	std::string root;
	try {
		if (auto thread = _thread.lock()) {
			if (auto* process = thread->process().get())
				code = process->execStartup(std::move(thread), _body.process_identity, _body.exec_attempt,
					_body.image_fd, _body.environment_fd,
					{{_body.standard_input, _body.standard_output, _body.standard_error}},
					{{_body.input_flags, _body.output_flags, _body.error_flags}},
					_body.phase, _body.runtime_root_capacity,
					version, disposition, root, planKind, planMask, planDescriptors);
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	if (code > 0) code = -EIO;
	if (code) {
		version = disposition = planKind = planMask = 0;
		root.clear();
		for (auto& descriptor : planDescriptors) descriptor = FD();
	}
	_sendReply(code, version, disposition, static_cast<uint32_t>(root.size()),
		reinterpret_cast<const uint8_t*>(root.data()), planKind, planMask,
		std::move(planDescriptors[0]), std::move(planDescriptors[1]), std::move(planDescriptors[2]));
};

static_assert(DarlingServer::Filesystem::readonlyDescriptorPathCapacity == DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY);
static_assert(DarlingServer::Filesystem::readonlyDescriptorReadLimit == DSERVER_READONLY_FILESYSTEM_READ_LIMIT);

void DarlingServer::Call::ReadonlyFilesystemStatus::processCall() {
	int code = -ESRCH;
	uint32_t capabilities = 0;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) code = process->readonlyFilesystemCapabilities(thread,
				Server::sharedInstance().startupFilesystem(), capabilities);
		}
	} catch (const std::bad_alloc&) {
		code = -ENOMEM;
	} catch (const std::system_error& error) {
		code = error.code().value() > 0 ? -error.code().value() : -EIO;
	} catch (...) {
		code = -EIO;
	}
	_sendReply(code > 0 ? -EIO : code, DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION,
		DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY, DSERVER_READONLY_FILESYSTEM_READ_LIMIT,
		capabilities);
};

static int openReadonlyFilesystem(const std::weak_ptr<DarlingServer::Thread>& threadReference,
	uint32_t pathLength, const uint8_t* pathBytes, uint32_t finalSymlink,
	DarlingServer::FD& writer, DarlingServer::Filesystem::ReadonlyDescriptorMetadata& metadata,
	bool allowRelative = false) {
	using DarlingServer::Filesystem::PathFinalSymlink;
	PathFinalSymlink policy;
	switch (finalSymlink) {
		case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW: policy = PathFinalSymlink::Follow; break;
		case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT: policy = PathFinalSymlink::Reject; break;
		default: return -EINVAL;
	}
	int code = -ESRCH;
	try {
		if (pathLength >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) {
			code = -ENAMETOOLONG;
		} else if (pathLength == 0 || (!allowRelative && pathBytes[0] != '/') ||
			std::memchr(pathBytes, 0, pathLength)) {
			code = -EINVAL;
		} else if (auto thread = threadReference.lock()) {
			if (auto process = thread->process()) {
				// These bytes already belong to the bounded request. There is no
				// remote pathname pointer or caller-selected credential tuple.
				std::string path(reinterpret_cast<const char*>(pathBytes), pathLength);
				code = allowRelative ? process->readonlyFilesystemOpenCwd(thread, path, writer, metadata, policy) :
					process->readonlyFilesystemOpen(thread, path, writer, metadata, policy);
			}
		}
		if (code == 0 && (!writer || metadata.kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR)) code = -EIO;
	} catch (const std::bad_alloc&) {
		code = -ENOMEM;
	} catch (const std::system_error& error) {
		code = error.code().value() > 0 ? -error.code().value() : -EIO;
	} catch (...) {
		code = -EIO;
	}
	return code > 0 ? -EIO : code;
}

void DarlingServer::Call::ReadonlyFilesystemOpen::processCall() {
	FD writer;
	Filesystem::ReadonlyDescriptorMetadata metadata{};
	int code = openReadonlyFilesystem(_thread, _body.path_length, _body.path,
		DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW, writer, metadata);
	// The generated method owns writer before its first allocation. Message
	// takes ownership only after pushDescriptor succeeds; every failure closes
	// the inert reference, so an unpublished open cannot pin its lease forever.
	_sendReply(code, std::move(writer), metadata.kind, metadata.uid,
		metadata.gid, metadata.mode, metadata.size, metadata.links, metadata.contentRevision);
};

void DarlingServer::Call::ReadonlyFilesystemOpenPolicy::processCall() {
	FD writer;
	Filesystem::ReadonlyDescriptorMetadata metadata{};
	int code = openReadonlyFilesystem(_thread, _body.path_length, _body.path,
		_body.final_symlink, writer, metadata);
	_sendReply(code, std::move(writer), metadata.kind, metadata.uid,
		metadata.gid, metadata.mode, metadata.size, metadata.links, metadata.contentRevision);
};

void DarlingServer::Call::ReadonlyFilesystemOpenCwd::processCall() {
	FD writer;
	Filesystem::ReadonlyDescriptorMetadata metadata{};
	int code = openReadonlyFilesystem(_thread, _body.path_length, _body.path,
		_body.final_symlink, writer, metadata, true);
	_sendReply(code, std::move(writer), metadata.kind, metadata.uid,
		metadata.gid, metadata.mode, metadata.size, metadata.links, metadata.contentRevision);
};

static int openReadonlyFilesystemNode(const std::weak_ptr<DarlingServer::Thread>& threadReference,
	const int* directory, uint32_t pathLength, const uint8_t* pathBytes, uint32_t finalSymlink,
	uint32_t options, DarlingServer::FD& writer, DarlingServer::Filesystem::ReadonlyDescriptorMetadata& metadata) {
	using DarlingServer::Filesystem::PathFinalSymlink;
	PathFinalSymlink policy;
	switch (finalSymlink) {
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW: policy = PathFinalSymlink::Follow; break;
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT: policy = PathFinalSymlink::Reject; break;
	default: return -EINVAL;
	}
	int code = -ESRCH;
	try {
		if (options & ~(DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY | DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK))
			code = -EINVAL;
		else if (pathLength >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) code = -ENAMETOOLONG;
		else if (!pathLength || std::memchr(pathBytes, 0, pathLength)) code = -EINVAL;
		else if (auto thread = threadReference.lock()) {
			if (auto process = thread->process()) {
				std::string path(reinterpret_cast<const char*>(pathBytes), pathLength);
				code = directory ? process->readonlyFilesystemOpenAt(thread, *directory, path, options, policy, writer, metadata) :
					process->readonlyFilesystemOpenPath(thread, path, options, policy, writer, metadata);
			}
		}
		if (code == 0 && (!writer ||
			(metadata.kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR && metadata.kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) ||
			((options & DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY) && metadata.kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY)))
			code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	return code > 0 ? -EIO : code;
}

void DarlingServer::Call::ReadonlyFilesystemOpenPath::processCall() {
	FD writer;
	Filesystem::ReadonlyDescriptorMetadata metadata{};
	const int code = openReadonlyFilesystemNode(_thread, nullptr, _body.path_length, _body.path,
		_body.final_symlink, _body.open_options, writer, metadata);
	_sendReply(code, std::move(writer), metadata.kind, metadata.uid, metadata.gid, metadata.mode,
		metadata.size, metadata.links, metadata.contentRevision);
};

void DarlingServer::Call::ReadonlyFilesystemOpenAt::processCall() {
	FD writer;
	Filesystem::ReadonlyDescriptorMetadata metadata{};
	const int code = openReadonlyFilesystemNode(_thread, &_body.directory, _body.path_length, _body.path,
		_body.final_symlink, _body.open_options, writer, metadata);
	_sendReply(code, std::move(writer), metadata.kind, metadata.uid, metadata.gid, metadata.mode,
		metadata.size, metadata.links, metadata.contentRevision);
};

void DarlingServer::Call::ReadonlyFilesystemStatAt::processCall() {
	int code = -ESRCH;
	darling_recorded_path_stat selected{};
	Filesystem::PathFinalSymlink policy;
	switch (_body.final_symlink) {
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW: policy = Filesystem::PathFinalSymlink::Follow; break;
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN: policy = Filesystem::PathFinalSymlink::Retain; break;
	default: sendBasicReply(-EINVAL); return;
	}
	try {
		if (_body.path_length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) code = -ENAMETOOLONG;
		else if (!_body.path_length || std::memchr(_body.path, 0, _body.path_length)) code = -EINVAL;
		else if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				std::string path(reinterpret_cast<const char*>(_body.path), _body.path_length);
				code = process->readonlyFilesystemStatAt(thread, _body.directory, path, policy, selected);
			}
		}
		if (code == 0 && !darling_recorded_path_stat_valid_transport(&selected)) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	const auto& values = selected.fields;
	_sendReply(code > 0 ? -EIO : code, selected.kind, values.present, values.device, values.inode,
		values.links, values.size, values.blocks512, values.block_size, values.uid, values.gid,
		values.permissions, values.flags, values.generation,
		values.access.seconds, values.access.nanoseconds, values.modification.seconds,
		values.modification.nanoseconds, values.change.seconds, values.change.nanoseconds,
		values.birth.seconds, values.birth.nanoseconds);
};

void DarlingServer::Call::LegacyHeldOwner::processCall() {
	int code = -ESRCH;
	uint32_t bound = 0, uid = 0, gid = 0, permissions = 0;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->legacyHeldOwner(thread, Server::sharedInstance().startupFilesystem(),
					_body.descriptor, bound, uid, gid, permissions);
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, bound, uid, gid, permissions);
}

void DarlingServer::Call::ReadonlyFilesystemDescriptorStat::processCall() {
	int code = -ESRCH;
	darling_recorded_path_stat selected{};
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemDescriptorStat(thread, _body.descriptor, selected);
		}
		if (code == 0 && (!darling_recorded_path_stat_valid_transport(&selected) ||
			(selected.kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR && selected.kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY)))
			code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	const auto& values = selected.fields;
	_sendReply(code > 0 ? -EIO : code, selected.kind, values.present, values.device, values.inode,
		values.links, values.size, values.blocks512, values.block_size, values.uid, values.gid,
		values.permissions, values.flags, values.generation,
		values.access.seconds, values.access.nanoseconds, values.modification.seconds,
		values.modification.nanoseconds, values.change.seconds, values.change.nanoseconds,
		values.birth.seconds, values.birth.nanoseconds);
};

void DarlingServer::Call::ReadonlyFilesystemDescriptorCwd::processCall() {
	int code = -ESRCH;
	try {
		if (_body.operation != DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR &&
			_body.operation != DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR) code = -EINVAL;
		else if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemDescriptorCwd(thread, _body.descriptor, _body.operation);
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code);
};

void DarlingServer::Call::ReadonlyFilesystemDescriptorPath::processCall() {
	int code = -ESRCH;
	std::string path;
	try {
		if (!_body.capacity || _body.capacity > DSERVER_READONLY_FILESYSTEM_DESCRIPTOR_PATH_CAPACITY) code = -EINVAL;
		else if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemDescriptorPath(thread, _body.descriptor, _body.capacity, path);
		}
		if (code == 0 && (path.empty() || path.front() != '/' || path.find('\0') != std::string::npos || path.size() >= _body.capacity))
			code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	const uint32_t count = code == 0 ? static_cast<uint32_t>(path.size() + 1) : 0;
	_sendReply(code > 0 ? -EIO : code, count, reinterpret_cast<const uint8_t*>(path.c_str()));
};

void DarlingServer::Call::ReadonlyFilesystemClassifyNode::processCall() {
	int code = -ESRCH;
	Filesystem::ReadonlyDescriptorDisposition route{};
	uint32_t kind = 0, access = 0;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemClassifyNode(thread, Server::sharedInstance().startupFilesystem(),
					_body.descriptor, route, kind, access);
		}
		if (code == 0) {
			if (route == Filesystem::ReadonlyDescriptorDisposition::Native) {
				if (kind || access) code = -EIO;
			} else if (route == Filesystem::ReadonlyDescriptorDisposition::OwnedPipe) {
				if (kind || (access != DSERVER_READONLY_FILESYSTEM_ACCESS_READ && access != DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE)) code = -EIO;
			 } else if (route == Filesystem::ReadonlyDescriptorDisposition::LocalStreamRead) {
                if (kind || access != DSERVER_READONLY_FILESYSTEM_ACCESS_READ) code = -EIO;
            } else if (route == Filesystem::ReadonlyDescriptorDisposition::AssignedTerminal) {
                if (kind || access != (DSERVER_READONLY_FILESYSTEM_ACCESS_READ | DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE)) code=-EIO;
            } else if (route == Filesystem::ReadonlyDescriptorDisposition::SessionAccounting) {
				if (kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR ||
					(access != DSERVER_READONLY_FILESYSTEM_ACCESS_READ &&
					 access != (DSERVER_READONLY_FILESYSTEM_ACCESS_READ | DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE)))
					code = -EIO;
			} else if (route != Filesystem::ReadonlyDescriptorDisposition::Managed ||
				(kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR && kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) ||
				access != DSERVER_READONLY_FILESYSTEM_ACCESS_READ) code = -EIO;
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, code == 0 ? static_cast<uint32_t>(route) : 0, code == 0 ? kind : 0, code == 0 ? access : 0);
};

void DarlingServer::Call::ReadonlyFilesystemDescriptorFlags::processCall() {
	int code = -ESRCH;
	uint32_t kind = 0, access = 0, flags = 0;
	constexpr uint32_t mask = DSERVER_READONLY_FILESYSTEM_FLAG_APPEND | DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK;
	try {
		if ((_body.operation != DSERVER_READONLY_FILESYSTEM_FLAGS_GET && _body.operation != DSERVER_READONLY_FILESYSTEM_FLAGS_SET) ||
			(_body.operation == DSERVER_READONLY_FILESYSTEM_FLAGS_GET && _body.flags) || (_body.flags & ~mask)) code = -EINVAL;
		else if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemDescriptorFlags(thread, _body.descriptor, _body.operation, _body.flags, kind, access, flags);
		}
		if (code == 0 && ((kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR && kind != DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY) ||
			access != DSERVER_READONLY_FILESYSTEM_ACCESS_READ || (flags & ~mask))) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, code == 0 ? kind : 0, code == 0 ? access : 0, code == 0 ? flags : 0);
};

void DarlingServer::Call::ReadonlyFilesystemDirectoryRead::processCall() {
	int code = -ESRCH;
	uint64_t actual = 0;
	try {
		const bool legacy = _body.layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY;
		if ((!legacy && _body.layout != DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE) ||
			!_body.requested || _body.requested > INT64_MAX) code = -EINVAL;
		else if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemDirectoryRead(thread, _body.descriptor,
					_body.destination, _body.requested, _body.base_address, _body.layout, actual);
		}
		if (code == 0 && (actual > _body.requested || actual > DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT ||
			(actual && (actual < (legacy ? 12U : 24U) || actual % (legacy ? 4U : 8U))))) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, code == 0 ? actual : 0);
};

void DarlingServer::Call::ReadonlyFilesystemDirectorySeek::processCall() {
	int code = -ESRCH;
	uint64_t position = 0;
	try {
		const bool current = _body.origin == DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT;
		if ((!current && _body.origin != DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN) ||
			_body.offset < 0 || (current && _body.offset)) code = -EINVAL;
		else if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemDirectorySeek(thread, _body.descriptor, _body.offset,
					current ? Filesystem::SeekOrigin::Current : Filesystem::SeekOrigin::Begin, position);
		}
		if (code == 0 && position > INT64_MAX) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, code == 0 ? position : 0);
};

static int selectedReadonlyFilesystemStatfs(const std::weak_ptr<DarlingServer::Thread>& threadReference,
	const int* descriptor, uint32_t pathLength, const uint8_t* pathBytes,
	uint32_t typeCapacity, uint32_t mountCapacity, uint32_t sourceCapacity,
	darling_recorded_statfs& output) {
	int code = -ESRCH;
	try {
		if (!typeCapacity || typeCapacity > DARLING_RECORDED_STATFS_TYPE_CAPACITY ||
			!mountCapacity || mountCapacity > DARLING_RECORDED_STATFS_MOUNT_CAPACITY ||
			!sourceCapacity || sourceCapacity > DARLING_RECORDED_STATFS_SOURCE_CAPACITY) code = -EINVAL;
		else if (!descriptor && pathLength >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) code = -ENAMETOOLONG;
		else if (!descriptor && (!pathLength || std::memchr(pathBytes, 0, pathLength))) code = -EINVAL;
		else if (auto thread = threadReference.lock()) {
			if (auto process = thread->process()) {
				if (descriptor) code = process->readonlyFilesystemStatfsDescriptor(thread, *descriptor, output);
				else code = process->readonlyFilesystemStatfsPath(thread,
					std::string(reinterpret_cast<const char*>(pathBytes), pathLength), output);
			}
		}
		if (code == 0 && !darling_recorded_statfs_valid_transport(&output)) code = -EIO;
		if (code == 0 && (output.type_name_length > typeCapacity ||
			output.mount_name_length > mountCapacity || output.source_name_length > sourceCapacity)) code = -ERANGE;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	if (code) output = {};
	return code > 0 ? -EIO : code;
}

void DarlingServer::Call::ReadonlyFilesystemStatfsPath::processCall() {
	darling_recorded_statfs value{};
	const int code = selectedReadonlyFilesystemStatfs(_thread, nullptr, _body.path_length, _body.path,
		_body.type_capacity, _body.mount_capacity, _body.source_capacity, value);
	_sendReply(code, value.present, value.block_size, value.io_size, value.blocks, value.free_blocks,
		value.available_blocks, value.files, value.free_files, value.fsid0, value.fsid1, value.owner,
		value.filesystem_type, value.flags, value.subtype, value.type_name_length, value.type_name,
		value.mount_name_length, value.mount_name, value.source_name_length, value.source_name);
};

void DarlingServer::Call::ReadonlyFilesystemStatfsDescriptor::processCall() {
	darling_recorded_statfs value{};
	const int code = selectedReadonlyFilesystemStatfs(_thread, &_body.descriptor, 0, nullptr,
		_body.type_capacity, _body.mount_capacity, _body.source_capacity, value);
	_sendReply(code, value.present, value.block_size, value.io_size, value.blocks, value.free_blocks,
		value.available_blocks, value.files, value.free_files, value.fsid0, value.fsid1, value.owner,
		value.filesystem_type, value.flags, value.subtype, value.type_name_length, value.type_name,
		value.mount_name_length, value.mount_name, value.source_name_length, value.source_name);
};

static int readonlyFilesystemQueryPath(uint32_t length, const uint8_t* bytes, std::string& output) {
	if (length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) return -ENAMETOOLONG;
	if (!length) return -ENOENT;
	if (std::memchr(bytes, 0, length)) return -EINVAL;
	output.assign(reinterpret_cast<const char*>(bytes), length);
	return 0;
}

static int readlinkReadonlyFilesystem(const std::weak_ptr<DarlingServer::Thread>& threadReference,
	const int* directory, uint32_t pathLength, const uint8_t* pathBytes, uint32_t requested, std::string& output) {
	int code = -ESRCH;
	try {
		std::string path;
		if (requested > DSERVER_READONLY_FILESYSTEM_READLINK_LIMIT) code = -EINVAL;
		else if ((code = readonlyFilesystemQueryPath(pathLength, pathBytes, path)) == 0) {
			code = -ESRCH;
			if (auto thread = threadReference.lock()) {
				if (auto process = thread->process())
					code = process->readonlyFilesystemReadlink(thread, path, directory, requested, output);
			}
		}
		if (!code && output.size() > requested) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	if (code) output.clear();
	return code > 0 ? -EIO : code;
}

void DarlingServer::Call::ReadonlyFilesystemReadlinkPath::processCall() {
	std::string target;
	const int code = readlinkReadonlyFilesystem(_thread, nullptr, _body.path_length, _body.path,
		_body.requested_count, target);
	_sendReply(code, static_cast<uint32_t>(target.size()), reinterpret_cast<const uint8_t*>(target.data()));
};

void DarlingServer::Call::ReadonlyFilesystemReadlinkAt::processCall() {
	std::string target;
	const int code = readlinkReadonlyFilesystem(_thread, &_body.directory, _body.path_length, _body.path,
		_body.requested_count, target);
	_sendReply(code, static_cast<uint32_t>(target.size()), reinterpret_cast<const uint8_t*>(target.data()));
};

static int accessReadonlyFilesystem(const std::weak_ptr<DarlingServer::Thread>& threadReference,
	const int* directory, uint32_t pathLength, const uint8_t* pathBytes, uint32_t mode,
	uint32_t credentialBasis, uint32_t finalSymlink) {
	using DarlingServer::Filesystem::CredentialBasis;
	using DarlingServer::Filesystem::PathFinalSymlink;
	if (mode & ~UINT32_C(7)) return -EINVAL;
	CredentialBasis basis;
	switch (credentialBasis) {
	case DSERVER_READONLY_FILESYSTEM_CREDENTIAL_REAL: basis = CredentialBasis::Real; break;
	case DSERVER_READONLY_FILESYSTEM_CREDENTIAL_EFFECTIVE: basis = CredentialBasis::Effective; break;
	default: return -EINVAL;
	}
	PathFinalSymlink policy;
	switch (finalSymlink) {
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW: policy = PathFinalSymlink::Follow; break;
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN: policy = PathFinalSymlink::Retain; break;
	default: return -EINVAL;
	}
	int code = -ESRCH;
	try {
		std::string path;
		if ((code = readonlyFilesystemQueryPath(pathLength, pathBytes, path)) == 0) {
			code = -ESRCH;
			if (auto thread = threadReference.lock()) {
				if (auto process = thread->process())
					code = process->readonlyFilesystemAccess(thread, path, directory, static_cast<int>(mode), basis, policy);
			}
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	return code > 0 ? -EIO : code;
}

void DarlingServer::Call::ReadonlyFilesystemAccessPath::processCall() {
	_sendReply(accessReadonlyFilesystem(_thread, nullptr, _body.path_length, _body.path,
		_body.mode, _body.credential_basis, _body.final_symlink));
};

void DarlingServer::Call::ReadonlyFilesystemAccessAt::processCall() {
	_sendReply(accessReadonlyFilesystem(_thread, &_body.directory, _body.path_length, _body.path,
		_body.mode, _body.credential_basis, _body.final_symlink));
};

void DarlingServer::Call::ReadonlyFilesystemPrepareExec::processCall() {
	int code = -ESRCH;
	FD image;
	uint64_t imageSize = 0;
	try {
		std::string path;
		if ((code = readonlyFilesystemQueryPath(_body.path_length, _body.path, path)) == 0) {
			code = -ESRCH;
			if (auto thread = _thread.lock()) {
				if (auto* process = thread->process().get())
					code = process->readonlyFilesystemPrepareExec(std::move(thread), std::move(path), image, imageSize);
			}
		}
		if (!code && (image.fd() < 0 || !imageSize || imageSize > DSERVER_READONLY_FILESYSTEM_EXEC_IMAGE_LIMIT)) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	if (code > 0) code = -EIO;
	// Only the successful reply takes output ownership. The bounded retained
	// preparation still creates no checkout, attempt or credential change.
	if (code) { image = FD(); imageSize = 0; }
	_sendReply(code, std::move(image), imageSize);
};

void DarlingServer::Call::ReadonlyFilesystemReadAt::processCall() {
	int code = -ESRCH;
	std::vector<uint8_t> bytes;
	try {
		if (_body.requested_count > DSERVER_READONLY_FILESYSTEM_READ_LIMIT) {
			code = -EINVAL;
		} else if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				// The generated Call retains this received descriptor for the full
				// operation. It is a borrowed native writer, never a numeric key.
				code = process->readonlyFilesystemReadAt(thread, _body.writer, _body.offset,
					_body.requested_count, bytes);
			}
		}
		if (code == 0 && bytes.size() > _body.requested_count) code = -EIO;
	} catch (const std::bad_alloc&) {
		code = -ENOMEM;
	} catch (const std::system_error& error) {
		code = error.code().value() > 0 ? -error.code().value() : -EIO;
	} catch (...) {
		code = -EIO;
	}
	_sendReply(code > 0 ? -EIO : code, code == 0 ? static_cast<uint32_t>(bytes.size()) : 0,
		code == 0 && !bytes.empty() ? bytes.data() : nullptr);
};

void DarlingServer::Call::ReadonlyFilesystemClassify::processCall() {
	int code = -ESRCH;
	Filesystem::ReadonlyDescriptorDisposition route{};
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemClassify(thread, _body.descriptor, route);
		}
		if (code == 0 && route != Filesystem::ReadonlyDescriptorDisposition::Native &&
			route != Filesystem::ReadonlyDescriptorDisposition::Managed) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, route == Filesystem::ReadonlyDescriptorDisposition::Managed ?
		DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED : DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE);
};

void DarlingServer::Call::ReadonlyFilesystemClassifyDispatch::processCall() {
	int code = -ESRCH;
	Filesystem::ReadonlyDescriptorDisposition route{};
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemClassifyDispatch(thread,
					Server::sharedInstance().startupFilesystem(), _body.descriptor, route);
		}
		if (code == 0 && route != Filesystem::ReadonlyDescriptorDisposition::Native &&
			route != Filesystem::ReadonlyDescriptorDisposition::Managed) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, static_cast<uint32_t>(route));
};

void DarlingServer::Call::ReadonlyFilesystemClassifyOwnedPipe::processCall() {
	int code = -ESRCH;
	Filesystem::ReadonlyDescriptorDisposition route{};
	uint32_t access = 0;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemClassifyOwnedPipe(thread,
					Server::sharedInstance().startupFilesystem(), _body.descriptor, route, access);
		}
		if (code == 0) {
			if (route == Filesystem::ReadonlyDescriptorDisposition::OwnedPipe) {
				if (access != DSERVER_READONLY_FILESYSTEM_ACCESS_READ &&
					access != DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE) code = -EIO;
			} else if ((route != Filesystem::ReadonlyDescriptorDisposition::Native &&
				route != Filesystem::ReadonlyDescriptorDisposition::Managed) || access) code = -EIO;
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, code == 0 ? static_cast<uint32_t>(route) : 0, code == 0 ? access : 0);
};

void DarlingServer::Call::ReadonlyFilesystemReadGuest::processCall() {
	int code = -ESRCH;
	uint64_t actual = 0;
	try {
		if (_body.requested > INT64_MAX ||
			(_body.operation != DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL &&
			 _body.operation != DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL) ||
			(_body.operation == DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL ? _body.offset < 0 : _body.offset != 0)) {
			code = -EINVAL;
		} else if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemReadGuest(thread, _body.descriptor,
					{{_body.destination, _body.requested}}, _body.operation, _body.offset, actual);
		}
		if (code == 0 && actual > _body.requested) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	// Actual destination progress already owns its cursor commit. A lost
	// response cannot turn this operation into a new request or undo progress.
	_sendReply(code > 0 ? -EIO : code, code == 0 ? actual : 0);
};

void DarlingServer::Call::ReadonlyFilesystemReadvGuest::processCall() {
	int code = -ESRCH;
	uint64_t actual = 0, requested = 0;
	try {
		// Keep reply publication outside error conversion, including malformed
		// metadata. A delivery exception must never send a second reply.
		auto perform = [&]() -> int {
			if (!_body.vector_count || _body.vector_count > DSERVER_READONLY_FILESYSTEM_IOV_MAX ||
				(_body.operation != DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL &&
				 _body.operation != DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL) ||
				(_body.operation == DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL ? _body.offset < 0 : _body.offset != 0)) {
				return -EINVAL;
			}
			const uint32_t lengths[4]{_body.slice0_length, _body.slice1_length, _body.slice2_length, _body.slice3_length};
			const uint8_t* slices[4]{_body.slice0, _body.slice1, _body.slice2, _body.slice3};
			std::vector<Filesystem::ReadDestination> destinations;
			destinations.reserve(_body.vector_count);
			auto littleEndian = [](const uint8_t* bytes) {
				uint64_t value = 0;
				for (unsigned index = 0; index < 8; ++index) value |= static_cast<uint64_t>(bytes[index]) << (index * 8);
				return value;
			};
			uint32_t remaining = _body.vector_count;
			for (unsigned slice = 0; slice < 4; ++slice) {
				const uint32_t count = std::min(remaining, DSERVER_READONLY_FILESYSTEM_IOV_SLICE_SIZE /
					DSERVER_READONLY_FILESYSTEM_IOV_TUPLE_SIZE);
				if (lengths[slice] != count * DSERVER_READONLY_FILESYSTEM_IOV_TUPLE_SIZE) {
					return -EINVAL;
				}
				for (uint32_t index = 0; index < count; ++index) {
					const auto* tuple = slices[slice] + index * DSERVER_READONLY_FILESYSTEM_IOV_TUPLE_SIZE;
					Filesystem::ReadDestination destination{littleEndian(tuple), littleEndian(tuple + 8)};
					if (destination.length > static_cast<uint64_t>(INT64_MAX) - requested) {
						return -EINVAL;
					}
					requested += destination.length;
					destinations.push_back(destination);
				}
				remaining -= count;
			}
			if (auto thread = _thread.lock()) {
				if (auto process = thread->process())
					return process->readonlyFilesystemReadGuest(thread, _body.descriptor,
						std::move(destinations), _body.operation, _body.offset, actual);
			}
			return -ESRCH;
		};
		code = perform();
		if (code == 0 && actual > requested) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, code == 0 ? actual : 0);
};

void DarlingServer::Call::ReadonlyFilesystemRead::processCall() {
	int code = -ESRCH;
	std::vector<uint8_t> bytes;
	try {
		if (_body.requested_count > DSERVER_READONLY_FILESYSTEM_READ_LIMIT) {
			code = -EINVAL;
		} else if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemRead(thread, _body.writer, _body.requested_count, bytes);
		}
		if (code == 0 && bytes.size() > _body.requested_count) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	// A successful Process operation has committed its shared cursor. Failure
	// to deliver this reply cannot safely be retried as a new sequential read.
	_sendReply(code > 0 ? -EIO : code, code == 0 ? static_cast<uint32_t>(bytes.size()) : 0,
		code == 0 && !bytes.empty() ? bytes.data() : nullptr);
};

void DarlingServer::Call::ReadonlyFilesystemSeek::processCall() {
	int code = -ESRCH;
	uint64_t offset = 0;
	Filesystem::SeekOrigin origin;
	switch (_body.origin) {
		case DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN: origin = Filesystem::SeekOrigin::Begin; break;
		case DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT: origin = Filesystem::SeekOrigin::Current; break;
		case DSERVER_READONLY_FILESYSTEM_SEEK_END: origin = Filesystem::SeekOrigin::End; break;
		default: _sendReply(-EINVAL, 0); return;
	}
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemSeek(thread, _body.writer, _body.offset, origin, offset);
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, offset);
};

void DarlingServer::Call::ReadonlyFilesystemDescribe::processCall() {
	int code = -ESRCH;
	Filesystem::ReadonlyDescriptorMetadata metadata{};
	Filesystem::OpenDescriptionStatus status{};
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemDescriptionStatus(thread, _body.writer, metadata, status);
		}
		if (code == 0 && (metadata.kind != DSERVER_READONLY_FILESYSTEM_KIND_REGULAR ||
			status.access != Filesystem::DataAccess::Read ||
			(status.flags != Filesystem::DescriptionFlags::None && status.flags != Filesystem::DescriptionFlags::Append))) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, metadata.kind, metadata.uid, metadata.gid, metadata.mode,
		metadata.size, metadata.links, metadata.contentRevision, status.offset,
		DSERVER_READONLY_FILESYSTEM_ACCESS_READ,
		status.flags == Filesystem::DescriptionFlags::Append ? DSERVER_READONLY_FILESYSTEM_FLAG_APPEND : 0);
};

void DarlingServer::Call::ReadonlyFilesystemRegularStat::processCall() {
	int code = -ESRCH;
	darling_recorded_regular_stat values{};
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemRegularStat(thread, _body.writer, values);
		}
		if (code == 0 && !darling_recorded_regular_stat_valid_transport(&values)) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, values.present, values.device, values.inode,
		values.links, values.size, values.blocks512,
		values.block_size, values.uid, values.gid,
		values.permissions, values.flags, values.generation,
		values.access.seconds, values.access.nanoseconds, values.modification.seconds,
		values.modification.nanoseconds, values.change.seconds, values.change.nanoseconds,
		values.birth.seconds, values.birth.nanoseconds);
};

void DarlingServer::Call::ReadonlyFilesystemRegularPathStat::processCall() {
	int code = -ESRCH;
	darling_recorded_regular_stat values{};
	try {
		if (_body.path_length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) {
			code = -ENAMETOOLONG;
		} else if (!_body.path_length || _body.path[0] != '/' ||
			std::memchr(_body.path, 0, _body.path_length)) {
			code = -EINVAL;
		} else if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				std::string path(reinterpret_cast<const char*>(_body.path), _body.path_length);
				code = process->readonlyFilesystemRegularPathStat(thread, path, values);
			}
		}
		if (code == 0 && !darling_recorded_regular_stat_valid_transport(&values)) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, values.present, values.device, values.inode,
		values.links, values.size, values.blocks512, values.block_size, values.uid, values.gid,
		values.permissions, values.flags, values.generation,
		values.access.seconds, values.access.nanoseconds, values.modification.seconds,
		values.modification.nanoseconds, values.change.seconds, values.change.nanoseconds,
		values.birth.seconds, values.birth.nanoseconds);
};

void DarlingServer::Call::DevelopmentFilesystemPathStat::processCall() {
	int code = -ESRCH;
	darling_recorded_path_stat selected{};
	Filesystem::PathFinalSymlink policy;
	switch (_body.final_symlink) {
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW: policy = Filesystem::PathFinalSymlink::Follow; break;
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN: policy = Filesystem::PathFinalSymlink::Retain; break;
	default: sendBasicReply(-EINVAL); return;
	}
	try {
		if (_body.path_length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) {
			code = -ENAMETOOLONG;
		} else if (!_body.path_length || _body.path[0] != '/' ||
			std::memchr(_body.path, 0, _body.path_length)) {
			code = -EINVAL;
		} else if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				std::string path(reinterpret_cast<const char*>(_body.path), _body.path_length);
				code = process->developmentFilesystemPathStat(thread, path, policy, selected);
			}
		}
		if (code == 0 && !darling_recorded_path_stat_valid_transport(&selected)) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	const auto& values = selected.fields;
	_sendReply(code > 0 ? -EIO : code, selected.kind, values.present, values.device, values.inode,
		values.links, values.size, values.blocks512, values.block_size, values.uid, values.gid,
		values.permissions, values.flags, values.generation,
		values.access.seconds, values.access.nanoseconds, values.modification.seconds,
		values.modification.nanoseconds, values.change.seconds, values.change.nanoseconds,
		values.birth.seconds, values.birth.nanoseconds);
};

void DarlingServer::Call::ReadonlyFilesystemPathStat::processCall() {
	int code = -ESRCH;
	darling_recorded_path_stat selected{};
	Filesystem::PathFinalSymlink policy;
	switch (_body.final_symlink) {
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW: policy = Filesystem::PathFinalSymlink::Follow; break;
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN: policy = Filesystem::PathFinalSymlink::Retain; break;
	default: sendBasicReply(-EINVAL); return;
	}
	try {
		if (_body.path_length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) {
			code = -ENAMETOOLONG;
		} else if (!_body.path_length || _body.path[0] != '/' ||
			std::memchr(_body.path, 0, _body.path_length)) {
			code = -EINVAL;
		} else if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				std::string path(reinterpret_cast<const char*>(_body.path), _body.path_length);
				code = process->readonlyFilesystemPathStat(thread, path, policy, selected);
			}
		}
		if (code == 0 && !darling_recorded_path_stat_valid_transport(&selected)) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	const auto& values = selected.fields;
	_sendReply(code > 0 ? -EIO : code, selected.kind, values.present, values.device, values.inode,
		values.links, values.size, values.blocks512, values.block_size, values.uid, values.gid,
		values.permissions, values.flags, values.generation,
		values.access.seconds, values.access.nanoseconds, values.modification.seconds,
		values.modification.nanoseconds, values.change.seconds, values.change.nanoseconds,
		values.birth.seconds, values.birth.nanoseconds);
};

static int dispatchReadonlyFilesystemPathStat(const std::weak_ptr<DarlingServer::Thread>& threadReference,
	uint32_t pathLength, const uint8_t* pathBytes, uint32_t finalSymlink, bool cwd,
	DarlingServer::Filesystem::ReadonlyDescriptorDisposition& route, darling_recorded_path_stat& selected) {
	using namespace DarlingServer;
	int code = -ESRCH;
	Filesystem::PathFinalSymlink policy;
	switch (finalSymlink) {
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW: policy = Filesystem::PathFinalSymlink::Follow; break;
	case DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN: policy = Filesystem::PathFinalSymlink::Retain; break;
	default: return -EINVAL;
	}
	try {
		if (pathLength >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) {
			code = -ENAMETOOLONG;
		} else if (!pathLength || std::memchr(pathBytes, 0, pathLength)) {
			code = -EINVAL;
		} else if (auto thread = threadReference.lock()) {
			if (auto process = thread->process()) {
				std::string path(reinterpret_cast<const char*>(pathBytes), pathLength);
				const auto& startup = Server::sharedInstance().startupFilesystem();
				code = cwd ? process->readonlyFilesystemPathStatCwd(thread, startup, path, policy, route, selected) :
					process->readonlyFilesystemPathStatDispatch(thread, startup, path, policy, route, selected);
			}
		}
		if (code == 0) {
			if (route == Filesystem::ReadonlyDescriptorDisposition::Native) selected = {};
			else if (route != Filesystem::ReadonlyDescriptorDisposition::Managed ||
				!darling_recorded_path_stat_valid_transport(&selected)) code = -EIO;
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	return code > 0 ? -EIO : code;
}

void DarlingServer::Call::ReadonlyFilesystemPathStatDispatch::processCall() {
	darling_recorded_path_stat selected{};
	Filesystem::ReadonlyDescriptorDisposition route{};
	const int code = dispatchReadonlyFilesystemPathStat(_thread, _body.path_length, _body.path,
		_body.final_symlink, false, route, selected);
	const auto& values = selected.fields;
	_sendReply(code > 0 ? -EIO : code, static_cast<uint32_t>(route), selected.kind, values.present, values.device, values.inode,
		values.links, values.size, values.blocks512, values.block_size, values.uid, values.gid,
		values.permissions, values.flags, values.generation,
		values.access.seconds, values.access.nanoseconds, values.modification.seconds,
		values.modification.nanoseconds, values.change.seconds, values.change.nanoseconds,
		values.birth.seconds, values.birth.nanoseconds);
};

void DarlingServer::Call::ReadonlyFilesystemPathStatCwd::processCall() {
	darling_recorded_path_stat selected{};
	Filesystem::ReadonlyDescriptorDisposition route{};
	const int code = dispatchReadonlyFilesystemPathStat(_thread, _body.path_length, _body.path,
		_body.final_symlink, true, route, selected);
	const auto& values = selected.fields;
	_sendReply(code > 0 ? -EIO : code, static_cast<uint32_t>(route), selected.kind, values.present, values.device, values.inode,
		values.links, values.size, values.blocks512, values.block_size, values.uid, values.gid,
		values.permissions, values.flags, values.generation,
		values.access.seconds, values.access.nanoseconds, values.modification.seconds,
		values.modification.nanoseconds, values.change.seconds, values.change.nanoseconds,
		values.birth.seconds, values.birth.nanoseconds);
};

void DarlingServer::Call::ReadonlyFilesystemCwd::processCall() {
	int code = -ESRCH;
	Filesystem::ReadonlyDescriptorDisposition route{};
	const bool change = _body.operation == DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR ||
		_body.operation == DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR;
	try {
		if (!change && _body.operation != DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR &&
			_body.operation != DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY &&
			_body.operation != DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY) code = -EINVAL;
		else if (_body.path_length >= DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY) code = -ENAMETOOLONG;
		else if ((change ? !_body.path_length : _body.path_length != 0) ||
			std::memchr(_body.path, 0, _body.path_length)) code = -EINVAL;
		else if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				std::string path(reinterpret_cast<const char*>(_body.path), _body.path_length);
				code = process->readonlyFilesystemCwd(thread, Server::sharedInstance().startupFilesystem(),
					_body.operation, path, route);
			}
		}
		if (code == 0 && route != Filesystem::ReadonlyDescriptorDisposition::Native &&
			route != Filesystem::ReadonlyDescriptorDisposition::Managed) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code, static_cast<uint32_t>(route));
};

void DarlingServer::Call::ReadonlyFilesystemSetFlags::processCall() {
	int code = -ESRCH;
	try {
		if (_body.flags & ~DSERVER_READONLY_FILESYSTEM_FLAG_APPEND) {
			code = -EINVAL;
		} else if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = process->readonlyFilesystemSetStatusFlags(thread, _body.writer,
					_body.flags ? Filesystem::DescriptionFlags::Append : Filesystem::DescriptionFlags::None);
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code > 0 ? -EIO : code);
};

void DarlingServer::Call::SessionAccountingOpen::processCall() {
	int code = -ESRCH;
	FD record;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = _body.writable > 1 ? -EINVAL :
					process->openSessionAccounting(thread, _body.writable, record);
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (...) { code = -EIO; }
	_sendReply(code, std::move(record));
}

void DarlingServer::Call::SessionPtyOwner::processCall() {
    int code = -ESRCH;
    uint32_t owner = UINT32_MAX;
    FD unused;
    try {
        if (auto thread = _thread.lock()) {
            if (auto process = thread->process())
                code = process->openSessionPty(thread, _body.number, true, unused,
                    &owner, _body.device, _body.inode, _body.uid, _body.gid);
        }
    } catch (const std::bad_alloc&) { code = -ENOMEM; }
    catch (...) { code = -EIO; }
    _sendReply(code, owner);
}

void DarlingServer::Call::SessionPtyOpen::processCall() {
	int code = -ESRCH;
	FD terminal;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process())
				code = _body.metadata_only > 1 ? -EINVAL :
					process->openSessionPty(thread, _body.number, _body.metadata_only, terminal);
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (...) { code = -EIO; }
	_sendReply(code, std::move(terminal));
}

void DarlingServer::Call::NativePipeCreate::processCall() {
	int code = -ESRCH;
	FD reader, writer;
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) code = process->createNativePipe(thread, reader, writer);
		}
		if (code == 0 && (!reader || !writer || reader.fd() == writer.fd())) code = -EIO;
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	// Generated FD owners precede reply allocation. Both endpoint references
	// close on failed serialization/queue delivery; the bounded O_PATH record
	// may remain committed until Process retirement, without retaining I/O.
	_sendReply(code > 0 ? -EIO : code, std::move(reader), std::move(writer));
};

void DarlingServer::Call::VchrootPath::processCall() {
	int code = 0;
	size_t fullLength = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.buffer_size > 0) {
				auto path = process->vchrootPath();
				auto tmpstr = path.substr(0, _body.buffer_size - 1);
				auto len = std::min(tmpstr.length() + 1, _body.buffer_size);

				fullLength = path.length();

				if (!process->writeMemory(_body.buffer, tmpstr.c_str(), len, &code)) {
					// writeMemory returns a positive error code, but we want a negative one
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
};

void DarlingServer::Call::TaskSelfTrap::processCall() {
	const auto taskSelfPort = dtape_task_self_trap();
	_sendReply(0, taskSelfPort);
};

void DarlingServer::Call::HostSelfTrap::processCall() {
	const auto hostSelfPort = dtape_host_self_trap();
	static const uint32_t ringVersion = [] {
		const char* value = getenv("DSERVER_RPC_RING");
		if (value && strcmp(value, "2") == 0) {
			return DSERVER_RPC_RING_FUTEX_VERSION;
		}
		return value && strcmp(value, "1") == 0 ? DSERVER_RPC_RING_VERSION : 0U;
	}();
	if (_rpcRingOffer && ringVersion) {
		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (process) {
			std::shared_ptr<RpcRingLane> lane;
			std::optional<Message> extendedReply;
			try {
				lane = std::make_shared<RpcRingLane>(thread, process->id(), std::min(ringVersion, _rpcRingOffer));
				if (thread->attachRpcRingLane(lane)) {
					extendedReply.emplace(sizeof(dserver_rpc_reply_host_self_trap_t), 2);
					extendedReply->setAddress(_replyAddress);
					auto* body = reinterpret_cast<dserver_rpc_reply_host_self_trap_t*>(extendedReply->data().data());
					body->header.number = dserver_callnum_host_self_trap;
					body->header.code = 0;
					body->body.port_name = hostSelfPort;
					lane->attach(*extendedReply);
				}
			} catch (const std::exception&) {
				if (lane) {
					thread->dropRpcRingLane(lane.get());
				}
				extendedReply.reset();
			}
			if (extendedReply) {
				thread->pushCallReply(shared_from_this(), std::move(*extendedReply));
				return;
			}
		}
	}
	_sendReply(0, hostSelfPort);
};

void DarlingServer::Call::ThreadSelfTrap::processCall() {
	const auto threadSelfPort = dtape_thread_self_trap();
	_sendReply(0, threadSelfPort);
};

void DarlingServer::Call::MachReplyPort::processCall() {
	const auto machReplyPort = dtape_mach_reply_port();
	_sendReply(0, machReplyPort);
};

void DarlingServer::Call::Kprintf::processCall() {
	static auto kprintfLog = Log("kprintf");
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			char* tmp = (char*)malloc(_body.string_length + 1);

			if (tmp) {
				if (process->readMemory(_body.string, tmp, _body.string_length, &code)) {
					size_t len = _body.string_length;

					// strip trailing whitespace
					while (len > 0 && isspace(tmp[len - 1])) {
						--len;
					}
					tmp[len] = '\0';

					kprintfLog.info() << tmp << kprintfLog.endLog;
				} else {
					// readMemory returns a positive error code, but we want a negative one
					code = -code;
				}

				free(tmp);
			} else {
				code = -ENOMEM;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

// A process that was started suspended asks this once at start-up and stops itself if the answer is yes
// (it stays "stopped at start" until it asks again after being resumed, and then gets "no").
void DarlingServer::Call::StartedSuspended::processCall() {
	int code = 0;
	bool suspended = false;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (process->stoppedAtStart()) {
				process->setStoppedAtStart(false);
			} else {
				suspended = process->startSuspended();
				process->setStartSuspended(false);
				process->setStoppedAtStart(suspended);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, suspended);
};

void DarlingServer::Call::StoppedAtStart::processCall() {
	int code = 0;
	bool stopped = false;
	std::shared_ptr<Process> targetProcess = nullptr;

	if (_body.target == 0) {
		if (auto thread = _thread.lock()) {
			targetProcess = thread->process();
		}
	} else if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		targetProcess = *maybeTargetProcess;
	}

	if (targetProcess) {
		stopped = targetProcess->stoppedAtStart();
	} else {
		code = -ESRCH;
	}

	_sendReply(code, stopped);
};

void DarlingServer::Call::StartStopWait::processCall() {
	int code = 0;
	int32_t pid = 0;
	int32_t event = 0;
	bool pending = false;
	const bool stopped = _body.flags & 1;
	const bool continued = _body.flags & 2;
	const bool consume = _body.flags & 4;
	std::shared_ptr<Process> caller = nullptr;

	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	if (!caller) {
		code = -ESRCH;
	} else if (_body.target > 0) {
		auto maybeTarget = processRegistry().lookupEntryByNSID(_body.target);
		if (maybeTarget && (*maybeTarget)->parentProcess() == caller) {
			auto found = (*maybeTarget)->startStopEvent(stopped, continued, consume);
			if (found != Process::StartStopEvent::None) {
				pid = _body.target;
				event = static_cast<int32_t>(found);
			}
			pending = (*maybeTarget)->startStopPending(stopped, continued);
		}
	} else {
		// the caller's children in pid order, so that `after` can walk through them
		std::vector<std::shared_ptr<Process>> children;
		for (auto& process: processRegistry().copyEntries()) {
			if (process->parentProcess() == caller) {
				children.push_back(process);
			}
		}
		std::sort(children.begin(), children.end(), [](const auto& a, const auto& b) {
			return a->nsid() < b->nsid();
		});
		for (auto& child: children) {
			if (child->startStopPending(stopped, continued)) {
				pending = true;
			}
			if (pid != 0 || static_cast<int32_t>(child->nsid()) <= _body.after) {
				continue;
			}
			auto found = child->startStopEvent(stopped, continued, consume);
			if (found != Process::StartStopEvent::None) {
				pid = child->nsid();
				event = static_cast<int32_t>(found);
			}
		}
	}

	_sendReply(code, pid, event, pending);
};

void DarlingServer::Call::DatalessMaterialization::processCall() {
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.set) {
				process->setDatalessMaterialization(_body.allow);
				_sendReply(0, _body.allow);
			} else {
				_sendReply(0, process->datalessMaterialization());
			}
			return;
		}
	}

	_sendReply(-ESRCH, false);
};

void DarlingServer::Call::PtraceClassic::processCall() {
	int code = 0;

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		code = _mediateTracing(*maybeTargetProcess);
		if (code == 0) {
			(*maybeTargetProcess)->setClassicTraced();
		}
	} else {
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PtraceResume::processCall() {
	int code = 0;
	bool classic = false;
	std::shared_ptr<Process> caller;

	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		auto target = *maybeTargetProcess;
		classic = target->classicTraced();
		if (classic) {
			code = (caller && caller == target->tracerProcess()) ? target->resumeClassicStop(_body.signal, _body.detach) : EPERM;
		}
	} else {
		// not negated, like the other errors of the tracing calls
		code = ESRCH;
	}

	_sendReply(code, classic);
};

void DarlingServer::Call::ChildReaped::processCall() {
	if (auto thread = _thread.lock()) {
		Process::noteTraceeStatus(_body.pid, thread->process(), _body.wait_status);
	}

	_sendReply(0);
};

void DarlingServer::Call::TakeTraceeStatus::processCall() {
	std::optional<int> status;

	if (auto thread = _thread.lock()) {
		status = Process::takeTraceeStatus(_body.target, thread->process());
	}

	_sendReply(0, status.has_value(), status.value_or(0));
};

void DarlingServer::Call::SignalsReported::processCall() {
	bool reported = false;

	if (_body.target == 0) {
		for (const auto& process: processRegistry().copyEntries()) {
			reported = reported || process->signalsReported();
		}
	} else if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		reported = (*maybeTargetProcess)->signalsReported();
	}

	_sendReply(0, reported);
};

void DarlingServer::Call::TakeSigexcStop::processCall() {
	int code = 0;
	int32_t signal = 0;

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		auto targetProcess = *maybeTargetProcess;
		std::shared_ptr<Process> caller;

		if (auto thread = _thread.lock()) {
			caller = thread->process();
		}

		if (caller && caller == targetProcess->tracerProcess()) {
			int bsdSignal = 0;
			std::shared_lock lock(targetProcess->_rwlock);

			// a process that is being torn down has no task any more
			if (!targetProcess->_dtapeTask) {
				code = -ESRCH;
			} else if (dtape_task_take_sigexc_stop(targetProcess->_dtapeTask, &bsdSignal)) {
				signal = bsdSignal;
			} else if (targetProcess->_classicTraced) {
				// all stops of a classically traced process are reported here, so wait4(2) must not report a Linux
				// stop of it a second time
				signal = -1;
			}
		} else {
			code = -EPERM;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, signal);
};

void DarlingServer::Call::GetTracer::processCall() {
	int code = 0;
	int32_t tracer = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (auto tracerProcess = process->tracerProcess()) {
				tracer = tracerProcess->nsid();
			} else {
				// leave `tracer` as 0
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, tracer);
};

void DarlingServer::Call::Uidgid::processCall() {
	int code = -ESRCH;
	int uid = -1;
	int gid = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			// Legacy writes cannot express a thread credential override and must
			// not bypass the checked process operations. See tests/legacy-uidgid.md.
			if (_body.new_uid != -1 || _body.new_gid != -1) {
				code = -EOPNOTSUPP;
			} else {
				dtape_credentials_t credentials = {};
				code = process->credentials(dserver_credential_get, 0, 0, credentials);
				if (code == 0) {
					uid = static_cast<int32_t>(credentials.effective_uid);
					gid = static_cast<int32_t>(credentials.effective_gid);
				}
			}
		}
	}

	_sendReply(code, uid, gid);
};

void DarlingServer::Call::Credentials::processCall() {
	int code = -ESRCH;
	dtape_credentials_t credentials = {};
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = process->credentials(_body.operation, _body.first, _body.second, credentials);
		}
	}
	_sendReply(code, credentials.real_uid, credentials.effective_uid, credentials.saved_uid,
		credentials.real_gid, credentials.effective_gid, credentials.saved_gid);
};

void DarlingServer::Call::CredentialTaint::processCall() {
	int code = -ESRCH;
	uint32_t value = UINT32_MAX;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dtape_credentials_t credentials = {};
			bool tainted;
			code = process->credentials(dserver_credential_get, 0, 0, credentials, &tainted);
			if (code == 0) value = tainted ? 1 : 0;
		}
	}
	_sendReply(code, value);
};

void DarlingServer::Call::ProcessInfo::processCall() {
	int code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto caller = thread->process(); caller && !caller->isDead()) {
			if (_body.size != sizeof(dserver_process_info_t)) {
				code = -EINVAL;
			} else if (!_body.info) {
				code = -EFAULT;
			} else if (auto entry = processRegistry().lookupEntryByNSID(_body.id)) {
				// Like TaskIs64Bit, this only exposes basic identity of a guest
				// in this server's registry. It does not grant a task port or
				// relax the separate task-port and native procfs checks.
				auto target = *entry;
				if (_body.expected_eternal_id == DSERVER_PROCESS_INFO_ANY_ID ||
					_body.expected_eternal_id == target->eternalID()) {
					dserver_process_info_t info;
					code = target->credentialSnapshot(info);
					if (code == 0) {
						int error = 0;
						if (!caller->writeMemory(_body.info, &info, sizeof(info), &error))
							code = -(error ? error : EFAULT);
					}
				}
			}
		}
	}
	_sendReply(code);
};

void DarlingServer::Call::SetThreadHandles::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		thread->setThreadHandles(_body.pthread_handle, _body.dispatch_qaddr, _body.cancel_marked_addr);
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::Vchroot::processCall() {
	int code = 0;

	// TODO: wrap all `processCall` calls in try-catch like this
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				// Allocation must succeed before consuming the call-owned fd.
				// Detach it before the setter can throw during preparation.
				auto directory = std::make_shared<FD>(_body.directory_fd);
				_body.directory_fd = -1;
				process->setVchrootDirectory(std::move(directory));
			} else {
				code = -ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} catch (const std::system_error& err) {
		code = -err.code().value();
	} catch (...) {
		code = std::numeric_limits<int>::min();
	}

	_sendReply(code);
};

void DarlingServer::Call::MldrPath::processCall() {
	int code = 0;
	uint64_t fullLength = 0;
	try {
		if (auto thread = _thread.lock()) {
			if (auto* process = thread->process().get()) {
				auto mldrPath = Config::defaultMldrPath();
				fullLength = mldrPath.length();
				// The loader negotiates with NULL/0 before initial attachment and
				// before replacement check-in. That query performs no memory I/O.
				if (_body.buffer_size > 0) {
					ExecRouting::Peer route;
					code = ExecRouting::transport(Server::sharedInstance().startupFilesystem().source(), route);
					if (!code && route == ExecRouting::Peer::Managed) {
						code = process->readonlyFilesystemMldrPath(std::move(thread), std::move(mldrPath),
							_body.buffer, _body.buffer_size);
					} else if (!code) {
						auto tmpstr = mldrPath.substr(0, _body.buffer_size - 1);
						auto len = std::min(tmpstr.length() + 1, _body.buffer_size);
						if (!process->writeMemory(_body.buffer, tmpstr.c_str(), len, &code)) code = -code;
					}
				}
			} else {
				code = -ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} catch (const std::bad_alloc&) { code = -ENOMEM; }
	catch (const std::system_error& error) { code = error.code().value() > 0 ? -error.code().value() : -EIO; }
	catch (...) { code = -EIO; }
	_sendReply(code, fullLength, DSERVER_EXEC_PROTOCOL_VERSION);
};

void DarlingServer::Call::ThreadGetSpecialReplyPort::processCall() {
	_sendReply(0, dtape_thread_get_special_reply_port());
};

void DarlingServer::Call::MkTimerCreate::processCall() {
	_sendReply(0, dtape_mk_timer_create());
};

void DarlingServer::Call::PthreadKill::processCall() {
	int code = 0;

	if (auto targetThread = Thread::threadForPort(_body.thread_port)) {
		try {
			int signal = _body.signal;
			auto process = targetThread->process();
			// SIGSTKFLT stands for a SIGSTOP that the target handles, in order to report it to its debugger. Without
			// one the kernel stops the process.
			if (signal == SIGSTKFLT && process && !process->signalsReported()) {
				signal = SIGSTOP;
			}
			targetThread->sendSignal(signal);
		} catch (std::system_error e) {
			code = -e.code().value();
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PthreadCanceled::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		code = thread->pthreadCanceled(_body.action);
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PthreadTestcancel::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (!thread->pthreadTestcancel()) {
			code = -EINVAL;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PthreadMarkcancel::processCall() {
	int code = 0;

	auto thread = _thread.lock();
	auto targetThread = Thread::threadForPort(_body.thread_port);

	// like xnu, only accept threads of the caller's own task
	if (thread && targetThread && targetThread->process() && targetThread->process() == thread->process()) {
		// a thread that cancels itself is not waiting anywhere
		targetThread->pthreadMarkcancel(targetThread != thread);
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::KqchanMachPortOpen::processCall() {
	int code = 0;
	int socket = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto kqchan = std::make_shared<Kqchan::MachPort>(process, _body.port_name, _body.receive_buffer, _body.receive_buffer_size, _body.saved_filter_flags);

			try {
				socket = kqchan->setup();
			} catch (std::system_error e) {
				code = -e.code().value();
			} catch (...) {
				// just report that we couldn't find the port
				code = -ESRCH;
			}

			// a kqchan whose setup failed has no socket for anything to monitor, so nothing would ever unregister it
			if (code == 0) {
				process->registerKqchan(kqchan);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, socket);
};

void DarlingServer::Call::KqchanProcOpen::processCall() {
	int code = 0;
	int socket = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto kqchan = std::make_shared<Kqchan::Process>(process, _body.pid, _body.flags);

			try {
				socket = kqchan->setup();
			} catch (std::system_error e) {
				code = -e.code().value();
			} catch (...) {
				// just report that we couldn't find the process
				code = -ESRCH;
			}

			// a kqchan whose setup failed has no socket for anything to monitor, so nothing would ever unregister it
			if (code == 0) {
				process->registerKqchan(kqchan);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, socket);
};

void DarlingServer::Call::FileportMakeport::processCall() {
	int code = 0;
	uint32_t portName = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.fd < 0) {
				code = -EBADF;
			} else {
				// the fileport takes ownership of the descriptor
				int fd = _body.fd;
				_body.fd = -1;

				switch (dtape_fileport_makeport(process->_dtapeTask, fd, &portName)) {
					case dtape_fileport_result_ok:
						break;
					case dtape_fileport_result_no_resources:
						code = -EAGAIN;
						break;
					case dtape_fileport_result_invalid_port:
						code = -EINVAL;
						break;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, portName);
};

void DarlingServer::Call::RegisterSharedMemory::processCall() {
	int code = -ESRCH;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.memory < 0) {
				code = -EBADF;
			} else {
				// The task map takes ownership of the received descriptor.
				int memory = _body.memory;
				_body.memory = -1;
				code = -dtape_task_register_shared_memory(process->_dtapeTask, memory,
					_body.address, _body.size);
			}
		}
	}

	_sendReply(code);
};

void DarlingServer::Call::UnregisterSharedMemory::processCall() {
	int code = -ESRCH;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = -dtape_task_unregister_shared_memory(process->_dtapeTask,
				_body.address, _body.size);
		}
	}

	_sendReply(code);
};

void DarlingServer::Call::FileportMakefd::processCall() {
	int code = 0;
	int fd = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			switch (dtape_fileport_makefd(process->_dtapeTask, _body.port_name, &fd)) {
				case dtape_fileport_result_ok:
					break;
				case dtape_fileport_result_no_resources:
					code = -EMFILE;
					break;
				case dtape_fileport_result_invalid_port:
					// not a send right to a fileport
					code = -EINVAL;
					break;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	// the reply takes ownership of the new descriptor
	_sendReply(code, fd);
};

void DarlingServer::Call::MachSqAttach::processCall() {
	// Inline queue payloads remain guest-writable after a credential change.
	// Decline for every task from startup so messages use ordinary IPC copy-in.
	// Re-enabling this capability requires immutable payload/token association.
	_sendReply(-EOPNOTSUPP, -1, -1);
};

static DarlingServer::Log systemConfigLog("sysconfig");

// raised once by the first accepted push. every waiter passes the count on when it wakes up,
// so the latch stays raised for later waiters too.
static dtape_semaphore_t* systemConfigLatch(dtape_task_t* kernelTask) {
	static std::once_flag once;
	static dtape_semaphore_t* latch = nullptr;
	std::call_once(once, [kernelTask]() {
		latch = dtape_semaphore_create(kernelTask, 0);
	});
	return latch;
};

void DarlingServer::Call::SetSystemConfig::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			uint32_t uid;
			if ((code = process->guestUID(uid)) != 0) {
				_sendReply(code);
				return;
			}

			// the configuration comes from the root-owned `/Library/Preferences`, so only root may push it.
			// this is checked before the caller's memory is looked at.
			if (uid != 0) {
				code = -EPERM;
			} else if (_body.config_size != sizeof(dserver_system_config_t)) {
				code = -EINVAL;
			} else if (auto latch = systemConfigLatch(Process::kernelProcess()->_dtapeTask); !latch) {
				code = -ENOMEM;
			} else {
				dserver_system_config_t config;
				bool isFirst = false;

				if (!process->readMemory(_body.config, &config, sizeof(config), &code)) {
					// readMemory returns a positive error code, but we want a negative one
					code = -code;
				} else {
					code = SystemConfig::sharedInstance().apply(config, isFirst);
				}

				if (code == 0) {
					systemConfigLog.info() << "Process " << process->id() << " (" << process->nsid() << ") set the system configuration" << systemConfigLog.endLog;
					if (isFirst) {
						dtape_semaphore_up(latch);
					}
				} else {
					systemConfigLog.warning() << "Rejected the system configuration from process " << process->id() << " (" << process->nsid() << "): " << code << systemConfigLog.endLog;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::GetSystemConfig::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.config_size != sizeof(dserver_system_config_t)) {
				code = -EINVAL;
			} else {
				auto config = SystemConfig::sharedInstance().current();
				if (!process->writeMemory(_body.config, &config, sizeof(config), &code)) {
					// writeMemory returns a positive error code, but we want a negative one
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::WaitSystemConfig::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (thread->process()) {
			if (SystemConfig::sharedInstance().current().generation == 0) {
				if (auto latch = systemConfigLatch(Process::kernelProcess()->_dtapeTask); !latch) {
					code = -ENOMEM;
				} else if (dtape_semaphore_down_simple(latch)) {
					// wake up the next waiter (or leave the latch raised for later ones)
					dtape_semaphore_up(latch);
				} else {
					code = -EINTR;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetPlatformIdentity::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			uint32_t uid;
			if ((code = process->guestUID(uid)) != 0) {
				_sendReply(code);
				return;
			}

			// the identity comes from the root-owned `/Library/Preferences`, so only root may push it.
			// this is checked before the caller's memory is looked at.
			if (uid != 0) {
				code = -EPERM;
			} else if (_body.identity_size != sizeof(dserver_platform_identity_t)) {
				code = -EINVAL;
			} else {
				dserver_platform_identity_t identity;

				if (!process->readMemory(_body.identity, &identity, sizeof(identity), &code)) {
					// readMemory returns a positive error code, but we want a negative one
					code = -code;
				} else {
					code = PlatformIdentity::sharedInstance().apply(identity, [](const dserver_platform_identity_t& applied) {
						// `host_info()` reports the configured memory size, as `hw.memsize` does
						dtape_host_set_memory_size(applied.memory_size);
					});
				}

				if (code == 0) {
					systemConfigLog.info() << "Process " << process->id() << " (" << process->nsid() << ") set the platform identity" << systemConfigLog.endLog;
				} else {
					systemConfigLog.warning() << "Rejected the platform identity from process " << process->id() << " (" << process->nsid() << "): " << code << systemConfigLog.endLog;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::GetPlatformIdentity::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.identity_size != sizeof(dserver_platform_identity_t)) {
				code = -EINVAL;
			} else {
				auto identity = PlatformIdentity::sharedInstance().current();
				if (!process->writeMemory(_body.identity, &identity, sizeof(identity), &code)) {
					// writeMemory returns a positive error code, but we want a negative one
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::ForkWaitForChild::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			// the child inherits our task's special ports (e.g. the bootstrap port) when it
			// checks in, so the parent must not return from fork() before that. if a signal
			// interrupted the wait, have the caller wait again; the child's check-in will
			// still raise the semaphore.
			if (!process->waitForChildAfterFork()) {
				code = -EINTR;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::Sigprocess::processCall() {
	int code = 0;
	int newBSDSignal = 0;

	if (auto thread = _thread.lock()) {
		try {
			std::optional<dtape_exception_state_t> exceptionState;
			if (_body.has_exception_state) {
				exceptionState = dtape_exception_state_t { _body.exception_fault_address, _body.exception_trapno, _body.exception_err };
			}
			thread->processSignal(_body.bsd_signal_number, _body.linux_signal_number, _body.code, _body.signal_address, _header.architecture, _body.thread_state, _body.float_state, exceptionState);
			newBSDSignal = thread->pendingSignal();
		} catch (std::system_error e) {
			code = -e.code().value();
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, newBSDSignal);
};

void DarlingServer::Call::TaskIs64Bit::processCall() {
	int code = 0;
	bool is64Bit = false;

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.id)) {
		auto targetProcess = *maybeTargetProcess;
		is64Bit = targetProcess->is64Bit();
	} else {
		code = -ESRCH;
	}

	_sendReply(code, is64Bit);
};

void DarlingServer::Call::InterruptEnter::processCall() {
	Thread::_handleInterruptEnterForCurrentThread(_body.transparent);

	_sendReply(0);
};

void DarlingServer::Call::InterruptExit::processCall() {
	auto thread = _thread.lock();

	dtape_thread_sigexc_exit(thread->_dtapeThread);

	_sendReply(0);

	std::deque<Message> savedReplies;
	{
		std::unique_lock lock(thread->_rwlock);

		// an interrupt exit without a matching enter has nothing to restore; std::stack::top() on an empty
		// stack is undefined behaviour
		if (thread->_interrupts.empty()) {
			static std::atomic<int> interrupt_imbalance_reported{0};
			if (interrupt_imbalance_reported.fetch_add(1) < 16) {
				callLog.error() << *thread << ": interrupt exit with no matching enter; nothing to restore"
				    << callLog.endLog;
			}
			return;
		}

		savedReplies = std::move(thread->_interrupts.top().savedReplies);

		thread->_interrupts.pop();
	}

	// not under `_rwlock`: a send can run a message's failure callback, which takes it
	for (auto& savedReply: savedReplies) {
		callLog.debug() << *thread << ": Going to send saved reply" << callLog.endLog;
		Server::sharedInstance().sendMessage(std::move(savedReply));
	}
};

void DarlingServer::Call::ConsoleOpen::processCall() {
	static Log consoleLog("console");

	int code = 0;
	int sockets[2] = { -1, -1 };

	// we don't really need bidirectional communication, so a pipe would suffice,
	// except that when you set O_NONBLOCK on one side of a pipe, it is set for both.

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) < 0) {
		int err = errno;
		callLog.warning() << __PRETTY_FUNCTION__ << ": socketpair failed with " << err << callLog.endLog;

		// just report EMFILE for the peer
		code = EMFILE;
	} else {
		// make our side non-blocking
		int flags = fcntl(sockets[0], F_GETFL);
		if (flags < 0) {
			code = -errno;
		} else {
			flags |= O_NONBLOCK;
			if (fcntl(sockets[0], F_SETFL, flags) < 0) {
				code = -errno;
			} else {
				// now monitor it
				auto fd = std::make_shared<FD>(sockets[0]);
				std::weak_ptr<Process> weakProcess;

				if (auto thread = _thread.lock()) {
					if (auto process = thread->process()) {
						weakProcess = process;
					}
				}

				Server::sharedInstance().addMonitor(std::make_shared<Monitor>(fd, Monitor::Event::Readable | Monitor::Event::HangUp, false, false, [fd, weakProcess](std::shared_ptr<Monitor> monitor, Monitor::Event events) {
					auto proc = weakProcess.lock();

					if (!proc || static_cast<uint64_t>(events & Monitor::Event::HangUp) != 0) {
						Server::sharedInstance().removeMonitor(monitor);
						return;
					}

					if (static_cast<uint64_t>(events & Monitor::Event::Readable) != 0) {
						std::stringstream data;
						while (true) {
							char buf[128];
							auto count = read(fd->fd(), buf, sizeof(buf) - 1);
							if (count <= 0) {
								break;
							}
							buf[count] = '\0';
							data << buf;
						}
						consoleLog.info() << *proc << ": " << data.rdbuf();
					}
				}));
			}
		}
	}

	if (code != 0) {
		if (sockets[0] >= 0) {
			close(sockets[0]);
			sockets[0] = -1;
		}
		if (sockets[1] >= 0) {
			close(sockets[1]);
			sockets[1] = -1;
		}
	}
	_sendReply(code, sockets[1]);
};

void DarlingServer::Call::SetDyldInfo::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dtape_task_set_dyld_info(process->_dtapeTask, _body.address, _body.length);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::StopAfterExec::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->setStartSuspended(true);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetTracer::processCall() {
	int code = 0;
	std::shared_ptr<Process> targetProcess = nullptr;
	std::shared_ptr<Process> tracerProcess = nullptr;

	if (_body.target == 0) {
		if (auto thread = _thread.lock()) {
			targetProcess = thread->process();
		}
	} else {
		if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
			targetProcess = *maybeTargetProcess;
		}
	}

	if (targetProcess) {
		if (_body.tracer == 0) {
			// detach: the calling process stops being the tracer. Only the tracer itself may do this.
			if (_body.target == 0) {
				code = EPERM;
			} else if (auto thread = _thread.lock()) {
				if (!targetProcess->clearTracerProcess(thread->process())) {
					code = EPERM;
				}
			} else {
				code = -ESRCH;
			}
			_sendReply(code);
			return;
		} else {
			if (auto maybeTracerProcess = processRegistry().lookupEntryByNSID(_body.tracer)) {
				tracerProcess = *maybeTracerProcess;
			} else {
				// intentionally not negated because this is not an internal error;
				// this is a perfectly valid case
				code = ESRCH;
			}
		}

		if (code == 0 && tracerProcess) {
			code = _mediateAttach(targetProcess, tracerProcess);
		}

		if (code == 0) {
			if (!targetProcess->setTracerProcess(tracerProcess)) {
				// again, not negated because this isn't an internal error;
				// simply indicates there was already a tracer set for the target
				code = EPERM;
			}
		}
	} else {
		// ditto from before
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::TidForThread::processCall() {
	int code = 0;
	int32_t tid = 0;

	if (auto thread = Thread::threadForPort(_body.thread)) {
		tid = thread->nsid();
	} else {
		// might be user error (e.g. invalid port number or dead thread), so don't negate it
		code = ESRCH;
	}

	_sendReply(code, tid);
};

void DarlingServer::Call::PtraceSigexc::processCall() {
	int code = 0;

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		auto process = *maybeProcess;

		code = _mediateTracing(process);
		if (code == 0) {
			dtape_task_set_sigexc_enabled(process->_dtapeTask, _body.enabled);
			dtape_task_try_resume(process->_dtapeTask);
		}
	} else {
		// not negated because this isn't an internal error
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PtraceThupdate::processCall() {
	int code = 0;

	if (auto maybeThread = threadRegistry().lookupEntryByNSID(_body.target)) {
		auto thread = *maybeThread;
		auto process = thread->process();

		code = process ? _mediateTracing(process) : 0;
		if (code == 0) {
			thread->setPendingSignal(_body.signum);
		}
	} else {
		// not negated because this isn't an internal error
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::ThreadSuspended::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		thread->waitWhileUserSuspended(_header.architecture, _body.thread_state, _body.float_state);
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::S2CPerform::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		bool abandoned = false;

		{
			std::unique_lock lock(thread->_rwlock);
			if (thread->_s2cInterruptAbandoned > 0) {
				// the server stopped waiting for this interrupt; there is nothing to perform, so don't wait for anyone
				--thread->_s2cInterruptAbandoned;
				abandoned = true;
			} else {
				// from here on, a caller that stops waiting for the green light knows we're about to give it and will let us go
				thread->_s2cInterruptEntered = true;
			}
		}

		if (!abandoned) {
			dtape_semaphore_up(thread->_s2cInterruptEnterSemaphore);
			dtape_semaphore_down_simple(thread->_s2cInterruptExitSemaphore);
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetThreadName::processCall() {
	int code = 0;
	char name[64] = {};

	if (auto thread = _thread.lock()) {
		auto process = thread->process();
		if (!process) {
			code = -ESRCH;
		} else if (_body.name_length >= sizeof(name)) {
			code = -ENAMETOOLONG;
		} else if (_body.name_length > 0 && !process->readMemory((uintptr_t)_body.name, name, _body.name_length, &code)) {
			code = -code;
		} else {
			dtape_thread_set_user_name(thread->_dtapeThread, name);
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
}

void DarlingServer::Call::ProcThreadInfo::processCall() {
	int code = -ESRCH;
	dtape_thread_user_info_t info = {};

	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (process && target) {
		for (const auto& candidate : (*target)->threads()) {
			std::unique_ptr<dtape_thread_t, decltype(&dtape_thread_release)> dtapeThread(
				candidate->retainDuctTapeThread(), dtape_thread_release);
			if (dtapeThread && dtape_thread_user_info(dtapeThread.get(), _body.thread, _body.by_id, &info)) {
				code = 0;
				break;
			}
		}
		if (code == 0 && !process->writeMemory((uintptr_t)_body.name, info.name, sizeof(info.name), &code)) {
			code = -code;
		}
	}

	_sendReply(code, info.user_time, info.system_time, info.policy, info.run_state, info.current_priority, info.priority,
		info.max_priority);
}

void DarlingServer::Call::SetExecutablePath::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::string tmpstr;
			tmpstr.resize(_body.buffer_size);
			if (!process->readMemory((uintptr_t)_body.buffer, tmpstr.data(), _body.buffer_size, &code)) {
				code = -code;
			} else {
				process->setExecutablePath(tmpstr.c_str());
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
}

namespace {

	// The last known path of each file that has been given a file reference. References are shared
	// between processes, so this can't live in any one of them. The server only remembers these paths:
	// it never accesses them, and the process asking for a path checks that it still leads to the file.
	class FileRefPaths {
	public:
		void remember(uint64_t device, uint64_t inode, std::string path) {
			std::unique_lock lock(_mutex);
			const Key key(device, inode);
			auto found = _entries.find(key);

			if (found != _entries.end()) {
				_order.erase(found->second);
				_entries.erase(found);
			}

			_order.emplace_front(key, std::move(path));
			_entries.emplace(key, _order.begin());

			if (_entries.size() > maximumEntries) {
				_entries.erase(_order.back().first);
				_order.pop_back();
			}
		};

		bool lookup(uint64_t device, uint64_t inode, std::string& path) {
			std::unique_lock lock(_mutex);
			auto found = _entries.find(Key(device, inode));

			if (found == _entries.end()) {
				return false;
			}

			_order.splice(_order.begin(), _order, found->second);
			path = found->second->second;
			return true;
		};

	private:
		using Key = std::pair<uint64_t, uint64_t>;
		using Entry = std::pair<Key, std::string>;

		static constexpr size_t maximumEntries = 65536;

		std::mutex _mutex;
		std::list<Entry> _order; // most recently used first
		std::map<Key, std::list<Entry>::iterator> _entries;
	};

	FileRefPaths fileRefPaths;

};

void DarlingServer::Call::FileRefRegister::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.path_length == 0) {
				code = -EINVAL;
			} else if (_body.path_length >= PATH_MAX) {
				code = -ENAMETOOLONG;
			} else {
				std::string path;
				path.resize(_body.path_length);

				if (!process->readMemory((uintptr_t)_body.path, path.data(), _body.path_length, &code)) {
					code = -code;
				} else {
					fileRefPaths.remember(_body.device, _body.inode, std::move(path));
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::FileRefPath::processCall() {
	int code = 0;
	uint64_t fullLength = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::string path;

			if (!fileRefPaths.lookup(_body.device, _body.inode, path)) {
				code = -ENOENT;
			} else {
				fullLength = path.length();

				if (path.length() >= _body.buffer_size) {
					code = -ENAMETOOLONG;
				} else if (!process->writeMemory((uintptr_t)_body.buffer, path.c_str(), path.length() + 1, &code)) {
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
};

void DarlingServer::Call::SetExecutableUuid::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::array<uint8_t, 16> uuid;
			if (!process->readMemory((uintptr_t)_body.uuid, uuid.data(), uuid.size(), &code)) {
				// readMemory returns a positive error code, but we want a negative one
				code = -code;
			} else {
				process->setExecutableUuid(uuid);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::GetExecutableUuid::processCall() {
	int code = 0;

	if (auto callingThread = _thread.lock()) {
		if (auto callingProcess = callingThread->process()) {
			if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.pid)) {
				auto uuid = (*maybeTargetProcess)->executableUuid();
				if (!callingProcess->writeMemory((uintptr_t)_body.uuid, uuid.data(), uuid.size(), &code)) {
					code = -code;
				}
			} else {
				// not negated because this is an acceptable case (see GetExecutablePath).
				code = ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetProcessResponsibility::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH);
		return;
	}
	if (_body.pid <= 0 || _body.responsible_pid <= 0) {
		_sendReply(-EINVAL);
		return;
	}
	// The authenticated caller supplies its own identity as the responsible process.
	if (_body.responsible_pid != caller->nsid() || !caller->maySetProcessResponsibility()) {
		_sendReply(-EPERM);
		return;
	}
	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target || (*target)->isDead()) {
		_sendReply(-ESRCH);
		return;
	}
	_sendReply((*target)->setResponsibleProcess(caller) ? 0 : -EPERM);
};

void DarlingServer::Call::GetProcessResponsibility::processCall() {
	auto thread = _thread.lock();
	if (!thread || !thread->process()) {
		_sendReply(-ESRCH, 0);
		return;
	}
	if (_body.pid <= 0) {
		_sendReply(-EINVAL, 0);
		return;
	}
	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target || (*target)->isDead()) {
		_sendReply(-ESRCH, 0);
		return;
	}
	_sendReply(0, (*target)->responsibleProcessID());
};

void DarlingServer::Call::SetExecutablePlatform::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH);
		return;
	}

	process->setExecutablePlatform(_body.platform);
	_sendReply(0);
};

void DarlingServer::Call::GetExecutablePlatform::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH);
		return;
	}

	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target) {
		_sendReply(-ESRCH);
		return;
	}

	uint32_t platform = (*target)->executablePlatform();
	int error;
	if (!caller->writeMemory((uintptr_t)_body.platform, &platform, sizeof(platform), &error)) {
		_sendReply(-error);
		return;
	}
	_sendReply(0);
};

void DarlingServer::Call::GetProcessUniqueIdentifiers::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH, 0, 0, 0);
		return;
	}

	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target) {
		_sendReply(-ESRCH, 0, 0, 0);
		return;
	}

	auto& process = **target;
	std::shared_lock lock(process._rwlock);
	if (!process._dtapeTask) {
		lock.unlock();
		_sendReply(-ESRCH, 0, 0, 0);
		return;
	}
	uint64_t uniqueId, parentUniqueId;
	int32_t pidVersion;
	dtape_task_get_proc_identifiers(process._dtapeTask, &uniqueId, &parentUniqueId, &pidVersion);
	auto uuid = process._executableUuid;
	lock.unlock();

	int error;
	if (!caller->writeMemory((uintptr_t)_body.uuid, uuid.data(), uuid.size(), &error)) {
		_sendReply(-error, 0, 0, 0);
		return;
	}
	_sendReply(0, uniqueId, parentUniqueId, pidVersion);
}

void DarlingServer::Call::GetExecutablePath::processCall() {
	int code = 0;
	uint64_t fullLength;

	if (auto callingThread = _thread.lock()) {
		if (auto callingProcess = callingThread->process()) {
			if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.pid)) {
				auto targetProcess = *maybeTargetProcess;
				auto path = targetProcess->executablePath();
				auto len = std::min(path.length() + 1, _body.buffer_size);
				if (!callingProcess->writeMemory((uintptr_t)_body.buffer, path.c_str(), len, &code)) {
					code = -code;
				}
				fullLength = path.length();
			} else {
				// not negated because this is an acceptable case.
				// e.g. the target process may have died before the call was processed.
				code = ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
}

void DarlingServer::Call::ProcessUidgid::processCall() {
	int code = 0;
	int uid = -1;
	int gid = -1;

	if (auto thread = _thread.lock()) {
		if (thread->process()) {
			if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.pid)) {
				auto targetProcess = *maybeTargetProcess;
				dtape_credentials_t credentials;
				code = targetProcess->credentials(dserver_credential_get, 0, 0, credentials);
				if (!code) {
					uid = static_cast<int32_t>(credentials.effective_uid);
					gid = static_cast<int32_t>(credentials.effective_gid);
				}
			} else {
				// not negated: the target may have exited, as in GetExecutablePath
				code = ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, uid, gid);
}

void DarlingServer::Call::Groups::processCall() {
	int code = -ESRCH;
	uint64_t count = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = 0;
			if (_body.new_groups != 0) {
				if (_body.new_group_count > DSERVER_GROUPS_MAX || _body.old_groups != 0 || _body.old_group_space != 0) {
					code = -EINVAL;
				} else {
					std::vector<uint32_t> newGroups(_body.new_group_count);
					if (!newGroups.empty() && !process->readMemory((uintptr_t)_body.new_groups,
						newGroups.data(), newGroups.size() * sizeof(uint32_t), &code)) {
						code = -code;
					} else {
						code = process->setGroups(std::move(newGroups));
					}
				}
			} else if (_body.new_group_count != 0 || _body.old_group_space > INT_MAX) {
				code = -EINVAL;
			} else {
				auto oldGroups = process->groups();
				count = oldGroups.size();
				if (_body.old_group_space != 0) {
					if (_body.old_group_space < count) {
						code = -EINVAL;
					} else if (_body.old_groups == 0) {
						code = -EFAULT;
					} else if (!oldGroups.empty() && !process->writeMemory((uintptr_t)_body.old_groups,
						oldGroups.data(), oldGroups.size() * sizeof(uint32_t), &code)) {
						code = -code;
					}
				}
			}
		}
	}

	_sendReply(code, count);
};

// A debug list is written into a memory file, rewound and sent. It used to go into a fresh pipe before the reply that
// hands the reader its end, so a list longer than the pipe's buffer (64 KiB: a process with a few thousand ports)
// blocked the server's thread in write() for good.
static int debugListFile(int* fd) {
	*fd = memfd_create("dserver-debug-list", MFD_CLOEXEC);
	return *fd >= 0 ? 0 : -errno;
}

static void debugListRewind(int fd) {
	if (fd >= 0)
		lseek(fd, 0, SEEK_SET);
}

void DarlingServer::Call::DebugListProcesses::processCall() {
	int code = 0;
	auto processes = processRegistry().copyEntries();
	int fd = -1;

	code = debugListFile(&fd);
	if (code == 0) {
		for (const auto& process: processes) {
			dserver_debug_process_t debugProcess;
			debugProcess.pid = process->nsid();
			debugProcess.port_count = dtape_debug_task_port_count(process->_dtapeTask);
			write(fd, &debugProcess, sizeof(debugProcess));
		}
	}

	debugListRewind(fd);
	_sendReply(code, processes.size(), fd);
};

void DarlingServer::Call::DebugListPorts::processCall() {
	int code = 0;
	uint64_t portCount = 0;
	int fd = -1;

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.process)) {
		auto process = *maybeProcess;

		code = debugListFile(&fd);
		if (code == 0) {
			portCount = dtape_debug_task_list_ports(process->_dtapeTask, [](void* context, const dtape_debug_port_t* port) {
				int& writeFD = *(int*)context;
				dserver_debug_port_t debugPort;

				debugPort.port_name = port->name;
				debugPort.rights = port->rights;
				debugPort.refs = port->refs;
				debugPort.messages = port->messages;

				write(writeFD, &debugPort, sizeof(debugPort));

				return true;
			}, &fd);
		}
	} else {
		code = -ESRCH;
	}

	debugListRewind(fd);
	_sendReply(code, portCount, fd);
};

void DarlingServer::Call::DebugListMembers::processCall() {
	int code = 0;
	uint64_t portCount = 0;
	int fd = -1;

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.process)) {
		auto process = *maybeProcess;

		code = debugListFile(&fd);
		if (code == 0) {
			portCount = dtape_debug_portset_list_members(process->_dtapeTask, _body.portset, [](void* context, const dtape_debug_port_t* port) {
				int& writeFD = *(int*)context;
				dserver_debug_port_t debugPort;

				debugPort.port_name = port->name;
				debugPort.rights = port->rights;
				debugPort.refs = port->refs;
				debugPort.messages = port->messages;

				write(writeFD, &debugPort, sizeof(debugPort));

				return true;
			}, &fd);
		}
	} else {
		code = -ESRCH;
	}

	debugListRewind(fd);
	_sendReply(code, portCount, fd);
};

void DarlingServer::Call::DebugListMessages::processCall() {
	int code = 0;
	uint64_t portCount = 0;
	int fd = -1;

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.process)) {
		auto process = *maybeProcess;

		code = debugListFile(&fd);
		if (code == 0) {
			portCount = dtape_debug_port_list_messages(process->_dtapeTask, _body.port, [](void* context, const dtape_debug_message_t* port) {
				int& writeFD = *(int*)context;
				dserver_debug_message_t debugMessage;

				debugMessage.sender = port->sender;
				debugMessage.size = port->size;

				write(writeFD, &debugMessage, sizeof(debugMessage));

				return true;
			}, &fd);
		}
	} else {
		code = -ESRCH;
	}

	debugListRewind(fd);
	_sendReply(code, portCount, fd);
};

void DarlingServer::Call::HostPid::processCall() {
	int code = 0;
	int32_t hostPID = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			hostPID = process->id();
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, hostPID);
};

void DarlingServer::Call::PidForHostPid::processCall() {
	int code = 0;
	int32_t pid = 0;

	if (_body.host_pid <= 0) {
		code = -ESRCH;
	} else if (auto maybeProcess = processRegistry().lookupEntryByID(_body.host_pid)) {
		pid = (*maybeProcess)->nsid();
	} else {
		code = -ESRCH;
	}

	_sendReply(code, pid);
};

DSERVER_CLASS_SOURCE_DEFS;

//
// code signing
//

static DarlingServer::Log codeSigningLog("codesign");

// where the trust store is in the prefix when `TrustStorePath` is not set
static constexpr const char* defaultTrustStorePath = "/private/var/db/darling/trustcache";

// the key that signs the trust store, in the Darling installation (outside the prefix's writable layer)
static std::string trustStorePublicKeyPath() {
	return DarlingServer::Config::libexecPath() + "/private/var/db/darling/trustcache.pub";
}

static bool trustStoreContains(const uint8_t* cdhash) {
	auto config = DarlingServer::SystemConfig::sharedInstance().current();
	std::string path = defaultTrustStorePath;
	std::string error;

	if (config.trust_store_path[0] != '\0') {
		path.assign(config.trust_store_path, strnlen(config.trust_store_path, sizeof(config.trust_store_path)));
	}

	bool found = DarlingServer::TrustStore::sharedInstance().contains(DarlingServer::Server::sharedInstance().prefix(), path, trustStorePublicKeyPath(), cdhash, error);

	if (!error.empty()) {
		codeSigningLog.warning() << "Cannot use the trust store " << path << ": " << error << codeSigningLog.endLog;
	}

	return found;
};

// looks up the process `pid` (0 for the caller); anyone may read the state of any process,
// only root may change that of another process
static int lookUpCodeSigningTarget(const std::shared_ptr<DarlingServer::Process>& caller, int32_t pid, bool modify, std::shared_ptr<DarlingServer::Process>& target) {
	if (pid == 0 || pid == caller->nsid()) {
		target = caller;
		return 0;
	}

	auto maybeTarget = DarlingServer::processRegistry().lookupEntryByNSID(pid);
	if (!maybeTarget) {
		return -ESRCH;
	}
	target = *maybeTarget;

	if (!modify) return 0;
	uint32_t uid;
	int code = caller->guestUID(uid);
	if (code != 0) return code;
	return uid == 0 ? 0 : -EPERM;
};

int DarlingServer::Call::_mediateAttach(std::shared_ptr<Process> target, std::shared_ptr<Process> tracer) {
	using namespace CodeSigning;

	auto state = target->codeSigningState();
	if (state.code_signing_policy == dserver_code_signing_policy_off) {
		return 0;
	}

	bool isSelf = (tracer == target);
	std::shared_ptr<Process> caller;
	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	// only the tracer itself (attaching) or the target (asking to be traced) may set a tracer
	bool fromParty = caller && (caller == tracer || caller == target);

	auto csr = SystemConfig::sharedInstance().current().csr_active_config;
	bool allowed = false;
	if (fromParty) {
		uint32_t tracerUid, targetUid;
		int code = tracer->guestUID(tracerUid);
		if (code == 0) code = target->guestUID(targetUid);
		// This mediation interface uses positive errno values, as SetTracer does.
		if (code != 0) return -code;
		allowed = attachRule(isSelf, tracerUid, targetUid, state, csr);
	}
	auto verdict = applyPolicy(state.code_signing_policy, allowed);

	if (verdict == Verdict::Denied) {
		codeSigningLog.warning() << "Attaching " << *tracer << " to " << *target << " denied" << codeSigningLog.endLog;
		// not negated, like the other errors of this call; ptrace() reports EBUSY for a process that denied attachment
		return (state.darling_flags & DSERVER_CS_DENY_ATTACH) ? EBUSY : EPERM;
	} else if (verdict == Verdict::WouldDeny) {
		codeSigningLog.info() << "Attaching " << *tracer << " to " << *target << " would be denied under enforcement" << codeSigningLog.endLog;
	}

	return 0;
};

int DarlingServer::Call::_mediateTracing(std::shared_ptr<Process> target) {
	using namespace CodeSigning;

	auto state = target->codeSigningState();
	if (state.code_signing_policy == dserver_code_signing_policy_off) {
		return 0;
	}

	std::shared_ptr<Process> caller;
	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	// only the process's tracer, or the process itself, may change how it is traced
	bool allowed = caller && (caller == target || caller == target->tracerProcess());
	auto verdict = applyPolicy(state.code_signing_policy, allowed);

	if (verdict == Verdict::Denied) {
		codeSigningLog.warning() << "Tracing request for " << *target << " from a process that is not its tracer denied" << codeSigningLog.endLog;
		// not negated, like the other errors of these calls
		return EPERM;
	} else if (verdict == Verdict::WouldDeny) {
		codeSigningLog.info() << "Tracing request for " << *target << " from a process that is not its tracer would be denied under enforcement" << codeSigningLog.endLog;
	}

	return 0;
};

void DarlingServer::Call::CsRegisterImage::processCall() {
	int code = 0;
	uint32_t flags = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto request = process->signingRequest();
			if (!request.requirement.empty()) {
				// An older loader cannot enforce a requirement. Stop it before it can enter the image.
				thread->sendSignal(SIGKILL);
				_sendReply(-EPERM, 0);
				return;
			}
			// read before anything is recorded; the descriptor stays ours (and is closed with the call).
			// pages and the CMS signature are only checked when the process's policy asks for it.
			auto policy = request.registration.policy;
			auto image = std::make_shared<CodeSigning::Image>(CodeSigning::verifyImage(_body.image, _body.image_offset, CodeSigning::checksForPolicy(policy), trustStoreContains));

			if (!process->registerCodeSigningImage(image, _body.image, _body.image_offset, request)) {
				code = -EPERM;
			} else {
				flags = image->state.flags;
				if (image->state.status == dserver_cs_status_invalid && !image->error.empty()) {
					codeSigningLog.info() << *process << ": the image's signature is not valid: " << image->error << codeSigningLog.endLog;
				} else if (policy == dserver_code_signing_policy_warn && !image->error.empty()) {
					codeSigningLog.warning() << *process << ": the image's signature would not be valid under enforcement: " << image->error << codeSigningLog.endLog;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, flags);
};

void DarlingServer::Call::CsHasLaunchRequirement::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	_sendReply(process ? 0 : -ESRCH, process && !process->signingRequest().requirement.empty());
}

void DarlingServer::Call::CsRegisterLaunchImage::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, 0);
		return;
	}
	auto request = process->signingRequest();
	const auto& bytes = request.requirement;
	if (bytes.empty()) {
		_sendReply(-EINVAL, 0);
		return;
	}

	auto image = std::make_shared<CodeSigning::Image>();
	int code = CodeSigning::verifyLaunchImage(_body.image, _body.image_offset,
		{bytes.data(), bytes.size()}, trustStoreContains, *image);
	if (code == 0 && !process->registerCodeSigningImage(image, _body.image, _body.image_offset, request)) {
		code = -EPERM;
	}
	_sendReply(code, code == 0 ? image->state.flags : 0);
}

void DarlingServer::Call::CsGetState::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;

			if (_body.state_size != sizeof(dserver_cs_state_t)) {
				code = -EINVAL;
			} else if ((code = lookUpCodeSigningTarget(process, _body.pid, false, target)) == 0) {
				auto state = target->codeSigningState();
				if (!process->writeMemory(_body.state, &state, sizeof(state), &code)) {
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

// XNU's executable boothash binds the selected CodeDirectory to a boot session.
static int executableHashes(const dserver_cs_state_t& state, dserver_executable_hashes_t& hashes) {
	// Permissive signature reporting can mark an image valid before it has a CodeDirectory.
	if (state.status != dserver_cs_status_valid || state.hash_type == 0) {
		return -ENOENT;
	}

	// A darlingserver instance serves one boot of the prefix. Keep a random key
	// for its lifetime so that the same executable sees a stable value across execs.
	using BootKey = std::array<unsigned char, 32>;
	static const auto bootKey = []() -> std::optional<BootKey> {
		BootKey key;
		if (RAND_bytes(key.data(), key.size()) != 1) {
			return std::nullopt;
		}
		return key;
	}();

	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digestSize = 0;
	if (!bootKey || !HMAC(EVP_sha256(), bootKey->data(), bootKey->size(), state.cdhash, sizeof(state.cdhash),
	          digest, &digestSize) || digestSize < sizeof(hashes.boothash)) {
		return -EIO;
	}

	memcpy(hashes.cdhash, state.cdhash, sizeof(hashes.cdhash));
	memcpy(hashes.boothash, digest, sizeof(hashes.boothash));
	return 0;
};

void DarlingServer::Call::CsGetExecutableHashes::processCall() {
	int code = -ESRCH;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dserver_executable_hashes_t hashes;
			code = executableHashes(process->codeSigningState(), hashes);
			if (code == 0 && !process->writeMemory(_body.hashes, &hashes, sizeof(hashes), &code)) {
				code = -code;
			}
		}
	}

	_sendReply(code);
};

void DarlingServer::Call::WorkIntervalCtl::processCall() {
	_sendReply(0, dtape_work_interval_ctl(_body.operation, _body.interval, _body.argument, _body.length));
};

void DarlingServer::Call::WorkIntervalInstance::processCall() {
	_sendReply(0, dtape_work_interval_instance(_body.phase, _body.interval, _body.start, _body.deadline,
		_body.finish, _body.complexity));
};

static int copyCodeSigningEntitlements(const std::shared_ptr<DarlingServer::Process>& caller,
		const std::shared_ptr<const DarlingServer::CodeSigning::Image>& image,
		bool der, uintptr_t buffer, uint64_t size, uint64_t& length) {
	if (!image) {
		return 0;
	}

	const auto& blob = der ? image->derEntitlements : image->entitlements;
	length = blob.size();
	if (length > size) {
		return -ERANGE;
	}
	int code = 0;
	if (length > 0 && !caller->writeMemory(buffer, blob.data(), blob.size(), &code)) {
		return -code;
	}
	return 0;
};

void DarlingServer::Call::CsCopyEntitlements::processCall() {
	int code = 0;
	uint64_t length = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;

			if ((code = lookUpCodeSigningTarget(process, _body.pid, false, target)) == 0) {
				code = copyCodeSigningEntitlements(process, target->codeSigningImage(), _body.der,
					_body.buffer, _body.buffer_size, length);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, length);
};

void DarlingServer::Call::CsCopyEntitlementsByAudit::processCall() {
	int code = -ESRCH;
	uint64_t length = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;
			code = lookUpCodeSigningTarget(process, _body.pid, false, target);
			if (code == 0) {
				std::shared_ptr<const CodeSigning::Image> image;
				if (target->codeSigningImageForAuditVersion(_body.pidversion, image)) {
					code = copyCodeSigningEntitlements(process, image, _body.der,
						_body.buffer, _body.buffer_size, length);
				} else {
					code = -ESRCH;
				}
			}
		}
	}

	_sendReply(code, length);
};

void DarlingServer::Call::CsUpdateFlags::processCall() {
	int code = 0;
	uint32_t flags = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;

			if ((_body.set_flags & ~CodeSigning::settableFlags()) != 0 || (_body.clear_flags & ~CodeSigning::clearableFlags()) != 0) {
				code = -EINVAL;
			} else if ((code = lookUpCodeSigningTarget(process, _body.pid, true, target)) == 0) {
				if ((_body.clear_flags & CodeSigning::libraryValidationFlags()) != 0) {
					// a process can only turn its own library validation off
					auto image = target->codeSigningImage();
					if (target != process || !CodeSigning::clearLibraryValidationRule(target->codeSigningState().code_signing_policy, image ? *image : CodeSigning::Image())) {
						code = -EPERM;
					}
				}
				if (code == 0) {
					flags = target->updateCodeSigningFlags(_body.set_flags, _body.clear_flags);
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, flags);
};

void DarlingServer::Call::CsDenyAttach::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->denyAttach();
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::CsMarkSandboxed::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->markSandboxed();
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

namespace {
	/**
	 * What CsVerifyImage read about an image under the `off` code signing policy, by the identity of the file.
	 *
	 * A loader asks about every library it loads, in every process, and the simulator's loader asks about each of the
	 * hundreds of libraries of its runtime once more in each process it starts; reading their signatures again each
	 * time costs about a millisecond per library. A file that is written to or replaced gets a new change time or a
	 * new inode, so its next query reads it again. The trust store can change meanwhile, so the answers it gave are
	 * kept and asked again; when one differs, the image is read again.
	 */
	class VerifiedImageCache {
	public:
		using CDHash = std::array<uint8_t, 20>;

		struct Key {
			dev_t device;
			ino_t inode;
			off_t size;
			int64_t modified;
			int64_t changed;
			uint64_t imageOffset;

			bool operator<(const Key& other) const {
				return std::tie(device, inode, size, modified, changed, imageOffset) <
					std::tie(other.device, other.inode, other.size, other.modified, other.changed, other.imageOffset);
			}
		};

		struct Entry {
			DarlingServer::CodeSigning::Image image;
			bool inSharedCache = false;
			std::vector<std::pair<CDHash, bool>> trustAnswers;
		};

		static std::optional<Key> keyFor(int fd, uint64_t imageOffset) {
			struct stat st;
			if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
				return std::nullopt;
			}
			return Key { st.st_dev, st.st_ino, st.st_size,
				static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec,
				static_cast<int64_t>(st.st_ctim.tv_sec) * 1000000000 + st.st_ctim.tv_nsec, imageOffset };
		}

		std::optional<Entry> find(const Key& key) {
			std::scoped_lock lock(_mutex);
			auto it = _entries.find(key);
			if (it == _entries.end()) {
				return std::nullopt;
			}
			return it->second;
		}

		void insert(const Key& key, Entry entry) {
			std::scoped_lock lock(_mutex);
			if (_entries.size() >= maxEntries) {
				// a cheap bound: forgetting everything costs one more read of each image still in use
				_entries.clear();
			}
			_entries.insert_or_assign(key, std::move(entry));
		}

	private:
		static constexpr size_t maxEntries = 8192;
		std::mutex _mutex;
		std::map<Key, Entry> _entries;
	};

	VerifiedImageCache& verifiedImageCache() {
		static VerifiedImageCache cache;
		return cache;
	}
}

void DarlingServer::Call::CsVerifyImage::processCall() {
	int code = 0;
	uint32_t status = dserver_cs_status_invalid;
	uint32_t flags = 0;
	uint64_t codeLimit = 0;
	uint32_t pageSizeLog2 = 0;
	bool libraryValidationOk = false;

	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, status, flags, codeLimit, pageSizeLog2, libraryValidationOk);
		return;
	}
	auto policy = process->codeSigningState().code_signing_policy;
	// read beside the call loop, as in CsRegisterImage
	auto call = std::static_pointer_cast<CsVerifyImage>(thread->activeCall());
	process.reset();
	thread.reset();
	auto library = std::make_shared<CodeSigning::Image>();
	auto inSharedCache = std::make_shared<bool>(false);
	Thread::runBlocking([call = std::move(call), library, inSharedCache, policy] {
		auto checks = CodeSigning::checksForPolicy(policy);
		std::optional<VerifiedImageCache::Key> key;
		if (checks == CodeSigning::Checks::Signature) {
			key = VerifiedImageCache::keyFor(call->_body.image, call->_body.image_offset);
		}
		if (key) {
			if (auto entry = verifiedImageCache().find(*key)) {
				bool trustUnchanged = std::all_of(entry->trustAnswers.begin(), entry->trustAnswers.end(), [](const auto& answer) {
					return trustStoreContains(answer.first.data()) == answer.second;
				});
				if (trustUnchanged) {
					*inSharedCache = entry->inSharedCache;
					*library = std::move(entry->image);
					return;
				}
			}
		}

		std::vector<std::pair<VerifiedImageCache::CDHash, bool>> trustAnswers;
		auto trusted = [&trustAnswers](const uint8_t* cdhash) {
			bool answer = trustStoreContains(cdhash);
			VerifiedImageCache::CDHash hash;
			memcpy(hash.data(), cdhash, hash.size());
			trustAnswers.emplace_back(hash, answer);
			return answer;
		};
		auto sharedCache = CodeSigning::verifySharedCache(call->_body.image, call->_body.image_offset, checks);
		*inSharedCache = sharedCache.has_value();
		*library = sharedCache ? std::move(*sharedCache) :
			CodeSigning::verifyImage(call->_body.image, call->_body.image_offset, checks, trusted);
		if (key) {
			verifiedImageCache().insert(*key, { *library, *inSharedCache, std::move(trustAnswers) });
		}
	});

	thread = _thread.lock();
	process = thread ? thread->process() : nullptr;
	if (process) {
		auto state = process->codeSigningState();
		bool enforced = state.code_signing_policy == dserver_code_signing_policy_enforce;
		auto mainImage = process->codeSigningImage();
		std::string error;

		status = library->state.status;
		flags = library->state.flags;
		codeLimit = library->state.code_limit;
		pageSizeLog2 = library->pageSizeLog2;
		// library validation only refuses anything under enforcement
		libraryValidationOk = !enforced || (!*inSharedCache &&
			CodeSigning::libraryValidationAllows(state, mainImage ? *mainImage : CodeSigning::Image(), *library, error));
	} else {
		code = -ESRCH;
	}

	_sendReply(code, status, flags, codeLimit, pageSizeLog2, libraryValidationOk);
};

void DarlingServer::Call::CsVerifySimulatorLoader::processCall() {
	uint64_t signedEnd = 0;
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, signedEnd);
		return;
	}

	// read beside the call loop, as in CsRegisterImage
	auto call = std::static_pointer_cast<CsVerifySimulatorLoader>(thread->activeCall());
	process.reset();
	thread.reset();
	auto result = std::make_shared<std::pair<int, uint64_t>>(-EIO, 0);
	Thread::runBlocking([call = std::move(call), result] {
		result->first = CodeSigning::verifySimulatorLoader(call->_body.image, call->_body.image_offset,
			call->_body.signature_offset, call->_body.signature_size, result->second);
	});
	_sendReply(result->first, result->second);
}

void DarlingServer::Call::CsVerifyDyldCache::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH);
		return;
	}
	auto checks = CodeSigning::checksForPolicy(process->codeSigningState().code_signing_policy);
	process.reset();

	// Keep the request and its file descriptor alive if the guest thread
	// exits while the blocking worker is still reading the cache.
	auto call = std::static_pointer_cast<CsVerifyDyldCache>(thread->activeCall());
	thread.reset();
	auto result = std::make_shared<int>(-EIO);
	Thread::runBlocking([call = std::move(call), result, checks] {
		*result = CodeSigning::verifyDyldCache(call->_body.file, call->_body.signature_offset, call->_body.signature_size, checks);
	});
	_sendReply(*result);
}

//
// IOSurface service (see "IOSurface service" in rpc-supplement.h)
//

void DarlingServer::Call::IosurfaceRetain::processCall() {
	int code = 0;
	uint32_t surfaceID = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().retain(process->id(), _body.memory, _body.id_hint, _body.flags, _body.counter_offset, &surfaceID);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, surfaceID);
};

void DarlingServer::Call::IosurfaceRelease::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().release(process->id(), _body.surface_id);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::IosurfaceLookup::processCall() {
	int code = 0;
	int memory = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().lookup(process->id(), _body.surface_id, &memory);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	// the reply takes ownership of the new descriptor
	_sendReply(code, memory);
};

void DarlingServer::Call::IosurfacePublishGpuBuffer::processCall() {
	int code = 0;
	int published = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dserver_iosurface_gpu_buffer_t info;
			if (_body.info_size != sizeof(info)) {
				code = -EINVAL;
			} else if (!process->readMemory(_body.info, &info, sizeof(info), &code)) {
				code = -code;
			} else {
				dserver_iosurface_gpu_buffer_t publishedInfo;
				code = IOSurfaceRegistry::sharedInstance().publishGPUBuffer(process->id(), _body.surface_id, _body.buffer, info, &published, &publishedInfo);
				if (code == 0 && !process->writeMemory(_body.info, &publishedInfo, sizeof(publishedInfo), &code)) {
					code = -code;
					close(published);
					published = -1;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, published);
};

void DarlingServer::Call::IosurfaceCopyGpuBuffer::processCall() {
	int code = 0;
	int buffer = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dserver_iosurface_gpu_buffer_t info;
			if (_body.info_size != sizeof(info)) {
				code = -EINVAL;
			} else {
				code = IOSurfaceRegistry::sharedInstance().copyGPUBuffer(process->id(), _body.surface_id, &buffer, &info);
				if (code == 0 && !process->writeMemory(_body.info, &info, sizeof(info), &code)) {
					code = -code;
					close(buffer);
					buffer = -1;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, buffer);
};

void DarlingServer::Call::IosurfaceSetUsage::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().setUsage(process->id(), _body.surface_id, _body.usage);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::IosurfaceGetState::processCall() {
	int code = 0;
	IOSurfaceRegistry::State state {};

	if (auto thread = _thread.lock()) {
		if (thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().getState(_body.surface_id, &state);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, state.holders, state.memoryUsers, state.flags);
};

void DarlingServer::Call::IosurfaceCreatePort::processCall() {
	uint32_t portName = 0;
	int code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			int exported = -1;
			code = IOSurfaceRegistry::sharedInstance().exportPort(process->id(), _body.surface_id, _body.memory, &exported);
			if (code == 0) {
				// The fileport owns the descriptor and the use, including failure paths.
				auto release = [](void* context) {
					IOSurfaceRegistry::sharedInstance().releasePort(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(context)));
				};
				switch (dtape_fileport_makeport_with_release(process->_dtapeTask, exported, &portName,
				    release, reinterpret_cast<void*>(static_cast<uintptr_t>(_body.surface_id)))) {
					case dtape_fileport_result_ok:
						break;
					case dtape_fileport_result_no_resources:
						code = -EAGAIN;
						break;
					case dtape_fileport_result_invalid_port:
						code = -EINVAL;
						break;
				}
			}
		}
	}

	_sendReply(code, portName);
};

void DarlingServer::Call::IosurfacePortUseCount::processCall() {
	uint32_t count = 0;
	int code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().portUseCount(process->id(), _body.surface_id, &count);
		}
	}
	_sendReply(code, count);
};

void DarlingServer::Call::NecpOpen::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	FD client;
	int status = -ESRCH;
	if (process) {
		try {
			status = Necp::openClients(_body.flags, client);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, client.extract());
}

void DarlingServer::Call::NecpClientAction::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int64_t result = 0;
	int status = -ESRCH;
	if (process) {
		try {
			status = Necp::clientAction(*process, _body.socket, _body.action, _body.client_id,
				_body.client_id_length, _body.buffer, _body.buffer_size, result);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, result);
}

void DarlingServer::Call::NecpSessionOpen::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	FD client;
	int status = -ESRCH;
	if (process) {
		try {
			status = Necp::openSession(_body.flags, client);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, client.extract());
}

void DarlingServer::Call::NecpSessionAction::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int status = -ESRCH;
	if (process) {
		try {
			status = Necp::sessionAction(*process, _body.socket, _body.action, _body.input,
				_body.input_length, _body.output, _body.output_length);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status);
}

void DarlingServer::Call::KernelControlOpen::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	FD client;
	int status = -ESRCH;
	if (process) {
		try {
			status = KernelControl::openSocket(client);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, client.extract());
}

void DarlingServer::Call::RouteSocketOpen::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	FD client;
	int status = -ESRCH;
	if (process) {
		try {
			status = RouteSocket::openSocket(client, process->nsid());
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, client.extract());
}

void DarlingServer::Call::RouteSocketSync::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int status = process ? RouteSocket::sync(_body.socket) : -ESRCH;
	_sendReply(status);
}

void DarlingServer::Call::KernelControlAttachNetsrc::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int status = process ? KernelControl::attachNetSource(_body.socket) : -ESRCH;
	_sendReply(status);
}

void DarlingServer::Call::KernelControlQuery::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	uint32_t unit = 0;
	int status = process ? KernelControl::querySocket(_body.socket, unit) : -ESRCH;
	_sendReply(status, unit);
}

void DarlingServer::Call::KernelControlSetChannel::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int status = -ESRCH;
	if (process) {
		try {
			status = _body.enabled
				? KernelControl::enableChannel(_body.socket, process->procDirectory(), process->eternalID())
				: KernelControl::disableChannel(_body.socket);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		} catch (const std::system_error& error) {
			status = -error.code().value();
		}
	}
	_sendReply(status);
}

void DarlingServer::Call::KernelControlChannelId::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	KernelControl::ChannelID id = {};
	uint64_t first = 0;
	uint64_t second = 0;
	int status = process ? KernelControl::getChannelID(_body.socket, id) : -ESRCH;
	if (status == 0) {
		memcpy(&first, id.data(), sizeof first);
		memcpy(&second, id.data() + sizeof first, sizeof second);
	}
	_sendReply(status, first, second);
}

void DarlingServer::Call::SkywalkOpenChannel::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	KernelControl::ChannelID id;
	memcpy(id.data(), &_body.id_first, sizeof _body.id_first);
	memcpy(id.data() + sizeof _body.id_first, &_body.id_second, sizeof _body.id_second);
	FD channel;
	int status = -ESRCH;
	if (process) {
		// The UTUN kernel pipe has a single client port.
		if (_body.port != 0) {
			_sendReply(-EINVAL, -1);
			return;
		}
		try {
			status = KernelControl::openChannel(id, process->eternalID(), channel);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		} catch (const std::system_error& error) {
			status = -error.code().value();
		}
	}
	_sendReply(status, channel.extract());
}

void DarlingServer::Call::KernelControlAttachUtun::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	uint32_t unit = 0;
	int status = -ESRCH;
	if (process) {
		FD tunnel(_body.tunnel);
		_body.tunnel = -1;
		try {
			status = KernelControl::attachUtun(_body.socket, std::move(tunnel), unit);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, unit);
}
