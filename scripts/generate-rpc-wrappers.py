#!/usr/bin/env python3

import os
import re
import sys
from collections import OrderedDict
import textwrap
from datetime import datetime

XNU_TRAP_CALL          = 1 << 0
XNU_TRAP_NOPREFIX      = 1 << 1
XNU_TRAP_NOSUFFIX      = 1 << 2
XNU_TRAP_NOSUFFIX_ARGS = 1 << 3
XNU_TRAP_BSD           = 1 << 4
XNU_TRAP_NO_DTAPE_DEF  = 1 << 5
XNU_BSD_TRAP_CALL      = XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX | XNU_TRAP_NOSUFFIX_ARGS | XNU_TRAP_BSD
UNMANAGED_CALL         = 1 << 6
ALLOW_INTERRUPTIONS    = 1 << 7
PUSH_UNKNOWN_REPLIES   = 1 << 8
BOUNDED_CALL          = 1 << 9
CALLER_FD_SEND_ERRORS  = 1 << 10

# NOTE: in Python 3.7+, we can rely on dictionaries having their items in insertion order.
#       unfortunately, we can't expect everyone building Darling to have Python 3.7+ installed.
calls = [
	#
	# FORMAT:
	# tuple with either 3 or 4 members:
	#   1. call name: the name of the remote procedure
	#   2. call parameters: the set of parameters callers are expected to provide arguments for.
	#   3. return parameters: the set of parameters the procedure is expected to return values for.
	#   4. flags: an optional set of flags that modify how this call is processed and wrapped.
	# if the set of flags (4) is omitted, it defaults to 0.
	#
	# PARAMETERS:
	# each parameter (both for calls and returns) is a tuple with either 2 or 3 members:
	#   1. parameter name: the name of the parameter (duh)
	#   2. public type: the type used in the public RPC wrappers
	#   3. (optional) private type: the type used internally for serialization and for the server implementation.
	# if the private type (3) is omitted, it is the same as the public type.
	#
	# TYPES:
	# the types that can be used are normal C types. however, to be more architecture-agnostic,
	# it is recommended to use `stdint.h` types whenever possible (e.g. `int32_t` instead of `int`,
	# `uint64_t` instead of `unsigned long`, etc.).
	#
	# it is VERY IMPORTANT that pointer types ALWAYS have a distinct, fixed-size integral private type
	# that is wide enough to accommodate pointers for all architectures. a good choice is `uint64_t`;
	# NOT `uintptr_t`, as its size varies according to the architecture.
	#
	# SPECIAL TYPES:
	# one special type that is supported is `@fd`. this type indicates that the parameter specifies a file descriptor.
	# it will be treated as an `int` type-wise, but the RPC wrappers will perform some additional work on it
	# to serialize it across the connection. this works bi-directionally (i.e. both the client and server can send and receive FDs).
	# the resulting descriptor received on the other end (in either client or server) will behave like a `dup()`ed descriptor.
	# `@bytes[N]` is a fixed inline uint8_t array, with 1 <= N <= 4096. Its third
	# tuple member names an earlier uint32_t length in the same body. A reply
	# array also names a uint32_t request capacity as its fourth member. The
	# public wrapper takes a byte pointer, never a remotely addressed pointer.
	# Only BOUNDED_CALL accepts arrays; it checks lengths, zero tails and exact
	# envelopes, keeps outputs private until validation, and never logs payloads.
	#
	# FLAGS:
	#   XNU_TRAP_CALL
	#     this indicates that the given call is actually an XNU trap. this enables more advanced wrappers to be generated for that call
	#     and avoid unnecessary boilerplate code on the server side.
	#   XNU_TRAP_NOPREFIX
	#     this indicates that the XNU trap does not use the `_kernelrpc_` prefix on the server side.
	#     this affects both the function and argument structure names.
	#   XNU_TRAP_NOSUFFIX
	#     this indicates that the XNU trap does not use the `_trap` suffix on the server side.
	#     this affects both the function and argument structure names.
	#   XNU_TRAP_NOSUFFIX_ARGS
	#     this indicates the arguments structure for this call on the server side does not use the `_trap` suffix.
	#     this does not affect the name of the function on the server side.
	#   XNU_TRAP_BSD
	#     this indicates the XNU trap is for a BSD syscall. BSD syscalls have 2 return codes: one for failure and one for success.
	#     this flag informs the RPC wrapper generator about this so it can handle it appropriately.
	#   XNU_TRAP_NO_DTAPE_DEF
	#     by default, the RPC wrapper generator code will generate duct-tape wrappers for XNU traps that automatically call the
	#     XNU handler function for the trap. this flag tells it not to do that; this means you must define the duct-tape handler yourself.
	#   UNMANAGED_CALL
	#     this indicates that the given call may be called from an unmanaged process; that is, a process that the server does not manage or
	#     have direct access to (e.g. it cannot access its memory). this is mainly useful for calls that inspect the state of the container.
	#   ALLOW_INTERRUPTIONS
	#     by default, calls are performed atomically with signals disabled on the calling thread; this way, the call is either fully performed
	#     or fully unperformed. this flag indicates that the call should be allowed to be interrupted by signals. most calls should be performed
	#     without interruptions, but calls that may wait (usually for long periods of time) should be performed with interruptions allowed.
	#
	#     do note that this means callers may see the value of `dserver_rpc_hooks_get_interrupt_status()` on return and must handle it appropriately.
	#     this status is only returned when the RPC send operation is interrupted; when the RPC receive operation is interrupted, it is simply retried.
	#     thus, even when interruptions are allowed, callers should still see a consistent RPC state.
	#   PUSH_UNKNOWN_REPLIES
	#     the vast majority of calls should fail (spectacularly) when they receive an unexpected/unknown reply from the server.
	#     99% of the time, this is indicative of a critical RPC error. some calls (currently only one: interrupt_enter), however, need to gracefully handle
	#     mixed up replies because of race conditions.
	#
	#     for example, when a signal is received, interrupt_enter is called. sometimes, signals arrive while we're waiting for a reply from the server
	#     for another call. when the server receives interrupt_enter, it interrupts the current call and any reply it generates is deferred to be delivered
	#     once the server receives interrupt_exit. however, there is still a race condition here: if the server already had the reply to the interrupted
	#     call queued for delivery when the signal was received, the client will send interrupt_enter and immediately receive the reply to the interrupted
	#     call. without handling this gracefully (by saving the reply for later), RPC communication becomes desynchronized and the program crashes.
	#
	#     note that this flag should only be used in very special circumstances (interrupt_enter currently being the only such one).
	#     not only can it mask legitimate RPC communication errors, but it also requires significantly more stack space to handle such calls,
	#     as the wrapper must create a buffer large enough to store any possible reply (including any potential descriptors).
	#
	#     the way this works is that calls with this flag allocate enough space in the reply buffer to hold all possible replies;
	#     if they receive an unexpected reply, they push it back to the server. the server then holds on to the reply
	#     and re-sends it when appropriate (e.g. for interrupt_enter, that's after interrupt_exit is called).
	#   BOUNDED_CALL
	#     a managed, fixed-envelope call with canonical zero padding, mandatory
	#     ancillary descriptors on success, and zero/absent outputs on failure.
	#     It supplies a basic error reply even when there are output parameters.
	#     Existing calls do not acquire these stricter matched-runtime rules.
	#   CALLER_FD_SEND_ERRORS
	#     a bounded call borrows an input descriptor directly from a caller slot.
	#     If the native send rejects that slot with the provider's bad-descriptor
	#     status, return the status without a transport diagnostic. The send may
	#     also report that status for an invalid transport socket; it still fails.
	#     All other send diagnostics and descriptor-capture behavior are unchanged.
	#
	# TODO: we should probably add a class for these calls (so it's more readable).
	#       we could even create a DSL (ÃƒÆ’Ã‚Â -la-MIG), but that's probably overkill since
	#       we only use our RPC for darlingserver calls.
	#

	('checkin', [
		('is_fork', 'bool'),
		('parent_pid', 'int32_t'),
		('stack_hint', 'void*', 'uint64_t'),
		('lifetime_listener_pipe', '@fd')
	], []),

	('checkout', [
		('exec_listener_pipe', '@fd'),
		('executing_macho', 'bool'),
		('image_fd', '@fd'),
	], [
		('exec_attempt', 'uint64_t'),
		('process_identity', 'uint64_t'),
	]),

	('vchroot_path', [
		('buffer', 'char*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
	]),

	('kprintf', [
		('string', 'const char*', 'uint64_t'),
		('string_length', 'uint64_t'),
	], []),

	('started_suspended', [], [
		('suspended', 'bool'),
	]),

	# whether the process (0: the caller) stopped itself because it was started suspended and has not been resumed yet
	('stopped_at_start', [
		('target', 'int32_t'),
	], [
		('stopped', 'bool'),
	]),

	('get_tracer', [], [
		('tracer', 'int32_t'),
	]),

	# uids and gids travel as their 32-bit patterns; -1 as `new_uid` or `new_gid` means "unchanged"
	('uidgid', [
		('new_uid', 'int32_t'),
		('new_gid', 'int32_t'),
	], [
		('old_uid', 'int32_t'),
		('old_gid', 'int32_t'),
	]),

	('set_thread_handles', [
		('pthread_handle', 'uint64_t'),
		('dispatch_qaddr', 'uint64_t'),
		('cancel_marked_addr', 'uint64_t'),
	], []),

	('vchroot', [
		('directory_fd', '@fd'),
	], []),

	('mldr_path', [
		('buffer', 'char*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
		('exec_protocol_version', 'uint32_t'),
	]),

	('fork_wait_for_child', [], [], ALLOW_INTERRUPTIONS),

	('sigprocess', [
		('bsd_signal_number', 'int32_t'),
		('linux_signal_number', 'int32_t'),
		('sender_pid', 'int32_t'),
		('code', 'int32_t'),
		('signal_address', 'void*', 'uint64_t'),

		# these are in/out pointers
		('thread_state', 'void*', 'uint64_t'),
		('float_state', 'void*', 'uint64_t'),

		# the hardware exception state of the signal frame (x86: trap number, error code and cr2), which
		# thread_get_state() reports. callers from before these fields were added send a shorter call,
		# which is taken as one without exception state (see Call::callFromMessage()).
		('exception_fault_address', 'uint64_t'),
		('exception_trapno', 'uint32_t'),
		('exception_err', 'uint32_t'),
		('has_exception_state', 'bool'),
	], [
		('new_bsd_signal_number', 'int32_t'),
	]),

	('task_is_64_bit', [
		('id', 'int32_t'),
	], [
		('is_64_bit', 'bool'),
	]),

	# `transparent` is true for the signals of Darling's own machinery (a thread suspension, a server-to-client call),
	# which the application doesn't see; see dtape_thread_sigexc_enter()
	('interrupt_enter', [
		('transparent', 'bool'),
	], [], PUSH_UNKNOWN_REPLIES),

	('interrupt_exit', [], []),

	('console_open', [], [
		('console', '@fd'),
	]),

	('set_dyld_info', [
		('address', 'uint64_t'),
		('length', 'uint64_t'),
	], []),

	('stop_after_exec', [], []),

	('set_tracer', [
		('target', 'int32_t'),
		('tracer', 'int32_t'),
	], []),

	('tid_for_thread', [
		('thread', 'uint32_t'),
	], [
		('tid', 'int32_t'),
	]),

	('ptrace_sigexc', [
		('target', 'int32_t'),
		('enabled', 'bool'),
	], []),

	('ptrace_thupdate', [
		('target', 'int32_t'),
		('signum', 'int32_t'),
	], []),

	('thread_suspended', [
		# these are in/out pointers
		('thread_state', 'void*', 'uint64_t'),
		('float_state', 'void*', 'uint64_t'),
	], []),

	('s2c_perform', [], []),

	('set_executable_path', [
		('buffer', 'const char*', 'uint64_t'),
		('buffer_size', 'uint64_t')
	], []),

	('file_ref_register', [
		('device', 'uint64_t'),
		('inode', 'uint64_t'),
		('path', 'const char*', 'uint64_t'),
		('path_length', 'uint64_t'),
	], []),

	('file_ref_path', [
		('device', 'uint64_t'),
		('inode', 'uint64_t'),
		('buffer', 'char*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
	]),

	('get_executable_path', [
		('pid', 'int32_t'),
		('buffer', 'char*', 'uint64_t'),
		('buffer_size', 'uint64_t')
	], [
		('length', 'uint64_t'),
	]),

	# The pointer selects SET even for a zero count; see rpc-supplement.h.
	('groups', [
		('new_groups', 'const uint32_t*', 'uint64_t'),
		('new_group_count', 'uint64_t'),
		('old_groups', 'uint32_t*', 'uint64_t'),
		('old_group_space', 'uint64_t'),
	], [
		('old_group_count', 'uint64_t'),
	]),

	#
	# kqueue channels
	#

	('kqchan_mach_port_open', [
		('port_name', 'uint32_t'),
		('receive_buffer', 'void*', 'uint64_t'),
		('receive_buffer_size', 'uint64_t'),
		('saved_filter_flags', 'uint64_t'),
	], [
		('socket', '@fd'),
	]),

	('kqchan_proc_open', [
		('pid', 'int32_t'),
		('flags', 'uint32_t'),
	], [
		('socket', '@fd'),
	]),

	#
	# pthread cancelation
	#

	('pthread_kill', [
		('thread_port', 'uint32_t'),
		('signal', 'int32_t'),
	], []),

	('pthread_canceled', [
		('action', 'int32_t'),
	], []),

	('pthread_testcancel', [], []),

	('pthread_markcancel', [
		('thread_port', 'uint32_t'),
	], []),

	#
	# Mach IPC traps
	#

	('task_self_trap', [], [
		('port_name', 'uint32_t'),
	]),

	('host_self_trap', [], [
		('port_name', 'uint32_t'),
	]),

	('thread_self_trap', [], [
		('port_name', 'uint32_t'),
	]),

	('mach_reply_port', [], [
		('port_name', 'uint32_t'),
	]),

	('thread_get_special_reply_port', [], [
		('port_name', 'uint32_t'),
	]),

	('mach_msg_overwrite', [
		('msg', 'void*', 'uint64_t'),
		('option', 'int32_t'),
		('send_size', 'uint32_t'),
		('rcv_size', 'uint32_t'),
		('rcv_name', 'uint32_t'),
		('timeout', 'uint32_t'),
		('priority', 'uint32_t'),
		('rcv_msg', 'void*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	('mach_port_deallocate', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_allocate', [
		('target', 'uint32_t'),
		('right', 'int32_t'),

		# this would be better as a return parameter,
		# but due to the way darlingserver handles Mach IPC calls,
		# we need a pointer into the calling process's memory
		('name', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_mod_refs', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('right', 'int32_t'),
		('delta', 'int32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_move_member', [
		('target', 'uint32_t'),
		('member', 'uint32_t'),
		('after', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_insert_right', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('poly', 'uint32_t'),
		('polyPoly', 'int32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_insert_member', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('pset', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_extract_member', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('pset', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_construct', [
		('target', 'uint32_t'),
		('options', 'void*', 'uint64_t'),
		('context', 'uint64_t'),
		('name', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_destruct', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('srdelta', 'int32_t'),
		('guard', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_guard', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('guard', 'uint64_t'),
		('strict', 'bool'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_unguard', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('guard', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_request_notification', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('msgid', 'int32_t'),
		('sync', 'uint32_t'),
		('notify', 'uint32_t'),
		('notifyPoly', 'uint32_t'),
		('previous', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_get_attributes', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('flavor', 'int32_t'),
		('info', 'void*', 'uint64_t'),
		('count', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_type', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('ptype', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('task_for_pid', [
		('target_tport', 'uint32_t'),
		('pid', 'int32_t'),
		('t', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX),

	('task_name_for_pid', [
		('target_tport', 'uint32_t'),
		('pid', 'int32_t'),
		('t', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX),

	('task_read_for_pid', [
		('target_tport', 'uint32_t'),
		('pid', 'int32_t'),
		('t', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX | XNU_TRAP_NO_DTAPE_DEF),

	('task_inspect_for_pid', [
		('target_tport', 'uint32_t'),
		('pid', 'int32_t'),
		('t', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX | XNU_TRAP_NO_DTAPE_DEF),

	('pid_for_task', [
		('t', 'uint32_t'),
		('pid', 'int32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX),

	#
	# Mach VM traps
	#

	('mach_vm_allocate', [
		('target', 'uint32_t'),
		('addr', 'uint64_t*', 'uint64_t'),
		('size', 'uint64_t'),
		('flags', 'int32_t'),
	], [], XNU_TRAP_CALL),

	('mach_vm_deallocate', [
		('target', 'uint32_t'),
		('address', 'uint64_t'),
		('size', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	#
	# Mach semaphore traps
	#

	('semaphore_signal', [
		('signal_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	('semaphore_signal_all', [
		('signal_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	('semaphore_wait', [
		('wait_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	('semaphore_wait_signal', [
		('wait_name', 'uint32_t'),
		('signal_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	('semaphore_timedwait', [
		('wait_name', 'uint32_t'),
		('sec', 'uint32_t'),
		('nsec', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	('semaphore_timedwait_signal', [
		('wait_name', 'uint32_t'),
		('signal_name', 'uint32_t'),
		('sec', 'uint32_t'),
		('nsec', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	#
	# mach eventlink "traps" (XNU BSD syscalls 496-498: their 64-bit result, count and error, is written to
	# `result` in the caller's memory)
	#

	('mach_eventlink_signal', [
		('eventlink_port', 'uint32_t'),
		('signal_count', 'uint64_t'),
		('result', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('mach_eventlink_wait_until', [
		('eventlink_port', 'uint32_t'),
		('wait_count', 'uint64_t'),
		('deadline', 'uint64_t'),
		('clock_id', 'uint32_t'),
		('option', 'uint32_t'),
		('result', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	('mach_eventlink_signal_wait_until', [
		('eventlink_port', 'uint32_t'),
		('wait_count', 'uint64_t'),
		('signal_count', 'uint64_t'),
		('deadline', 'uint64_t'),
		('clock_id', 'uint32_t'),
		('option', 'uint32_t'),
		('result', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	#
	# mk_timer traps
	#

	('mk_timer_create', [], [
		('port_name', 'uint32_t'),
	]),

	('mk_timer_destroy', [
		('name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	('mk_timer_arm', [
		('name', 'uint32_t'),
		('expire_time', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	('mk_timer_cancel', [
		('name', 'uint32_t'),
		('result_time', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	#
	# psynch calls
	#

	('psynch_cvbroad', [
		('cv', 'void*', 'uint64_t'),
		('cvlsgen', 'uint64_t'),
		('cvudgen', 'uint64_t'),
		('flags', 'uint32_t'),
		('mutex', 'void*', 'uint64_t'),
		('mugen', 'uint64_t'),
		('tid', 'uint64_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_cvclrprepost', [
		('cv', 'void*', 'uint64_t'),
		('cvgen', 'uint32_t'),
		('cvugen', 'uint32_t'),
		('cvsgen', 'uint32_t'),
		('prepocnt', 'uint32_t'),
		('preposeq', 'uint32_t'),
		('flags', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_cvsignal', [
		('cv', 'void*', 'uint64_t'),
		('cvlsgen', 'uint64_t'),
		('cvugen', 'uint32_t'),
		('threadport', 'int32_t'),
		('mutex', 'void*', 'uint64_t'),
		('mugen', 'uint64_t'),
		('tid', 'uint64_t'),
		('flags', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_cvwait', [
		('cv', 'void*', 'uint64_t'),
		('cvlsgen', 'uint64_t'),
		('cvugen', 'uint32_t'),
		('mutex', 'void*', 'uint64_t'),
		('mugen', 'uint64_t'),
		('flags', 'uint32_t'),
		('sec', 'int64_t'),
		('nsec', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	('psynch_mutexdrop', [
		('mutex', 'void*', 'uint64_t'),
		('mgen', 'uint32_t'),
		('ugen', 'uint32_t'),
		('tid', 'uint64_t'),
		('flags', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_mutexwait', [
		('mutex', 'void*', 'uint64_t'),
		('mgen', 'uint32_t'),
		('ugen', 'uint32_t'),
		('tid', 'uint64_t'),
		('flags', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	('psynch_rw_rdlock', [
		('rwlock', 'void*', 'uint64_t'),
		('lgenval', 'uint32_t'),
		('ugenval', 'uint32_t'),
		('rw_wc', 'uint32_t'),
		('flags', 'int32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	('psynch_rw_unlock', [
		('rwlock', 'void*', 'uint64_t'),
		('lgenval', 'uint32_t'),
		('ugenval', 'uint32_t'),
		('rw_wc', 'uint32_t'),
		('flags', 'int32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_rw_wrlock', [
		('rwlock', 'void*', 'uint64_t'),
		('lgenval', 'uint32_t'),
		('ugenval', 'uint32_t'),
		('rw_wc', 'uint32_t'),
		('flags', 'int32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	#
	# debug calls
	#

	('debug_list_processes', [], [
		('process_count', 'uint64_t'),
		('fd', '@fd'),
	], UNMANAGED_CALL),

	('debug_list_ports', [
		('process', 'uint32_t'),
	], [
		('port_count', 'uint64_t'),
		('fd', '@fd'),
	], UNMANAGED_CALL),

	('debug_list_members', [
		('process', 'uint32_t'),
		('portset', 'uint32_t'),
	], [
		('port_count', 'uint64_t'),
		('fd', '@fd'),
	], UNMANAGED_CALL),

	('debug_list_messages', [
		('process', 'uint32_t'),
		('port', 'uint32_t'),
	], [
		('message_count', 'uint64_t'),
		('fd', '@fd'),
	], UNMANAGED_CALL),

	#
	# fileports
	#

	('fileport_makeport', [
		('fd', '@fd'),
	], [
		('port_name', 'uint32_t'),
	]),

	('fileport_makefd', [
		('port_name', 'uint32_t'),
	], [
		('fd', '@fd'),
	]),

	#
	# system configuration
	#
	# `config` points to a `dserver_system_config_t` (see rpc-supplement.h)
	# and `config_size` must be its size.
	#

	('set_system_config', [
		('config', 'const void*', 'uint64_t'),
		('config_size', 'uint64_t'),
	], []),

	('get_system_config', [
		('config', 'void*', 'uint64_t'),
		('config_size', 'uint64_t'),
	], []),

	('wait_system_config', [], [], ALLOW_INTERRUPTIONS),

	#
	# host process IDs
	#
	# Darling processes live in their own PID namespace. Protocols shared with
	# host programs (e.g. EWMH's _NET_WM_PID) need the PID as the host sees it.
	#

	# the calling process's PID in the host's PID namespace
	('host_pid', [], [
		('host_pid', 'int32_t'),
	]),

	# the (namespaced) PID of the Darling process with the given host PID;
	# fails with ESRCH for any other host process
	('pid_for_host_pid', [
		('host_pid', 'int32_t'),
	], [
		('pid', 'int32_t'),
	]),

	#
	# platform identity
	#
	# `identity` points to a `dserver_platform_identity_t` (see rpc-supplement.h)
	# and `identity_size` must be its size.
	#

	('set_platform_identity', [
		('identity', 'const void*', 'uint64_t'),
		('identity_size', 'uint64_t'),
	], []),

	('get_platform_identity', [
		('identity', 'void*', 'uint64_t'),
		('identity_size', 'uint64_t'),
	], []),

	#
	# code signing
	#
	# See `dserver_cs_state_t` in rpc-supplement.h. `pid` 0 means the calling process.
	#

	# registers the image the calling process starts from (mldr calls this once per exec);
	# darlingserver reads it itself. `image` may be -1 when it could not be opened.
	# under the enforce policy, fails with EPERM when the process may not register (again).
	('cs_register_image', [
		('image', '@fd'),
		('image_offset', 'uint64_t'),
	], [
		('flags', 'uint32_t'),
	]),

	# `state` points to a `dserver_cs_state_t` and `state_size` must be its size
	('cs_get_state', [
		('pid', 'int32_t'),
		('state', 'void*', 'uint64_t'),
		('state_size', 'uint64_t'),
	], []),

	# copies the (DER, if `der` is set) entitlements blob of a process, header included;
	# `length` is its full length (0 if there is none). fails with ERANGE, after copying
	# nothing, when the buffer is too small.
	('cs_copy_entitlements', [
		('pid', 'int32_t'),
		('der', 'bool'),
		('buffer', 'void*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
	]),

	# the `csops` operations that change flags; only some flags may be set, and fewer cleared.
	# allowed for the process itself and for root; library validation (CS_REQUIRE_LV and
	# CS_FORCED_LV) only for the process itself. returns the new flags.
	('cs_update_flags', [
		('pid', 'int32_t'),
		('set_flags', 'uint32_t'),
		('clear_flags', 'uint32_t'),
	], [
		('flags', 'uint32_t'),
	]),

	# records that the calling process called ptrace(PT_DENY_ATTACH)
	('cs_deny_attach', [], []),

	# verifies an image (a library dyld is about to map) without registering it; also says
	# whether the calling process's library validation policy would accept it. `page_size_log2`
	# is the CodeDirectory's hash page size (0 when there is none).
	('cs_verify_image', [
		('image', '@fd'),
		('image_offset', 'uint64_t'),
	], [
		('status', 'uint32_t'),
		('flags', 'uint32_t'),
		('code_limit', 'uint64_t'),
		('page_size_log2', 'uint32_t'),
		('library_validation_ok', 'bool'),
	]),

	# records that the calling process applied a sandbox profile (`DSERVER_CS_SANDBOXED`);
	# Darling enforces no sandbox, so this only changes what the process reports
	('cs_mark_sandboxed', [], []),

	# Append new calls to preserve existing wire call numbers. Let XNU
	# validate the count and copy the result into the calling task.
	('mach_generate_activity_id', [
		('target', 'uint32_t'),
		('count', 'int32_t'),
		('activity_id', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX),

	# the LC_UUID of the main executable the process was started from (16 bytes, as
	# `proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)` reports it in `p_uuid`). `set` is called by the
	# loader about the image it loads; `get` reads another process's value (ESRCH when no
	# such process; all zeros when the image has no LC_UUID).
	('set_executable_uuid', [
		('uuid', 'const void*', 'uint64_t'),
	], []),

	('get_executable_uuid', [
		('pid', 'int32_t'),
		('uuid', 'void*', 'uint64_t'),
	], []),

	#
	# IOSurface service
	#
	# The surfaces IOSurface.framework shares between processes (see "IOSurface service" in
	# rpc-supplement.h). A surface is named by the ID `iosurface_retain` returns.
	#

	# holds the surface whose shared memory object is `memory` for the calling process (once more
	# if it already does) and returns its ID. a surface the service does not know yet gets
	# `id_hint` if that is not 0 and not in use, or a new ID. `flags` (DSERVER_IOSURFACE_GLOBAL) and
	# `counter_offset` apply to a new surface only; see rpc-supplement.h for the counter.
	('iosurface_retain', [
		('memory', '@fd'),
		('id_hint', 'uint32_t'),
		('flags', 'uint32_t'),
		('counter_offset', 'uint32_t'),
	], [
		('surface_id', 'uint32_t'),
	]),

	# drops one hold of the calling process
	('iosurface_release', [
		('surface_id', 'uint32_t'),
	], []),

	# the shared memory object of a global surface, or of one the caller holds (ENOENT otherwise);
	# the caller holds it only once it retains it through the descriptor
	('iosurface_lookup', [
		('surface_id', 'uint32_t'),
	], [
		('memory', '@fd'),
	]),

	# offers `buffer`, described by the `dserver_iosurface_gpu_buffer_t` at `info`, as the
	# surface's GPU buffer. the first buffer offered is kept; the kept one is returned (as
	# `published`, with its description written to `info`) and the caller counts as importing it.
	('iosurface_publish_gpu_buffer', [
		('surface_id', 'uint32_t'),
		('buffer', '@fd'),
		('info', 'void*', 'uint64_t'),
		('info_size', 'uint64_t'),
	], [
		('published', '@fd'),
	]),

	# the surface's GPU buffer and its description (written to `info`); ENOENT if it has none
	('iosurface_copy_gpu_buffer', [
		('surface_id', 'uint32_t'),
		('info', 'void*', 'uint64_t'),
		('info_size', 'uint64_t'),
	], [
		('buffer', '@fd'),
	]),

	# records how the calling process uses the surface (DSERVER_IOSURFACE_USAGE_* bits, added to
	# those recorded before)
	('iosurface_set_usage', [
		('surface_id', 'uint32_t'),
		('usage', 'uint32_t'),
	], []),

	# the number of processes holding the surface, how many of them may read its memory, and
	# DSERVER_IOSURFACE_STATE_* flags; ENOENT once no process holds it
	('iosurface_get_state', [
		('surface_id', 'uint32_t'),
	], [
		('holders', 'uint32_t'),
		('memory_users', 'uint32_t'),
		('flags', 'uint32_t'),
	]),

	#
	# shared message queues (see darlingserver/mach-sq.h)
	#

	# gives the calling task its shared message queue region: `s_object` is mapped read-only by the task,
	# `q_object` read-write; both are DSQ_S_SIZE/DSQ_Q_SIZE bytes. fails with EEXIST if it already has one
	('mach_sq_attach', [], [
		('s_object', '@fd'),
		('q_object', '@fd'),
	]),

	# a receive-only mach_msg() on a port in shared-queue mode. the same as mach_msg_overwrite with
	# MACH_RCV_MSG only, except that when the port's shared queue is empty and the receive would wait,
	# it returns DSQ_RCV_WAIT_LOCALLY at once so that the task waits for the queue itself
	('mach_msg_sq_receive', [
		('msg', 'void*', 'uint64_t'),
		('option', 'int32_t'),
		('rcv_size', 'uint32_t'),
		('rcv_name', 'uint32_t'),
		('timeout', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	# Append-only: older RPC numbers must not change. IDs are unsigned wire values,
	# and the server returns one coherent snapshot after applying the operation.
	('credentials', [
		('operation', 'uint32_t'),
		('first', 'uint32_t'),
		('second', 'uint32_t'),
	], [
		('real_uid', 'uint32_t'),
		('effective_uid', 'uint32_t'),
		('saved_uid', 'uint32_t'),
		('real_gid', 'uint32_t'),
		('effective_gid', 'uint32_t'),
		('saved_gid', 'uint32_t'),
	]),
	# Stored sticky credential taint. Success is 0/1; an error reply uses UINT32_MAX.
	('credential_taint', [], [
		('tainted', 'uint32_t'),
	]),
	# Basic process identity for the existing public process-info adapters.
	# The expected identity binds a follow-up read to the same registered Process.
	('process_info', [
		('id', 'int32_t'),
		('expected_eternal_id', 'uint64_t'),
		('info', 'void*', 'uint64_t'),
		('size', 'uint64_t'),
	], []),
	# Matched-runtime managed exec. The known mldr_path reply negotiates the
	# version before these appended calls are sent. Initial/fork registration
	# retains the existing checkin envelope and lifetime-descriptor handling.
	('exec_checkin', [
		('process_identity', 'uint64_t'),
		('exec_attempt', 'uint64_t'),
		('stack_hint', 'void*', 'uint64_t'),
		('image_fd', '@fd'),
	], []),
	('exec_complete', [
		('process_identity', 'uint64_t'),
		('exec_attempt', 'uint64_t'),
	], []),
	# Protocol 3 acknowledges retirement before a returning managed-exec
	# failure reaches the old image. The existing listener remains a fallback.
	('exec_cancel', [
		('process_identity', 'uint64_t'),
		('exec_attempt', 'uint64_t'),
	], []),
	# Authenticated native transport only. No public Darwin syscall wrapper is
	# activated by these calls, and no selected backing descriptor crosses them.
	('readonly_filesystem_status', [], [
		('protocol_version', 'uint32_t'),
		('path_capacity', 'uint32_t'),
		('read_limit', 'uint32_t'),
		('capabilities', 'uint32_t'),
	], BOUNDED_CALL),
	('readonly_filesystem_open', [
		('path_length', 'uint32_t'),
		('path', '@bytes[4096]', 'path_length'),
	], [
		('writer', '@fd'),
		('kind', 'uint32_t'),
		('uid', 'uint32_t'),
		('gid', 'uint32_t'),
		('mode', 'uint32_t'),
		('size', 'uint64_t'),
		('links', 'uint64_t'),
		('content_revision', 'uint64_t'),
	], BOUNDED_CALL),
	('readonly_filesystem_read_at', [
		('writer', '@fd'),
		('offset', 'uint64_t'),
		('requested_count', 'uint32_t'),
	], [
		('actual_count', 'uint32_t'),
		('data', '@bytes[4096]', 'actual_count', 'requested_count'),
	], BOUNDED_CALL),
	('readonly_filesystem_classify', [
		('descriptor', '@fd'),
	], [('route', 'uint32_t')], BOUNDED_CALL),
	('readonly_filesystem_read', [
		('writer', '@fd'),
		('requested_count', 'uint32_t'),
	], [
		('actual_count', 'uint32_t'),
		('data', '@bytes[4096]', 'actual_count', 'requested_count'),
	], BOUNDED_CALL),
	('readonly_filesystem_seek', [
		('writer', '@fd'),
		('offset', 'int64_t'),
		('origin', 'uint32_t'),
	], [('new_offset', 'uint64_t')], BOUNDED_CALL),
	('readonly_filesystem_describe', [
		('writer', '@fd'),
	], [
		('kind', 'uint32_t'),
		('uid', 'uint32_t'),
		('gid', 'uint32_t'),
		('mode', 'uint32_t'),
		('size', 'uint64_t'),
		('links', 'uint64_t'),
		('content_revision', 'uint64_t'),
		('offset', 'uint64_t'),
		('access', 'uint32_t'),
		('flags', 'uint32_t'),
	], BOUNDED_CALL),
	('readonly_filesystem_set_flags', [
		('writer', '@fd'),
		('flags', 'uint32_t'),
	], [], BOUNDED_CALL),
	# Owned native origin only: no descriptor import or client identity claim.
	('native_pipe_create', [], [
		('reader', '@fd'),
		('writer', '@fd'),
	], BOUNDED_CALL),
	# Additive private final-component policy; the original open stays Follow.
	('readonly_filesystem_open_policy', [
		('path_length', 'uint32_t'),
		('path', '@bytes[4096]', 'path_length'),
		('final_symlink', 'uint32_t'),
	], [
		('writer', '@fd'),
		('kind', 'uint32_t'),
		('uid', 'uint32_t'),
		('gid', 'uint32_t'),
		('mode', 'uint32_t'),
		('size', 'uint64_t'),
		('links', 'uint64_t'),
		('content_revision', 'uint64_t'),
	], BOUNDED_CALL),
	# Append only: shared stat projection values travel as explicit scalars.
	('readonly_filesystem_regular_stat', [
		('writer', '@fd'),
	], [
		('present', 'uint32_t'),
		('device', 'int32_t'),
		('inode', 'uint64_t'),
		('links', 'uint64_t'),
		('size', 'uint64_t'),
		('blocks512', 'uint64_t'),
		('block_size', 'uint64_t'),
		('uid', 'uint32_t'),
		('gid', 'uint32_t'),
		('permissions', 'uint32_t'),
		('flags', 'uint32_t'),
		('generation', 'uint32_t'),
		('access_seconds', 'int64_t'),
		('access_nanoseconds', 'int32_t'),
		('modification_seconds', 'int64_t'),
		('modification_nanoseconds', 'int32_t'),
		('change_seconds', 'int64_t'),
		('change_nanoseconds', 'int32_t'),
		('birth_seconds', 'int64_t'),
		('birth_nanoseconds', 'int32_t'),
	], BOUNDED_CALL),
]

# Append only; the pathname operation returns exactly the existing stat
# scalar schema, without any incoming or outgoing descriptor.
calls.append(('readonly_filesystem_regular_path_stat', [
	('path_length', 'uint32_t'),
	('path', '@bytes[4096]', 'path_length'),
], list(calls[-1][2]), BOUNDED_CALL))

# Append typed stat separately: earlier regular path stat stays wire-compatible.
calls.append(('readonly_filesystem_path_stat', [
	('path_length', 'uint32_t'),
	('path', '@bytes[4096]', 'path_length'),
	('final_symlink', 'uint32_t'),
], [('kind', 'uint32_t')] + list(calls[-1][2]), BOUNDED_CALL))

# Classification and selected metadata share one authenticated operation.
calls.append(('readonly_filesystem_path_stat_dispatch', list(calls[-1][1]),
	[('route', 'uint32_t')] + list(calls[-1][2]), BOUNDED_CALL))

# Opt-in cwd contract: old dispatchers cannot acquire relative-path semantics.
calls.append(('readonly_filesystem_path_stat_cwd', list(calls[-1][1]),
	list(calls[-1][2]), BOUNDED_CALL))
calls.append(('readonly_filesystem_cwd', [
	('operation', 'uint32_t'),
	('path_length', 'uint32_t'),
	('path', '@bytes[4096]', 'path_length'),
], [('route', 'uint32_t')], BOUNDED_CALL))

# Preserve the older absolute-only open and managed-only classify schemas.
_open_policy = next(call for call in calls if call[0] == 'readonly_filesystem_open_policy')
calls.append(('readonly_filesystem_open_cwd', list(_open_policy[1]),
	list(_open_policy[2]), BOUNDED_CALL))
calls.append(('readonly_filesystem_classify_dispatch', [('descriptor', '@fd')],
	[('route', 'uint32_t')], BOUNDED_CALL))

# Typed native-pipe ownership; neither earlier classifier changes its schema.
calls.append(('readonly_filesystem_classify_owned_pipe', [('descriptor', '@fd')],
	[('route', 'uint32_t'), ('access', 'uint32_t')], BOUNDED_CALL))

# Counted native delivery is separately negotiated after destination ownership.
# A vector operation is one request, with the existing bounded inline arrays;
# no public vector limit is inferred from a private reply-buffer capacity.
calls.append(('readonly_filesystem_read_guest', [
	('descriptor', '@fd'), ('destination', 'uint64_t'), ('requested', 'uint64_t'),
	('operation', 'uint32_t'), ('offset', 'int64_t'),
], [('actual', 'uint64_t')], BOUNDED_CALL))
calls.append(('readonly_filesystem_readv_guest', [
	('descriptor', '@fd'), ('operation', 'uint32_t'), ('offset', 'int64_t'),
	('vector_count', 'uint32_t'),
	('slice0_length', 'uint32_t'), ('slice0', '@bytes[4096]', 'slice0_length'),
	('slice1_length', 'uint32_t'), ('slice1', '@bytes[4096]', 'slice1_length'),
	('slice2_length', 'uint32_t'), ('slice2', '@bytes[4096]', 'slice2_length'),
	('slice3_length', 'uint32_t'), ('slice3', '@bytes[4096]', 'slice3_length'),
], [('actual', 'uint64_t')], BOUNDED_CALL))

# Directory-aware operations append new kinds without broadening old leases.
_node_open = [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length'),
    ('final_symlink', 'uint32_t'), ('open_options', 'uint32_t')]
_typed_stat = next(call for call in calls if call[0] == 'readonly_filesystem_path_stat')[2]
calls.append(('readonly_filesystem_open_path', list(_node_open), list(_open_policy[2]), BOUNDED_CALL))
calls.append(('readonly_filesystem_open_at', [('directory', '@fd')] + list(_node_open),
    list(_open_policy[2]), BOUNDED_CALL | CALLER_FD_SEND_ERRORS))
calls.append(('readonly_filesystem_stat_at', [('directory', '@fd'),
    ('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length'), ('final_symlink', 'uint32_t')],
    list(_typed_stat), BOUNDED_CALL | CALLER_FD_SEND_ERRORS))
calls.append(('readonly_filesystem_descriptor_stat', [('descriptor', '@fd')],
    list(_typed_stat), BOUNDED_CALL))
calls.append(('readonly_filesystem_descriptor_cwd', [('descriptor', '@fd'), ('operation', 'uint32_t')],
    [], BOUNDED_CALL | CALLER_FD_SEND_ERRORS))
calls.append(('readonly_filesystem_descriptor_path', [('descriptor', '@fd'), ('capacity', 'uint32_t')],
    [('actual_count', 'uint32_t'), ('path', '@bytes[1024]', 'actual_count', 'capacity')], BOUNDED_CALL))
calls.append(('readonly_filesystem_classify_node', [('descriptor', '@fd')],
    [('route', 'uint32_t'), ('kind', 'uint32_t'), ('access', 'uint32_t')], BOUNDED_CALL | CALLER_FD_SEND_ERRORS))
calls.append(('readonly_filesystem_descriptor_flags', [('descriptor', '@fd'),
    ('operation', 'uint32_t'), ('flags', 'uint32_t')],
    [('kind', 'uint32_t'), ('access', 'uint32_t'), ('flags', 'uint32_t')], BOUNDED_CALL))

calls.append(('readonly_filesystem_directory_read', [
    ('descriptor', '@fd'), ('destination', 'uint64_t'), ('requested', 'uint64_t'),
    ('base_address', 'uint64_t'), ('layout', 'uint32_t'),
], [('actual', 'uint64_t')], BOUNDED_CALL | CALLER_FD_SEND_ERRORS))
calls.append(('readonly_filesystem_directory_seek', [
    ('descriptor', '@fd'), ('offset', 'int64_t'), ('origin', 'uint32_t'),
], [('position', 'uint64_t')], BOUNDED_CALL | CALLER_FD_SEND_ERRORS))
_statfs_capacities = [('type_capacity', 'uint32_t'), ('mount_capacity', 'uint32_t'),
    ('source_capacity', 'uint32_t')]
_statfs_fields = [
    ('present', 'uint32_t'), ('block_size', 'uint32_t'), ('io_size', 'int32_t'),
    ('blocks', 'uint64_t'), ('free_blocks', 'uint64_t'), ('available_blocks', 'uint64_t'),
    ('files', 'uint64_t'), ('free_files', 'uint64_t'), ('fsid0', 'int32_t'), ('fsid1', 'int32_t'),
    ('owner', 'uint32_t'), ('filesystem_type', 'uint32_t'), ('flags', 'uint32_t'), ('subtype', 'uint32_t'),
    ('type_name_length', 'uint32_t'), ('type_name', '@bytes[16]', 'type_name_length', 'type_capacity'),
    ('mount_name_length', 'uint32_t'), ('mount_name', '@bytes[1024]', 'mount_name_length', 'mount_capacity'),
    ('source_name_length', 'uint32_t'), ('source_name', '@bytes[1024]', 'source_name_length', 'source_capacity'),
]
calls.append(('readonly_filesystem_statfs_path',
    [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length')] + list(_statfs_capacities),
    list(_statfs_fields), BOUNDED_CALL))
calls.append(('readonly_filesystem_statfs_descriptor', [('descriptor', '@fd')] + list(_statfs_capacities),
    list(_statfs_fields), BOUNDED_CALL | CALLER_FD_SEND_ERRORS))

# Literal-link output uses the same bounded counted bytes as ordinary reads.
_path_query = [('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length')]
_link_request = list(_path_query) + [('requested_count', 'uint32_t')]
_link_reply = [('actual_count', 'uint32_t'),
    ('target', '@bytes[4096]', 'actual_count', 'requested_count')]
calls.append(('readonly_filesystem_readlink_path', list(_link_request), list(_link_reply), BOUNDED_CALL))
calls.append(('readonly_filesystem_readlink_at', [('directory', '@fd')] + list(_link_request),
    list(_link_reply), BOUNDED_CALL | CALLER_FD_SEND_ERRORS))
_access_request = list(_path_query) + [('mode', 'uint32_t'), ('credential_basis', 'uint32_t'),
    ('final_symlink', 'uint32_t')]
calls.append(('readonly_filesystem_access_path', list(_access_request), [], BOUNDED_CALL))
calls.append(('readonly_filesystem_access_at', [('directory', '@fd')] + list(_access_request), [],
    BOUNDED_CALL | CALLER_FD_SEND_ERRORS))
calls.append(('readonly_filesystem_prepare_exec', list(_path_query),
    [('image_fd', '@fd'), ('image_size', 'uint64_t')], BOUNDED_CALL))

# Selected startup uses the same exact checkout/source for every phase. The
# environment descriptor supplies immutable caller data, never image authority.
calls.append(('exec_startup', [
    ('process_identity', 'uint64_t'), ('exec_attempt', 'uint64_t'),
    ('image_fd', '@fd'), ('environment_fd', '@fd'),
    ('standard_input', '@optional_fd'), ('standard_output', '@optional_fd'),
    ('standard_error', '@optional_fd'),
    ('input_flags', 'uint32_t'), ('output_flags', 'uint32_t'), ('error_flags', 'uint32_t'),
    ('phase', 'uint32_t'),
    ('runtime_root_capacity', 'uint32_t'),
], [('contract_version', 'uint32_t'), ('disposition', 'uint32_t'),
    ('runtime_root_length', 'uint32_t'),
    ('runtime_root', '@bytes[4096]', 'runtime_root_length', 'runtime_root_capacity'),
    ('standard_plan_kind', 'uint32_t'), ('standard_plan_mask', 'uint32_t'),
    ('plan_input', '@optional_fd'), ('plan_output', '@optional_fd'),
    ('plan_error', '@optional_fd')],
    BOUNDED_CALL | CALLER_FD_SEND_ERRORS))

ALLOWED_PRIVATE_TYPES = [
	'bool',
	'int8_t',
	'uint8_t',
	'int16_t',
	'uint16_t',
	'int32_t',
	'uint32_t',
	'int64_t',
	'uint64_t',
]

def inline_bytes_capacity(param_tuple):
	type_str = param_tuple[1].strip()
	if not type_str.startswith('@bytes'):
		return None
	match = re.fullmatch(r'@bytes\[([1-9][0-9]*)\]', type_str)
	if not match or not 1 <= int(match[1]) <= 4096:
		raise ValueError('Invalid inline byte capacity: ' + type_str)
	return int(match[1])

def is_inline_bytes(param_tuple):
	return inline_bytes_capacity(param_tuple) is not None

# Preserve existing fork call numbers; append newly adopted upstream calls.
calls.extend([
	# another process's guest credentials (the uid/gid of its audit token), as XNU
	# reports them per process in proc_pidinfo and KERN_PROC. appended so existing
	# call numbers stay stable
	('process_uidgid', [
		('pid', 'int32_t'),
	], [
		('uid', 'int32_t'),
		('gid', 'int32_t'),
	]),

	# for a tracer's wait4(): whether a process it traces is held while its debugger handles a signal exception that
	# no earlier call reported. Reports each stop once; `signal` is the BSD signal number, 0 if there is nothing to
	# report, and -1 if it is classically traced (ptrace_classic) and all its stops have been reported. Only the
	# target's tracer may ask (-EPERM otherwise). appended so existing call numbers stay stable
	('take_sigexc_stop', [
		('target', 'int32_t'),
	], [
		('signal', 'int32_t'),
	]),

	# kernel-control sockets
	('kernel_control_open', [], [
		('fd', '@fd'),
	]),

	('kernel_control_query', [
		('socket', '@fd'),
	], [
		('unit', 'uint32_t'),
	]),

	('kernel_control_attach_utun', [
		('socket', '@fd'),
		('tunnel', '@fd'),
	], [
		('unit', 'uint32_t'),
	]),

	('kernel_control_set_channel', [
		('socket', '@fd'),
		('enabled', 'bool'),
	], []),

	('kernel_control_channel_id', [
		('socket', '@fd'),
	], [
		('id_first', 'uint64_t'),
		('id_second', 'uint64_t'),
	]),

	('skywalk_open_channel', [
		('id_first', 'uint64_t'),
		('id_second', 'uint64_t'),
		('port', 'uint32_t'),
	], [
		('channel', '@fd'),
	]),
	# Mach voucher traps
	('host_create_mach_voucher', [
		('host', 'uint32_t'),
		('recipes', 'unsigned char*', 'uint64_t'),
		('recipes_size', 'int32_t'),
		('voucher', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('mach_voucher_extract_attr_recipe', [
		('voucher_name', 'uint32_t'),
		('key', 'uint32_t'),
		('recipe', 'unsigned char*', 'uint64_t'),
		('recipe_size', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('mach_msg_overwrite_aux', [
		('msg', 'void*', 'uint64_t'),
		('option', 'int32_t'),
		('send_size', 'uint32_t'),
		('rcv_size', 'uint32_t'),
		('rcv_name', 'uint32_t'),
		('timeout', 'uint32_t'),
		('priority', 'uint32_t'),
		('rcv_msg', 'void*', 'uint64_t'),
		('send_auxiliary', 'void*', 'uint64_t'),
		('send_auxiliary_size', 'uint32_t'),
		('rcv_auxiliary', 'void*', 'uint64_t'),
		('rcv_auxiliary_size', 'uint32_t'),
		('rcv_vector', 'bool'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),


])

def parse_type(param_tuple, is_public):
	type_str = param_tuple[1].strip()

	if type_str in ('@fd', '@optional_fd'):
		type_str = 'int' if is_public else 'int32_t'
	elif is_inline_bytes(param_tuple):
		return 'uint8_t'
	else:
		if not is_public and len(param_tuple) > 2:
			type_str = param_tuple[2].strip()

	if not is_public and type_str not in ALLOWED_PRIVATE_TYPES:
		raise ValueError('Invalid private type: ' + type_str)

	return type_str

# we have to specify alignment for structures members greater than 4 bytes wide because on 32-bit architectures,
# these are 4-byte aligned, but on 64-bit architectures, these are 8-byte aligned. however, we want the same structure
# definitions across architectures, so we specify 8-byte alignment for 8-byte types.

def alignment_for_type(type):
	if type == 'int64_t' or type == 'uint64_t':
		return 8
	else:
		return 0

def alignment_str_for_type(type):
	alignment = alignment_for_type(type)
	if alignment > 0:
		return ' __attribute__((aligned(' + str(alignment) + ')))'
	else:
		return ''

# the type of a field of a message structure
def wire_type(type):
	return 'dserver_rpc_bool_t' if type == 'bool' else type

# The parameters that point to one scalar in the caller's memory, which the server reads or writes in its own byte order,
# and the bswap builtin for each type. (Arrays, such as the group lists, and buffers are left to the caller.)
SCALAR_POINTER_SWAPS = {
	'uint32_t*': '__builtin_bswap32',
	'int32_t*': '__builtin_bswap32',
	'uint64_t*': '__builtin_bswap64',
}
ARRAY_POINTER_PARAMETERS = ['new_groups', 'old_groups']

def scalar_pointer_swap(param_tuple):
	if len(param_tuple) < 3 or param_tuple[0] in ARRAY_POINTER_PARAMETERS:
		return None
	return SCALAR_POINTER_SWAPS.get(param_tuple[1].strip())

def is_fd(param_tuple):
	return param_tuple[1] in ('@fd', '@optional_fd')

def is_optional_fd(param_tuple):
	return param_tuple[1] == '@optional_fd'

def public_parameter(param, output=False):
	if is_inline_bytes(param):
		return ('uint8_t* out_' if output else 'const uint8_t* ') + param[0]
	return parse_type(param, True) + ('* out_' if output else ' ') + param[0]

def private_member(param):
	type_name = parse_type(param, False)
	if is_inline_bytes(param):
		return type_name + ' ' + param[0] + '[' + str(inline_bytes_capacity(param)) + ']'
	return wire_type(type_name) + ' ' + param[0] + alignment_str_for_type(type_name)

def validate_calls(definitions):
	for call in definitions:
		flags = call[3] if len(call) >= 4 else 0
		bounded = (flags & BOUNDED_CALL) != 0
		if bounded and flags & ~(BOUNDED_CALL | CALLER_FD_SEND_ERRORS):
			raise ValueError('Bounded calls must be managed and atomic: ' + call[0])
		if flags & CALLER_FD_SEND_ERRORS and (not bounded or not any(is_fd(param) for param in call[1])):
			raise ValueError('Caller descriptor send errors require a bounded input descriptor: ' + call[0])
		request = {param[0]: param for param in call[1]}
		for output, parameters in enumerate(call[1:3]):
			previous = {}
			array_lengths = set()
			for param in parameters:
				if param[0] in previous:
					raise ValueError('Duplicate parameter: ' + param[0])
				# Optional rights use canonical -1 or dense present indices in
				# bounded messages. Legacy ownership remains unchanged.
				if is_optional_fd(param) and (not bounded or len(param) != 2):
					raise ValueError('Optional descriptors require a bounded field')
				if is_inline_bytes(param):
					if not bounded or len(param) != (4 if output else 3):
						raise ValueError('Inline bytes require a bounded call and explicit lengths')
					if param[2] not in previous or previous[param[2]][1:] != ('uint32_t',):
						raise ValueError('Inline length must be an earlier uint32_t scalar')
					if param[2] in array_lengths:
						raise ValueError('Inline arrays cannot share a length')
					array_lengths.add(param[2])
					if output and (param[3] not in request or request[param[3]][1:] != ('uint32_t',)):
						raise ValueError('Inline reply requires a uint32_t request capacity')
				elif bounded and not (is_fd(param) or (len(param) == 2 and param[1] in ALLOWED_PRIVATE_TYPES and param[1] != 'bool')):
					raise ValueError('Bounded calls cannot serialize remote pointers or custom scalar types')
				parse_type(param, False)
				previous[param[0]] = param

# Ordinary fork correlation only. Keep legacy numbers and envelopes stable.
calls.extend([
    ('fork_prepare', [], [('operation', 'uint64_t')], BOUNDED_CALL),
    ('fork_checkin', [('parent_pid', 'int32_t'), ('operation', 'uint64_t'),
                      ('stack_hint', 'uint64_t'), ('lifetime_listener_pipe', '@optional_fd')],
                     [], BOUNDED_CALL | CALLER_FD_SEND_ERRORS),
    ('fork_wait', [('operation', 'uint64_t'), ('child_pid', 'int32_t'), ('child_pidfd', '@fd')],
                  [], ALLOW_INTERRUPTIONS),
    ('fork_cancel', [('operation', 'uint64_t')], [], BOUNDED_CALL),
    ('fork_parent_ready', [('operation', 'uint64_t')], [], BOUNDED_CALL),
    ('fork_prepare_selected', [('initial_fd', '@fd'), ('replacement_fd', '@fd')],
                              [('operation', 'uint64_t'), ('reservation_fd', '@fd')], BOUNDED_CALL),
    ('fork_checkin_selected', [('parent_pid', 'int32_t'), ('operation', 'uint64_t'),
                               ('reservation_fd', '@fd'), ('stack_hint', 'uint64_t'),
                               ('lifetime_listener_pipe', '@optional_fd')],
                              [], BOUNDED_CALL | CALLER_FD_SEND_ERRORS),
    ('fork_cancel_selected', [('operation', 'uint64_t')], [], BOUNDED_CALL),
])

# Preserve all previously issued fork call numbers before current upstream additions.
calls.extend([
	('spawn_ports_prepare', [
		('names', 'const uint32_t*', 'uint64_t'),
		('bootstrap_count', 'uint32_t'),
		('registered_count', 'uint32_t'),
	], [
		('ticket', 'uint64_t'),
	]),

	('thread_set_voucher', [
		('voucher_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),
	('thread_set_requested_qos', [
		('qos_tier', 'int32_t'),
		('tier_importance', 'int32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),
	# Main executable's Mach-O platform, as reported by proc_pidinfo.
	('set_executable_platform', [
		('platform', 'uint32_t'),
	], []),

	('get_executable_platform', [
		('pid', 'int32_t'),
		('platform', 'uint32_t*', 'uint64_t'),
	], []),
	('get_process_unique_identifiers', [
		('pid', 'int32_t'),
		('uuid', 'void*', 'uint64_t'),
	], [
		('unique_id', 'uint64_t'),
		('parent_unique_id', 'uint64_t'),
		('pid_version', 'int32_t'),
	]),
	# Reads the caller's registered image hashes into a dserver_executable_hashes_t.
	# Returns -ENOENT if the image has no registered CodeDirectory hash.
	('cs_get_executable_hashes', [
		('hashes', 'void*', 'uint64_t'),
	], []),
	# The reply payload is a Darwin errno, separate from RPC transport errors.
	('work_interval_ctl', [
		('operation', 'uint32_t'),
		('interval', 'uint64_t'),
		('argument', 'void*', 'uint64_t'),
		('length', 'uint64_t'),
	], [
		('darwin_errno', 'int32_t'),
	]),

	('spawn_ports_apply', [
		('parent_tid', 'int32_t'),
		('ticket', 'uint64_t'),
	], []),

	('spawn_ports_cancel', [
		('ticket', 'uint64_t'),
	], []),
	# Instance reports carry the phase and workload complexity separately
	# from the fixed ABI of the legacy work_interval_ctl notification.
	('work_interval_instance', [
		('phase', 'uint32_t'),
		('interval', 'uint64_t'),
		('start', 'uint64_t'),
		('deadline', 'uint64_t'),
		('finish', 'uint64_t'),
		('complexity', 'uint64_t'),
	], [
		('darwin_errno', 'int32_t'),
	]),

	# F_ADDFILESIGS_FOR_DYLD_SIM validates an Apple software signature independently of the
	# caller's ordinary code-signing policy and returns the signed end within the slice.
	('cs_verify_simulator_loader', [
		('image', '@fd'),
		('image_offset', 'uint64_t'),
		('signature_offset', 'uint64_t'),
		('signature_size', 'uint64_t'),
	], [
		('signed_end', 'uint64_t'),
	]),

	('dataless_materialization', [
		('set', 'bool'),
		('allow', 'bool'),
	], [
		('allowed', 'bool'),
	]),

	('spawn_exec_checkout', [
		('exec_listener_pipe', '@fd'),
		('dataless_policy', 'int32_t'),
		('ports_ticket', 'uint64_t'),
		# A launch requirement for the new image (see launch-requirement.h), or size zero for none.
		('requirement', 'void*', 'uint64_t'),
		('requirement_size', 'uint64_t'),
		# The new image is its own responsible process (see spawn-responsibility.h).
		('disclaim', 'bool'),
	], [
		('generation', 'uint64_t'),
		('exec_attempt', 'uint64_t'),
		('process_identity', 'uint64_t'),
	]),

	('spawn_exec_cancel', [
		('generation', 'uint64_t'),
	], []),

	# Record a signed manager's responsibility for its own child.
	('set_process_responsibility', [
		('pid', 'int32_t'),
		('responsible_pid', 'int32_t'),
	], []),

	('get_process_responsibility', [
		('pid', 'int32_t'),
	], [
		('responsible_pid', 'int32_t'),
	]),

	# Snapshot the signed image only if the PID's current task matches the audit-token version.
	('cs_copy_entitlements_by_audit', [
		('pid', 'int32_t'),
		('pidversion', 'uint32_t'),
		('der', 'bool'),
		('buffer', 'void*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
	]),

	('cs_has_launch_requirement', [], [
		('required', 'bool'),
	]),

	# Register the sealed executable snapshot after checking the requirement from checkout.
	('cs_register_launch_image', [
		('image', '@fd'),
		('image_offset', 'uint64_t'),
	], [
		('flags', 'uint32_t'),
	]),

	# Checks a dyld cache signature without registering a Mach-O image.
	('cs_verify_dyld_cache', [
		('file', '@fd'),
		('signature_offset', 'uint64_t'),
		('signature_size', 'uint64_t'),
	], []),
	('selected_spawn_exec_checkout', [
		('exec_listener_pipe', '@fd'),
		('image_fd', '@fd'),
		('dataless_policy', 'int32_t'),
		('ports_ticket', 'uint64_t'),
		('requirement', 'void*', 'uint64_t'),
		('requirement_size', 'uint64_t'),
	], [
		('exec_attempt', 'uint64_t'),
		('process_identity', 'uint64_t'),
		('generation', 'uint64_t'),
	]),

	# Exports a held IOSurface whose registered backing matches memory.
	# The registry keeps a use for the lifetime of the resulting Mach port.
	('iosurface_create_port', [
		('surface_id', 'uint32_t'),
		('memory', '@fd'),
	], [
		('port_name', 'uint32_t'),
	]),

	# Counts the live independently created export ports for a surface the caller holds.
	('iosurface_port_use_count', [
		('surface_id', 'uint32_t'),
	], [
		('count', 'uint32_t'),
	]),

	# Register the memfd backing a MAP_SHARED|MAP_ANON mapping. Appended so
	# existing call numbers stay stable.
	('register_shared_memory', [
		('memory', '@fd'),
		('address', 'uint64_t'),
		('size', 'uint64_t'),
	], []),

	# Forget mappings removed or replaced by the task. Appended so existing call
	# numbers stay stable.
	('unregister_shared_memory', [
		('address', 'uint64_t'),
		('size', 'uint64_t'),
	], []),

	# Adds an exception port to what spawn_ports_prepare() returned the ticket for.
	('spawn_ports_add_exception', [
		('ticket', 'uint64_t'),
		('mask', 'uint32_t'),
		('port', 'uint32_t'),
		('behavior', 'int32_t'),
		('flavor', 'int32_t'),
	], []),

	# Opens a PF_ROUTE socket. Appended so existing call numbers stay stable.
	('route_socket_open', [], [
		('fd', '@fd'),
	]),

	# Connects a kernel-control socket to the source-address control
	# (com.apple.netsrc). Appended so existing call numbers stay stable.
	('kernel_control_attach_netsrc', [
		('socket', '@fd'),
	], []),

	# Answers the messages written to a PF_ROUTE socket so far. Appended so
	# existing call numbers stay stable.
	('route_socket_sync', [
		('socket', '@fd'),
	], []),

	# NECP client and session descriptors. Appended so existing call numbers
	# stay stable.
	('necp_open', [
		('flags', 'uint32_t'),
	], [
		('fd', '@fd'),
	]),

	('necp_client_action', [
		('socket', '@fd'),
		('action', 'uint32_t'),
		('client_id', 'uint8_t*', 'uint64_t'),
		('client_id_length', 'uint64_t'),
		('buffer', 'uint8_t*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('result', 'int64_t'),
	]),

	('necp_session_open', [
		('flags', 'uint32_t'),
	], [
		('fd', '@fd'),
	]),

	('necp_session_action', [
		('socket', '@fd'),
		('action', 'uint32_t'),
		('input', 'const uint8_t*', 'uint64_t'),
		('input_length', 'uint64_t'),
		('output', 'uint8_t*', 'uint64_t'),
		('output_length', 'uint64_t'),
	], []),

	# For the caller's wait4/waitid: a child (`target`, or -1 for any child of the caller with a pid above `after`)
	# with a stop at start-up (`flags` 1) or a resume from it (`flags` 2) not reported yet; `flags` 4 marks it as
	# reported. `pid` is 0 if there is none; `pending` says whether such an event may still come from a child.
	# Appended so existing call numbers stay stable.
	('start_stop_wait', [
		('target', 'int32_t'),
		('after', 'int32_t'),
		('flags', 'uint32_t'),
	], [
		('pid', 'int32_t'),
		('event', 'int32_t'),
		('pending', 'bool'),
	]),

	# For kill(): whether the signals sent to the process `target`, or to any process if it is 0, are reported to a
	# debugger as exceptions (PT_ATTACHEXC, PT_SIGEXC). Appended so existing call numbers stay stable.
	('signals_reported', [
		('target', 'int32_t'),
	], [
		('reported', 'bool'),
	]),

	# PT_ATTACH and PT_TRACE_ME: `target` is traced the classic way, where a signal stops it until its tracer resumes
	# it (ptrace(2)). Only the tracer or the target may ask. Appended so existing call numbers stay stable.
	('ptrace_classic', [
		('target', 'int32_t'),
	], []),

	# PT_CONTINUE and PT_DETACH of a classically traced process. Ends the stop `target` is held in and delivers the
	# signal `signal` (0: none) in place of the one that stopped it. `classic` says whether the target is traced that
	# way at all, which any process may learn; if it is but is not stopped, EBUSY. `detach` ends the tracing. Only the
	# tracer may resume (-EPERM otherwise).
	('ptrace_resume', [
		('target', 'int32_t'),
		('signal', 'int32_t'),
		('detach', 'bool'),
	], [
		('classic', 'bool'),
	]),

	# For wait4() and waitid(): the caller has reaped its child `pid`, which ended with the BSD wait status `wait_status`.
	# Recorded if another process traces the child: nobody can learn the status from Linux any more. Appended so
	# existing call numbers stay stable.
	('child_reaped', [
		('pid', 'int32_t'),
		('wait_status', 'int32_t'),
	], []),

	# For the wait4() of a tracer: the BSD wait status that the parent of `target` reported (child_reaped). `known` is
	# false if there is none (yet) or the caller did not trace the target. Reports each status once.
	('take_tracee_status', [
		('target', 'int32_t'),
	], [
		('known', 'bool'),
		('wait_status', 'int32_t'),
	]),

	# pthread_setname_np(): the name of the calling thread, at most 63 bytes without the NUL. Appended so existing call
	# numbers stay stable.
	('set_thread_name', [
		('name', 'const char*', 'uint64_t'),
		('name_length', 'uint64_t'),
	], []),

	# proc_pidinfo() with PROC_PIDTHREADINFO (`thread` is the thread's handle) or PROC_PIDTHREADID64INFO (its ID). The
	# name goes to `name`, which has room for 64 bytes.
	('proc_thread_info', [
		('pid', 'int32_t'),
		('thread', 'uint64_t'),
		('by_id', 'bool'),
		('name', 'char*', 'uint64_t'),
	], [
		('user_time', 'uint64_t'),
		('system_time', 'uint64_t'),
		('policy', 'int32_t'),
		('run_state', 'int32_t'),
		('current_priority', 'int32_t'),
		('priority', 'int32_t'),
		('max_priority', 'int32_t'),
	]),

])

# Development-only projection. The Process must already own an explicit
# numbered writable attachment. An ordinary startup has none.
calls.append(('development_filesystem_path_stat', [
    ('path_length', 'uint32_t'), ('path', '@bytes[4096]', 'path_length'),
    ('final_symlink', 'uint32_t'),
], list(_typed_stat), BOUNDED_CALL))

# Append after all existing production methods to preserve their call numbers.
calls.append(('legacy_held_owner', [('descriptor', '@fd')],
    [('bound', 'uint32_t'), ('uid', 'uint32_t'), ('gid', 'uint32_t'), ('permissions', 'uint32_t')],
    BOUNDED_CALL | CALLER_FD_SEND_ERRORS))

# Supervisor-owned child channels never cross the guest RPC boundary. Keep
# this separate from fork_prepare_selected, whose two-descriptor ABI is fixed.
calls.append(('fork_prepare_supervised', [],
    [('operation', 'uint64_t'), ('reservation_fd', '@fd')], BOUNDED_CALL))

calls.append(('session_pty_open', [('number', 'uint32_t'), ('metadata_only', 'uint32_t')],
    [('terminal', '@fd')], BOUNDED_CALL))

calls.append(('session_accounting_open', [('writable', 'uint32_t')],
    [('record', '@fd')], BOUNDED_CALL))

calls.append(('session_pty_owner', [('number', 'uint32_t'), ('device', 'uint64_t'), ('inode', 'uint64_t'),
    ('uid', 'uint32_t'), ('gid', 'uint32_t')], [('guest_uid', 'uint32_t')], BOUNDED_CALL))

# Preserve the ordinary supervised fork ABI. Only the reservation is a right.
calls.append(('fork_prepare_terminal', [], [
    ('operation', 'uint64_t'), ('reservation_fd', '@fd'),
    ('user_slot', 'uint32_t'), ('master_slot', 'uint32_t'), ('follower_slot', 'uint32_t')
], BOUNDED_CALL))

# Separate bounded request. Never attach descriptors to ParentReady.
calls.append(('fork_terminal_receiver', [('operation', 'uint64_t'),
    ('sender_fd', '@fd'), ('receiver_fd', '@fd')],
    [('receiver_cookie', 'uint64_t'), ('supervisor_uid', 'uint32_t'), ('supervisor_gid', 'uint32_t')], BOUNDED_CALL))

# Append only. The creator cannot supply terminal slots or descriptors.
calls.append(('fork_confirm_restoration', [('operation', 'uint64_t')], [], BOUNDED_CALL))

calls.append(('fork_command_terminal', [('operation', 'uint64_t')],
    [('terminal_fd', '@fd')], BOUNDED_CALL))

test_attached_stat = sys.argv[5:] == ['--test-attached-stat']
if test_attached_stat:
	calls.append(('test_attached_stat', [], []))
	calls.append(('test_resumed_stat', [], []))
	calls.append(('test_finish_stat', [], []))

validate_calls(calls)

if len(sys.argv) < 5:
	sys.exit("Usage: " + sys.argv[0] + " <public-header-path> <internal-header-path> <library-source-path> <library-import>")

os.makedirs(os.path.dirname(sys.argv[1]), exist_ok=True)
os.makedirs(os.path.dirname(sys.argv[2]), exist_ok=True)
os.makedirs(os.path.dirname(sys.argv[3]), exist_ok=True)

def to_camel_case(snake_str):
	components = snake_str.split('_')
	return ''.join(x.title() for x in components)

public_header = open(sys.argv[1], "w")
internal_header = open(sys.argv[2], "w")
library_source = open(sys.argv[3], "w")
library_import = sys.argv[4]

license_header = """\
// This file has been auto-generated by generate-rpc-wrappers.py for use with darlingserver

/**
 * This file is part of Darling.
 *
 * Copyright (C) {} Darling developers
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

""".format(datetime.now().year)

public_header.write(license_header)
library_source.write(license_header)
internal_header.write(license_header)

public_header.write("""\
#ifndef _DARLINGSERVER_API_H_
#define _DARLINGSERVER_API_H_

#include <sys/types.h>
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// darlingserver's messages are little-endian. A big-endian client (the ppc slice of libsystem_kernel, which runs
// emulated) stores the fields that way through GCC's scalar_storage_order, and gives a bool field the size it has
// in the other clients (one byte; Darwin's ppc ABI gives bool four).
#ifndef DSERVER_RPC_WIRE_BEGIN
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define DSERVER_RPC_BIG_ENDIAN_CLIENT 1
#define DSERVER_RPC_WIRE_BEGIN _Pragma("scalar_storage_order little-endian")
#define DSERVER_RPC_WIRE_END _Pragma("scalar_storage_order default")
typedef uint8_t dserver_rpc_bool_t;
#else
#define DSERVER_RPC_BIG_ENDIAN_CLIENT 0
#define DSERVER_RPC_WIRE_BEGIN
#define DSERVER_RPC_WIRE_END
typedef bool dserver_rpc_bool_t;
#endif
#endif

DSERVER_RPC_WIRE_BEGIN

""")

if test_attached_stat:
	public_header.write("#define DSERVER_TEST_ATTACHED_STAT 1\n")
public_header.write("#define DSERVER_CALL_UNMANAGED_FLAG 0x80000000U\n\n")
public_header.write("enum dserver_callnum {\n")
# DSERVER_S2C_CALL_NUMBER (rpc-supplement.h)
public_header.write("\tdserver_callnum_s2c = 0x52cca12,\n")
public_header.write("\tdserver_callnum_push_reply = 0xbadca11,\n")
public_header.write("\tdserver_callnum_invalid = 0,\n")
idx = 1
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	flags = call[3] if len(call) >= 4 else 0

	debug_flag = ""

	if (flags & UNMANAGED_CALL) != 0:
		debug_flag = "DSERVER_CALL_UNMANAGED_FLAG | "

	public_header.write("\tdserver_callnum_" + call_name + " = " + debug_flag + str(idx) + "U,\n")

	idx += 1
public_header.write("};\n")

public_header.write("""\

typedef enum dserver_callnum dserver_callnum_t;

#ifndef DSERVER_RPC_HOOKS_ARCHITECTURE
#define DSERVER_RPC_HOOKS_ARCHITECTURE 1
enum dserver_rpc_architecture {
	dserver_rpc_architecture_invalid,
	dserver_rpc_architecture_i386,
	dserver_rpc_architecture_x86_64,
	dserver_rpc_architecture_arm32,
	dserver_rpc_architecture_arm64,
	dserver_rpc_architecture_ppc,
};

typedef enum dserver_rpc_architecture dserver_rpc_architecture_t;
#endif

typedef struct dserver_rpc_callhdr {
	dserver_callnum_t number;
	pid_t pid;
	pid_t tid;
	dserver_rpc_architecture_t architecture;
} dserver_rpc_callhdr_t;

typedef struct dserver_rpc_replyhdr {
	dserver_callnum_t number;
	int code;
} dserver_rpc_replyhdr_t;

typedef struct dserver_rpc_call_push_reply {
	dserver_rpc_callhdr_t header;
	uint64_t reply;
	uint64_t reply_size;
} dserver_rpc_call_push_reply_t;

//
// Debug calls
//

typedef struct dserver_debug_process {
	uint32_t pid;
	uint64_t port_count;
} dserver_debug_process_t;

typedef struct dserver_debug_port {
	uint32_t port_name;
	uint32_t rights;
	uint64_t refs;
	uint64_t messages;
} dserver_debug_port_t;

typedef struct dserver_debug_message {
	uint32_t sender;
	uint64_t size;
} dserver_debug_message_t;

""")

library_source.write("""\
#include {}
#include <darlingserver/rpc-supplement.h>

#if !defined(dserver_rpc_hooks_msghdr_t) || !defined(dserver_rpc_hooks_iovec_t) || !defined(dserver_rpc_hooks_cmsghdr_t) || !defined(DSERVER_RPC_HOOKS_CMSG_SPACE) || !defined(DSERVER_RPC_HOOKS_CMSG_FIRSTHDR) || !defined(DSERVER_RPC_HOOKS_SOL_SOCKET) || !defined(DSERVER_RPC_HOOKS_SCM_RIGHTS) || !defined(DSERVER_RPC_HOOKS_CMSG_LEN) || !defined(DSERVER_RPC_HOOKS_CMSG_DATA) || !defined(DSERVER_RPC_HOOKS_ATTRIBUTE) || !defined(dserver_rpc_hooks_atomic_save_t) || !defined(DSERVER_RPC_HOOKS_MSG_TRUNC) || !defined(DSERVER_RPC_HOOKS_MSG_CTRUNC)
	#error Missing definitions
#endif

#ifndef dserver_rpc_hooks_get_pid
DSERVER_RPC_HOOKS_ATTRIBUTE pid_t dserver_rpc_hooks_get_pid(void);
#endif

#ifndef dserver_rpc_hooks_get_tid
DSERVER_RPC_HOOKS_ATTRIBUTE pid_t dserver_rpc_hooks_get_tid(void);
#endif

#ifndef dserver_rpc_hooks_get_architecture
DSERVER_RPC_HOOKS_ATTRIBUTE dserver_rpc_architecture_t dserver_rpc_hooks_get_architecture(void);
#endif

#ifndef dserver_rpc_hooks_get_server_address
DSERVER_RPC_HOOKS_ATTRIBUTE void* dserver_rpc_hooks_get_server_address(void);
#endif

#ifndef dserver_rpc_hooks_get_server_address_length
DSERVER_RPC_HOOKS_ATTRIBUTE size_t dserver_rpc_hooks_get_server_address_length(void);
#endif

#ifndef dserver_rpc_hooks_memcpy
DSERVER_RPC_HOOKS_ATTRIBUTE void* dserver_rpc_hooks_memcpy(void* destination, const void* source, size_t length);
#endif

#ifndef dserver_rpc_hooks_send_message
DSERVER_RPC_HOOKS_ATTRIBUTE long int dserver_rpc_hooks_send_message(int socket, const dserver_rpc_hooks_msghdr_t* message);
#endif

#ifndef dserver_rpc_hooks_receive_message
DSERVER_RPC_HOOKS_ATTRIBUTE long int dserver_rpc_hooks_receive_message(int socket, dserver_rpc_hooks_msghdr_t* out_message);
#endif

#ifndef dserver_rpc_hooks_get_bad_message_status
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_bad_message_status(void);
#endif

// Old providers still compile, but cannot receive a new bounded descriptor
// without explicitly supplying an atomic close-on-exec receive operation.
#ifndef dserver_rpc_hooks_get_unsupported_status
#define dserver_rpc_hooks_get_unsupported_status dserver_rpc_hooks_get_bad_message_status
#endif

#ifndef dserver_rpc_hooks_get_communication_error_status
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_communication_error_status(void);
#endif

#ifndef dserver_rpc_hooks_get_broken_pipe_status
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_broken_pipe_status(void);
#endif

#ifndef dserver_rpc_hooks_get_bad_descriptor_status
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_bad_descriptor_status(void);
#endif

#ifndef dserver_rpc_hooks_close_fd
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_close_fd(int fd);
#endif

#ifndef dserver_rpc_hooks_get_socket
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_socket(void);
#endif

#ifndef dserver_rpc_hooks_printf
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_printf(const char* format, ...);
#endif

#ifndef dserver_rpc_hooks_atomic_begin
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_atomic_begin(dserver_rpc_hooks_atomic_save_t* atomic_save);
#endif

#ifndef dserver_rpc_hooks_atomic_end
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_atomic_end(dserver_rpc_hooks_atomic_save_t* atomic_save);
#endif

#ifndef dserver_rpc_hooks_get_interrupt_status
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_interrupt_status(void);
#endif

#ifndef dserver_rpc_hooks_push_reply
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_push_reply(int socket, const dserver_rpc_hooks_msghdr_t* message, size_t size);
#endif

""".format(library_import))

# The receive hook may consume and close S2C descriptors before returning an
# error. Only a nonnegative result hands one received message to these helpers.
library_source.write("""\
#include <darlingserver/rpc-received-fds.h>

static bool dserver_rpc_reply_indices_match(const int32_t* indices, size_t count, size_t received_count) {
    size_t present = 0;
    for (size_t index = 0; index < count; ++index) {
        if (indices[index] < 0) continue; // preserve historical negative-as-absent behavior
        if ((size_t)indices[index] >= received_count) return false;
        for (size_t previous = 0; previous < index; ++previous) {
            if (indices[previous] == indices[index]) return false;
        }
        ++present;
    }
    return present == received_count;
}

// Validate a complete known reply before transferring any FD or forwarding an
// interrupted call's reply. Unknown numbers cannot establish descriptor shape.
static bool dserver_rpc_received_reply_matches(const void* data, size_t size, size_t received_count) {
    dserver_rpc_replyhdr_t header;
    if (size < sizeof(header)) return false;
    dserver_rpc_hooks_memcpy(&header, data, sizeof(header));
    switch (header.number) {
""")
for call in calls:
	call_name = call[0]
	fd_parameters = [param for param in call[2] if is_fd(param)]
	bounded = ((call[3] if len(call) >= 4 else 0) & BOUNDED_CALL) != 0
	library_source.write("    case dserver_callnum_" + call_name + ": {\n")
	library_source.write("        if (size != sizeof(dserver_rpc_reply_" + call_name + "_t)) return false;\n")
	if fd_parameters or bounded:
		library_source.write("        dserver_rpc_reply_" + call_name + "_t reply;\n")
		library_source.write("        dserver_rpc_hooks_memcpy(&reply, data, sizeof(reply));\n")
	if bounded:
		library_source.write("        if (header.code > 0) return false;\n")
		optional_reply_fds = any(is_optional_fd(param) for param in fd_parameters)
		if optional_reply_fds:
			library_source.write("        int reply_fd_index = 0;\n")
		else:
			library_source.write("        if (received_count != (header.code == 0 ? " + str(len(fd_parameters)) + "U : 0U)) return false;\n")
		library_source.write("        dserver_rpc_reply_" + call_name + "_t canonical;\n")
		library_source.write("        dserver_rpc_bounded_clear(&canonical, sizeof(canonical));\n")
		library_source.write("        canonical.header = header;\n")
		fd_index = 0
		for param in call[2]:
			name = param[0]
			if is_fd(param):
				value = str(fd_index)
				if optional_reply_fds:
					value = "(reply.body." + name + " == -1 ? -1 : reply_fd_index++)" if is_optional_fd(param) else "reply_fd_index++"
				library_source.write("        canonical.body." + name + " = header.code == 0 ? " + value + " : -1;\n")
				fd_index += 1
			elif is_inline_bytes(param):
				library_source.write("        if (reply.body." + param[2] + " > " + str(inline_bytes_capacity(param)) + "U) return false;\n")
				library_source.write("        if (header.code == 0) dserver_rpc_hooks_memcpy(canonical.body." + name + ", reply.body." + name + ", reply.body." + param[2] + ");\n")
			else:
				library_source.write("        if (header.code == 0) canonical.body." + name + " = reply.body." + name + ";\n")
		if optional_reply_fds:
			library_source.write("        if (received_count != (size_t)reply_fd_index) return false;\n")
		library_source.write("        return dserver_rpc_bounded_bytes_equal(data, &canonical, sizeof(canonical));\n")
	elif fd_parameters:
		library_source.write("        const int32_t indices[] = {" + ", ".join("reply.body." + param[0] for param in fd_parameters) + "};\n")
		library_source.write("        return dserver_rpc_reply_indices_match(indices, sizeof(indices) / sizeof(indices[0]), received_count);\n")
	else:
		library_source.write("        return received_count == 0;\n")
	library_source.write("    }\n")
library_source.write("""\
    default:
        return false;
    }
}

""")

internal_header.write("#define DSERVER_VALID_CALLNUM_CASES \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]

	internal_header.write("\tcase dserver_callnum_" + call_name + ": \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_CONSTRUCT_CASES \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	camel_name = to_camel_case(call_name)

	internal_header.write("\tCALL_CASE(" + call_name + ", " + camel_name + "); \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_ENUM_VALUES \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	camel_name = to_camel_case(call_name)

	internal_header.write("\t" + camel_name + " = dserver_callnum_" + call_name + ", \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_CLASS_DECLS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	camel_name = to_camel_case(call_name)

	internal_header.write("\tclass " + camel_name + "; \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_CLASS_DEFS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	flags = call[3] if len(call) >= 4 else 0
	bounded = (flags & BOUNDED_CALL) != 0
	camel_name = to_camel_case(call_name)
	fd_count_in_reply = 0

	internal_header.write(textwrap.indent(textwrap.dedent("""\
		class Call::{1}: public Call, public std::enable_shared_from_this<Call::{1}> {{ \\
			friend class Call; \\
		private: \\
			{2}
		public: \\
			{1}(std::shared_ptr<Thread> thread, dserver_rpc_call_{0}_t* data, Message&& requestMessage): \\
				Call(thread, requestMessage.address(), reinterpret_cast<dserver_rpc_callhdr_t*>(data)){3} \\
				{4}
			{{ \\
		"""), '\t').format(
			call_name,
			camel_name,
			("dserver_call_" + call_name + "_t _body; \\") if len(call_parameters) > 0 else "\\",
			"," if len(call_parameters) > 0 else "",
			"_body(data->body) \\" if len(call_parameters) > 0 else "\\"
		)
	)

	# Taking one original ancillary slot leaves every other wire index stable.
	for param in call_parameters:
		if is_fd(param):
			param_name = param[0]
			internal_header.write("\t\t\t_body." + param_name + " = requestMessage.extractDescriptorAtSlot(_body." + param_name + "); \\\n")
	internal_header.write("\t\t}; \\\n")

	internal_header.write("\t\t~" + camel_name + "() { \\\n")
	for param in call_parameters:
		param_name = param[0]

		if not is_fd(param):
			continue

		internal_header.write("\t\t\tif (_body." + param_name + " != -1) { \\\n")
		internal_header.write("\t\t\t\tclose(_body." + param_name + "); \\\n")
		internal_header.write("\t\t} \\\n")

	internal_header.write(textwrap.indent(textwrap.dedent("""\
			}}; \\
			virtual Call::Number number() const override {{ \\
				return Call::Number::{0}; \\
			}}; \\
			virtual void processCall() override; \\
		private: \\
		"""), '\t').format(camel_name))

	internal_header.write("\t\tvoid _sendReply(int resultCode")
	for param in reply_parameters:
		param_name = param[0]

		if is_fd(param):
			fd_count_in_reply += 1

		if is_inline_bytes(param):
			internal_header.write(", const uint8_t* " + param_name)
		elif bounded and is_fd(param):
			internal_header.write(", FD " + param_name)
		else:
			internal_header.write(", " + parse_type(param, False) + " " + param_name)
	internal_header.write(") { \\\n")
	if bounded:
		internal_header.write("\t\t\tif (resultCode > 0) throw std::invalid_argument(\"Invalid bounded reply status\"); \\\n")
		for param in reply_parameters:
			if is_inline_bytes(param):
				internal_header.write("\t\t\tif (resultCode == 0 && (" + param[2] + " > " + str(inline_bytes_capacity(param)) + "U || (" + param[2] + " != 0 && !" + param[0] + "))) throw std::invalid_argument(\"Invalid bounded reply length\"); \\\n")
			elif is_fd(param) and not is_optional_fd(param):
				internal_header.write("\t\t\tif (resultCode == 0 && !" + param[0] + ") throw std::invalid_argument(\"Missing bounded reply descriptor\"); \\\n")

	internal_header.write("\t\t\trpcReplyLog.debug() << \"Replying to call #\" << dserver_callnum_" + call_name + " << \" (dserver_callnum_" + call_name + ") from PID \" << _header.pid << \", TID \" << _header.tid << \" with result code \" << resultCode ")

	for param in reply_parameters:
		param_name = param[0]

		if not bounded:
			internal_header.write("<< \", " + param_name + "=\" << " + param_name + " ")

	internal_header.write("<< rpcReplyLog.endLog; \\\n")

	internal_header.write(textwrap.indent(textwrap.dedent("""\
		Message reply(sizeof(dserver_rpc_reply_{0}_t), 0); \\
		int fdIndex = 0; \\
		reply.setAddress(_replyAddress); \\
		auto replyStruct = reinterpret_cast<dserver_rpc_reply_{0}_t*>(reply.data().data()); \\
		replyStruct->header.number = dserver_callnum_{0}; \\
		replyStruct->header.code = resultCode; \\
		"""), '\t\t\t').format(call_name))
	if bounded and reply_parameters:
		internal_header.write("\t\t\tdserver_rpc_bounded_clear(&replyStruct->body, sizeof(replyStruct->body)); \\\n")

	fd_index = 0
	for param in reply_parameters:
		param_name = param[0]
		val = param_name

		if bounded and is_fd(param):
			internal_header.write("\t\t\treplyStruct->body." + param_name + " = -1; \\\n")
			condition = "resultCode == 0" + (" && " + param_name if is_optional_fd(param) else "")
			internal_header.write("\t\t\tif (" + condition + ") { \\\n")
			internal_header.write("\t\t\t\treply.pushDescriptor(" + param_name + ".fd()); \\\n")
			internal_header.write("\t\t\t\t" + param_name + ".extract(); \\\n")
			internal_header.write("\t\t\t\treplyStruct->body." + param_name + " = fdIndex++; \\\n")
			internal_header.write("\t\t\t} \\\n")
			continue
		if is_inline_bytes(param):
			internal_header.write("\t\t\tif (resultCode == 0) for (uint32_t index = 0; index < " + param[2] + "; ++index) replyStruct->body." + param_name + "[index] = " + param_name + "[index]; \\\n")
			continue
		if is_fd(param):
			val = "((" + param_name + " >= 0) ? (fdIndex++) : (-1))"
			internal_header.write("\t\t\tif (" + param_name + " >= 0) { \\\n")
			internal_header.write("\t\t\t\treply.pushDescriptor(" + param_name + "); \\\n")
			internal_header.write("\t\t\t} \\\n")

		internal_header.write("\t\t\t" + ("if (resultCode == 0) " if bounded else "") + "replyStruct->body." + param_name + " = " + val + "; \\\n")
	if call_name in ('fork_parent_ready', 'fork_checkin_selected', 'fork_terminal_receiver', 'fork_confirm_restoration'):
		internal_header.write("\t\t\t_attachSupervisedForkReply(reply, resultCode); \\\n")
	internal_header.write("\t\t\tif (auto thread = _thread.lock()) { \\\n")
	internal_header.write("\t\t\t\tthread->pushCallReply(shared_from_this(), std::move(reply)); \\\n")
	internal_header.write("\t\t\t} else { \\\n")
	internal_header.write("\t\t\t\tCall::sendReply(std::move(reply)); \\\n")
	internal_header.write("\t\t\t} \\\n")
	internal_header.write("\t\t}; \\\n")

	if len(reply_parameters) == 0 or bounded:
		internal_header.write("\tpublic: \\\n")
		internal_header.write("\t\tvoid sendBasicReply(int resultCode) override { \\\n")
		arguments = ''.join(', ' + ('FD()' if is_fd(param) else 'nullptr' if is_inline_bytes(param) else '0') for param in reply_parameters)
		internal_header.write("\t\t\t_sendReply(resultCode" + arguments + "); \\\n")
		internal_header.write("\t\t}; \\\n")

	if (flags & XNU_TRAP_CALL) != 0:
		internal_header.write("\t\tbool isXNUTrap() const override { \\\n")
		internal_header.write("\t\t\treturn true; \\\n")
		internal_header.write("\t\t}; \\\n")

	if (flags & XNU_TRAP_BSD) != 0:
		internal_header.write("\t\tbool isBSDTrap() const override { \\\n")
		internal_header.write("\t\t\treturn true; \\\n")
		internal_header.write("\t\t}; \\\n")
		internal_header.write("\t\tvoid sendBSDReply(int resultCode, uint32_t returnValue) override { \\\n")
		internal_header.write("\t\t\t_sendReply(resultCode, returnValue); \\\n")
		internal_header.write("\t\t}; \\\n")

	internal_header.write("\t}; \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_CLASS_SOURCE_DEFS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	flags = call[3] if len(call) >= 4 else 0
	camel_name = to_camel_case(call_name)

	if (flags & XNU_TRAP_CALL) == 0:
		continue

	# XNU traps return values by writing directly to the calling process's memory at the addresses given as regular call parameters
	if (flags & XNU_TRAP_BSD) != 0:
		if len(reply_parameters) != 1:
			raise RuntimeError("Call marked as a BSD trap does not have exactly 1 reply parameter")
	elif len(reply_parameters) > 0:
		raise RuntimeError("Call marked as an XNU trap has reply parameters")

	internal_header.write("\tvoid DarlingServer::Call::{0}::processCall() {{ \\\n".format(camel_name))

	if (flags & XNU_TRAP_BSD) != 0:
		internal_header.write("\t\tuint32_t* retvalPointer = nullptr; \\\n")
		internal_header.write("\t\t{ \\\n")
		internal_header.write("\t\t\tif (auto thread = _thread.lock()) { \\\n")
		internal_header.write("\t\t\t\tretvalPointer = thread->bsdReturnValuePointer(); \\\n")
		internal_header.write("\t\t\t} \\\n")
		internal_header.write("\t\t}; \\\n")

	internal_header.write("\t\tThread::syscallReturn(dtape_{0}(".format(call_name))

	is_first = True
	for param in call_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
		else:
			internal_header.write(", ")

		internal_header.write("_body.{0}".format(param_name))

	if (flags & XNU_TRAP_BSD) != 0:
		if not is_first:
			internal_header.write(", ")
		internal_header.write("retvalPointer")

	internal_header.write(")); \\\n")
	internal_header.write("\t}; \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_DTAPE_DECLS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	flags = call[3] if len(call) >= 4 else 0
	camel_name = to_camel_case(call_name)

	if (flags & XNU_TRAP_CALL) == 0:
		continue

	internal_header.write("\tint dtape_{0}(".format(call_name))

	is_first = True
	for param in call_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
		else:
			internal_header.write(", ")

		internal_header.write("{0} {1}".format(parse_type(param, False), param_name))

	if (flags & XNU_TRAP_BSD) != 0:
		if not is_first:
			internal_header.write(", ")
		internal_header.write("uint32_t* retval")

	internal_header.write("); \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_DTAPE_DEFS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	flags = call[3] if len(call) >= 4 else 0
	camel_name = to_camel_case(call_name)

	if (flags & XNU_TRAP_CALL) == 0 or (flags & XNU_TRAP_NO_DTAPE_DEF) != 0:
		continue

	trap_name = call_name
	if (flags & XNU_TRAP_NOPREFIX) == 0:
		trap_name = "_kernelrpc_" + trap_name
	if (flags & XNU_TRAP_NOSUFFIX) == 0:
		trap_name = trap_name + "_trap"

	trap_args_name = call_name
	if (flags & XNU_TRAP_NOPREFIX) == 0:
		trap_args_name = "_kernelrpc_" + trap_args_name
	if (flags & (XNU_TRAP_NOSUFFIX | XNU_TRAP_NOSUFFIX_ARGS)) == 0:
		trap_args_name = trap_args_name + "_trap"

	internal_header.write("\tint dtape_{0}(".format(call_name))

	is_first = True
	for param in call_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
		else:
			internal_header.write(", ")

		internal_header.write("{0} {1}".format(parse_type(param, False), param_name))

	internal_header.write(") { \\\n")
	internal_header.write("\t\tstruct {0}_args args = {{ \\\n".format(trap_args_name))

	for param in call_parameters:
		param_name = param[0]
		internal_header.write("\t\t\t.{0} = {0}, \\\n".format(param_name))

	internal_header.write("\t\t}; \\\n")
	internal_header.write("\t\treturn {0}(&args); \\\n".format(trap_name))
	internal_header.write("\t}; \\\n")
internal_header.write("\n")

public_header.write("__attribute__((always_inline)) static const char* dserver_callnum_to_string(dserver_callnum_t callnum) {\n")
public_header.write("\tswitch (callnum) {\n")
public_header.write("\t\tcase dserver_callnum_s2c: return \"dserver_callnum_s2c\";\n")
public_header.write("\t\tcase dserver_callnum_push_reply: return \"dserver_callnum_push_reply\";\n")
for call in calls:
	call_name = call[0]
	public_header.write("\t\tcase dserver_callnum_" + call_name + ": return \"dserver_callnum_" + call_name + "\";\n")
public_header.write("\t\tdefault: return (const char*)0;\n")
public_header.write("\t}\n")
public_header.write("};\n\n")

max_call_fd_count = 0
max_reply_fd_count = 0
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	fd_count_in_call = 0
	fd_count_in_reply = 0
	flags = call[3] if len(call) >= 4 else 0
	for param in call_parameters:
		if is_fd(param):
			fd_count_in_call += 1
	for param in reply_parameters:
		if is_fd(param):
			fd_count_in_reply += 1
	if fd_count_in_call > max_call_fd_count:
		max_call_fd_count = fd_count_in_call
	if fd_count_in_reply > max_reply_fd_count:
		max_reply_fd_count = fd_count_in_reply

for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	fd_count_in_call = 0
	fd_count_in_reply = 0
	flags = call[3] if len(call) >= 4 else 0
	bounded = (flags & BOUNDED_CALL) != 0

	# define the RPC call body structure
	if len(call_parameters) > 0:
		public_header.write("typedef struct dserver_call_" + call_name + " dserver_call_" + call_name + "_t;\n")
		public_header.write("struct dserver_call_" + call_name + " {\n")
		for param in call_parameters:
			param_name = param[0]

			if is_fd(param):
				fd_count_in_call += 1

			public_header.write("\t" + private_member(param) + ";\n")
		public_header.write("};\n")

	# define the RPC call structure
	public_header.write(textwrap.dedent("""\
		typedef struct dserver_rpc_call_{0} dserver_rpc_call_{0}_t;
		struct dserver_rpc_call_{0} {{
			dserver_rpc_callhdr_t header;
		""").format(call_name))
	if len(call_parameters) > 0:
		public_header.write("\tdserver_call_" + call_name + "_t body;\n")
	public_header.write("};\n")

	# define the RPC reply body structure
	if len(reply_parameters) > 0:
		public_header.write("typedef struct dserver_reply_" + call_name + " dserver_reply_" + call_name + "_t;\n")
		public_header.write("struct dserver_reply_" + call_name + " {\n")
		for param in reply_parameters:
			param_name = param[0]

			if is_fd(param):
				fd_count_in_reply += 1

			public_header.write("\t" + private_member(param) + ";\n")
		public_header.write("};\n")

	# define the RPC reply structure
	public_header.write(textwrap.dedent("""\
		typedef struct dserver_rpc_reply_{0} dserver_rpc_reply_{0}_t;
		struct dserver_rpc_reply_{0} {{
			dserver_rpc_replyhdr_t header;
		""").format(call_name))
	if len(reply_parameters) > 0:
		public_header.write("\tdserver_reply_" + call_name + "_t body;\n")
	public_header.write("};\n")

	tmp = "int dserver_rpc_explicit_" + call_name + "(int server_socket"
	public_header.write(tmp)
	library_source.write(tmp)
	for param in call_parameters:
		param_name = param[0]

		tmp = ", "
		tmp += public_parameter(param)
		public_header.write(tmp)
		library_source.write(tmp)

	for param in reply_parameters:
		param_name = param[0]

		tmp = ", "
		tmp += public_parameter(param, output=True)
		public_header.write(tmp)
		library_source.write(tmp)
	public_header.write(");\n\n")
	library_source.write(") {\n")
	requires_cloexec = bounded and fd_count_in_reply > 0
	if requires_cloexec:
		library_source.write("#ifdef dserver_rpc_hooks_receive_message_cloexec\n")

	# define the RPC call wrapper function
	if bounded:
		# Publishing two descriptors into one storage location would lose an
		# owner. Refuse before sending; null outputs still explicitly discard.
		reply_fds = [param for param in reply_parameters if is_fd(param)]
		for first_index, first in enumerate(reply_fds):
			for second in reply_fds[first_index + 1:]:
				library_source.write("\tif (out_" + first[0] + " && out_" + first[0] + " == out_" + second[0] + ") return dserver_rpc_hooks_get_bad_message_status();\n")
		for param in call_parameters:
			if is_inline_bytes(param):
				library_source.write("\tif (" + param[2] + " > " + str(inline_bytes_capacity(param)) + "U || (" + param[2] + " != 0 && !" + param[0] + ")) return dserver_rpc_hooks_get_bad_message_status();\n")
			elif is_fd(param):
				minimum = '-1' if is_optional_fd(param) else '0'
				library_source.write("\tif (" + param[0] + " < " + minimum + ") return dserver_rpc_hooks_get_bad_message_status();\n")
		for param in reply_parameters:
			if is_inline_bytes(param):
				library_source.write("\tif (" + param[3] + " > " + str(inline_bytes_capacity(param)) + "U || (" + param[3] + " != 0 && !out_" + param[0] + ")) return dserver_rpc_hooks_get_bad_message_status();\n")
		library_source.write("\tdserver_rpc_call_" + call_name + "_t call;\n")
		library_source.write("\tdserver_rpc_bounded_clear(&call, sizeof(call));\n")
		library_source.write("\tcall.header.architecture = dserver_rpc_hooks_get_architecture();\n")
		library_source.write("\tcall.header.pid = dserver_rpc_hooks_get_pid();\n")
		library_source.write("\tcall.header.tid = dserver_rpc_hooks_get_tid();\n")
		library_source.write("\tcall.header.number = dserver_callnum_" + call_name + ";\n")
		fd_index = 0
		optional_fds = any(is_optional_fd(param) for param in call_parameters)
		if optional_fds:
			library_source.write("\tint request_fd_index = 0;\n")
		for param in call_parameters:
			param_name = param[0]
			if is_inline_bytes(param):
				library_source.write("\tif (" + param[2] + " != 0) dserver_rpc_hooks_memcpy(call.body." + param_name + ", " + param_name + ", " + param[2] + ");\n")
			elif is_fd(param):
				if optional_fds:
					value = "(" + param_name + " == -1 ? -1 : request_fd_index++)" if is_optional_fd(param) else "request_fd_index++"
				else:
					value = str(fd_index)
				library_source.write("\tcall.body." + param_name + " = " + value + ";\n")
				fd_index += 1
			else:
				library_source.write("\tcall.body." + param_name + " = " + param_name + ";\n")
	else:
		library_source.write(textwrap.indent(textwrap.dedent("""\
			dserver_rpc_call_{0}_t call = {{
				.header = {{
					.architecture = dserver_rpc_hooks_get_architecture(),
					.pid = dserver_rpc_hooks_get_pid(),
					.tid = dserver_rpc_hooks_get_tid(),
					.number = dserver_callnum_{0},
				}},
			"""), '\t').format(call_name))
		if len(call_parameters) > 0:
			library_source.write("\t\t.body = {\n")
			fd_index = 0
			for param in call_parameters:
				param_name = param[0]
				val = param_name
				if is_fd(param):
					val = "(" + param_name + " < 0) ? -1 : " + str(fd_index)
					fd_index += 1
				if len(param) > 2:
					# A narrow host pointer must not sign-extend on the wire.
					if param[1].strip().endswith('*'):
						val = "(uintptr_t)" + val
					val = "(" + param[2] + ")" + val
				library_source.write("\t\t\t." + param_name + " = " + val + ",\n")
			library_source.write("\t\t},\n")
		library_source.write("\t};\n")
	library_source.write("\tunion {\n")
	library_source.write("\t\tdserver_rpc_reply_" + call_name + "_t reply;\n")
	library_source.write("\t\tdserver_s2c_call_t s2c;\n")

	# make room for any potetial replies if we need to handle unexpected replies
	if (flags & PUSH_UNKNOWN_REPLIES) != 0:
		for other_call in calls:
			other_call_name = other_call[0]
			other_call_parameters = other_call[1]
			other_reply_parameters = other_call[2]
			other_fd_count_in_reply = 0
			other_flags = other_call[3] if len(other_call) >= 4 else 0
			library_source.write("\t\tdserver_rpc_reply_" + other_call_name + "_t potential_reply_" + other_call_name + ";\n")

	library_source.write("\t} reply_msg;\n")

	# we always allocate space for at least one FD, since S2C calls might send a descriptor
	library_source.write("\tint fds[" + str(max(1, fd_count_in_call, fd_count_in_reply, max_reply_fd_count if (flags & PUSH_UNKNOWN_REPLIES) != 0 else 0)) + "];\n")
	library_source.write("\tint valid_fd_count;\n")
	library_source.write("\tchar controlbuf[DSERVER_RPC_HOOKS_CMSG_SPACE(sizeof(fds))];\n")
	library_source.write("\tint received_fds[sizeof(controlbuf) / sizeof(int)];\n")
	library_source.write("\tsize_t received_fd_count;\n")
	if bounded:
		library_source.write("\tdserver_rpc_bounded_clear(&reply_msg, sizeof(reply_msg));\n")
		library_source.write("\tdserver_rpc_bounded_clear(controlbuf, sizeof(controlbuf));\n")
		library_source.write("\tdserver_rpc_bounded_clear(fds, sizeof(fds));\n")

	if fd_count_in_call > 0:
		library_source.write("\tvalid_fd_count = 0;\n")
		for param in call_parameters:
			param_name = param[0]

			if not is_fd(param):
				continue

			library_source.write("\tif (" + param_name + " >= 0) {\n")
			library_source.write("\t\tcall.body." + param_name + " = valid_fd_count;\n")
			library_source.write("\t\tfds[valid_fd_count++] = " + param_name + ";\n")
			library_source.write("\t}\n")

	library_source.write(textwrap.indent(textwrap.dedent("""\
		dserver_rpc_hooks_iovec_t call_data = {
			.iov_base = &call,
			.iov_len = sizeof(call),
		};
		dserver_rpc_hooks_msghdr_t callmsg = {
			.msg_name = dserver_rpc_hooks_get_server_address(),
			.msg_namelen = dserver_rpc_hooks_get_server_address_length(),
			.msg_iov = &call_data,
			.msg_iovlen = 1,
		"""), '\t'))

	if fd_count_in_call == 0:
		library_source.write("\t\t.msg_control = NULL,\n")
		library_source.write("\t\t.msg_controllen = 0,\n")
	else:
		library_source.write("\t\t.msg_control = (valid_fd_count > 0) ? controlbuf : NULL,\n")
		library_source.write("\t\t.msg_controllen = (valid_fd_count > 0) ? DSERVER_RPC_HOOKS_CMSG_SPACE(sizeof(int) * valid_fd_count) : 0,\n")

	library_source.write("\t};\n")

	if fd_count_in_call > 0:
		library_source.write(textwrap.indent(textwrap.dedent("""\
			if (valid_fd_count > 0) {
				dserver_rpc_hooks_cmsghdr_t* call_cmsg = DSERVER_RPC_HOOKS_CMSG_FIRSTHDR(&callmsg);
				call_cmsg->cmsg_level = DSERVER_RPC_HOOKS_SOL_SOCKET;
				call_cmsg->cmsg_type = DSERVER_RPC_HOOKS_SCM_RIGHTS;
				call_cmsg->cmsg_len = DSERVER_RPC_HOOKS_CMSG_LEN(sizeof(int) * valid_fd_count);
				dserver_rpc_hooks_memcpy(DSERVER_RPC_HOOKS_CMSG_DATA(call_cmsg), fds, sizeof(int) * valid_fd_count);
			}
			"""), '\t'))

	library_source.write(textwrap.indent(textwrap.dedent("""\
		dserver_rpc_hooks_iovec_t reply_data = {
			.iov_base = &reply_msg,
			.iov_len = sizeof(reply_msg),
		};
		dserver_rpc_hooks_msghdr_t replymsg = {
			.msg_name = NULL,
			.msg_namelen = 0,
			.msg_iov = &reply_data,
			.msg_iovlen = 1,
			.msg_control = controlbuf,
			.msg_controllen = sizeof(controlbuf),
		"""), '\t'))

	library_source.write("\t};\n\n")

	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\tdserver_rpc_hooks_atomic_save_t atomic_save;\n")
		library_source.write("\tdserver_rpc_hooks_atomic_begin(&atomic_save);\n\n")

	library_source.write("\tlong int long_status;\n\n")

	library_source.write("retry_send:\n")
	library_source.write("\tlong_status = dserver_rpc_hooks_send_message(server_socket, &callmsg);\n\n")

	library_source.write("\tif (long_status == dserver_rpc_hooks_get_interrupt_status()) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tgoto retry_send;\n")
	else:
		library_source.write("\t\treturn (int)long_status;\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status < 0) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	if flags & CALLER_FD_SEND_ERRORS:
		library_source.write("\t\tif (long_status != dserver_rpc_hooks_get_bad_descriptor_status()) {\n")
		library_source.write("\t\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD SEND STATUS: %ld ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);\n")
		library_source.write("\t\t}\n")
	else:
		library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD SEND STATUS: %ld ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);\n")
	library_source.write("\t\treturn (int)long_status;\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status != sizeof(call)) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD SEND LENGTH: %ld (expected %zu) ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status, sizeof(call));\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_communication_error_status();\n")
	library_source.write("\t}\n\n")

	library_source.write("retry_receive:\n")
	# Darling: a pushed unknown reply's recvmsg shrank msg_controllen; restore it before receiving again
	library_source.write("\treplymsg.msg_controllen = sizeof(controlbuf);\n")
	library_source.write("\treplymsg.msg_flags = 0;\n")
	receive_hook = 'dserver_rpc_hooks_receive_message_cloexec' if requires_cloexec else 'dserver_rpc_hooks_receive_message'
	library_source.write("\tlong_status = " + receive_hook + "(server_socket, &replymsg);\n\n")

	library_source.write("\tif (long_status == dserver_rpc_hooks_get_interrupt_status()) {\n")
	library_source.write("\t\tgoto retry_receive;\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status < 0) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD RECEIVE STATUS: %ld ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);\n")
	library_source.write("\t\treturn (int)long_status;\n")
	library_source.write("\t}\n\n")

	# Only a nonnegative hook result hands ownership of a received message back.
	# Errors may leave caller-owned send FDs or already-consumed S2C bytes here.
	library_source.write("\tbool control_valid = dserver_rpc_collect_received_fds(&replymsg, sizeof(controlbuf), received_fds, &received_fd_count);\n")
	library_source.write("\tif (!control_valid || (replymsg.msg_flags & (DSERVER_RPC_HOOKS_MSG_TRUNC | DSERVER_RPC_HOOKS_MSG_CTRUNC))) {\n")
	library_source.write("\t\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_bad_message_status();\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status < sizeof(dserver_rpc_replyhdr_t)) {\n")
	library_source.write("\t\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD RECEIVE MESSAGE: length=%ld (expected %zu) ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status, sizeof(reply_msg.reply));\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_communication_error_status();\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (reply_msg.reply.header.number != dserver_callnum_" + call_name + ") {\n")
	if (flags & PUSH_UNKNOWN_REPLIES) != 0:
		library_source.write("\t\tif (!dserver_rpc_received_reply_matches(&reply_msg, long_status, received_fd_count)) {\n")
		library_source.write("\t\t\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
		if (flags & ALLOW_INTERRUPTIONS) == 0:
			library_source.write("\t\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
		library_source.write("\t\t\treturn dserver_rpc_hooks_get_bad_message_status();\n")
		library_source.write("\t\t}\n")
		library_source.write("\t\t// The hook borrows this message; sendmsg retains the forwarded references.\n")
		library_source.write("\t\tdserver_rpc_hooks_push_reply(server_socket, &replymsg, long_status);\n")
		library_source.write("\t\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
		library_source.write("\t\tgoto retry_receive;\n")
	else:
		library_source.write("\t\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
		if (flags & ALLOW_INTERRUPTIONS) == 0:
			library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
		library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD RECEIVE MESSAGE: number=%d (expected %d), code=%d, length=%ld (expected %zu) ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, reply_msg.reply.header.number, dserver_callnum_" + call_name + ", reply_msg.reply.header.code, long_status, sizeof(reply_msg.reply));\n")
		library_source.write("\t\treturn dserver_rpc_hooks_get_communication_error_status();\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status != sizeof(reply_msg.reply)) {\n")
	library_source.write("\t\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD RECEIVE MESSAGE: number=%d (expected %d), code=%d, length=%ld (expected %zu) ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, reply_msg.reply.header.number, dserver_callnum_" + call_name + ", reply_msg.reply.header.code, long_status, sizeof(reply_msg.reply));\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_communication_error_status();\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (!dserver_rpc_received_reply_matches(&reply_msg, long_status, received_fd_count)) {\n")
	library_source.write("\t\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_bad_message_status();\n")
	library_source.write("\t}\n\n")

	if bounded:
		for param in reply_parameters:
			if not is_inline_bytes(param):
				continue
			library_source.write("\tif (reply_msg.reply.body." + param[2] + " > " + param[3] + ") {\n")
			library_source.write("\t\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
			library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
			library_source.write("\t\treturn dserver_rpc_hooks_get_bad_message_status();\n")
			library_source.write("\t}\n")
		library_source.write("\tif (reply_msg.reply.header.code != 0) {\n")
		library_source.write("\t\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
		library_source.write("\t\treturn reply_msg.reply.header.code;\n")
		library_source.write("\t}\n\n")

	for param in reply_parameters:
		param_name = param[0]

		if is_fd(param):
			library_source.write("\tif (out_" + param_name + ") {\n")
			library_source.write("\t\t*out_" + param_name + " = (reply_msg.reply.body." + param_name + " >= 0) ? received_fds[reply_msg.reply.body." + param_name + "] : -1;\n")
			library_source.write("\t\tif (reply_msg.reply.body." + param_name + " >= 0) received_fds[reply_msg.reply.body." + param_name + "] = -1;\n")
			library_source.write("\t}\n")
		elif is_inline_bytes(param):
			library_source.write("\tif (out_" + param_name + " && reply_msg.reply.body." + param[2] + " != 0) {\n")
			library_source.write("\t\tdserver_rpc_hooks_memcpy(out_" + param_name + ", reply_msg.reply.body." + param_name + ", reply_msg.reply.body." + param[2] + ");\n")
			library_source.write("\t}\n")
		else:
			library_source.write("\tif (out_" + param_name + ") {\n")
			library_source.write("\t\t*out_" + param_name + " = reply_msg.reply.body." + param_name + ";\n")
			library_source.write("\t}\n")

	library_source.write("\tdserver_rpc_close_received_fds(received_fds, received_fd_count);\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\treturn reply_msg.reply.header.code;\n")
	if requires_cloexec:
		library_source.write("#else\n\t(void)server_socket;\n")
		for param in call_parameters:
			library_source.write("\t(void)" + param[0] + ";\n")
		for param in reply_parameters:
			library_source.write("\t(void)out_" + param[0] + ";\n")
		library_source.write("\treturn dserver_rpc_hooks_get_unsupported_status();\n#endif\n")

	library_source.write("};\n\n")

	# declare the RPC call wrapper function
	# (and output the prototype part of the function definition)
	tmp = "int dserver_rpc_" + call_name + "("
	public_header.write(tmp)
	library_source.write(tmp)
	is_first = True
	for param in call_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
			tmp = ""
		else:
			tmp = ", "
		tmp += public_parameter(param)
		public_header.write(tmp)
		library_source.write(tmp)

	for param in reply_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
			tmp = ""
		else:
			tmp = ", "
		tmp += public_parameter(param, output=True)
		public_header.write(tmp)
		library_source.write(tmp)
	public_header.write(");\n\n")
	library_source.write(") {\n")

	library_source.write("\tint server_socket = dserver_rpc_hooks_get_socket();\n")
	library_source.write("\tif (server_socket < 0) {\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_broken_pipe_status();\n")
	library_source.write("\t}\n\n")

	# a big-endian client passes the scalars the server reads or writes through a pointer in the server's byte order
	swapped = [param for param in call_parameters if scalar_pointer_swap(param)]
	if len(swapped) > 0:
		library_source.write("#if DSERVER_RPC_BIG_ENDIAN_CLIENT\n")
		for param in swapped:
			param_name = param[0]
			swap = scalar_pointer_swap(param)
			base_type = param[1].strip()[:-1]
			library_source.write("\t" + base_type + " " + param_name + "_wire;\n")
			library_source.write("\t" + base_type + "* const " + param_name + "_caller = " + param_name + ";\n")
			library_source.write("\tif (" + param_name + " != NULL) {\n")
			library_source.write("\t\t" + param_name + "_wire = " + swap + "(*" + param_name + ");\n")
			library_source.write("\t\t" + param_name + " = &" + param_name + "_wire;\n")
			library_source.write("\t}\n")
		library_source.write("#endif\n")

	library_source.write("\tint status = dserver_rpc_explicit_" + call_name + "(server_socket")

	for param in call_parameters:
		param_name = param[0]

		tmp = ", "
		tmp += param_name
		library_source.write(tmp)

	for param in reply_parameters:
		param_name = param[0]

		tmp = ", "
		tmp += "out_" + param_name
		library_source.write(tmp)

	library_source.write(");\n")

	if len(swapped) > 0:
		library_source.write("#if DSERVER_RPC_BIG_ENDIAN_CLIENT\n")
		for param in swapped:
			param_name = param[0]
			swap = scalar_pointer_swap(param)
			library_source.write("\tif (" + param_name + "_caller != NULL) {\n")
			library_source.write("\t\t*" + param_name + "_caller = " + swap + "(" + param_name + "_wire);\n")
			library_source.write("\t}\n")
		library_source.write("#endif\n")

	library_source.write("\treturn status;\n")

	library_source.write("};\n\n")

public_header.write("""\
/* Matched-runtime bounded envelopes use initialized bytes, including padding.
 * These helpers do not dereference remotely supplied addresses. */
static inline void dserver_rpc_bounded_clear(void* destination, size_t size) {
    unsigned char* bytes = (unsigned char*)destination;
    for (size_t index = 0; index < size; ++index) bytes[index] = 0;
}
static inline bool dserver_rpc_bounded_bytes_equal(const void* first, const void* second, size_t size) {
    const unsigned char* left = (const unsigned char*)first;
    const unsigned char* right = (const unsigned char*)second;
    for (size_t index = 0; index < size; ++index) if (left[index] != right[index]) return false;
    return true;
}

/* Invoke after the common call header is available, before registry changes or
 * descriptor extraction. Old call envelopes retain their existing rules. */
static inline bool dserver_rpc_is_bounded_call(dserver_callnum_t number) {
    switch (number) {
""")
for call in calls:
	if ((call[3] if len(call) >= 4 else 0) & BOUNDED_CALL) != 0:
		public_header.write("    case dserver_callnum_" + call[0] + ":\n")
public_header.write("""\
        return true;
    default:
        return false;
    }
}
static inline bool dserver_rpc_bounded_request_valid(dserver_callnum_t number,
        const void* data, size_t size, size_t descriptor_count) {
    switch (number) {
""")
for call in calls:
	if ((call[3] if len(call) >= 4 else 0) & BOUNDED_CALL) == 0:
		continue
	name = call[0]
	public_header.write("    case dserver_callnum_" + name + ": {\n")
	optional_fds = any(is_optional_fd(param) for param in call[1])
	maximum_fds = sum(is_fd(param) for param in call[1])
	minimum_fds = sum(is_fd(param) and not is_optional_fd(param) for param in call[1])
	if optional_fds:
		count_condition = "descriptor_count > " + str(maximum_fds) + "U"
		if minimum_fds:
			count_condition = "descriptor_count < " + str(minimum_fds) + "U || " + count_condition
	else:
		count_condition = "descriptor_count != " + str(maximum_fds) + "U"
	public_header.write("        if (!data || size != sizeof(dserver_rpc_call_" + name + "_t) || " + count_condition + ") return false;\n")
	public_header.write("        dserver_rpc_call_" + name + "_t request, canonical;\n")
	public_header.write("        for (size_t index = 0; index < sizeof(request); ++index) ((unsigned char*)&request)[index] = ((const unsigned char*)data)[index];\n")
	public_header.write("        dserver_rpc_bounded_clear(&canonical, sizeof(canonical));\n")
	public_header.write("        for (size_t index = 0; index < sizeof(request.header); ++index) ((unsigned char*)&canonical.header)[index] = ((const unsigned char*)&request.header)[index];\n")
	fd_index = 0
	if optional_fds:
		public_header.write("        int32_t request_fd_index = 0;\n")
	for param in call[1]:
		if is_inline_bytes(param):
			public_header.write("        if (request.body." + param[2] + " > " + str(inline_bytes_capacity(param)) + "U) return false;\n")
			public_header.write("        for (uint32_t index = 0; index < request.body." + param[2] + "; ++index) canonical.body." + param[0] + "[index] = request.body." + param[0] + "[index];\n")
		elif is_fd(param):
			if optional_fds:
				value = "(request.body." + param[0] + " == -1 ? -1 : request_fd_index++)" if is_optional_fd(param) else "request_fd_index++"
			else:
				value = str(fd_index)
			public_header.write("        canonical.body." + param[0] + " = " + value + ";\n")
			fd_index += 1
		else:
			public_header.write("        canonical.body." + param[0] + " = request.body." + param[0] + ";\n")
	for param in call[2]:
		if is_inline_bytes(param):
			public_header.write("        if (request.body." + param[3] + " > " + str(inline_bytes_capacity(param)) + "U) return false;\n")
	if optional_fds:
		public_header.write("        if (descriptor_count != (size_t)request_fd_index) return false;\n")
	public_header.write("        return dserver_rpc_bounded_bytes_equal(data, &canonical, sizeof(canonical));\n")
	public_header.write("    }\n")
public_header.write("""\
    default:
        return true;
    }
}

""")

public_header.write("/* Storage bounds include any union alignment padding. Exact wire sizes\n")
public_header.write(" * remain those of the individual call/reply structures. A storage union\n")
public_header.write(" * keeps each bound a constant expression without repeated macro expansion. */\n")
for direction in ('call', 'reply'):
	public_header.write("union dserver_rpc_" + direction + "_storage {\n")
	for call in calls:
		public_header.write("\tdserver_rpc_" + direction + "_" + call[0] + "_t " + call[0] + ";\n")
	public_header.write("};\n")
	public_header.write("#define DSERVER_RPC_" + direction.upper() + "_MAX_LENGTH (sizeof(union dserver_rpc_" + direction + "_storage))\n")
public_header.write("#define DSERVER_RPC_CALL_MAX_FD_COUNT " + str(max_call_fd_count) + "\n")
public_header.write("#define DSERVER_RPC_REPLY_MAX_FD_COUNT " + str(max_reply_fd_count) + "\n\n")

public_header.write("""\
DSERVER_RPC_WIRE_END

#ifdef __cplusplus
};
#endif

#endif // _DARLINGSERVER_API_H_
""")

public_header.close()
internal_header.close()
library_source.close()
