/* Internal authenticated native transport. No public Darwin FD ABI is
 * activated or negotiated by this header or by a successful status reply. */
#ifndef DARLINGSERVER_READONLY_FILESYSTEM_PROTOCOL_H
#define DARLINGSERVER_READONLY_FILESYSTEM_PROTOCOL_H

#include <stdint.h>

#define DSERVER_READONLY_FILESYSTEM_PROTOCOL_VERSION UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_PATH_CAPACITY UINT32_C(4096)
#define DSERVER_READONLY_FILESYSTEM_READ_LIMIT UINT32_C(4096)
#define DSERVER_READONLY_FILESYSTEM_CAP_INERT_WRITER UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_CAP_READ_AT UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_CAP_RECORDED_METADATA UINT32_C(4)
#define DSERVER_READONLY_FILESYSTEM_CAP_SEQUENTIAL_READ UINT32_C(8)
#define DSERVER_READONLY_FILESYSTEM_CAP_SEEK UINT32_C(16)
#define DSERVER_READONLY_FILESYSTEM_CAP_DESCRIPTION_STATUS UINT32_C(32)
#define DSERVER_READONLY_FILESYSTEM_CAP_STATUS_FLAGS UINT32_C(64)
#define DSERVER_READONLY_FILESYSTEM_CAP_CLASSIFY UINT32_C(128)
#define DSERVER_READONLY_FILESYSTEM_CAP_NATIVE_PIPE_CREATE UINT32_C(256)
#define DSERVER_READONLY_FILESYSTEM_CAP_OPEN_POLICY UINT32_C(512)
#define DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_STAT UINT32_C(1024)
#define DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_PATH_STAT UINT32_C(2048)
#define DSERVER_READONLY_FILESYSTEM_CAP_TYPED_PATH_STAT UINT32_C(4096)
#define DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH UINT32_C(8192)
#define DSERVER_READONLY_FILESYSTEM_CAP_CWD UINT32_C(16384)
#define DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH UINT32_C(32768)
#define DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH UINT32_C(65536)
#define DSERVER_READONLY_FILESYSTEM_CAP_GUEST_READ_DELIVERY UINT32_C(131072)
#define DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_DESCRIPTORS UINT32_C(262144)
#define DSERVER_READONLY_FILESYSTEM_CAP_DIRECTORY_ENUMERATION UINT32_C(524288)
#define DSERVER_READONLY_FILESYSTEM_CAP_PATH_QUERIES UINT32_C(1048576)
/* Bounded source preparation only; this does not negotiate exec activation. */
#define DSERVER_READONLY_FILESYSTEM_CAP_EXEC_PREPARE UINT32_C(2097152)
/* Ordinary selected exec additionally requires its provisioned replacement
 * memory owner and exact Process-issued preparation at checkout. */
#define DSERVER_READONLY_FILESYSTEM_CAP_MANAGED_EXEC UINT32_C(4194304)
/* Two-phase sealed guest-environment and trusted runtime-root startup. */
#define DSERVER_READONLY_FILESYSTEM_CAP_EXEC_STARTUP UINT32_C(8388608)
/* Standalone development observation, never a namespace or access grant. */
#define DSERVER_READONLY_FILESYSTEM_CAP_DEVELOPMENT_PATH_STAT UINT32_C(16777216)
#define DSERVER_READONLY_FILESYSTEM_CAP_SESSION_PTY UINT32_C(33554432)
#define DSERVER_READONLY_FILESYSTEM_CAP_SESSION_ACCOUNTING UINT32_C(67108864)
#define DSERVER_SESSION_PTY_MASTER UINT32_MAX
#define DSERVER_SESSION_PTY_ASSIGNED (UINT32_MAX - 1u)
#define DSERVER_READONLY_FILESYSTEM_CAP_ASSIGNED_TTY UINT32_C(134217728)
#define DSERVER_READONLY_FILESYSTEM_CAP_TERMINAL_PREPARE UINT32_C(268435456)
#define DSERVER_READONLY_FILESYSTEM_ROUTE_ASSIGNED_TTY UINT32_C(4)
#define DSERVER_READONLY_FILESYSTEM_ROUTE_LOCAL_STREAM_READ UINT32_C(5)
#define DSERVER_READONLY_FILESYSTEM_EXEC_IMAGE_LIMIT UINT64_C(67108864)
#define DSERVER_READONLY_FILESYSTEM_READLINK_LIMIT UINT32_C(4096)
#define DSERVER_READONLY_FILESYSTEM_CREDENTIAL_REAL UINT32_C(0)
#define DSERVER_READONLY_FILESYSTEM_CREDENTIAL_EFFECTIVE UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_DESCRIPTOR_PATH_CAPACITY UINT32_C(1024)
#define DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_DIRECTORY_BATCH_LIMIT UINT32_C(65536)
/* The base mask remains available without a guest destination owner. Appended
 * delivery and directory capabilities require an admitted initial image. */
#define DSERVER_READONLY_FILESYSTEM_CAPABILITIES \
    (DSERVER_READONLY_FILESYSTEM_CAP_INERT_WRITER | \
     DSERVER_READONLY_FILESYSTEM_CAP_READ_AT | \
     DSERVER_READONLY_FILESYSTEM_CAP_RECORDED_METADATA | \
     DSERVER_READONLY_FILESYSTEM_CAP_SEQUENTIAL_READ | \
     DSERVER_READONLY_FILESYSTEM_CAP_SEEK | \
     DSERVER_READONLY_FILESYSTEM_CAP_DESCRIPTION_STATUS | \
     DSERVER_READONLY_FILESYSTEM_CAP_STATUS_FLAGS | \
     DSERVER_READONLY_FILESYSTEM_CAP_CLASSIFY | \
     DSERVER_READONLY_FILESYSTEM_CAP_NATIVE_PIPE_CREATE | \
     DSERVER_READONLY_FILESYSTEM_CAP_OPEN_POLICY | \
     DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_STAT | \
     DSERVER_READONLY_FILESYSTEM_CAP_REGULAR_PATH_STAT | \
     DSERVER_READONLY_FILESYSTEM_CAP_TYPED_PATH_STAT | \
     DSERVER_READONLY_FILESYSTEM_CAP_PATH_STAT_DISPATCH | \
     DSERVER_READONLY_FILESYSTEM_CAP_CWD | \
     DSERVER_READONLY_FILESYSTEM_CAP_OPEN_DISPATCH | \
     DSERVER_READONLY_FILESYSTEM_CAP_OWNED_PIPE_DISPATCH)
#define DSERVER_READONLY_FILESYSTEM_DELIVERY_CAPABILITIES \
    (DSERVER_READONLY_FILESYSTEM_CAPABILITIES | DSERVER_READONLY_FILESYSTEM_CAP_GUEST_READ_DELIVERY)
#define DSERVER_READONLY_FILESYSTEM_READ_SEQUENTIAL UINT32_C(0)
#define DSERVER_READONLY_FILESYSTEM_READ_POSITIONAL UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_IOV_MAX UINT32_C(1024)
#define DSERVER_READONLY_FILESYSTEM_IOV_TUPLE_SIZE UINT32_C(16)
#define DSERVER_READONLY_FILESYSTEM_IOV_SLICE_SIZE UINT32_C(4096)
/* Each tuple is an unsigned 64-bit address followed by an unsigned 64-bit
 * length, both little endian. Four slices carry one captured vector request. */
#define DSERVER_READONLY_FILESYSTEM_KIND_REGULAR UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_KIND_DIRECTORY UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE UINT32_C(0)
#define DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_ROUTE_OWNED_PIPE UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_ROUTE_SESSION_ACCOUNTING UINT32_C(3)
#define DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN UINT32_C(0)
#define DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_SEEK_END UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_ACCESS_READ UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_ACCESS_WRITE UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_FLAG_APPEND UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_FLAG_NONBLOCK UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_OPEN_DIRECTORY UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_OPEN_NONBLOCK UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_FLAGS_GET UINT32_C(0)
#define DSERVER_READONLY_FILESYSTEM_FLAGS_SET UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_FOLLOW UINT32_C(0)
#define DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_REJECT UINT32_C(1)
/* Retain is accepted by typed stat and access queries; open still refuses it. */
#define DSERVER_READONLY_FILESYSTEM_FINAL_SYMLINK_RETAIN UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_CWD_PROCESS_CHDIR UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CHDIR UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_CWD_THREAD_CLEAR UINT32_C(3)
#define DSERVER_READONLY_FILESYSTEM_CWD_NATIVE_ONLY UINT32_C(4)
#define DSERVER_READONLY_FILESYSTEM_CWD_ROUTE_QUERY UINT32_C(5)

/* PATH_QUERIES adds readlink and access for retained cwd or captured directory
 * anchors. Readlink returns 0..requested_count literal bytes, never a NUL;
 * requested_count is 0..READLINK_LIMIT and zero still resolves/type-checks the
 * link. Access carries REAL/EFFECTIVE explicitly through traversal and final
 * permissions, with Follow/Retain final links. Its result grants no open or
 * execute authority. Absolute/default-cwd requests carry no descriptor. Only
 * selected initial images advertise the capability; Legacy uses the existing
 * positive namespace query and never sends these managed-only operations. */

/* DIRECTORY_DESCRIPTORS appends typed open/stat, captured relative directory
 * anchors, retained fchdir, bounded canonical paths, classification and flags.
 * One Process table entry has either a regular or a directory description.
 * Regular descriptions keep their cursor; enumeration requires the separate
 * appended capability below. New status includes APPEND and NONBLOCK;
 * older describe/set_flags retain their APPEND-only view and preserve NONBLOCK.
 * The direct SCM_RIGHTS input captures a relative anchor once. Absolute paths
 * use the no-descriptor operation and do not inspect an unused caller dirfd.
 * Descriptor paths include their NUL in the count/capacity and are directory
 * only in this increment. They do not admit imports or later fork/exec. */

/* DIRECTORY_ENUMERATION adds immutable graph records, issued-cookie seeks
 * and typed selected-volume statfs. Initial public qualification is x86_64:
 * both layouts have an eight-byte basep. One worker prepares <=65536 complete
 * record bytes, delivers that exact batch then the exact base cookie, and
 * commits only after both succeed. A short/faulted copy may leave bytes but
 * does not advance or issue cookies. EOF touches basep, not the record buffer.
 * No optional wide EOF footer is written. Zero/undersized requests are EINVAL;
 * larger requests can return a bounded short batch. This grants no mutable
 * enumeration, native backing view, arbitrary import, fork or later exec. */

/* CWD capability covers both appended cwd and cwd-aware stat operations.
 * Chdir consumes a bounded path; clear and native-only require no path bytes.
 * Native is positively selected by the immutable Legacy startup owner. A
 * managed native-only request returns EOPNOTSUPP without changing cwd. No
 * numeric directory descriptor or client-authored pathname becomes authority.
 * The older stat dispatcher retains its absolute-only managed contract.
 * A committed cwd change is not replayed or rolled back after a lost reply. */

/* OPEN_DISPATCH adds a nonmutating CWD_ROUTE_QUERY, cwd-aware managed open,
 * and descriptor classification for either positively selected namespace.
 * The query has no path bytes. Open-cwd uses the existing read-only lease and
 * metadata reply, accepts relative or absolute paths, and does not accept a
 * directory FD. Classify-dispatch retains the original managed classifier;
 * the older open and classify operations keep their original contracts.
 * This capability does not activate public wrappers or guest read delivery. */

/* OWNED_PIPE_DISPATCH adds classify-owned-pipe without changing either older
 * classify schema. Native means the selected Legacy namespace only. Managed
 * means an admitted immutable lease. Owned-pipe identifies a registered native
 * channel with access READ or WRITE; the other routes carry access zero.
 * Selected non-pipe native objects are not admitted by this operation. Startup
 * channels permit only their authored child endpoint direction, independently
 * of the descriptor slot or aliases. The capability does not enable wrappers,
 * arbitrary inherited descriptor imports, or later fork/exec inheritance. */

/* Path bytes exclude a terminator: 1..4095 and without embedded NUL.
 * Open and the older non-dispatch stat operations require absolute paths.
 * Every unused inline byte and every alignment byte must be zero on the wire.
 * Legacy open follows the final symlink. Open-policy accepts only Follow or
 * Reject; Reject returns -ELOOP for a final symlink and still traverses prefix
 * symlinks through the same recorded resolver. Other policy values return
 * -EINVAL before opening or reserving a lease. These are private values, not
 * Darwin open flags; this call grants only the existing read-only access.
 * Reads request 0..4096 bytes; read-at uses an explicit uint64_t offset. Replies
 * carry exactly actual_count initialized bytes, then a zero tail. The client
 * destination must hold requested_count bytes; only actual_count are copied.
 *
 * Success publishes outputs together after the full reply is validated.
 * Every failure leaves caller outputs unchanged. A malformed local envelope
 * or reply uses the provider's bad-message status; operation errors are
 * negative native errno. An open error has writer index -1 and no SCM_RIGHTS.
 *
 * An open success transfers an inert pipe writer, never a backing file. Its
 * native aliases share one server-owned description. Closing native aliases
 * releases references; there is no numeric-handle or per-alias close RPC.
 * Read borrows a real writer through SCM_RIGHTS. The selected authenticated
 * Process and startup attachment remain necessary; the descriptor alone
 * cannot authorize another Process. Metadata is the recorded filesystem
 * tuple, not native pipe stat and not a public Darwin stat structure.
 *
 * Sequential read, seek and file-status flags share the server-owned open
 * description across all native aliases. Read-at never changes its cursor.
 * The only writable file-status bit is the private APPEND value above; it
 * does not grant write access. Descriptor CLOEXEC remains native per alias.
 * Server admission and result commit are checked together. Once committed,
 * a lost reply does not undo cursor or flag changes: do not retry an operation
 * after a transport failure. These are internal operation results, not a
 * qualified public syscall copyout/cancellation contract.
 *
 * Classification borrows the same captured descriptor that the caller uses
 * next. Native is an explicit successful result; an error never authorizes
 * native fallback. A server-created ordinary pipe has a Process-owned O_PATH
 * identity pin and can classify native through either endpoint or its aliases.
 * Unknown FIFO objects, foreign records and reopened managed endpoints remain
 * refused. Only a valid owned lease writer is managed. Public FIFO routing is
 * absent; native_pipe_create is an internal selected-session operation.
 *
 * Native pipe creation returns two blocking endpoints with atomic CLOEXEC
 * ownership. One existing descriptor-table slot retains their positive origin
 * until Process/image retirement, including after all endpoints close. There
 * are 256 shared selected-session slots; exhaustion returns -EMFILE. No import,
 * fork inheritance or automatic final-alias reclamation is admitted. A lost
 * reply may leave the bounded identity record committed; do not retry it.
 * Regular stat borrows an authenticated lease and returns explicit scalar
 * reporting fields (not struct bytes). Capability 1024 advertises the RPC,
 * not a bound startup reporting policy. Unassigned policy returns -ENODATA.
 * Base groups are required; birth is optional and its absent fields are zero.
 * Typed path stat (capability 4096) adds an explicit recorded kind and
 * Follow/Retain final-component policy for stat/lstat. It uses the same
 * read-only identity, ownership and backing-observation reporting policy.
 * It does not add relative routing, public activation or a read grant.
 * Path-stat dispatch (capability 8192) returns an explicit namespace route
 * with the typed metadata in the same authenticated operation. Only the
 * immutable Legacy startup selection with an admitted Process/Thread and no
 * development attachment can return Native; that success has zero metadata.
 * Managed returns the selected typed tuple; every failure is terminal.
 * Nonempty relative text is accepted only for Native. Selected Managed
 * relative paths retain EOPNOTSUPP in that older operation. Capability 16384
 * separately advertises cwd-aware stat, using the retained Process/Thread cwd
 * selected together with this operation's actual credentials. Later cwd changes
 * do not replace that snapshot or invalidate its retained object. Its cwd
 * mutations recheck the authenticated attachment and image before publication.
 * Dispatch does not activate public syscall routing or transfer descriptors.
 * The existing status schema negotiates this append-only operation safely:
 * authenticated Legacy returns only namespace dispatch capabilities, while an admitted
 * selected image returns the complete mask. Older managed adapters requiring
 * the original capability group continue to refuse Legacy. An unsupported
 * peer must be refused before sending an unknown appended call number.
 * No shared cursor, flags, native ownership or descriptor rights change.
 * Regular path stat (capability 2048) resolves bounded absolute text with
 * effective guest traversal credentials and follows the final symlink.
 * It requires no final-object read permission, open description or lease.
 * Only regular-file reporting is supported. Directory and symlink status
 * are not a native fallback; no descriptor rights are transferred.
 * Open and native pipe creation require an explicitly supported atomic
 * close-on-exec receive hook. Providers without it refuse before sending.
 */

#endif
