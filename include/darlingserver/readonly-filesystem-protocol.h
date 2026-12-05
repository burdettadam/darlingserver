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
#define DSERVER_READONLY_FILESYSTEM_CAPABILITIES \
    (DSERVER_READONLY_FILESYSTEM_CAP_INERT_WRITER | \
     DSERVER_READONLY_FILESYSTEM_CAP_READ_AT | \
     DSERVER_READONLY_FILESYSTEM_CAP_RECORDED_METADATA | \
     DSERVER_READONLY_FILESYSTEM_CAP_SEQUENTIAL_READ | \
     DSERVER_READONLY_FILESYSTEM_CAP_SEEK | \
     DSERVER_READONLY_FILESYSTEM_CAP_DESCRIPTION_STATUS | \
     DSERVER_READONLY_FILESYSTEM_CAP_STATUS_FLAGS | \
     DSERVER_READONLY_FILESYSTEM_CAP_CLASSIFY)
#define DSERVER_READONLY_FILESYSTEM_KIND_REGULAR UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_ROUTE_NATIVE UINT32_C(0)
#define DSERVER_READONLY_FILESYSTEM_ROUTE_MANAGED UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_SEEK_BEGIN UINT32_C(0)
#define DSERVER_READONLY_FILESYSTEM_SEEK_CURRENT UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_SEEK_END UINT32_C(2)
#define DSERVER_READONLY_FILESYSTEM_ACCESS_READ UINT32_C(1)
#define DSERVER_READONLY_FILESYSTEM_FLAG_APPEND UINT32_C(1)

/* Path bytes exclude a terminator: 1..4095, absolute and without embedded NUL.
 * Every unused inline byte and every alignment byte must be zero on the wire.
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
 * native fallback. Every unknown FIFO object is refused because a foreign or
 * retired lease, including a reopened endpoint, cannot be distinguished from
 * an ordinary pipe in this slice. Only a valid owned writer is managed;
 * non-FIFO objects can be explicitly native. Public FIFO routing is absent.
 * An open requires an explicitly supported atomic close-on-exec receive
 * hook. Providers without it refuse locally, before sending an open request.
 */

#endif
