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
#define DSERVER_READONLY_FILESYSTEM_CAPABILITIES \
    (DSERVER_READONLY_FILESYSTEM_CAP_INERT_WRITER | \
     DSERVER_READONLY_FILESYSTEM_CAP_READ_AT | \
     DSERVER_READONLY_FILESYSTEM_CAP_RECORDED_METADATA)
#define DSERVER_READONLY_FILESYSTEM_KIND_REGULAR UINT32_C(1)

/* Path bytes exclude a terminator: 1..4095, absolute and without embedded NUL.
 * Every unused inline byte and every alignment byte must be zero on the wire.
 * Read requests are 0..4096 bytes at an explicit uint64_t offset. Read replies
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
 */

#endif
