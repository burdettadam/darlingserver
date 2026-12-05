/* Shared ownership of descriptors delivered by a successful native receive.
 * Providers define their existing message types and native hook macros first.
 * A negative receive result never transfers ownership of stale control bytes. */
#ifndef DARLINGSERVER_RPC_RECEIVED_FDS_H
#define DARLINGSERVER_RPC_RECEIVED_FDS_H

#include <stdbool.h>
#include <stddef.h>

// received must have capacity / sizeof(int) slots. The native receive buffer
// bounds the total number of complete descriptor words, independently of the
// expected reply fields (CMSG_SPACE padding can hold additional descriptors).
static bool dserver_rpc_collect_received_fds(const dserver_rpc_hooks_msghdr_t* message,
        size_t capacity, int* received, size_t* count) {
    size_t length = message->msg_controllen;
    bool valid = length <= capacity;
    *count = 0;
    if (length > capacity) length = capacity;
    if (length == 0) return valid;
    if (!message->msg_control) return false;
    const unsigned char* bytes = message->msg_control;
    const size_t header_length = DSERVER_RPC_HOOKS_CMSG_LEN(0);
    size_t offset = 0, headers = 0;
    while (offset < length) {
        size_t remaining = length - offset;
        dserver_rpc_hooks_cmsghdr_t header;
        if (remaining < sizeof(header)) return false;
        // A char control buffer need not have cmsghdr or int alignment.
        dserver_rpc_hooks_memcpy(&header, bytes + offset, sizeof(header));
        if (header.cmsg_len < header_length || header.cmsg_len > remaining) return false;
        size_t payload = header.cmsg_len - header_length;
        ++headers;
        if (header.cmsg_level != DSERVER_RPC_HOOKS_SOL_SOCKET ||
                header.cmsg_type != DSERVER_RPC_HOOKS_SCM_RIGHTS ||
                payload == 0 || payload % sizeof(int) != 0) {
            valid = false;
        } else {
            for (size_t position = 0; position < payload; position += sizeof(int)) {
                int descriptor;
                dserver_rpc_hooks_memcpy(&descriptor, bytes + offset + header_length + position, sizeof(descriptor));
                if (descriptor < 0) {
                    valid = false;
                    continue;
                }
                size_t index = 0;
                while (index < *count && received[index] != descriptor) ++index;
                if (index != *count) {
                    valid = false;
                    continue;
                }
                received[(*count)++] = descriptor;
            }
        }
        // payload is bounded by the supplied stack buffer before alignment.
        size_t advance = DSERVER_RPC_HOOKS_CMSG_SPACE(payload);
        if (advance < header.cmsg_len) return false;
        if (advance >= remaining) break; // final ancillary padding may be absent
        offset += advance;
    }
    // Existing providers send one rights block or none. In particular, the
    // borrowing push-reply hook expects the first, single rights header.
    return valid && headers == 1;
}

static void dserver_rpc_close_received_fds(int* received, size_t count) {
    for (size_t index = 0; index < count; ++index) {
        if (received[index] >= 0) {
            (void)dserver_rpc_hooks_close_fd(received[index]);
            received[index] = -1;
        }
    }
}

#endif
