/* Shared private stat projection input; not an RPC wire layout. Availability
 * is explicit. The producer supplies policy-selected values for an admitted
 * object; the guest converter checks Darwin field representability. */
#ifndef DARLINGSERVER_RECORDED_REGULAR_STAT_H
#define DARLINGSERVER_RECORDED_REGULAR_STAT_H
#include <stdint.h>

#define DARLING_RECORDED_STAT_IDENTITY UINT32_C(1)
#define DARLING_RECORDED_STAT_CORE UINT32_C(2)
#define DARLING_RECORDED_STAT_TIMES UINT32_C(4)
#define DARLING_RECORDED_STAT_ALLOCATION UINT32_C(8)
#define DARLING_RECORDED_STAT_FLAGS_GENERATION UINT32_C(16)
#define DARLING_RECORDED_STAT_BIRTH UINT32_C(32)
#define DARLING_RECORDED_STAT_BASE UINT32_C(31)
#define DARLING_RECORDED_STAT_ALL UINT32_C(63)

struct darling_recorded_stat_time {
	int64_t seconds;
	int32_t nanoseconds;
};

struct darling_recorded_regular_stat {
	uint32_t present;
	int32_t device;
	uint64_t inode, links, size, blocks512, block_size;
	uint32_t uid, gid, permissions, flags, generation;
	struct darling_recorded_stat_time access, modification, change, birth;
};

#endif
