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

/* Structural validation shared by the private RPC producer and consumer.
 * Darwin layout-specific narrowing is deliberately left to the projector. */
static inline int darling_recorded_regular_stat_valid_transport(const struct darling_recorded_regular_stat* v)
{
	if (!v || (v->present != DARLING_RECORDED_STAT_BASE && v->present != DARLING_RECORDED_STAT_ALL) ||
		!v->device || !v->inode || v->uid == UINT32_MAX || v->gid == UINT32_MAX ||
		v->permissions > 07777 || !v->block_size) return 0;
	const struct darling_recorded_stat_time times[] = {v->access, v->modification, v->change, v->birth};
	for (unsigned i = 0; i < sizeof(times) / sizeof(times[0]); ++i)
		if (times[i].nanoseconds < 0 || times[i].nanoseconds >= 1000000000) return 0;
	if (!(v->present & DARLING_RECORDED_STAT_BIRTH) &&
		(v->birth.seconds || v->birth.nanoseconds)) return 0;
	return 1;
}

/* Typed pathname metadata reuses the scalar fields and availability
 * contract; object kind is separate from permissions. No native mode or
 * device number supplied by a caller is accepted as a guest object type. */
#define DARLING_RECORDED_KIND_REGULAR UINT32_C(1)
#define DARLING_RECORDED_KIND_DIRECTORY UINT32_C(2)
#define DARLING_RECORDED_KIND_SYMLINK UINT32_C(3)

struct darling_recorded_path_stat {
	uint32_t kind;
	struct darling_recorded_regular_stat fields;
};

static inline int darling_recorded_path_stat_valid_transport(const struct darling_recorded_path_stat* v)
{
	return v && (v->kind == DARLING_RECORDED_KIND_REGULAR ||
		v->kind == DARLING_RECORDED_KIND_DIRECTORY ||
		v->kind == DARLING_RECORDED_KIND_SYMLINK) &&
		darling_recorded_regular_stat_valid_transport(&v->fields);
}

#endif
