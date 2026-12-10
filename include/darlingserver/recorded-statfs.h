/* Semantic selected-filesystem metadata, not a native or RPC struct layout.
 * Absent scalar groups are zero here and project to the public -1 sentinel. */
#ifndef DARLINGSERVER_RECORDED_STATFS_H
#define DARLINGSERVER_RECORDED_STATFS_H
#include <stddef.h>
#include <stdint.h>

#define DARLING_RECORDED_STATFS_BLOCK_SIZE UINT32_C(1)
#define DARLING_RECORDED_STATFS_IO_SIZE UINT32_C(2)
#define DARLING_RECORDED_STATFS_BLOCKS UINT32_C(4)
#define DARLING_RECORDED_STATFS_FREE_BLOCKS UINT32_C(8)
#define DARLING_RECORDED_STATFS_AVAILABLE_BLOCKS UINT32_C(16)
#define DARLING_RECORDED_STATFS_FILES UINT32_C(32)
#define DARLING_RECORDED_STATFS_FREE_FILES UINT32_C(64)
#define DARLING_RECORDED_STATFS_FSID UINT32_C(128)
#define DARLING_RECORDED_STATFS_OWNER UINT32_C(256)
#define DARLING_RECORDED_STATFS_TYPE UINT32_C(512)
#define DARLING_RECORDED_STATFS_FLAGS UINT32_C(1024)
#define DARLING_RECORDED_STATFS_SUBTYPE UINT32_C(2048)
#define DARLING_RECORDED_STATFS_TYPE_NAME UINT32_C(4096)
#define DARLING_RECORDED_STATFS_MOUNT_NAME UINT32_C(8192)
#define DARLING_RECORDED_STATFS_SOURCE_NAME UINT32_C(16384)
#define DARLING_RECORDED_STATFS_ALL UINT32_C(32767)
#define DARLING_RECORDED_STATFS_REQUIRED \
    (DARLING_RECORDED_STATFS_FSID | DARLING_RECORDED_STATFS_FLAGS | \
     DARLING_RECORDED_STATFS_TYPE_NAME | DARLING_RECORDED_STATFS_MOUNT_NAME | \
     DARLING_RECORDED_STATFS_SOURCE_NAME)
#define DARLING_RECORDED_STATFS_READONLY UINT32_C(1)
#define DARLING_RECORDED_STATFS_TYPE_CAPACITY UINT32_C(16)
#define DARLING_RECORDED_STATFS_MOUNT_CAPACITY UINT32_C(1024)
#define DARLING_RECORDED_STATFS_SOURCE_CAPACITY UINT32_C(1024)

struct darling_recorded_statfs {
    uint32_t present, block_size;
    int32_t io_size;
    uint64_t blocks, free_blocks, available_blocks, files, free_files;
    int32_t fsid0, fsid1;
    uint32_t owner, filesystem_type, flags, subtype;
    uint32_t type_name_length;
    uint8_t type_name[DARLING_RECORDED_STATFS_TYPE_CAPACITY];
    uint32_t mount_name_length;
    uint8_t mount_name[DARLING_RECORDED_STATFS_MOUNT_CAPACITY];
    uint32_t source_name_length;
    uint8_t source_name[DARLING_RECORDED_STATFS_SOURCE_CAPACITY];
};

static inline int darling_recorded_statfs_name_valid(const uint8_t* name, uint32_t length, size_t capacity)
{
    if (!length || length > capacity || name[length - 1]) return 0;
    for (uint32_t i = 0; i + 1 < length; ++i) if (!name[i]) return 0;
    for (size_t i = length; i < capacity; ++i) if (name[i]) return 0;
    return 1;
}

static inline int darling_recorded_statfs_valid_transport(const struct darling_recorded_statfs* value)
{
    if (!value || (value->present & ~DARLING_RECORDED_STATFS_ALL) ||
        (value->present & DARLING_RECORDED_STATFS_REQUIRED) != DARLING_RECORDED_STATFS_REQUIRED ||
        !value->fsid0 || value->flags != DARLING_RECORDED_STATFS_READONLY) return 0;
#define DARLING_STATFS_ABSENT(bit, member) \
    if (!(value->present & (bit)) && value->member) return 0
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_BLOCK_SIZE, block_size);
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_IO_SIZE, io_size);
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_BLOCKS, blocks);
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_FREE_BLOCKS, free_blocks);
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_AVAILABLE_BLOCKS, available_blocks);
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_FILES, files);
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_FREE_FILES, free_files);
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_OWNER, owner);
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_TYPE, filesystem_type);
    DARLING_STATFS_ABSENT(DARLING_RECORDED_STATFS_SUBTYPE, subtype);
#undef DARLING_STATFS_ABSENT
    if (((value->present & DARLING_RECORDED_STATFS_BLOCK_SIZE) && !value->block_size) ||
        ((value->present & DARLING_RECORDED_STATFS_IO_SIZE) && value->io_size <= 0)) return 0;
    return darling_recorded_statfs_name_valid(value->type_name, value->type_name_length, sizeof(value->type_name)) &&
        darling_recorded_statfs_name_valid(value->mount_name, value->mount_name_length, sizeof(value->mount_name)) &&
        value->mount_name[0] == '/' &&
        darling_recorded_statfs_name_valid(value->source_name, value->source_name_length, sizeof(value->source_name));
}
#endif
