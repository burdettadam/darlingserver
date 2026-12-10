/* Checked initial x86_64 Darwin directory record emission. Inputs are trusted
 * authority values, never guest pointers. The RPC carries only layout choice
 * and destination addresses; the retained image owner performs actual writes. */
#ifndef DARLINGSERVER_RECORDED_DIRENT_H
#define DARLINGSERVER_RECORDED_DIRENT_H
#include <darlingserver/readonly-filesystem-protocol.h>
#include <darlingserver/recorded-regular-stat.h>
#include <stddef.h>
#include <stdint.h>

#define DARLING_RECORDED_DIRENT_INVALID 1
#define DARLING_RECORDED_DIRENT_OVERFLOW 2
#define DARLING_RECORDED_DIRENT_NO_SPACE 3
#define DARLING_RECORDED_DIRENT_LEGACY_NAME_OFFSET 8
#define DARLING_RECORDED_DIRENT_WIDE_NAME_OFFSET 21
#define DARLING_RECORDED_DIRENT_LEGACY_ALIGNMENT 4
#define DARLING_RECORDED_DIRENT_WIDE_ALIGNMENT 8

struct darling_recorded_dirent {
    uint64_t file_id, next_cookie;
    uint32_t kind;
    size_t name_length;
    const uint8_t* name;
};

static inline int darling_recorded_dirent_size(uint32_t layout,
    const struct darling_recorded_dirent* entry, size_t* result)
{
    if (!entry || !result || !entry->file_id || !entry->name || !entry->name_length ||
        (entry->kind != DARLING_RECORDED_KIND_REGULAR && entry->kind != DARLING_RECORDED_KIND_DIRECTORY &&
         entry->kind != DARLING_RECORDED_KIND_SYMLINK)) return DARLING_RECORDED_DIRENT_INVALID;
    size_t prefix, alignment, maximum;
    if (layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY) {
        prefix = DARLING_RECORDED_DIRENT_LEGACY_NAME_OFFSET;
        alignment = DARLING_RECORDED_DIRENT_LEGACY_ALIGNMENT;
        maximum = UINT8_MAX;
        if (entry->file_id > UINT32_MAX) return DARLING_RECORDED_DIRENT_OVERFLOW;
    } else if (layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_WIDE) {
        prefix = DARLING_RECORDED_DIRENT_WIDE_NAME_OFFSET;
        alignment = DARLING_RECORDED_DIRENT_WIDE_ALIGNMENT;
        maximum = 1023;
    } else return DARLING_RECORDED_DIRENT_INVALID;
    if (entry->name_length > maximum || entry->next_cookie > INT64_MAX)
        return DARLING_RECORDED_DIRENT_OVERFLOW;
    for (size_t i = 0; i < entry->name_length; ++i)
        if (!entry->name[i] || entry->name[i] == '/') return DARLING_RECORDED_DIRENT_INVALID;
    *result = (prefix + entry->name_length + 1 + alignment - 1) & ~(alignment - 1);
    return 0;
}

static inline void darling_recorded_dirent_store(uint8_t* output, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i) output[i] = (uint8_t)(value >> (i * 8));
}

static inline int darling_recorded_dirent_encode(uint32_t layout,
    const struct darling_recorded_dirent* entry, uint8_t* output, size_t capacity, size_t* written)
{
    size_t size;
    int error = darling_recorded_dirent_size(layout, entry, &size);
    if (error) return error;
    if (!output || !written) return DARLING_RECORDED_DIRENT_INVALID;
    if (size > capacity) return DARLING_RECORDED_DIRENT_NO_SPACE;
    for (size_t i = 0; i < size; ++i) output[i] = 0;
    const uint8_t type = entry->kind == DARLING_RECORDED_KIND_DIRECTORY ? 4 :
        entry->kind == DARLING_RECORDED_KIND_REGULAR ? 8 : 10;
    size_t name_offset;
    if (layout == DSERVER_READONLY_FILESYSTEM_DIRECTORY_LAYOUT_LEGACY) {
        darling_recorded_dirent_store(output, entry->file_id, 4);
        darling_recorded_dirent_store(output + 4, size, 2);
        output[6] = type; output[7] = (uint8_t)entry->name_length;
        name_offset = DARLING_RECORDED_DIRENT_LEGACY_NAME_OFFSET;
    } else {
        darling_recorded_dirent_store(output, entry->file_id, 8);
        darling_recorded_dirent_store(output + 8, entry->next_cookie, 8);
        darling_recorded_dirent_store(output + 16, size, 2);
        darling_recorded_dirent_store(output + 18, entry->name_length, 2);
        output[20] = type;
        name_offset = DARLING_RECORDED_DIRENT_WIDE_NAME_OFFSET;
    }
    for (size_t i = 0; i < entry->name_length; ++i) output[name_offset + i] = entry->name[i];
    *written = size;
    return 0;
}
#endif
