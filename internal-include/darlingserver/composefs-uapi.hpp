// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <darlingserver/native-statmount.hpp>
#include <linux/magic.h>
#include <linux/stat.h>
#if __has_include(<linux/fsverity.h>)
#include <linux/fsverity.h>
#endif

// Every selected installation needs both checks, before any optional
// supervisor enrollment. Unselected builds retain the ENOTSUP fallback.
#if !defined(SYS_statx) || !defined(SYS_statmount) || !defined(STATX_MNT_ID_UNIQUE) || !defined(STATMOUNT_MNT_BASIC) || !defined(STATMOUNT_SB_BASIC) || !defined(STATMOUNT_MNT_OPTS) || !defined(MNT_ID_REQ_SIZE_VER0) || !defined(MOUNT_ATTR_IDMAP) || !defined(OVERLAYFS_SUPER_MAGIC)
#define DSERVER_HAVE_COMPOSEFS_STATMOUNT 0
#else
#define DSERVER_HAVE_COMPOSEFS_STATMOUNT 1
#endif

#if !defined(FS_IOC_MEASURE_VERITY) || !defined(FS_IOC_READ_VERITY_METADATA) || !defined(FS_VERITY_METADATA_TYPE_DESCRIPTOR) || !defined(FS_VERITY_HASH_ALG_SHA256)
#define DSERVER_HAVE_COMPOSEFS_VERITY 0
#else
#define DSERVER_HAVE_COMPOSEFS_VERITY 1
#endif

namespace DarlingServer {
#if defined(DARLING_COMPOSEFS_EXEC_SUPERVISOR) && DARLING_COMPOSEFS_EXEC_SUPERVISOR
constexpr bool composefsRequired = true;
#elif defined(DARLING_COMPOSEFS_INSTALLATION_ROOT)
constexpr bool composefsRequired = sizeof(DARLING_COMPOSEFS_INSTALLATION_ROOT) > 1;
#else
constexpr bool composefsRequired = false;
#endif
static_assert(!composefsRequired || DSERVER_HAVE_COMPOSEFS_STATMOUNT,
    "Composefs native consumer requires the selected statmount UAPI");
static_assert(!composefsRequired || DSERVER_HAVE_COMPOSEFS_VERITY,
    "Composefs native consumer requires the selected fs-verity UAPI");
}
