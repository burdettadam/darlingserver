// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <darlingserver/native-statmount.hpp>
#include <linux/magic.h>
#include <linux/stat.h>
#if __has_include(<linux/fsverity.h>)
#include <linux/fsverity.h>
#endif

// The managed supervisor cannot start without both checks. Other builds
// retain the per-operation ENOTSUP fallback on older Linux headers.
#if !defined(SYS_statx) || !defined(SYS_statmount) || !defined(STATX_MNT_ID_UNIQUE) || !defined(STATMOUNT_MNT_BASIC) || !defined(STATMOUNT_SB_BASIC) || !defined(STATMOUNT_MNT_OPTS) || !defined(MNT_ID_REQ_SIZE_VER0) || !defined(MOUNT_ATTR_IDMAP) || !defined(OVERLAYFS_SUPER_MAGIC)
#define DSERVER_HAVE_COMPOSEFS_STATMOUNT 0
#if defined(DARLING_COMPOSEFS_EXEC_SUPERVISOR) && DARLING_COMPOSEFS_EXEC_SUPERVISOR
#error "Composefs native consumer requires the selected statmount UAPI"
#endif
#else
#define DSERVER_HAVE_COMPOSEFS_STATMOUNT 1
#endif

#if !defined(FS_IOC_MEASURE_VERITY) || !defined(FS_IOC_READ_VERITY_METADATA) || !defined(FS_VERITY_METADATA_TYPE_DESCRIPTOR) || !defined(FS_VERITY_HASH_ALG_SHA256)
#define DSERVER_HAVE_COMPOSEFS_VERITY 0
#if defined(DARLING_COMPOSEFS_EXEC_SUPERVISOR) && DARLING_COMPOSEFS_EXEC_SUPERVISOR
#error "Composefs native consumer requires the selected fs-verity UAPI"
#endif
#else
#define DSERVER_HAVE_COMPOSEFS_VERITY 1
#endif
