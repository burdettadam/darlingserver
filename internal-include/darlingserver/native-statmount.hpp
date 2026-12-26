// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <linux/mount.h>
#include <sys/syscall.h>

// Linux UAPI headers can expose statmount before libc names the syscall.
// Keep all structure and feature checks at the point of use.
#if !defined(SYS_statmount) && defined(__NR_statmount)
#define SYS_statmount __NR_statmount
#endif
