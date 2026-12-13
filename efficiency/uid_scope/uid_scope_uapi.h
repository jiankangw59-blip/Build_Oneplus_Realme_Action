/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _UID_SCOPE_UAPI_H
#define _UID_SCOPE_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#elif defined(__linux__)
#include <linux/types.h>
#else
#include <stdint.h>
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

/*
 * Private prctl() control interface for per-caller priority UID scope
 * filtering (zero /dev, /proc, or /sys nodes).
 *
 * Invocation:
 *   prctl(UID_SCOPE_PRCTL_OP, UID_SCOPE_MAGIC_LO, UID_SCOPE_MAGIC_HI,
 *         cmd, user_ptr)
 *
 * Unauthorized callers receive -ENOSYS internally so sys_prctl() falls
 * through and returns standard -EINVAL, indistinguishable from an unpatched
 * kernel.
 */
#define UID_SCOPE_PRCTL_OP 0x55494453 /* "UIDS" */
#define UID_SCOPE_MAGIC_LO 0x7569645f73636f70ULL /* "uid_scop" */
#define UID_SCOPE_MAGIC_HI 0x655f76315f362e36ULL /* "e_v1_6.6" */

#define UID_SCOPE_ABI_VERSION 1U

#define UID_SCOPE_CMD_PING      1U
#define UID_SCOPE_CMD_SET_TABLE 2U
#define UID_SCOPE_CMD_CLEAR     3U
#define UID_SCOPE_CMD_GET_STATS 4U

#define UID_SCOPE_MIN_APP_UID            10000U
#define UID_SCOPE_MAX_CALLERS            512U
#define UID_SCOPE_MAX_TARGETS_PER_CALLER 1024U
#define UID_SCOPE_MAX_TOTAL_TARGETS      32768U

/*
 * Binary wire layout for UID_SCOPE_CMD_SET_TABLE (little-endian, natural
 * alignment, zero padding):
 *   1. struct uid_scope_blob_hdr
 *   2. struct uid_scope_caller_desc callers[caller_count] (strictly ascending caller_uid)
 *   3. __u32 targets[total_targets] (each caller slice strictly ascending, != caller_uid)
 */
struct uid_scope_blob_hdr {
	__u32 abi_version;
	__u32 flags;
	__u32 caller_count;
	__u32 total_targets;
};

struct uid_scope_caller_desc {
	__u32 caller_uid;
	__u32 target_offset;
	__u32 target_count;
	__u32 reserved;
};

struct uid_scope_stats {
	__u32 abi_version;
	__u32 active;
	__u32 caller_count;
	__u32 total_targets;
	__u64 generation;
	__u64 hits;
};

#endif /* _UID_SCOPE_UAPI_H */
