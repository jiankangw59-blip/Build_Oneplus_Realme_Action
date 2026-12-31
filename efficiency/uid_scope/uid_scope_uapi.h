/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _UID_SCOPE_UAPI_H
#define _UID_SCOPE_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#elif defined(__linux__)
#include <linux/types.h>
#else
#include <stdint.h>
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

/*
 * Private prctl() control interface for per-caller UID and VFS visibility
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

#define UID_SCOPE_ABI_VERSION     1U
#define UID_SCOPE_VFS_ABI_VERSION 1U

#define UID_SCOPE_CMD_PING          1U
#define UID_SCOPE_CMD_SET_TABLE     2U
#define UID_SCOPE_CMD_CLEAR         3U
#define UID_SCOPE_CMD_GET_STATS     4U
#define UID_SCOPE_CMD_GET_FEATURES  5U
#define UID_SCOPE_CMD_SET_VFS_TABLE 6U
#define UID_SCOPE_CMD_GET_VFS_STATS 7U

#define UID_SCOPE_FEAT_PRIORITY_CT (1U << 0) /* constant-path getpriority/setpriority/ioprio */
#define UID_SCOPE_FEAT_VFS_SCOPE   (1U << 1) /* per-caller /data/app stat & Android/{data,obb,media} */

#define UID_SCOPE_MIN_APP_UID              10000U
#define UID_SCOPE_MAX_CALLERS              512U
#define UID_SCOPE_MAX_TARGETS_PER_CALLER   1024U
#define UID_SCOPE_MAX_TOTAL_TARGETS        32768U

#define UID_SCOPE_VFS_MAX_CALLERS          512U
#define UID_SCOPE_VFS_MAX_PKGS             2048U
#define UID_SCOPE_VFS_MAX_REFS             65536U
#define UID_SCOPE_VFS_MAX_STR_BYTES        131072U
#define UID_SCOPE_VFS_MAX_PKG_LEN          255U
#define UID_SCOPE_VFS_MAX_USERS            16U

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

/*
 * Binary wire layout for UID_SCOPE_CMD_SET_VFS_TABLE (little-endian, natural
 * alignment, zero padding):
 *   1. struct uid_scope_vfs_blob_hdr
 *   2. struct uid_scope_vfs_caller_desc callers[caller_count] (strictly ascending caller_uid)
 *   3. struct uid_scope_vfs_pkg_desc pkgs[pkg_count] (strictly ascending ASCII case-insensitive)
 *   4. __u32 pkg_refs[total_refs] (each caller slice strictly ascending pkg_id < pkg_count)
 *   5. char str_pool[str_bytes] (NUL-terminated ASCII package names referenced by pkgs[])
 */
struct uid_scope_vfs_blob_hdr {
	__u32 abi_version;
	__u32 flags;
	__u32 caller_count;
	__u32 pkg_count;
	__u32 total_refs;
	__u32 str_bytes;
};

struct uid_scope_vfs_caller_desc {
	__u32 caller_uid;
	__u32 hidden_data_app_dirs;
	__u32 pkg_ref_offset;
	__u32 pkg_ref_count;
	__u32 reserved0;
	__u32 reserved1;
};

struct uid_scope_vfs_pkg_desc {
	__u32 str_offset;
	__u16 str_len;
	__u16 reserved;
};

struct uid_scope_vfs_stats {
	__u32 abi_version;
	__u32 active;
	__u32 caller_count;
	__u32 pkg_count;
	__u64 generation;
	__u64 stat_hits;
	__u64 lookup_hits;
	__u64 readdir_hits;
};

#endif /* _UID_SCOPE_UAPI_H */
