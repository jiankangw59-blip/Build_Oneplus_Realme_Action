/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ZFB_UAPI_H
#define _ZFB_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#elif defined(__linux__)
#include <linux/types.h>
#include <sys/ioctl.h>
#else
#include <stdint.h>
#define _IOC(dir, type, nr, size) \
	(((dir) << 30) | ((size) << 16) | ((type) << 8) | (nr))
#define _IOW(type, nr, sz) _IOC(1U, (type), (nr), (uint32_t)sizeof(sz))
#define _IOR(type, nr, sz) _IOC(2U, (type), (nr), (uint32_t)sizeof(sz))
typedef int32_t  __s32;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

/*
 * Private prctl() entries:
 * - ZFB_PRCTL_OPEN_FD: root CAP_SYS_ADMIN callers obtain an anonymous inode fd
 *   for fork-bridge notifications without creating any /dev, /proc, or /sys nodes.
 * - ZFB_PRCTL_SELF_FINISH: one-shot authenticated completion called by a
 *   kernel-bootstrapped child after postAppSpecialize to unmap its temporary
 *   loader image cleanly (and optionally record an auto-skip appid) with zero
 *   daemon wakeups.
 */
#define ZFB_PRCTL_OPEN_FD     0x5a464201
#define ZFB_PRCTL_SELF_FINISH 0x5a464202
#define ZFB_PRCTL_MAP_CLOAK   0x5a464203
#define ZFB_MAGIC_LO          0x7a66625f6f70656eULL
#define ZFB_MAGIC_HI          0x362e365f62726964ULL

/* Operations & flags for ZFB_PRCTL_MAP_CLOAK (per-mm procfs stealth + r-xp VMA coalescing) */
#define ZFB_CLOAK_OP_ARM           1UL
#define ZFB_CLOAK_OP_COMMIT        2UL
#define ZFB_CLOAK_MAX_RANGES       16U
#define ZFB_CLOAK_FLAG_COALESCE_RX (1U << 0)

#define ZFB_MAX_MODS            16U
#define ZFB_MAX_EXTRA_FDS       4U
#define ZFB_MAX_PROTECTED_UID   16U
#define ZFB_MAX_ROOT_UID        64U
#define ZFB_MAX_NO_DENYLIST_UID 64U
#define ZFB_MAX_ACTIVE_UIDS     4096U
#define ZFB_MAX_SKIP_APPID      90000U
#define ZFB_MAX_IMG_SIZE        (512U * 1024U)
#define ZFB_MAX_RELOCS          4096U

/* Flags for zfb_watch_cfg.flags / zfb_bootstrap_cfg.flags */
#define ZFB_CFG_HAS_SYSPROP   (1U << 0)
#define ZFB_CFG_STACK_OFF_8   (1U << 1)
#define ZFB_CFG_BOOTSTRAP     (1U << 2)
#define ZFB_CFG_NEED_CLEAN_NS (1U << 3)
#define ZFB_CFG_ENFORCE_DENY  (1U << 4)
#define ZFB_CFG_KERNEL_WX     (1U << 5)

/* Flags for ZFB_PRCTL_SELF_FINISH arg3 */
#define ZFB_FINISH_UNMAP_ONLY 0UL
#define ZFB_FINISH_UNMAP_SKIP 1UL
#define ZFB_FINISH_KEEP_MAP   2UL

struct zfb_event {
	__u32 parent_pid;
	__u32 child_pid;
};

struct zfb_stats {
	__u64 intercepted;
	__u64 dropped;
	__u32 watched_count;
	__u32 pending_count;
};

struct zfb_reloc_entry {
	__u64 offset;
	__u64 addend;
};

struct zfb_cloak_range {
	__u64 start;
	__u64 end;
};

struct zfb_cloak_commit {
	__u64 token;
	__u32 flags;
	__u32 range_count;
	struct zfb_cloak_range ranges[ZFB_CLOAK_MAX_RANGES];
};

struct zfb_uid_list {
	__u64 appids_ptr;
	__u32 count;
	__u32 enable;
};

struct zfb_watch_cfg {
	__u32 pid;
	__u32 flags;
	__u64 specialize_addr;
};

/*
 * Descriptor populated by the kernel into the child's RW bootstrap page
 * prior to redirecting execution to the in-child trampoline.
 */
struct zfb_child_desc {
	__u64 self_base;
	__u64 self_size;
	__u64 specialize_addr;
	__u64 orig_lr;
	__u64 finish_token;
	__u64 libzygisk_entry;
	__u64 rx_size;
	__u64 ro_offset;
	__u64 ro_size;
	__u64 rw_offset;
	__u64 rw_size;
	__u32 cfg_flags;
	__u32 linker_mode;
	__u32 uid_flags;
	__u32 mod_count;
	__s32 mod_fds[ZFB_MAX_MODS];
	__s32 mod_dir_fds[ZFB_MAX_MODS];
	char  mod_names[ZFB_MAX_MODS][64];
	__u32 extra_fd_count;
	__u32 _pad0;
	__s32 extra_fds[ZFB_MAX_EXTRA_FDS];
	char  extra_tags[ZFB_MAX_EXTRA_FDS][32];
	char  magic[32];
};

struct zfb_bootstrap_cfg {
	__u32 pid;
	__u32 flags;
	__u64 specialize_addr;
	__u64 img_user_ptr;
	__u64 img_size;
	__u64 copy_size;
	__u64 entry_off;
	__u64 desc_off;
	__u64 zygisk_entry_off;
	__u64 rx_size;
	__u64 ro_offset;
	__u64 ro_size;
	__u64 rw_offset;
	__u64 rw_size;
	__u64 relocs_user_ptr;
	__u32 reloc_count;
	__u32 linker_mode;
	__u32 mod_count;
	__u32 extra_fd_count;
	__s32 mod_fds[ZFB_MAX_MODS];
	__s32 mod_dir_fds[ZFB_MAX_MODS];
	char  mod_names[ZFB_MAX_MODS][64];
	__s32 extra_fds[ZFB_MAX_EXTRA_FDS];
	char  extra_tags[ZFB_MAX_EXTRA_FDS][32];
	char  magic[32];
	__u32 default_uid_flags;
	__u32 base_root_flags;
	__u32 manager_appid;
	__u32 protected_count;
	__u32 protected_appids[ZFB_MAX_PROTECTED_UID];
	__u32 root_count;
	__u32 no_denylist_count;
	__u32 root_appids[ZFB_MAX_ROOT_UID];
	__u32 no_denylist_appids[ZFB_MAX_NO_DENYLIST_UID];
};

#define ZFB_IOC_MAGIC             'z'
#define ZFB_IOC_WATCH_PID         _IOW(ZFB_IOC_MAGIC, 1, __u32)
#define ZFB_IOC_UNWATCH_PID       _IOW(ZFB_IOC_MAGIC, 2, __u32)
#define ZFB_IOC_GET_STATS         _IOR(ZFB_IOC_MAGIC, 3, struct zfb_stats)
#define ZFB_IOC_RESUME_PID        _IOW(ZFB_IOC_MAGIC, 4, __u32)
#define ZFB_IOC_WATCH_ZYGOTE_EXEC _IOW(ZFB_IOC_MAGIC, 5, __u32)
#define ZFB_IOC_SET_FILTER        _IOW(ZFB_IOC_MAGIC, 6, struct zfb_watch_cfg)
#define ZFB_IOC_SKIP_UID_ADD      _IOW(ZFB_IOC_MAGIC, 7, __u32)
#define ZFB_IOC_SKIP_UID_DEL      _IOW(ZFB_IOC_MAGIC, 8, __u32)
#define ZFB_IOC_SKIP_UID_CLEAR    _IOW(ZFB_IOC_MAGIC, 9, __u32)
#define ZFB_IOC_SET_BOOTSTRAP     _IOW(ZFB_IOC_MAGIC, 10, struct zfb_bootstrap_cfg)
#define ZFB_IOC_SET_ACTIVE_UIDS   _IOW(ZFB_IOC_MAGIC, 11, struct zfb_uid_list)

/*
 * Event type encoding in zfb_event.parent_pid for sessions with
 * ZFB_IOC_WATCH_ZYGOTE_EXEC enabled (low 16 bits = event kind,
 * high 16 bits = task exit_code for ZFB_EV_ZYGOTE_EXIT).
 */
#define ZFB_EV_KIND_MASK   0xffffU
#define ZFB_EV_ZYGOTE_EXEC 1U
#define ZFB_EV_ZYGOTE_EXIT 2U

#endif /* _ZFB_UAPI_H */
