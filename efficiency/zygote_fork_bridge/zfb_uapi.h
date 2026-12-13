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
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

/*
 * Private prctl() entry used by root CAP_SYS_ADMIN callers to obtain an
 * anonymous inode fd for fork-bridge notifications without creating any
 * /dev, /proc, or /sys nodes.
 */
#define ZFB_PRCTL_OPEN_FD 0x5a464201
#define ZFB_MAGIC_LO      0x7a66625f6f70656eULL
#define ZFB_MAGIC_HI      0x362e365f62726964ULL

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

#define ZFB_IOC_MAGIC             'z'
#define ZFB_IOC_WATCH_PID         _IOW(ZFB_IOC_MAGIC, 1, __u32)
#define ZFB_IOC_UNWATCH_PID       _IOW(ZFB_IOC_MAGIC, 2, __u32)
#define ZFB_IOC_GET_STATS         _IOR(ZFB_IOC_MAGIC, 3, struct zfb_stats)
#define ZFB_IOC_RESUME_PID        _IOW(ZFB_IOC_MAGIC, 4, __u32)
#define ZFB_IOC_WATCH_ZYGOTE_EXEC _IOW(ZFB_IOC_MAGIC, 5, __u32)

/*
 * Event type encoding in zfb_event.parent_pid for sessions with
 * ZFB_IOC_WATCH_ZYGOTE_EXEC enabled (low 16 bits = event kind,
 * high 16 bits = task exit_code for ZFB_EV_ZYGOTE_EXIT).
 */
#define ZFB_EV_KIND_MASK   0xffffU
#define ZFB_EV_ZYGOTE_EXEC 1U
#define ZFB_EV_ZYGOTE_EXIT 2U

#endif /* _ZFB_UAPI_H */
