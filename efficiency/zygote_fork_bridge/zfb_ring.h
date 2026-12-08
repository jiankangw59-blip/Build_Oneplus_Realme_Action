/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ZFB_RING_H
#define _ZFB_RING_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#include "zfb_uapi.h"

#define ZFB_MAX_WATCHED 8U
#define ZFB_RING_CAP    128U
#define ZFB_RING_MASK   (ZFB_RING_CAP - 1U)

struct zfb_ring {
	__u32 watched[ZFB_MAX_WATCHED];
	__u32 watched_count;
	struct zfb_event events[ZFB_RING_CAP];
	__u32 head;
	__u32 tail;
	__u64 intercepted;
	__u64 dropped;
};

static inline void zfb_ring_init(struct zfb_ring *r)
{
	memset(r, 0, sizeof(*r));
}

static inline __u32 zfb_ring_pending(const struct zfb_ring *r)
{
	return r->tail - r->head;
}

static inline int zfb_ring_watch(struct zfb_ring *r, __u32 pid)
{
	__u32 i;

	if (pid == 0)
		return -EINVAL;
	for (i = 0; i < r->watched_count; i++) {
		if (r->watched[i] == pid)
			return 0;
	}
	if (r->watched_count >= ZFB_MAX_WATCHED)
		return -ENOSPC;
	r->watched[r->watched_count++] = pid;
	return 0;
}

static inline int zfb_ring_unwatch(struct zfb_ring *r, __u32 pid)
{
	__u32 i;

	if (pid == 0)
		return -EINVAL;
	for (i = 0; i < r->watched_count; i++) {
		if (r->watched[i] == pid) {
			r->watched[i] = r->watched[r->watched_count - 1];
			r->watched[r->watched_count - 1] = 0;
			r->watched_count--;
			return 0;
		}
	}
	return -ENOENT;
}

/*
 * Only intercept real process forks (child_tgid != parent_tgid) whose parent
 * thread group is explicitly watched. Never intercept CLONE_THREAD clones.
 */
static inline bool zfb_ring_should_intercept(const struct zfb_ring *r,
					     __u32 parent_pid,
					     __u32 parent_tgid,
					     __u32 child_pid,
					     __u32 child_tgid)
{
	__u32 i;

	if (parent_pid == 0 || child_pid == 0 || parent_tgid == 0 || child_tgid == 0)
		return false;
	if (child_tgid == parent_tgid)
		return false;
	if (child_pid != child_tgid)
		return false;
	for (i = 0; i < r->watched_count; i++) {
		if (r->watched[i] == parent_tgid || r->watched[i] == parent_pid)
			return true;
	}
	return false;
}

static inline bool zfb_ring_push(struct zfb_ring *r, __u32 parent_pid, __u32 child_pid)
{
	if (zfb_ring_pending(r) >= ZFB_RING_CAP) {
		r->dropped++;
		return false;
	}
	r->events[r->tail & ZFB_RING_MASK].parent_pid = parent_pid;
	r->events[r->tail & ZFB_RING_MASK].child_pid = child_pid;
	r->tail++;
	r->intercepted++;
	return true;
}

static inline bool zfb_ring_pop(struct zfb_ring *r, struct zfb_event *out)
{
	if (zfb_ring_pending(r) == 0)
		return false;
	if (out)
		*out = r->events[r->head & ZFB_RING_MASK];
	r->head++;
	return true;
}

static inline void zfb_ring_fill_stats(const struct zfb_ring *r, struct zfb_stats *st)
{
	st->intercepted = r->intercepted;
	st->dropped = r->dropped;
	st->watched_count = r->watched_count;
	st->pending_count = zfb_ring_pending(r);
}

#endif /* _ZFB_RING_H */
