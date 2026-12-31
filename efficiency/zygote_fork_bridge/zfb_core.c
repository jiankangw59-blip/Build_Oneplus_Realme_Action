// SPDX-License-Identifier: GPL-2.0
/*
 * Built-in Zygote fork notification and child specialization helper.
 *
 * Watches configured Zygote TGIDs in init_pid_ns via sched_process_fork,
 * optionally pre-filters forked children at SpecializeCommon entry using a
 * per-child ARM64 hardware execution breakpoint, and supports in-child
 * loader bootstrap without waking the root daemon or modifying parent Zygote.
 */

#include <linux/anon_inodes.h>
#include <linux/binfmts.h>
#include <linux/bitmap.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#ifdef CONFIG_HAVE_HW_BREAKPOINT
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#endif
#include <linux/hashtable.h>
#include <linux/jiffies.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/poll.h>
#include <linux/ptrace.h>
#include <linux/random.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <trace/events/sched.h>
#ifdef CONFIG_ARM64
#include <asm/cacheflush.h>
#endif

#include "zfb_core.h"
#include "zfb_cloak.h"
#include "zfb_ring.h"

extern int zfb_do_mprotect(unsigned long start, size_t len, unsigned long prot);

/* ---------- Per-mm procfs map cloak & same-file r-xp VMA coalescing ---------- */

#define ZFB_MAX_CLOAK_RECS 256U
#define ZFB_CLOAK_HASH_BITS 6

struct zfb_mm_cloak {
	struct hlist_node hnode;
	struct hlist_node tgid_hnode;
	struct list_head lnode;
	struct list_head dead_node;
	struct rcu_head rcu;
	struct work_struct free_work;
	struct mm_struct *mm;
	__u32 tgid;
	__u32 flags;
	__u32 range_count;
	bool active;
	__u64 token;
	struct zfb_cloak_range ranges[ZFB_CLOAK_MAX_RANGES];
};

static DEFINE_SPINLOCK(zfb_cloak_lock);
static DEFINE_HASHTABLE(zfb_cloak_ht, ZFB_CLOAK_HASH_BITS);
static DEFINE_HASHTABLE(zfb_cloak_tgid_ht, ZFB_CLOAK_HASH_BITS);
static LIST_HEAD(zfb_cloak_list);
static unsigned int zfb_cloak_total_count;
static bool zfb_cloak_hooks_registered;
atomic_t zfb_cloak_active_count = ATOMIC_INIT(0);

static void zfb_cloak_free_work(struct work_struct *work)
{
	struct zfb_mm_cloak *rec = container_of(work, struct zfb_mm_cloak, free_work);

	if (rec->mm)
		mmdrop(rec->mm);
	kfree(rec);
}

static void zfb_cloak_rcu_cb(struct rcu_head *rcu)
{
	struct zfb_mm_cloak *rec = container_of(rcu, struct zfb_mm_cloak, rcu);

	schedule_work(&rec->free_work);
}

static void zfb_cloak_unlink_locked(struct zfb_mm_cloak *rec, struct list_head *dead)
{
	hlist_del_rcu(&rec->hnode);
	hlist_del_rcu(&rec->tgid_hnode);
	list_del_init(&rec->lnode);
	if (zfb_cloak_total_count > 0)
		WRITE_ONCE(zfb_cloak_total_count, zfb_cloak_total_count - 1);
	if (rec->active)
		atomic_dec(&zfb_cloak_active_count);
	list_add_tail(&rec->dead_node, dead);
}

static void zfb_cloak_replace_locked(struct zfb_mm_cloak *old,
				     struct zfb_mm_cloak *new_rec,
				     struct list_head *dead)
{
	hlist_replace_rcu(&old->hnode, &new_rec->hnode);
	hlist_replace_rcu(&old->tgid_hnode, &new_rec->tgid_hnode);
	list_replace(&old->lnode, &new_rec->lnode);
	if (!old->active && new_rec->active)
		atomic_inc(&zfb_cloak_active_count);
	else if (old->active && !new_rec->active)
		atomic_dec(&zfb_cloak_active_count);
	list_add_tail(&old->dead_node, dead);
}

static void zfb_cloak_retire_list(struct list_head *dead)
{
	struct zfb_mm_cloak *cur, *tmp;

	list_for_each_entry_safe(cur, tmp, dead, dead_node) {
		list_del_init(&cur->dead_node);
		call_rcu(&cur->rcu, zfb_cloak_rcu_cb);
	}
}

static inline bool zfb_cloak_has_tgid_rcu(__u32 tgid)
{
	struct zfb_mm_cloak *cur;
	bool found = false;

	rcu_read_lock();
	hash_for_each_possible_rcu(zfb_cloak_tgid_ht, cur, tgid_hnode, tgid) {
		if (cur->tgid == tgid) {
			found = true;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static void zfb_cloak_on_exit(void *data, struct task_struct *p)
{
	struct zfb_mm_cloak *cur, *tmp;
	LIST_HEAD(to_free);
	unsigned long flags;
	__u32 tgid;

	(void)data;
	if (likely(READ_ONCE(zfb_cloak_total_count) == 0))
		return;
	if (!p || !p->signal || atomic_read(&p->signal->live) != 0)
		return;
	if (task_active_pid_ns(p) != &init_pid_ns)
		return;

	tgid = (__u32)task_tgid_nr(p);
	if (likely(!zfb_cloak_has_tgid_rcu(tgid)))
		return;
	spin_lock_irqsave(&zfb_cloak_lock, flags);
	list_for_each_entry_safe(cur, tmp, &zfb_cloak_list, lnode) {
		if (cur->tgid == tgid)
			zfb_cloak_unlink_locked(cur, &to_free);
	}
	spin_unlock_irqrestore(&zfb_cloak_lock, flags);

	zfb_cloak_retire_list(&to_free);
}

static void zfb_cloak_on_exec(void *data, struct task_struct *p, pid_t old_pid,
			      struct linux_binprm *bprm)
{
	struct zfb_mm_cloak *cur, *tmp;
	LIST_HEAD(to_free);
	unsigned long flags;
	__u32 tgid;

	(void)data;
	(void)old_pid;
	(void)bprm;
	if (likely(READ_ONCE(zfb_cloak_total_count) == 0))
		return;
	if (!p || task_active_pid_ns(p) != &init_pid_ns)
		return;

	tgid = (__u32)task_tgid_nr(p);
	if (likely(!zfb_cloak_has_tgid_rcu(tgid)))
		return;
	spin_lock_irqsave(&zfb_cloak_lock, flags);
	list_for_each_entry_safe(cur, tmp, &zfb_cloak_list, lnode) {
		if (cur->tgid == tgid && cur->mm != p->mm)
			zfb_cloak_unlink_locked(cur, &to_free);
	}
	spin_unlock_irqrestore(&zfb_cloak_lock, flags);

	zfb_cloak_retire_list(&to_free);
}

static inline bool zfb_cloak_ranges_hit(const struct zfb_cloak_range *ranges,
					__u32 count,
					unsigned long start,
					unsigned long end)
{
	__u32 i;

	for (i = 0; i < count; i++) {
		if (start < (unsigned long)ranges[i].end &&
		    end > (unsigned long)ranges[i].start)
			return true;
	}
	return false;
}

static inline bool zfb_vma_is_file_rx(struct vm_area_struct *vma)
{
	return vma && vma->vm_file &&
	       (vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)) == (VM_READ | VM_EXEC);
}

static inline bool zfb_vma_can_coalesce_pair(struct vm_area_struct *prev,
					     struct vm_area_struct *cur)
{
	if (!zfb_vma_is_file_rx(prev) || !zfb_vma_is_file_rx(cur))
		return false;
	if (prev->vm_file != cur->vm_file)
		return false;
	if (prev->vm_end != cur->vm_start)
		return false;
	if ((prev->vm_flags & VM_MAYSHARE) != (cur->vm_flags & VM_MAYSHARE))
		return false;
	if (prev->vm_pgoff + vma_pages(prev) != cur->vm_pgoff)
		return false;
	return true;
}

static inline unsigned long zfb_vma_visible_end(struct vm_area_struct *vma)
{
#ifdef VMA_PAD_START
	return VMA_PAD_START(vma);
#else
	return vma->vm_end;
#endif
}

static inline struct zfb_mm_cloak *zfb_cloak_find_rcu(struct mm_struct *mm)
{
	struct zfb_mm_cloak *cur;

	hash_for_each_possible_rcu(zfb_cloak_ht, cur, hnode, (unsigned long)mm) {
		if (cur->mm == mm && cur->active)
			return cur;
	}
	return NULL;
}

static inline bool zfb_cloak_has_armed_mm_rcu(struct mm_struct *mm)
{
	struct zfb_mm_cloak *cur;
	bool armed = false;

	rcu_read_lock();
	hash_for_each_possible_rcu(zfb_cloak_ht, cur, hnode, (unsigned long)mm) {
		if (cur->mm == mm && cur->token != 0) {
			armed = true;
			break;
		}
	}
	rcu_read_unlock();
	return armed;
}

bool __zfb_mm_is_cloaked(struct mm_struct *mm)
{
	bool hit;

	if (!mm)
		return false;
	rcu_read_lock();
	hit = zfb_cloak_find_rcu(mm) != NULL;
	rcu_read_unlock();
	return hit;
}

bool __zfb_vma_is_cloaked(struct mm_struct *mm, struct vm_area_struct *vma)
{
	struct zfb_mm_cloak *rec;
	bool hit = false;

	if (!mm || !vma)
		return false;
	rcu_read_lock();
	rec = zfb_cloak_find_rcu(mm);
	if (unlikely(rec) && rec->range_count > 0)
		hit = zfb_cloak_ranges_hit(rec->ranges, rec->range_count,
					   vma->vm_start, vma->vm_end);
	rcu_read_unlock();
	return hit;
}

void __zfb_cloak_mask_pagemap(struct mm_struct *mm, unsigned long start_vaddr,
			      u64 *entries, unsigned long count)
{
	struct zfb_mm_cloak *rec;
	unsigned long end_vaddr;
	__u32 i;

	if (!mm || !entries || count == 0)
		return;
	end_vaddr = start_vaddr + (count << PAGE_SHIFT);
	if (end_vaddr <= start_vaddr)
		return;

	rcu_read_lock();
	rec = zfb_cloak_find_rcu(mm);
	if (unlikely(rec)) {
		for (i = 0; i < rec->range_count; i++) {
			unsigned long r_start = (unsigned long)rec->ranges[i].start;
			unsigned long r_end = (unsigned long)rec->ranges[i].end;
			unsigned long ov_start, ov_end, first_idx, last_idx;

			if (r_end <= start_vaddr || r_start >= end_vaddr)
				continue;
			ov_start = max(start_vaddr, r_start);
			ov_end = min(end_vaddr, r_end);
			first_idx = (ov_start - start_vaddr) >> PAGE_SHIFT;
			last_idx = (ov_end - start_vaddr + PAGE_SIZE - 1) >> PAGE_SHIFT;
			if (last_idx > count)
				last_idx = count;
			if (first_idx < last_idx)
				memset(&entries[first_idx], 0,
				       (last_idx - first_idx) * sizeof(*entries));
		}
	}
	rcu_read_unlock();
}

bool __zfb_vma_is_coalesced_tail(struct mm_struct *mm, struct vm_area_struct *vma)
{
	struct zfb_mm_cloak *rec;
	struct vm_area_struct *prev = NULL;
	bool is_tail = false;

	if (!mm || !zfb_vma_is_file_rx(vma))
		return false;
	rcu_read_lock();
	rec = zfb_cloak_find_rcu(mm);
	if (unlikely(rec) && (rec->flags & ZFB_CLOAK_FLAG_COALESCE_RX)) {
		find_vma_prev(mm, vma->vm_start, &prev);
		if (prev && zfb_vma_can_coalesce_pair(prev, vma) &&
		    !(rec->range_count > 0 &&
		      zfb_cloak_ranges_hit(rec->ranges, rec->range_count,
					   prev->vm_start, prev->vm_end)))
			is_tail = true;
	}
	rcu_read_unlock();
	return is_tail;
}

unsigned long __zfb_vma_coalesced_end(struct mm_struct *mm,
				      struct vm_area_struct *vma,
				      unsigned long cur_end)
{
	struct zfb_mm_cloak *rec;
	struct vm_area_struct *cur = vma;
	unsigned long end = cur_end;

	if (!mm || !zfb_vma_is_file_rx(vma))
		return cur_end;
	rcu_read_lock();
	rec = zfb_cloak_find_rcu(mm);
	if (unlikely(rec) && (rec->flags & ZFB_CLOAK_FLAG_COALESCE_RX)) {
		for (;;) {
			struct vm_area_struct *next = find_vma(mm, cur->vm_end);

			if (!next || next->vm_start != cur->vm_end)
				break;
			if (!zfb_vma_can_coalesce_pair(cur, next))
				break;
			if (rec->range_count > 0 &&
			    zfb_cloak_ranges_hit(rec->ranges, rec->range_count,
						 next->vm_start, next->vm_end))
				break;
			cur = next;
			end = zfb_vma_visible_end(cur);
		}
	}
	rcu_read_unlock();
	return end;
}

struct vm_area_struct *__zfb_resolve_map_files_vma(struct mm_struct *mm,
						   struct vm_area_struct *vma,
						   unsigned long vm_start,
						   unsigned long vm_end)
{
	if (!mm)
		return vma;
	if (!vma) {
		struct vm_area_struct *cand = find_vma(mm, vm_start);

		if (cand && cand->vm_start == vm_start &&
		    !__zfb_vma_is_cloaked(mm, cand) &&
		    !__zfb_vma_is_coalesced_tail(mm, cand) &&
		    __zfb_vma_coalesced_end(mm, cand, zfb_vma_visible_end(cand)) == vm_end)
			return cand;
		return NULL;
	}
	if (__zfb_vma_is_cloaked(mm, vma) ||
	    __zfb_vma_is_coalesced_tail(mm, vma) ||
	    __zfb_vma_coalesced_end(mm, vma, vm_end) != vm_end)
		return NULL;
	return vma;
}

#define ZFB_PAUSE_TIMEOUT_MS 5000U

struct zfb_session;

struct zfb_zygote_cfg {
	struct kref ref;
	struct work_struct free_work;
	__u32 pid;
	__u32 flags;
	__u64 specialize_addr;
	void *img_buf;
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
	struct zfb_reloc_entry *relocs;
	__u32 reloc_count;
	__u32 linker_mode;
	__u32 mod_count;
	struct file *mod_files[ZFB_MAX_MODS];
	struct file *mod_dir_files[ZFB_MAX_MODS];
	char mod_names[ZFB_MAX_MODS][64];
	__u32 extra_fd_count;
	struct file *extra_files[ZFB_MAX_EXTRA_FDS];
	char extra_tags[ZFB_MAX_EXTRA_FDS][32];
	char magic[32];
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

struct zfb_waiter {
	struct callback_head work;
	struct list_head node;
	struct list_head wake_node;
	wait_queue_head_t wq;
	struct kref ref;
	__u32 pid;
	bool released;
};

#if defined(CONFIG_HAVE_HW_BREAKPOINT) && defined(CONFIG_ARM64)
struct zfb_bp_child {
	struct kref ref;
	struct list_head node;
	struct list_head dead_node;
	struct callback_head arm_work;
	struct callback_head hit_work;
	struct work_struct cleanup_work;
	struct work_struct free_work;
	struct zfb_session *sess;
	struct zfb_zygote_cfg *zcfg;
	struct perf_event *bp;
	__u32 tgid;
	__u32 target_uid;
	__u64 orig_lr;
	int hit;
	bool cancelled;
};
#endif

struct zfb_finish_rec {
	struct list_head node;
	struct zfb_session *sess;
	struct zfb_zygote_cfg *zcfg;
	__u32 tgid;
	__u32 orig_uid;
	__u64 token;
	unsigned long mapped_base;
	size_t mapped_size;
	__u64 orig_lr;
};

struct zfb_session {
	struct kref ref;
	struct work_struct free_work;
	struct list_head node;
	struct list_head waiters;
	wait_queue_head_t wq;
	struct zfb_ring ring;
	struct zfb_zygote_cfg *zcfgs[ZFB_MAX_WATCHED];
	unsigned long *skip_bitmap;
	unsigned long *active_bitmap;
	bool use_active_bitmap;
	bool watch_zygote_exec;
	bool closed;
};

#define ZFB_FAST_WATCH_MAX (ZFB_MAX_WATCHED * 2)

static DEFINE_MUTEX(zfb_reg_mutex);
static DEFINE_SPINLOCK(zfb_lock);
static LIST_HEAD(zfb_sessions);
static LIST_HEAD(zfb_bp_children);
static LIST_HEAD(zfb_finish_recs);
static unsigned int zfb_active_sessions;
static unsigned int zfb_exec_watchers;
static unsigned int zfb_exec_watchers_fast;
static unsigned int zfb_bp_child_count;
static unsigned int zfb_finish_count;
static seqcount_t zfb_fast_seq = SEQCNT_ZERO(zfb_fast_seq);
static __u32 zfb_fast_pids[ZFB_FAST_WATCH_MAX];
static unsigned int zfb_fast_count;
static bool zfb_fast_overflow;
static seqcount_t zfb_exec_seq = SEQCNT_ZERO(zfb_exec_seq);
static __u32 zfb_exec_pids[ZFB_MAX_WATCHED];
static unsigned int zfb_exec_pid_count;

static void zfb_zcfg_free_workfn(struct work_struct *w)
{
	struct zfb_zygote_cfg *zcfg =
		container_of(w, struct zfb_zygote_cfg, free_work);
	__u32 i;

	for (i = 0; i < zcfg->mod_count; i++) {
		if (zcfg->mod_files[i])
			fput(zcfg->mod_files[i]);
		if (zcfg->mod_dir_files[i])
			fput(zcfg->mod_dir_files[i]);
	}
	for (i = 0; i < zcfg->extra_fd_count; i++) {
		if (zcfg->extra_files[i])
			fput(zcfg->extra_files[i]);
	}
	kvfree(zcfg->relocs);
	kvfree(zcfg->img_buf);
	kfree(zcfg);
}

static void zfb_zcfg_release(struct kref *ref)
{
	struct zfb_zygote_cfg *zcfg =
		container_of(ref, struct zfb_zygote_cfg, ref);

	INIT_WORK(&zcfg->free_work, zfb_zcfg_free_workfn);
	schedule_work(&zcfg->free_work);
}

static void zfb_session_free_workfn(struct work_struct *w)
{
	struct zfb_session *sess =
		container_of(w, struct zfb_session, free_work);

	if (sess->active_bitmap)
		bitmap_free(sess->active_bitmap);
	if (sess->skip_bitmap)
		bitmap_free(sess->skip_bitmap);
	kfree(sess);
}

static void zfb_session_release(struct kref *ref)
{
	struct zfb_session *sess = container_of(ref, struct zfb_session, ref);

	INIT_WORK(&sess->free_work, zfb_session_free_workfn);
	schedule_work(&sess->free_work);
}

static struct zfb_zygote_cfg *zfb_find_zcfg_locked(struct zfb_session *sess,
						   __u32 pid)
{
	unsigned int i;

	for (i = 0; i < ZFB_MAX_WATCHED; i++) {
		if (sess->zcfgs[i] && sess->zcfgs[i]->pid == pid)
			return sess->zcfgs[i];
	}
	return NULL;
}

static int zfb_replace_zcfg_locked(struct zfb_session *sess,
				   __u32 pid,
				   struct zfb_zygote_cfg *n,
				   struct zfb_zygote_cfg **old_out)
{
	unsigned int i;
	int empty = -1;

	*old_out = NULL;
	for (i = 0; i < ZFB_MAX_WATCHED; i++) {
		if (sess->zcfgs[i] && sess->zcfgs[i]->pid == pid) {
			*old_out = sess->zcfgs[i];
			sess->zcfgs[i] = n;
			return 0;
		}
		if (!sess->zcfgs[i] && empty < 0)
			empty = (int)i;
	}
	if (!n)
		return 0;
	if (empty < 0)
		return -ENOSPC;
	sess->zcfgs[empty] = n;
	return 0;
}

static void zfb_rebuild_fast_watch_locked(void)
{
	struct zfb_session *sess;
	unsigned int out = 0;
	unsigned int i;
	bool overflow = false;

	raw_write_seqcount_begin(&zfb_fast_seq);
	list_for_each_entry(sess, &zfb_sessions, node) {
		for (i = 0; i < ZFB_MAX_WATCHED; i++) {
			__u32 pid = sess->ring.watched[i];
			unsigned int j;
			bool dup = false;

			if (pid == 0)
				continue;
			for (j = 0; j < out; j++) {
				if (zfb_fast_pids[j] == pid) {
					dup = true;
					break;
				}
			}
			if (dup)
				continue;
			if (out < ZFB_FAST_WATCH_MAX) {
				WRITE_ONCE(zfb_fast_pids[out], pid);
				out++;
			} else {
				overflow = true;
				break;
			}
		}
	}
	WRITE_ONCE(zfb_fast_count, out);
	WRITE_ONCE(zfb_fast_overflow, overflow);
	raw_write_seqcount_end(&zfb_fast_seq);
}

static bool zfb_fast_pid_watched(__u32 parent_pid, __u32 parent_tgid)
{
	unsigned int seq;
	bool matched;

	do {
		unsigned int i, count;

		seq = read_seqcount_begin(&zfb_fast_seq);
		if (unlikely(READ_ONCE(zfb_fast_overflow))) {
			matched = true;
			continue;
		}
		count = READ_ONCE(zfb_fast_count);
		if (count > ZFB_FAST_WATCH_MAX)
			count = ZFB_FAST_WATCH_MAX;
		matched = false;
		for (i = 0; i < count; i++) {
			__u32 p = READ_ONCE(zfb_fast_pids[i]);

			if (p == parent_tgid || p == parent_pid) {
				matched = true;
				break;
			}
		}
	} while (read_seqcount_retry(&zfb_fast_seq, seq));

	return matched;
}

static void zfb_exec_pid_add_locked(__u32 tgid)
{
	unsigned int i;

	if (tgid == 0)
		return;
	for (i = 0; i < zfb_exec_pid_count; i++) {
		if (zfb_exec_pids[i] == tgid)
			return;
	}
	raw_write_seqcount_begin(&zfb_exec_seq);
	if (zfb_exec_pid_count < ZFB_MAX_WATCHED) {
		WRITE_ONCE(zfb_exec_pids[zfb_exec_pid_count], tgid);
		WRITE_ONCE(zfb_exec_pid_count, zfb_exec_pid_count + 1);
	} else {
		for (i = 1; i < ZFB_MAX_WATCHED; i++)
			WRITE_ONCE(zfb_exec_pids[i - 1], zfb_exec_pids[i]);
		WRITE_ONCE(zfb_exec_pids[ZFB_MAX_WATCHED - 1], tgid);
	}
	raw_write_seqcount_end(&zfb_exec_seq);
}

static bool zfb_exec_pid_del_locked(__u32 tgid)
{
	unsigned int i;

	for (i = 0; i < zfb_exec_pid_count; i++) {
		if (zfb_exec_pids[i] == tgid) {
			raw_write_seqcount_begin(&zfb_exec_seq);
			WRITE_ONCE(zfb_exec_pids[i],
				   zfb_exec_pids[zfb_exec_pid_count - 1]);
			WRITE_ONCE(zfb_exec_pids[zfb_exec_pid_count - 1], 0);
			WRITE_ONCE(zfb_exec_pid_count, zfb_exec_pid_count - 1);
			raw_write_seqcount_end(&zfb_exec_seq);
			return true;
		}
	}
	return false;
}

static void zfb_exec_pid_clear_locked(void)
{
	unsigned int i;

	raw_write_seqcount_begin(&zfb_exec_seq);
	for (i = 0; i < ZFB_MAX_WATCHED; i++)
		WRITE_ONCE(zfb_exec_pids[i], 0);
	WRITE_ONCE(zfb_exec_pid_count, 0);
	raw_write_seqcount_end(&zfb_exec_seq);
}

static bool zfb_fast_exec_pid_tracked(__u32 tgid)
{
	unsigned int seq;
	bool matched;

	if (tgid == 0)
		return false;

	do {
		unsigned int i, count;

		seq = read_seqcount_begin(&zfb_exec_seq);
		count = READ_ONCE(zfb_exec_pid_count);
		if (count > ZFB_MAX_WATCHED)
			count = ZFB_MAX_WATCHED;
		matched = false;
		for (i = 0; i < count; i++) {
			if (READ_ONCE(zfb_exec_pids[i]) == tgid) {
				matched = true;
				break;
			}
		}
	} while (read_seqcount_retry(&zfb_exec_seq, seq));

	return matched;
}

static bool zfb_is_zygote64_path(const char *path)
{
	return strcmp(path, "/system/bin/app_process64") == 0 ||
	       strcmp(path, "/system/bin/app_process") == 0 ||
	       strcmp(path, "/system/bin/stub_zygote") == 0;
}

static bool zfb_is_protected_appid(const struct zfb_zygote_cfg *zcfg, __u32 appid)
{
	__u32 i;

	if (!zcfg)
		return false;
	for (i = 0; i < zcfg->protected_count; i++) {
		if (zcfg->protected_appids[i] == appid)
			return true;
	}
	return false;
}

#if defined(CONFIG_HAVE_HW_BREAKPOINT) && defined(CONFIG_ARM64)
static __u32 zfb_compute_uid_flags(const struct zfb_zygote_cfg *zcfg, __u32 uid)
{
	__u32 appid = uid % 100000U;
	__u32 flags = zcfg->base_root_flags;
	__u32 i;
	bool no_deny = false;

	if (uid == 0)
		flags |= 1U; /* PROCESS_GRANTED_ROOT */
	if (uid < 10000U)
		return flags;

	if (zcfg->manager_appid != 0 && appid == zcfg->manager_appid)
		flags |= (1U << 29); /* PROCESS_IS_MANAGER */

	for (i = 0; i < zcfg->root_count; i++) {
		if (zcfg->root_appids[i] == appid) {
			flags |= 1U; /* PROCESS_GRANTED_ROOT */
			break;
		}
	}

	for (i = 0; i < zcfg->no_denylist_count; i++) {
		if (zcfg->no_denylist_appids[i] == appid) {
			no_deny = true;
			break;
		}
	}
	if (!no_deny)
		flags |= zcfg->default_uid_flags;

	return flags;
}
#endif

static void zfb_waiter_free(struct kref *ref)
{
	struct zfb_waiter *w = container_of(ref, struct zfb_waiter, ref);

	kfree(w);
}

static void zfb_child_pause_work(struct callback_head *work)
{
	struct zfb_waiter *w = container_of(work, struct zfb_waiter, work);
	unsigned long flags;
	bool need_put_list_ref = false;

	if (!(current->flags & PF_EXITING)) {
		long timeout = msecs_to_jiffies(ZFB_PAUSE_TIMEOUT_MS);

		might_sleep();
		if (!READ_ONCE(w->released))
			(void)___wait_event(
				w->wq,
				___wait_cond_timeout(READ_ONCE(w->released)),
				(TASK_KILLABLE | TASK_FREEZABLE), 0, timeout,
				__ret = schedule_timeout(__ret));
	}

	spin_lock_irqsave(&zfb_lock, flags);
	if (!list_empty(&w->node)) {
		list_del_init(&w->node);
		need_put_list_ref = true;
	}
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (need_put_list_ref)
		kref_put(&w->ref, zfb_waiter_free);
	kref_put(&w->ref, zfb_waiter_free);
}

#if defined(CONFIG_HAVE_HW_BREAKPOINT) && defined(CONFIG_ARM64)
static void zfb_bp_child_free_workfn(struct work_struct *w)
{
	struct zfb_bp_child *bc = container_of(w, struct zfb_bp_child, free_work);

	if (bc->zcfg)
		kref_put(&bc->zcfg->ref, zfb_zcfg_release);
	if (bc->sess)
		kref_put(&bc->sess->ref, zfb_session_release);
	kfree(bc);
}

static void zfb_bp_child_free(struct kref *ref)
{
	struct zfb_bp_child *bc = container_of(ref, struct zfb_bp_child, ref);

	INIT_WORK(&bc->free_work, zfb_bp_child_free_workfn);
	queue_work(system_power_efficient_wq, &bc->free_work);
}

static void zfb_bp_cleanup_workfn(struct work_struct *w)
{
	struct zfb_bp_child *bc =
		container_of(w, struct zfb_bp_child, cleanup_work);
	struct perf_event *bp = xchg(&bc->bp, NULL);

	if (bp)
		unregister_hw_breakpoint(bp);
	kref_put(&bc->ref, zfb_bp_child_free);
}

static void zfb_cancel_tgid_records(__u32 tgid)
{
	struct zfb_bp_child *bc, *bc_tmp;
	struct zfb_finish_rec *rec, *rec_tmp;
	LIST_HEAD(dead_recs);
	LIST_HEAD(dead_bps);
	unsigned long flags;

	if (likely(READ_ONCE(zfb_bp_child_count) == 0 &&
		   READ_ONCE(zfb_finish_count) == 0))
		return;

	spin_lock_irqsave(&zfb_lock, flags);
	list_for_each_entry_safe(bc, bc_tmp, &zfb_bp_children, node) {
		if (bc->tgid == tgid) {
			bc->cancelled = true;
			list_del_init(&bc->node);
			if (zfb_bp_child_count > 0)
				WRITE_ONCE(zfb_bp_child_count, zfb_bp_child_count - 1);
			list_add_tail(&bc->dead_node, &dead_bps);
		}
	}
	list_for_each_entry_safe(rec, rec_tmp, &zfb_finish_recs, node) {
		if (rec->tgid == tgid) {
			list_del_init(&rec->node);
			if (zfb_finish_count > 0)
				WRITE_ONCE(zfb_finish_count, zfb_finish_count - 1);
			list_add_tail(&rec->node, &dead_recs);
		}
	}
	spin_unlock_irqrestore(&zfb_lock, flags);

	list_for_each_entry_safe(bc, bc_tmp, &dead_bps, dead_node) {
		list_del_init(&bc->dead_node);
		INIT_WORK(&bc->cleanup_work, zfb_bp_cleanup_workfn);
		schedule_work(&bc->cleanup_work);
	}
	list_for_each_entry_safe(rec, rec_tmp, &dead_recs, node) {
		list_del_init(&rec->node);
		kref_put(&rec->zcfg->ref, zfb_zcfg_release);
		kref_put(&rec->sess->ref, zfb_session_release);
		kfree(rec);
	}
}

static bool zfb_try_in_child_bootstrap(struct zfb_session *sess,
				       struct zfb_zygote_cfg *zcfg,
				       __u32 uid, __u64 orig_lr)
{
	struct zfb_child_desc *desc = NULL;
	struct zfb_finish_rec *rec = NULL;
	unsigned long base = 0;
	int installed_mod_fds[ZFB_MAX_MODS];
	int installed_mod_dir_fds[ZFB_MAX_MODS];
	int installed_extra_fds[ZFB_MAX_EXTRA_FDS];
	__u32 i;
	__u64 token;
	unsigned long flags;
	struct pt_regs *regs;

	if (!(zcfg->flags & ZFB_CFG_BOOTSTRAP) || !zcfg->img_buf)
		return false;

	for (i = 0; i < ZFB_MAX_MODS; i++) {
		installed_mod_fds[i] = -1;
		installed_mod_dir_fds[i] = -1;
	}
	for (i = 0; i < ZFB_MAX_EXTRA_FDS; i++)
		installed_extra_fds[i] = -1;

	desc = kzalloc(sizeof(*desc), GFP_KERNEL);
	rec = kzalloc(sizeof(*rec), GFP_KERNEL);
	if (!desc || !rec)
		goto err_free;

	for (i = 0; i < ZFB_MAX_MODS; i++) {
		desc->mod_fds[i] = -1;
		desc->mod_dir_fds[i] = -1;
	}
	for (i = 0; i < ZFB_MAX_EXTRA_FDS; i++)
		desc->extra_fds[i] = -1;

	base = vm_mmap(NULL, 0, zcfg->img_size,
		       PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, 0);
	if (IS_ERR_VALUE(base)) {
		base = 0;
		goto err_free;
	}

	if (zcfg->copy_size > 0 &&
	    copy_to_user((void __user *)base, zcfg->img_buf, zcfg->copy_size))
		goto err_unmap;

	for (i = 0; i < zcfg->reloc_count; i++) {
		u64 val = (u64)base + zcfg->relocs[i].addend;

		if (put_user(val, (u64 __user *)(base + zcfg->relocs[i].offset)))
			goto err_unmap;
	}

	for (i = 0; i < zcfg->mod_count; i++) {
		int fd = get_unused_fd_flags(O_CLOEXEC);

		if (fd < 0)
			goto err_close_fds;
		get_file(zcfg->mod_files[i]);
		fd_install(fd, zcfg->mod_files[i]);
		installed_mod_fds[i] = fd;
		desc->mod_fds[i] = fd;
		if (zcfg->mod_dir_files[i]) {
			int dfd = get_unused_fd_flags(O_CLOEXEC);

			if (dfd < 0)
				goto err_close_fds;
			get_file(zcfg->mod_dir_files[i]);
			fd_install(dfd, zcfg->mod_dir_files[i]);
			installed_mod_dir_fds[i] = dfd;
			desc->mod_dir_fds[i] = dfd;
		}
		memcpy(desc->mod_names[i], zcfg->mod_names[i],
		       sizeof(desc->mod_names[i]));
	}

	for (i = 0; i < zcfg->extra_fd_count; i++) {
		int fd = get_unused_fd_flags(O_CLOEXEC);

		if (fd < 0)
			goto err_close_fds;
		get_file(zcfg->extra_files[i]);
		fd_install(fd, zcfg->extra_files[i]);
		installed_extra_fds[i] = fd;
		desc->extra_fds[i] = fd;
		memcpy(desc->extra_tags[i], zcfg->extra_tags[i],
		       sizeof(desc->extra_tags[i]));
	}

	token = get_random_u64() | 1ULL;
	desc->self_base = (__u64)base;
	desc->self_size = zcfg->img_size;
	desc->specialize_addr = zcfg->specialize_addr;
	desc->orig_lr = orig_lr;
	desc->finish_token = token;
	desc->libzygisk_entry = (__u64)base + zcfg->zygisk_entry_off;
	desc->rx_size = zcfg->rx_size;
	desc->ro_offset = zcfg->ro_offset;
	desc->ro_size = zcfg->ro_size;
	desc->rw_offset = zcfg->rw_offset;
	desc->rw_size = zcfg->rw_size;
	desc->cfg_flags = zcfg->flags | ZFB_CFG_KERNEL_WX;
	desc->linker_mode = zcfg->linker_mode;
	desc->uid_flags = zfb_compute_uid_flags(zcfg, uid);
	desc->mod_count = zcfg->mod_count;
	desc->extra_fd_count = zcfg->extra_fd_count;
	memcpy(desc->magic, zcfg->magic, sizeof(desc->magic));

	if (copy_to_user((void __user *)(base + zcfg->desc_off),
			 desc, sizeof(*desc)))
		goto err_close_fds;

	if (zcfg->rx_size > 0) {
		if (caches_clean_inval_user_pou(base, base + zcfg->rx_size) != 0)
			goto err_close_fds;
		if (zfb_do_mprotect(base, (size_t)zcfg->rx_size,
				    PROT_READ | PROT_EXEC) != 0)
			goto err_close_fds;
	}
	if (zcfg->ro_size > 0 &&
	    zfb_do_mprotect(base + zcfg->ro_offset, (size_t)zcfg->ro_size,
			    PROT_READ) != 0)
		goto err_close_fds;

	rec->sess = sess;
	rec->zcfg = zcfg;
	rec->tgid = (__u32)task_tgid_nr(current);
	rec->orig_uid = uid;
	rec->token = token;
	rec->mapped_base = base;
	rec->mapped_size = (size_t)zcfg->img_size;
	rec->orig_lr = orig_lr;

	spin_lock_irqsave(&zfb_lock, flags);
	if (READ_ONCE(sess->closed)) {
		spin_unlock_irqrestore(&zfb_lock, flags);
		goto err_close_fds;
	}
	kref_get(&sess->ref);
	kref_get(&zcfg->ref);
	list_add_tail(&rec->node, &zfb_finish_recs);
	WRITE_ONCE(zfb_finish_count, zfb_finish_count + 1);
	spin_unlock_irqrestore(&zfb_lock, flags);

	regs = current_pt_regs();
	regs->pc = (u64)base + zcfg->entry_off;
	regs->pstate &= ~(3UL << 10);

	kfree(desc);
	return true;

err_close_fds:
	for (i = 0; i < ZFB_MAX_EXTRA_FDS; i++) {
		if (installed_extra_fds[i] >= 0)
			close_fd(installed_extra_fds[i]);
	}
	for (i = 0; i < ZFB_MAX_MODS; i++) {
		if (installed_mod_dir_fds[i] >= 0)
			close_fd(installed_mod_dir_fds[i]);
		if (installed_mod_fds[i] >= 0)
			close_fd(installed_mod_fds[i]);
	}
err_unmap:
	if (base)
		vm_munmap(base, (size_t)zcfg->img_size);
err_free:
	kfree(rec);
	kfree(desc);
	return false;
}

static void zfb_child_hit_bp_work(struct callback_head *work)
{
	struct zfb_bp_child *bc =
		container_of(work, struct zfb_bp_child, hit_work);
	struct zfb_session *sess = bc->sess;
	struct zfb_zygote_cfg *zcfg = bc->zcfg;
	struct perf_event *bp;
	unsigned long flags;
	bool had_list_ref = false;
	__u32 uid = bc->target_uid;
	__u32 appid = uid % 100000U;
	bool skip = false;

	spin_lock_irqsave(&zfb_lock, flags);
	bc->cancelled = true;
	if (!list_empty(&bc->node)) {
		list_del_init(&bc->node);
		if (zfb_bp_child_count > 0)
			WRITE_ONCE(zfb_bp_child_count, zfb_bp_child_count - 1);
		had_list_ref = true;
	}
	bp = xchg(&bc->bp, NULL);
	if (READ_ONCE(sess->closed) || (current->flags & PF_EXITING)) {
		skip = true;
	} else if (appid >= ZFB_MAX_SKIP_APPID || uid == 1053U) {
		skip = true;
	} else if (uid >= 10000U) {
		if (READ_ONCE(sess->use_active_bitmap) && sess->active_bitmap) {
			if (!test_bit(appid, sess->active_bitmap))
				skip = true;
		} else if (sess->skip_bitmap &&
			   test_bit(appid, sess->skip_bitmap)) {
			skip = true;
		}
	}
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (bp)
		unregister_hw_breakpoint(bp);

	if (!skip) {
		if (!zfb_try_in_child_bootstrap(sess, zcfg, uid, bc->orig_lr)) {
			/* Phase 1 fallback: wake daemon and wait in kernel task_work. */
			struct zfb_waiter *w = kzalloc(sizeof(*w), GFP_KERNEL);

			if (w) {
				__u32 cpid = (__u32)task_pid_nr(current);
				bool queued = false;

				w->pid = cpid;
				w->released = false;
				kref_init(&w->ref);
				kref_get(&w->ref);
				init_waitqueue_head(&w->wq);
				INIT_LIST_HEAD(&w->node);
				INIT_LIST_HEAD(&w->wake_node);

				spin_lock_irqsave(&zfb_lock, flags);
				if (!READ_ONCE(sess->closed) &&
				    zfb_ring_push(&sess->ring, zcfg->pid, cpid)) {
					list_add_tail(&w->node, &sess->waiters);
					queued = true;
					wake_up_interruptible(&sess->wq);
				}
				spin_unlock_irqrestore(&zfb_lock, flags);

				if (queued)
					zfb_child_pause_work(&w->work);
				else
					kfree(w);
			}
		}
	}

	if (had_list_ref)
		kref_put(&bc->ref, zfb_bp_child_free);
	kref_put(&bc->ref, zfb_bp_child_free);
}

static void zfb_bp_overflow_handler(struct perf_event *bp,
				    struct perf_sample_data *data,
				    struct pt_regs *regs)
{
	struct zfb_bp_child *bc = bp->overflow_handler_context;

	(void)data;
	if (!bc || xchg(&bc->hit, 1) != 0)
		return;

	bc->target_uid = (__u32)regs->regs[1];
	bc->orig_lr = regs->regs[30];

	kref_get(&bc->ref);
	init_task_work(&bc->hit_work, zfb_child_hit_bp_work);
	if (task_work_add(current, &bc->hit_work, TWA_RESUME) != 0)
		kref_put(&bc->ref, zfb_bp_child_free);
}

static void zfb_child_arm_bp_work(struct callback_head *work)
{
	struct zfb_bp_child *bc =
		container_of(work, struct zfb_bp_child, arm_work);
	struct perf_event_attr attr;
	struct perf_event *bp;
	unsigned long flags;
	bool cancelled;
	bool drop_list_ref = false;

	spin_lock_irqsave(&zfb_lock, flags);
	cancelled = bc->cancelled || READ_ONCE(bc->sess->closed);
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (cancelled || (current->flags & PF_EXITING)) {
		spin_lock_irqsave(&zfb_lock, flags);
		if (!list_empty(&bc->node)) {
			list_del_init(&bc->node);
			if (zfb_bp_child_count > 0)
				WRITE_ONCE(zfb_bp_child_count, zfb_bp_child_count - 1);
			drop_list_ref = true;
		}
		spin_unlock_irqrestore(&zfb_lock, flags);
		if (drop_list_ref)
			kref_put(&bc->ref, zfb_bp_child_free);
		kref_put(&bc->ref, zfb_bp_child_free);
		return;
	}

	hw_breakpoint_init(&attr);
	attr.bp_addr = bc->zcfg->specialize_addr;
	attr.bp_len = HW_BREAKPOINT_LEN_4;
	attr.bp_type = HW_BREAKPOINT_X;
	attr.disabled = 0;
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;

	bp = register_user_hw_breakpoint(&attr, zfb_bp_overflow_handler,
					 bc, current);
	if (IS_ERR(bp)) {
		spin_lock_irqsave(&zfb_lock, flags);
		bc->cancelled = true;
		if (!list_empty(&bc->node)) {
			list_del_init(&bc->node);
			if (zfb_bp_child_count > 0)
				WRITE_ONCE(zfb_bp_child_count, zfb_bp_child_count - 1);
			drop_list_ref = true;
		}
		spin_unlock_irqrestore(&zfb_lock, flags);
		if (drop_list_ref)
			kref_put(&bc->ref, zfb_bp_child_free);
		kref_put(&bc->ref, zfb_bp_child_free);
		return;
	}

	spin_lock_irqsave(&zfb_lock, flags);
	if (bc->cancelled || READ_ONCE(bc->sess->closed)) {
		bc->cancelled = true;
		if (!list_empty(&bc->node)) {
			list_del_init(&bc->node);
			if (zfb_bp_child_count > 0)
				WRITE_ONCE(zfb_bp_child_count, zfb_bp_child_count - 1);
			drop_list_ref = true;
		}
		spin_unlock_irqrestore(&zfb_lock, flags);
		unregister_hw_breakpoint(bp);
		if (drop_list_ref)
			kref_put(&bc->ref, zfb_bp_child_free);
		kref_put(&bc->ref, zfb_bp_child_free);
		return;
	}
	WRITE_ONCE(bc->bp, bp);
	spin_unlock_irqrestore(&zfb_lock, flags);

	kref_put(&bc->ref, zfb_bp_child_free);
}
#else
static void zfb_cancel_tgid_records(__u32 tgid)
{
	(void)tgid;
}
#endif

static void zfb_on_exec(void *data, struct task_struct *p, pid_t old_pid,
			struct linux_binprm *bprm)
{
	struct zfb_session *sess;
	struct task_struct *parent;
	unsigned long flags;
	__u32 ppid, tgid;

	(void)data;
	(void)old_pid;

	if (likely(READ_ONCE(zfb_exec_watchers_fast) == 0 &&
		   READ_ONCE(zfb_bp_child_count) == 0 &&
		   READ_ONCE(zfb_finish_count) == 0))
		return;
	if (task_active_pid_ns(p) != &init_pid_ns)
		return;

	tgid = (__u32)task_tgid_nr(p);
	if (tgid == 0)
		return;

	zfb_cancel_tgid_records(tgid);

	if (likely(READ_ONCE(zfb_exec_watchers_fast) == 0))
		return;
	if (!bprm || !bprm->filename)
		return;
	if (!zfb_is_zygote64_path(bprm->filename))
		return;

	rcu_read_lock();
	parent = rcu_dereference(p->real_parent);
	ppid = parent ? (__u32)task_tgid_nr(parent) : 0;
	rcu_read_unlock();
	if (ppid != 1)
		return;

	spin_lock_irqsave(&zfb_lock, flags);
	zfb_exec_pid_add_locked(tgid);
	list_for_each_entry(sess, &zfb_sessions, node) {
		if (!sess->watch_zygote_exec)
			continue;
		zfb_ring_push(&sess->ring, ZFB_EV_ZYGOTE_EXEC, tgid);
		wake_up_interruptible(&sess->wq);
	}
	spin_unlock_irqrestore(&zfb_lock, flags);
}

static void zfb_on_exit(void *data, struct task_struct *p)
{
	struct zfb_session *sess;
	unsigned long flags;
	__u32 tgid, ev_code;

	(void)data;

	if (likely(READ_ONCE(zfb_exec_watchers_fast) == 0 &&
		   READ_ONCE(zfb_bp_child_count) == 0 &&
		   READ_ONCE(zfb_finish_count) == 0))
		return;
	if (!p || !p->signal || atomic_read(&p->signal->live) != 0)
		return;
	if (task_active_pid_ns(p) != &init_pid_ns)
		return;

	tgid = (__u32)task_tgid_nr(p);
	if (tgid == 0)
		return;

	zfb_cancel_tgid_records(tgid);

	if (likely(READ_ONCE(zfb_exec_watchers_fast) == 0))
		return;
	if (likely(!zfb_fast_exec_pid_tracked(tgid)))
		return;

	ev_code = ZFB_EV_ZYGOTE_EXIT | (((__u32)(p->exit_code & 0xffff)) << 16);

	spin_lock_irqsave(&zfb_lock, flags);
	if (zfb_exec_pid_del_locked(tgid)) {
		list_for_each_entry(sess, &zfb_sessions, node) {
			if (!sess->watch_zygote_exec)
				continue;
			zfb_ring_push(&sess->ring, ev_code, tgid);
			wake_up_interruptible(&sess->wq);
		}
	}
	spin_unlock_irqrestore(&zfb_lock, flags);
}

static void zfb_on_fork(void *data, struct task_struct *parent,
			struct task_struct *child)
{
	struct zfb_session *sess;
	unsigned long flags;
	__u32 parent_pid, parent_tgid, child_pid, child_tgid;

	(void)data;

	if (child->tgid == parent->tgid)
		return;
	if (task_active_pid_ns(parent) != &init_pid_ns)
		return;

	parent_pid = (__u32)task_pid_nr(parent);
	parent_tgid = (__u32)task_tgid_nr(parent);
	if (likely(!zfb_fast_pid_watched(parent_pid, parent_tgid)))
		return;

	child_pid = (__u32)task_pid_nr(child);
	child_tgid = (__u32)task_tgid_nr(child);

	spin_lock_irqsave(&zfb_lock, flags);
	list_for_each_entry(sess, &zfb_sessions, node) {
		struct zfb_zygote_cfg *zcfg;
		struct zfb_waiter *w;

		if (!zfb_ring_should_intercept(&sess->ring, parent_pid,
					       parent_tgid, child_pid,
					       child_tgid))
			continue;

#if defined(CONFIG_HAVE_HW_BREAKPOINT) && defined(CONFIG_ARM64)
		zcfg = zfb_find_zcfg_locked(sess, parent_tgid);
		if (zcfg && zcfg->specialize_addr != 0) {
			struct zfb_bp_child *bc = kzalloc(sizeof(*bc), GFP_ATOMIC);

			if (bc) {
				kref_init(&bc->ref);
				kref_get(&bc->ref); /* list + arm_work */
				kref_get(&sess->ref);
				kref_get(&zcfg->ref);
				bc->sess = sess;
				bc->zcfg = zcfg;
				bc->tgid = child_tgid;
				INIT_LIST_HEAD(&bc->node);
				INIT_LIST_HEAD(&bc->dead_node);
				init_task_work(&bc->arm_work, zfb_child_arm_bp_work);
				if (task_work_add(child, &bc->arm_work, TWA_RESUME) == 0) {
					list_add_tail(&bc->node, &zfb_bp_children);
					WRITE_ONCE(zfb_bp_child_count, zfb_bp_child_count + 1);
					break;
				}
				kref_put(&zcfg->ref, zfb_zcfg_release);
				kref_put(&sess->ref, zfb_session_release);
				kfree(bc);
			}
		}
#else
		(void)zcfg;
#endif

		if (zfb_ring_pending(&sess->ring) >= ZFB_RING_CAP) {
			sess->ring.dropped++;
			continue;
		}
		w = kzalloc(sizeof(*w), GFP_ATOMIC);
		if (!w) {
			sess->ring.dropped++;
			continue;
		}

		w->pid = child_pid;
		w->released = false;
		kref_init(&w->ref);
		kref_get(&w->ref);
		init_waitqueue_head(&w->wq);
		INIT_LIST_HEAD(&w->node);
		INIT_LIST_HEAD(&w->wake_node);
		init_task_work(&w->work, zfb_child_pause_work);

		if (task_work_add(child, &w->work, TWA_RESUME) == 0) {
			list_add_tail(&w->node, &sess->waiters);
			zfb_ring_push(&sess->ring, parent_tgid, child_pid);
			wake_up_interruptible(&sess->wq);
			break;
		}
		kfree(w);
		sess->ring.dropped++;
	}
	spin_unlock_irqrestore(&zfb_lock, flags);
}

static int zfb_resume_session_pid(struct zfb_session *sess, __u32 pid_nr)
{
	struct zfb_waiter *w, *tmp;
	LIST_HEAD(to_wake);
	unsigned long flags;

	if (pid_nr == 0)
		return -EINVAL;

	spin_lock_irqsave(&zfb_lock, flags);
	list_for_each_entry_safe(w, tmp, &sess->waiters, node) {
		if (w->pid == pid_nr) {
			list_del_init(&w->node);
			WRITE_ONCE(w->released, true);
			list_add_tail(&w->wake_node, &to_wake);
		}
	}
	spin_unlock_irqrestore(&zfb_lock, flags);

	list_for_each_entry_safe(w, tmp, &to_wake, wake_node) {
		list_del_init(&w->wake_node);
		wake_up_all(&w->wq);
		kref_put(&w->ref, zfb_waiter_free);
	}

	return 0;
}

static int zfb_ioctl_set_filter(struct zfb_session *sess, unsigned long arg)
{
	struct zfb_watch_cfg ucfg;
	struct zfb_zygote_cfg *zcfg, *old;
	unsigned long flags;
	int rc;

	if (copy_from_user(&ucfg, (void __user *)arg, sizeof(ucfg)))
		return -EFAULT;
	if (ucfg.pid == 0 || ucfg.specialize_addr == 0)
		return -EINVAL;

	zcfg = kzalloc(sizeof(*zcfg), GFP_KERNEL);
	if (!zcfg)
		return -ENOMEM;
	kref_init(&zcfg->ref);
	zcfg->pid = ucfg.pid;
	zcfg->flags = ucfg.flags & ~ZFB_CFG_BOOTSTRAP;
	zcfg->specialize_addr = ucfg.specialize_addr;

	spin_lock_irqsave(&zfb_lock, flags);
	rc = zfb_replace_zcfg_locked(sess, ucfg.pid, zcfg, &old);
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (rc != 0) {
		kref_put(&zcfg->ref, zfb_zcfg_release);
		return rc;
	}
	if (old)
		kref_put(&old->ref, zfb_zcfg_release);
	return 0;
}

static int zfb_ioctl_set_bootstrap(struct zfb_session *sess, unsigned long arg)
{
	struct zfb_bootstrap_cfg *ucfg;
	struct zfb_zygote_cfg *zcfg = NULL, *old = NULL;
	unsigned long flags;
	__u32 i;
	int ret = -EINVAL;

	ucfg = kzalloc(sizeof(*ucfg), GFP_KERNEL);
	if (!ucfg)
		return -ENOMEM;
	if (copy_from_user(ucfg, (void __user *)arg, sizeof(*ucfg))) {
		ret = -EFAULT;
		goto out_ucfg;
	}

	if (ucfg->pid == 0 || ucfg->specialize_addr == 0 ||
	    ucfg->img_size == 0 || ucfg->img_size > ZFB_MAX_IMG_SIZE ||
	    !PAGE_ALIGNED(ucfg->img_size) ||
	    ucfg->copy_size == 0 || ucfg->copy_size > ucfg->img_size ||
	    ucfg->rx_size > ucfg->img_size || !PAGE_ALIGNED(ucfg->rx_size) ||
	    (ucfg->ro_size > 0 &&
	     (!PAGE_ALIGNED(ucfg->ro_offset) || !PAGE_ALIGNED(ucfg->ro_size) ||
	      ucfg->ro_offset < ucfg->rx_size || ucfg->ro_offset > ucfg->img_size ||
	      ucfg->img_size - ucfg->ro_offset < ucfg->ro_size)) ||
	    ucfg->entry_off >= ucfg->rx_size ||
	    ucfg->entry_off >= ucfg->copy_size ||
	    ucfg->zygisk_entry_off >= ucfg->img_size ||
	    ucfg->desc_off < ucfg->rx_size ||
	    ucfg->desc_off > ucfg->img_size ||
	    ucfg->img_size - ucfg->desc_off < sizeof(struct zfb_child_desc) ||
	    (ucfg->ro_size > 0 &&
	     ucfg->desc_off < ucfg->ro_offset + ucfg->ro_size &&
	     ucfg->desc_off + sizeof(struct zfb_child_desc) > ucfg->ro_offset) ||
	    ucfg->reloc_count > ZFB_MAX_RELOCS ||
	    ucfg->mod_count > ZFB_MAX_MODS ||
	    ucfg->extra_fd_count > ZFB_MAX_EXTRA_FDS ||
	    ucfg->protected_count > ZFB_MAX_PROTECTED_UID ||
	    ucfg->root_count > ZFB_MAX_ROOT_UID ||
	    ucfg->no_denylist_count > ZFB_MAX_NO_DENYLIST_UID)
		goto out_ucfg;

	zcfg = kzalloc(sizeof(*zcfg), GFP_KERNEL);
	if (!zcfg) {
		ret = -ENOMEM;
		goto out_ucfg;
	}
	kref_init(&zcfg->ref);
	zcfg->pid = ucfg->pid;
	zcfg->flags = ucfg->flags | ZFB_CFG_BOOTSTRAP;
	zcfg->specialize_addr = ucfg->specialize_addr;
	zcfg->img_size = ucfg->img_size;
	zcfg->copy_size = ucfg->copy_size;
	zcfg->entry_off = ucfg->entry_off;
	zcfg->desc_off = ucfg->desc_off;
	zcfg->zygisk_entry_off = ucfg->zygisk_entry_off;
	zcfg->rx_size = ucfg->rx_size;
	zcfg->ro_offset = ucfg->ro_offset;
	zcfg->ro_size = ucfg->ro_size;
	zcfg->rw_offset = ucfg->rw_offset;
	zcfg->rw_size = ucfg->rw_size;
	zcfg->linker_mode = ucfg->linker_mode;
	zcfg->default_uid_flags = ucfg->default_uid_flags;
	zcfg->base_root_flags = ucfg->base_root_flags;
	zcfg->manager_appid = ucfg->manager_appid;
	zcfg->protected_count = ucfg->protected_count;
	zcfg->root_count = ucfg->root_count;
	zcfg->no_denylist_count = ucfg->no_denylist_count;
	memcpy(zcfg->magic, ucfg->magic, sizeof(zcfg->magic));
	zcfg->magic[sizeof(zcfg->magic) - 1] = '\0';
	memcpy(zcfg->protected_appids, ucfg->protected_appids,
	       sizeof(zcfg->protected_appids));
	memcpy(zcfg->root_appids, ucfg->root_appids,
	       sizeof(zcfg->root_appids));
	memcpy(zcfg->no_denylist_appids, ucfg->no_denylist_appids,
	       sizeof(zcfg->no_denylist_appids));

	if (ucfg->copy_size > 0) {
		zcfg->img_buf = kvmalloc((size_t)ucfg->copy_size, GFP_KERNEL);
		if (!zcfg->img_buf) {
			ret = -ENOMEM;
			goto err_zcfg;
		}
		if (copy_from_user(zcfg->img_buf,
				   (const void __user *)(uintptr_t)ucfg->img_user_ptr,
				   (size_t)ucfg->copy_size)) {
			ret = -EFAULT;
			goto err_zcfg;
		}
	}

	if (ucfg->reloc_count > 0) {
		size_t rsz = (size_t)ucfg->reloc_count * sizeof(*zcfg->relocs);

		zcfg->relocs = kvmalloc(rsz, GFP_KERNEL);
		if (!zcfg->relocs) {
			ret = -ENOMEM;
			goto err_zcfg;
		}
		if (copy_from_user(zcfg->relocs,
				   (const void __user *)(uintptr_t)ucfg->relocs_user_ptr,
				   rsz)) {
			ret = -EFAULT;
			goto err_zcfg;
		}
		for (i = 0; i < ucfg->reloc_count; i++) {
			if (zcfg->relocs[i].offset > ucfg->img_size - sizeof(u64)) {
				ret = -EINVAL;
				goto err_zcfg;
			}
		}
		zcfg->reloc_count = ucfg->reloc_count;
	}

	for (i = 0; i < ucfg->mod_count; i++) {
		struct file *f = fget(ucfg->mod_fds[i]);
		struct file *df = NULL;

		if (!f) {
			ret = -EBADF;
			goto err_zcfg;
		}
		if (ucfg->mod_dir_fds[i] >= 0) {
			df = fget(ucfg->mod_dir_fds[i]);
			if (!df) {
				fput(f);
				ret = -EBADF;
				goto err_zcfg;
			}
		}
		zcfg->mod_files[zcfg->mod_count] = f;
		zcfg->mod_dir_files[zcfg->mod_count] = df;
		memcpy(zcfg->mod_names[zcfg->mod_count], ucfg->mod_names[i],
		       sizeof(zcfg->mod_names[0]));
		zcfg->mod_names[zcfg->mod_count][sizeof(zcfg->mod_names[0]) - 1] = '\0';
		zcfg->mod_count++;
	}

	for (i = 0; i < ucfg->extra_fd_count; i++) {
		struct file *f = fget(ucfg->extra_fds[i]);

		if (!f) {
			ret = -EBADF;
			goto err_zcfg;
		}
		zcfg->extra_files[zcfg->extra_fd_count] = f;
		memcpy(zcfg->extra_tags[zcfg->extra_fd_count], ucfg->extra_tags[i],
		       sizeof(zcfg->extra_tags[0]));
		zcfg->extra_tags[zcfg->extra_fd_count][sizeof(zcfg->extra_tags[0]) - 1] = '\0';
		zcfg->extra_fd_count++;
	}

	spin_lock_irqsave(&zfb_lock, flags);
	ret = zfb_replace_zcfg_locked(sess, ucfg->pid, zcfg, &old);
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (ret != 0)
		goto err_zcfg;
	if (old)
		kref_put(&old->ref, zfb_zcfg_release);
	kfree(ucfg);
	return 0;

err_zcfg:
	kref_put(&zcfg->ref, zfb_zcfg_release);
out_ucfg:
	kfree(ucfg);
	return ret;
}

static int zfb_ioctl_set_active_uids(struct zfb_session *sess, unsigned long arg)
{
	struct zfb_uid_list req;
	unsigned long *tmp_bm = NULL;
	__u32 *ids = NULL;
	unsigned long flags;
	__u32 i;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (!req.enable) {
		spin_lock_irqsave(&zfb_lock, flags);
		WRITE_ONCE(sess->use_active_bitmap, false);
		spin_unlock_irqrestore(&zfb_lock, flags);
		return 0;
	}
	if (req.count > ZFB_MAX_ACTIVE_UIDS || !sess->active_bitmap)
		return -EINVAL;

	tmp_bm = bitmap_zalloc(ZFB_MAX_SKIP_APPID, GFP_KERNEL);
	if (!tmp_bm)
		return -ENOMEM;

	if (req.count > 0) {
		size_t bytes = (size_t)req.count * sizeof(__u32);

		ids = kvmalloc(bytes, GFP_KERNEL);
		if (!ids) {
			bitmap_free(tmp_bm);
			return -ENOMEM;
		}
		if (copy_from_user(ids, (const void __user *)(uintptr_t)req.appids_ptr, bytes)) {
			kvfree(ids);
			bitmap_free(tmp_bm);
			return -EFAULT;
		}
		for (i = 0; i < req.count; i++) {
			__u32 appid = ids[i] % 100000U;

			if (appid < ZFB_MAX_SKIP_APPID)
				__set_bit(appid, tmp_bm);
		}
		kvfree(ids);
	}

	spin_lock_irqsave(&zfb_lock, flags);
	bitmap_copy(sess->active_bitmap, tmp_bm, ZFB_MAX_SKIP_APPID);
	WRITE_ONCE(sess->use_active_bitmap, true);
	spin_unlock_irqrestore(&zfb_lock, flags);

	bitmap_free(tmp_bm);
	return 0;
}

static __poll_t zfb_poll(struct file *file, poll_table *wait)
{
	struct zfb_session *sess = file->private_data;
	unsigned long flags;
	__poll_t mask = 0;

	poll_wait(file, &sess->wq, wait);

	spin_lock_irqsave(&zfb_lock, flags);
	if (zfb_ring_pending(&sess->ring) > 0)
		mask |= EPOLLIN | EPOLLRDNORM;
	spin_unlock_irqrestore(&zfb_lock, flags);

	return mask;
}

static ssize_t zfb_read(struct file *file, char __user *buf, size_t count,
			loff_t *ppos)
{
	struct zfb_session *sess = file->private_data;
	struct zfb_event batch[16];
	size_t max_ev = count / sizeof(struct zfb_event);
	size_t got = 0;
	unsigned long flags;

	(void)ppos;

	if (max_ev == 0)
		return -EINVAL;
	if (max_ev > ARRAY_SIZE(batch))
		max_ev = ARRAY_SIZE(batch);

	spin_lock_irqsave(&zfb_lock, flags);
	while (got < max_ev && zfb_ring_pop(&sess->ring, &batch[got]))
		got++;
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (got == 0)
		return -EAGAIN;

	if (copy_to_user(buf, batch, got * sizeof(struct zfb_event))) {
		if (!sess->watch_zygote_exec) {
			while (got > 0)
				zfb_resume_session_pid(sess, batch[--got].child_pid);
		}
		return -EFAULT;
	}

	return (ssize_t)(got * sizeof(struct zfb_event));
}

static int zfb_set_zygote_exec_watch(struct zfb_session *sess, bool enable)
{
	unsigned long flags;

	mutex_lock(&zfb_reg_mutex);
	if (enable) {
		if (!sess->watch_zygote_exec) {
			spin_lock_irqsave(&zfb_lock, flags);
			sess->watch_zygote_exec = true;
			spin_unlock_irqrestore(&zfb_lock, flags);
			zfb_exec_watchers++;
			WRITE_ONCE(zfb_exec_watchers_fast, zfb_exec_watchers);
		}
	} else if (sess->watch_zygote_exec) {
		spin_lock_irqsave(&zfb_lock, flags);
		sess->watch_zygote_exec = false;
		if (zfb_exec_watchers <= 1)
			zfb_exec_pid_clear_locked();
		spin_unlock_irqrestore(&zfb_lock, flags);
		if (zfb_exec_watchers > 0) {
			zfb_exec_watchers--;
			WRITE_ONCE(zfb_exec_watchers_fast, zfb_exec_watchers);
		}
	}
	mutex_unlock(&zfb_reg_mutex);
	return 0;
}

static long zfb_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct zfb_session *sess = file->private_data;
	unsigned long flags;
	__u32 val = 0;
	struct zfb_stats st;
	struct zfb_zygote_cfg *old;
	int ret;

	switch (cmd) {
	case ZFB_IOC_WATCH_PID:
		if (copy_from_user(&val, (void __user *)arg, sizeof(val)))
			return -EFAULT;
		spin_lock_irqsave(&zfb_lock, flags);
		ret = zfb_ring_watch(&sess->ring, val);
		if (ret == 0)
			zfb_rebuild_fast_watch_locked();
		spin_unlock_irqrestore(&zfb_lock, flags);
		return ret;

	case ZFB_IOC_UNWATCH_PID:
		if (copy_from_user(&val, (void __user *)arg, sizeof(val)))
			return -EFAULT;
		spin_lock_irqsave(&zfb_lock, flags);
		ret = zfb_ring_unwatch(&sess->ring, val);
		(void)zfb_replace_zcfg_locked(sess, val, NULL, &old);
		if (ret == 0)
			zfb_rebuild_fast_watch_locked();
		spin_unlock_irqrestore(&zfb_lock, flags);
		if (old)
			kref_put(&old->ref, zfb_zcfg_release);
		return ret;

	case ZFB_IOC_GET_STATS:
		spin_lock_irqsave(&zfb_lock, flags);
		zfb_ring_fill_stats(&sess->ring, &st);
		spin_unlock_irqrestore(&zfb_lock, flags);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;

	case ZFB_IOC_RESUME_PID:
		if (copy_from_user(&val, (void __user *)arg, sizeof(val)))
			return -EFAULT;
		return zfb_resume_session_pid(sess, val);

	case ZFB_IOC_WATCH_ZYGOTE_EXEC:
		if (copy_from_user(&val, (void __user *)arg, sizeof(val)))
			return -EFAULT;
		return zfb_set_zygote_exec_watch(sess, val != 0);

	case ZFB_IOC_SET_FILTER:
		return zfb_ioctl_set_filter(sess, arg);

	case ZFB_IOC_SKIP_UID_ADD:
		if (copy_from_user(&val, (void __user *)arg, sizeof(val)))
			return -EFAULT;
		val %= 100000U;
		if (val >= ZFB_MAX_SKIP_APPID)
			return -EINVAL;
		spin_lock_irqsave(&zfb_lock, flags);
		if (sess->skip_bitmap)
			__set_bit(val, sess->skip_bitmap);
		spin_unlock_irqrestore(&zfb_lock, flags);
		return 0;

	case ZFB_IOC_SKIP_UID_DEL:
		if (copy_from_user(&val, (void __user *)arg, sizeof(val)))
			return -EFAULT;
		val %= 100000U;
		if (val >= ZFB_MAX_SKIP_APPID)
			return -EINVAL;
		spin_lock_irqsave(&zfb_lock, flags);
		if (sess->skip_bitmap)
			__clear_bit(val, sess->skip_bitmap);
		spin_unlock_irqrestore(&zfb_lock, flags);
		return 0;

	case ZFB_IOC_SKIP_UID_CLEAR:
		spin_lock_irqsave(&zfb_lock, flags);
		if (sess->skip_bitmap)
			bitmap_zero(sess->skip_bitmap, ZFB_MAX_SKIP_APPID);
		spin_unlock_irqrestore(&zfb_lock, flags);
		return 0;

	case ZFB_IOC_SET_BOOTSTRAP:
		return zfb_ioctl_set_bootstrap(sess, arg);

	case ZFB_IOC_SET_ACTIVE_UIDS:
		return zfb_ioctl_set_active_uids(sess, arg);

	default:
		return -ENOTTY;
	}
}

static int zfb_release(struct inode *inode, struct file *file)
{
	struct zfb_session *sess = file->private_data;
	struct zfb_waiter *w, *tmp;
	struct zfb_finish_rec *frec, *frec_tmp;
#if defined(CONFIG_HAVE_HW_BREAKPOINT) && defined(CONFIG_ARM64)
	struct zfb_bp_child *bc, *bc_tmp;
	LIST_HEAD(dead_bps);
#endif
	struct zfb_zygote_cfg *old_cfgs[ZFB_MAX_WATCHED];
	LIST_HEAD(to_wake);
	LIST_HEAD(dead_finishes);
	unsigned long flags;
	unsigned int i;
	bool last = false;
	bool was_exec = false;

	(void)inode;
	mutex_lock(&zfb_reg_mutex);

	spin_lock_irqsave(&zfb_lock, flags);
	WRITE_ONCE(sess->closed, true);
	WRITE_ONCE(sess->use_active_bitmap, false);
	was_exec = sess->watch_zygote_exec;
	sess->watch_zygote_exec = false;
	list_del(&sess->node);
	for (i = 0; i < ZFB_MAX_WATCHED; i++) {
		old_cfgs[i] = sess->zcfgs[i];
		sess->zcfgs[i] = NULL;
	}
	zfb_rebuild_fast_watch_locked();
	if (was_exec && zfb_exec_watchers <= 1)
		zfb_exec_pid_clear_locked();
#if defined(CONFIG_HAVE_HW_BREAKPOINT) && defined(CONFIG_ARM64)
	list_for_each_entry_safe(bc, bc_tmp, &zfb_bp_children, node) {
		if (bc->sess == sess) {
			bc->cancelled = true;
			list_del_init(&bc->node);
			if (zfb_bp_child_count > 0)
				WRITE_ONCE(zfb_bp_child_count, zfb_bp_child_count - 1);
			list_add_tail(&bc->dead_node, &dead_bps);
		}
	}
#endif
	list_for_each_entry_safe(w, tmp, &sess->waiters, node) {
		list_del_init(&w->node);
		WRITE_ONCE(w->released, true);
		list_add_tail(&w->wake_node, &to_wake);
	}
	list_for_each_entry_safe(frec, frec_tmp, &zfb_finish_recs, node) {
		if (frec->sess == sess) {
			list_del_init(&frec->node);
			if (zfb_finish_count > 0)
				WRITE_ONCE(zfb_finish_count, zfb_finish_count - 1);
			list_add_tail(&frec->node, &dead_finishes);
		}
	}
	spin_unlock_irqrestore(&zfb_lock, flags);

	list_for_each_entry_safe(frec, frec_tmp, &dead_finishes, node) {
		list_del_init(&frec->node);
		if (frec->zcfg)
			kref_put(&frec->zcfg->ref, zfb_zcfg_release);
		if (frec->sess)
			kref_put(&frec->sess->ref, zfb_session_release);
		kfree(frec);
	}

#if defined(CONFIG_HAVE_HW_BREAKPOINT) && defined(CONFIG_ARM64)
	list_for_each_entry_safe(bc, bc_tmp, &dead_bps, dead_node) {
		list_del_init(&bc->dead_node);
		INIT_WORK(&bc->cleanup_work, zfb_bp_cleanup_workfn);
		schedule_work(&bc->cleanup_work);
	}
#endif

	for (i = 0; i < ZFB_MAX_WATCHED; i++) {
		if (old_cfgs[i])
			kref_put(&old_cfgs[i]->ref, zfb_zcfg_release);
	}

	list_for_each_entry_safe(w, tmp, &to_wake, wake_node) {
		list_del_init(&w->wake_node);
		wake_up_all(&w->wq);
		kref_put(&w->ref, zfb_waiter_free);
	}

	if (was_exec && zfb_exec_watchers > 0) {
		zfb_exec_watchers--;
		WRITE_ONCE(zfb_exec_watchers_fast, zfb_exec_watchers);
	}
	if (zfb_active_sessions > 0) {
		zfb_active_sessions--;
		if (zfb_active_sessions == 0)
			last = true;
	}
	if (last) {
		unregister_trace_sched_process_fork(zfb_on_fork, NULL);
		unregister_trace_sched_process_exit(zfb_on_exit, NULL);
		unregister_trace_sched_process_exec(zfb_on_exec, NULL);
		tracepoint_synchronize_unregister();
	}

	mutex_unlock(&zfb_reg_mutex);

	kref_put(&sess->ref, zfb_session_release);
	return 0;
}

static const struct file_operations zfb_fops = {
	.poll = zfb_poll,
	.read = zfb_read,
	.unlocked_ioctl = zfb_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = compat_ptr_ioctl,
#endif
	.release = zfb_release,
	.llseek = noop_llseek,
};

static int zfb_cloak_ensure_hooks(void)
{
	int rc = 0;

	mutex_lock(&zfb_reg_mutex);
	if (!zfb_cloak_hooks_registered) {
		rc = register_trace_sched_process_exit(zfb_cloak_on_exit, NULL);
		if (rc == 0) {
			rc = register_trace_sched_process_exec(zfb_cloak_on_exec, NULL);
			if (rc == 0)
				zfb_cloak_hooks_registered = true;
			else {
				unregister_trace_sched_process_exit(zfb_cloak_on_exit, NULL);
				tracepoint_synchronize_unregister();
			}
		}
	}
	mutex_unlock(&zfb_reg_mutex);
	return rc;
}

/*
 * Append a kernel-verified range (e.g. ZFB_FINISH_KEEP_MAP loader image) to
 * current->mm's procfs cloak record via copy-on-write RCU replacement so
 * concurrent readers never observe partial mutations or an active_count dip.
 */
static void zfb_cloak_append_current_range(unsigned long start, unsigned long end)
{
	struct zfb_mm_cloak *cur, *fresh = NULL;
	LIST_HEAD(to_free);
	unsigned long flags;
	bool found = false;
	__u32 i;

	if (!current->mm || end <= start)
		return;
	if (zfb_cloak_ensure_hooks() != 0)
		return;

	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return;
	INIT_HLIST_NODE(&fresh->hnode);
	INIT_HLIST_NODE(&fresh->tgid_hnode);
	INIT_LIST_HEAD(&fresh->lnode);
	INIT_LIST_HEAD(&fresh->dead_node);
	INIT_WORK(&fresh->free_work, zfb_cloak_free_work);
	fresh->mm = current->mm;
	mmgrab(fresh->mm);
	fresh->tgid = (__u32)task_tgid_nr(current);
	fresh->active = true;

	spin_lock_irqsave(&zfb_cloak_lock, flags);
	list_for_each_entry(cur, &zfb_cloak_list, lnode) {
		if (cur->mm == current->mm) {
			bool dup = false;

			for (i = 0; i < cur->range_count; i++) {
				if (cur->ranges[i].start == start && cur->ranges[i].end == end) {
					dup = true;
					break;
				}
			}
			if (!dup && cur->range_count < ZFB_CLOAK_MAX_RANGES) {
				if (cur->range_count > 0)
					memcpy(fresh->ranges, cur->ranges,
					       cur->range_count * sizeof(fresh->ranges[0]));
				fresh->ranges[cur->range_count].start = start;
				fresh->ranges[cur->range_count].end = end;
				fresh->range_count = cur->range_count + 1;
				fresh->flags = cur->flags;
				fresh->token = cur->token;
				zfb_cloak_replace_locked(cur, fresh, &to_free);
				fresh = NULL;
			}
			found = true;
			break;
		}
	}
	if (!found && zfb_cloak_total_count < ZFB_MAX_CLOAK_RECS) {
		fresh->ranges[0].start = start;
		fresh->ranges[0].end = end;
		fresh->range_count = 1;
		fresh->flags = 0;
		fresh->token = 0;
		hash_add_rcu(zfb_cloak_ht, &fresh->hnode, (unsigned long)fresh->mm);
		hash_add_rcu(zfb_cloak_tgid_ht, &fresh->tgid_hnode, fresh->tgid);
		list_add_tail(&fresh->lnode, &zfb_cloak_list);
		WRITE_ONCE(zfb_cloak_total_count, zfb_cloak_total_count + 1);
		atomic_inc(&zfb_cloak_active_count);
		fresh = NULL;
	}
	spin_unlock_irqrestore(&zfb_cloak_lock, flags);

	zfb_cloak_retire_list(&to_free);
	if (fresh) {
		mmdrop(fresh->mm);
		kfree(fresh);
	}
}

static long zfb_handle_self_finish(u64 token, unsigned long mode,
				   unsigned long arg4, unsigned long arg5)
{
	struct zfb_finish_rec *rec = NULL, *cur, *tmp;
	struct zfb_cloak_range extra[ZFB_CLOAK_MAX_RANGES];
	unsigned long extra_cnt = 0;
	unsigned long flags;
	__u32 tgid;

	if (token == 0 || READ_ONCE(zfb_finish_count) == 0)
		return -ENOSYS;
	if (mode != ZFB_FINISH_KEEP_MAP) {
		if (arg4 != 0 || arg5 != 0)
			return -ENOSYS;
	} else if (arg4 != 0 || arg5 != 0) {
		if (arg4 == 0 || arg5 == 0 || arg5 > ZFB_CLOAK_MAX_RANGES)
			return -EINVAL;
		extra_cnt = arg5;
	}

	tgid = (__u32)task_tgid_nr(current);
	spin_lock_irqsave(&zfb_lock, flags);
	list_for_each_entry_safe(cur, tmp, &zfb_finish_recs, node) {
		if (cur->tgid == tgid && cur->token == token) {
			list_del_init(&cur->node);
			if (zfb_finish_count > 0)
				WRITE_ONCE(zfb_finish_count, zfb_finish_count - 1);
			rec = cur;
			break;
		}
	}
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (!rec)
		return -ENOSYS;

	if (mode == ZFB_FINISH_UNMAP_SKIP) {
		__u32 uid = rec->orig_uid;
		__u32 appid = uid % 100000U;

		if (uid >= 10000U && appid < ZFB_MAX_SKIP_APPID &&
		    !zfb_is_protected_appid(rec->zcfg, appid)) {
			spin_lock_irqsave(&zfb_lock, flags);
			if (rec->sess->skip_bitmap)
				__set_bit(appid, rec->sess->skip_bitmap);
			spin_unlock_irqrestore(&zfb_lock, flags);
		}
	}

	if (mode != ZFB_FINISH_KEEP_MAP) {
		vm_munmap(rec->mapped_base, rec->mapped_size);
#ifdef CONFIG_ARM64
		{
			struct pt_regs *regs = current_pt_regs();

			regs->pc = rec->orig_lr;
			regs->pstate &= ~(3UL << 10);
		}
#endif
	} else {
		if (rec->mapped_base && rec->mapped_size) {
			zfb_cloak_append_current_range(rec->mapped_base,
						       rec->mapped_base + rec->mapped_size);
		}
		if (extra_cnt > 0 &&
		    copy_from_user(extra, (const void __user *)arg4,
				   extra_cnt * sizeof(extra[0])) == 0) {
			unsigned long i;

			for (i = 0; i < extra_cnt; i++) {
				unsigned long s = (unsigned long)extra[i].start;
				unsigned long e = (unsigned long)extra[i].end;

				if (s < e && PAGE_ALIGNED(s) && PAGE_ALIGNED(e) &&
				    e <= TASK_SIZE)
					zfb_cloak_append_current_range(s, e);
			}
		}
	}

	kref_put(&rec->zcfg->ref, zfb_zcfg_release);
	kref_put(&rec->sess->ref, zfb_session_release);
	kfree(rec);
	return 0;
}

static long zfb_handle_map_cloak(unsigned long op, unsigned long arg3,
				 unsigned long arg4, unsigned long arg5)
{
	unsigned long flags;

	if (arg4 != 0 || arg5 != 0 || !current->mm)
		return -ENOSYS;

	if (op == ZFB_CLOAK_OP_ARM) {
		struct zfb_mm_cloak *rec, *cur;
		LIST_HEAD(to_free);
		u64 tok;
		bool replaced = false;
		int rc = 0;

		if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
		    !ns_capable_noaudit(&init_user_ns, CAP_SYS_ADMIN) || !arg3)
			return -ENOSYS;

		rc = zfb_cloak_ensure_hooks();
		if (rc)
			return rc;

		tok = get_random_u64();
		if (tok == 0)
			tok = 1;

		rec = kzalloc(sizeof(*rec), GFP_KERNEL);
		if (!rec)
			return -ENOMEM;
		INIT_HLIST_NODE(&rec->hnode);
		INIT_HLIST_NODE(&rec->tgid_hnode);
		INIT_LIST_HEAD(&rec->lnode);
		INIT_LIST_HEAD(&rec->dead_node);
		INIT_WORK(&rec->free_work, zfb_cloak_free_work);
		rec->mm = current->mm;
		mmgrab(rec->mm);
		rec->tgid = (__u32)task_tgid_nr(current);
		rec->token = tok;
		rec->active = false;

		if (copy_to_user((__u64 __user *)arg3, &tok, sizeof(tok))) {
			mmdrop(rec->mm);
			kfree(rec);
			return -EFAULT;
		}

		spin_lock_irqsave(&zfb_cloak_lock, flags);
		list_for_each_entry(cur, &zfb_cloak_list, lnode) {
			if (cur->mm == current->mm) {
				if (cur->range_count > 0 && cur->range_count <= ZFB_CLOAK_MAX_RANGES) {
					memcpy(rec->ranges, cur->ranges,
					       cur->range_count * sizeof(rec->ranges[0]));
					rec->range_count = cur->range_count;
					rec->flags = cur->flags;
					rec->active = cur->active;
				} else if (cur->flags != 0) {
					rec->flags = cur->flags;
					rec->active = cur->active;
				}
				zfb_cloak_replace_locked(cur, rec, &to_free);
				replaced = true;
				break;
			}
		}
		if (!replaced) {
			if (zfb_cloak_total_count < ZFB_MAX_CLOAK_RECS) {
				hash_add_rcu(zfb_cloak_ht, &rec->hnode, (unsigned long)rec->mm);
				hash_add_rcu(zfb_cloak_tgid_ht, &rec->tgid_hnode, rec->tgid);
				list_add_tail(&rec->lnode, &zfb_cloak_list);
				WRITE_ONCE(zfb_cloak_total_count, zfb_cloak_total_count + 1);
				if (rec->active)
					atomic_inc(&zfb_cloak_active_count);
			} else {
				spin_unlock_irqrestore(&zfb_cloak_lock, flags);
				mmdrop(rec->mm);
				kfree(rec);
				return -ENOSPC;
			}
		}
		spin_unlock_irqrestore(&zfb_cloak_lock, flags);

		zfb_cloak_retire_list(&to_free);
		return 0;
	}

	if (op == ZFB_CLOAK_OP_COMMIT) {
		struct zfb_cloak_commit req;
		struct zfb_mm_cloak *cur, *fresh;
		LIST_HEAD(to_free);
		bool matched = false;
		__u32 i, out_cnt = 0;

		/* Reject unprivileged / unarmed callers BEFORE copy_from_user so no -EFAULT oracle leaks. */
		if (!arg3 || READ_ONCE(zfb_cloak_total_count) == 0 ||
		    !zfb_cloak_has_armed_mm_rcu(current->mm))
			return -ENOSYS;
		if (copy_from_user(&req, (const void __user *)arg3, sizeof(req)))
			return -EFAULT;
		if (req.token == 0 || req.range_count > ZFB_CLOAK_MAX_RANGES)
			return -EINVAL;

		fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
		if (!fresh)
			return -ENOMEM;
		INIT_HLIST_NODE(&fresh->hnode);
		INIT_HLIST_NODE(&fresh->tgid_hnode);
		INIT_LIST_HEAD(&fresh->lnode);
		INIT_LIST_HEAD(&fresh->dead_node);
		INIT_WORK(&fresh->free_work, zfb_cloak_free_work);
		fresh->mm = current->mm;
		mmgrab(fresh->mm);
		fresh->tgid = (__u32)task_tgid_nr(current);

		spin_lock_irqsave(&zfb_cloak_lock, flags);
		list_for_each_entry(cur, &zfb_cloak_list, lnode) {
			if (cur->mm == current->mm && cur->token != 0 && cur->token == req.token) {
				out_cnt = cur->range_count;
				if (out_cnt > 0 && out_cnt <= ZFB_CLOAK_MAX_RANGES)
					memcpy(fresh->ranges, cur->ranges,
					       out_cnt * sizeof(fresh->ranges[0]));
				else
					out_cnt = 0;
				for (i = 0; i < req.range_count && out_cnt < ZFB_CLOAK_MAX_RANGES; i++) {
					unsigned long s = (unsigned long)req.ranges[i].start;
					unsigned long e = (unsigned long)req.ranges[i].end;
					__u32 j;
					bool dup = false;

					if (e <= s || !PAGE_ALIGNED(s) || !PAGE_ALIGNED(e) ||
					    e > TASK_SIZE)
						continue;
					for (j = 0; j < out_cnt; j++) {
						if (fresh->ranges[j].start == s &&
						    fresh->ranges[j].end == e) {
							dup = true;
							break;
						}
					}
					if (!dup) {
						fresh->ranges[out_cnt].start = s;
						fresh->ranges[out_cnt].end = e;
						out_cnt++;
					}
				}
				fresh->range_count = out_cnt;
				fresh->flags = cur->flags | (req.flags & ZFB_CLOAK_FLAG_COALESCE_RX);
				fresh->token = 0;
				fresh->active = cur->active || (out_cnt > 0) || (fresh->flags != 0);
				zfb_cloak_replace_locked(cur, fresh, &to_free);
				fresh = NULL;
				matched = true;
				break;
			}
		}
		spin_unlock_irqrestore(&zfb_cloak_lock, flags);

		zfb_cloak_retire_list(&to_free);
		if (fresh) {
			mmdrop(fresh->mm);
			kfree(fresh);
		}
		return matched ? 0 : -ENOSYS;
	}

	return -ENOSYS;
}

long zfb_try_prctl(int option, unsigned long arg2, unsigned long arg3,
		   unsigned long arg4, unsigned long arg5)
{
	struct zfb_session *sess;
	struct file *file;
	unsigned long flags;
	int fd;
	int rc;

	if (option == ZFB_PRCTL_SELF_FINISH)
		return zfb_handle_self_finish((u64)arg2, arg3, arg4, arg5);
	if (option == ZFB_PRCTL_MAP_CLOAK)
		return zfb_handle_map_cloak(arg2, arg3, arg4, arg5);
	if (option != ZFB_PRCTL_OPEN_FD)
		return -ENOSYS;
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -ENOSYS;
	if ((u64)arg2 != ZFB_MAGIC_LO || (u64)arg3 != ZFB_MAGIC_HI ||
	    arg4 != 0 || arg5 != 0)
		return -ENOSYS;
	if (!ns_capable_noaudit(&init_user_ns, CAP_SYS_ADMIN))
		return -ENOSYS;

	sess = kzalloc(sizeof(*sess), GFP_KERNEL);
	if (!sess)
		return -ENOMEM;
	sess->skip_bitmap = bitmap_zalloc(ZFB_MAX_SKIP_APPID, GFP_KERNEL);
	sess->active_bitmap = bitmap_zalloc(ZFB_MAX_SKIP_APPID, GFP_KERNEL);
	if (!sess->skip_bitmap || !sess->active_bitmap) {
		bitmap_free(sess->active_bitmap);
		bitmap_free(sess->skip_bitmap);
		kfree(sess);
		return -ENOMEM;
	}
	kref_init(&sess->ref);
	zfb_ring_init(&sess->ring);
	INIT_LIST_HEAD(&sess->node);
	INIT_LIST_HEAD(&sess->waiters);
	init_waitqueue_head(&sess->wq);

	mutex_lock(&zfb_reg_mutex);
	if (zfb_active_sessions == 0) {
		rc = register_trace_sched_process_exec(zfb_on_exec, NULL);
		if (rc)
			goto err_unlock;
		rc = register_trace_sched_process_exit(zfb_on_exit, NULL);
		if (rc) {
			unregister_trace_sched_process_exec(zfb_on_exec, NULL);
			tracepoint_synchronize_unregister();
			goto err_unlock;
		}
		rc = register_trace_sched_process_fork(zfb_on_fork, NULL);
		if (rc) {
			unregister_trace_sched_process_exit(zfb_on_exit, NULL);
			unregister_trace_sched_process_exec(zfb_on_exec, NULL);
			tracepoint_synchronize_unregister();
			goto err_unlock;
		}
	}

	fd = get_unused_fd_flags(O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) {
		rc = fd;
		goto err_unreg;
	}
	file = anon_inode_getfile("[eventfd]", &zfb_fops, sess,
				  O_CLOEXEC | O_NONBLOCK);
	if (IS_ERR(file)) {
		put_unused_fd(fd);
		rc = PTR_ERR(file);
		goto err_unreg;
	}

	spin_lock_irqsave(&zfb_lock, flags);
	list_add_tail(&sess->node, &zfb_sessions);
	spin_unlock_irqrestore(&zfb_lock, flags);
	zfb_active_sessions++;
	fd_install(fd, file);
	mutex_unlock(&zfb_reg_mutex);

	return fd;

err_unreg:
	if (zfb_active_sessions == 0) {
		unregister_trace_sched_process_fork(zfb_on_fork, NULL);
		unregister_trace_sched_process_exit(zfb_on_exit, NULL);
		unregister_trace_sched_process_exec(zfb_on_exec, NULL);
		tracepoint_synchronize_unregister();
	}
err_unlock:
	mutex_unlock(&zfb_reg_mutex);
	bitmap_free(sess->active_bitmap);
	bitmap_free(sess->skip_bitmap);
	kfree(sess);
	return rc;
}
