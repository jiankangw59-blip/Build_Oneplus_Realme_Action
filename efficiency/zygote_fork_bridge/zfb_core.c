// SPDX-License-Identifier: GPL-2.0
/*
 * Built-in Zygote fork notification bridge (zero LKM, zero /dev or /proc nodes).
 *
 * Watches explicit Zygote TGIDs in init_pid_ns via the standard
 * sched_process_fork tracepoint, holds newly forked child processes (never
 * CLONE_THREAD clones, never the parent Zygote) in kernel task_work prior to
 * first userspace return without injecting POSIX SIGSTOP/SIGCONT or extra
 * SIGCHLD notifications, and delivers child PIDs to the authorized root daemon
 * over an anonymous inode fd.
 */

#include <linux/anon_inodes.h>
#include <linux/binfmts.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/poll.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/seqlock.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <trace/events/sched.h>

#include "zfb_core.h"
#include "zfb_ring.h"

#define ZFB_PAUSE_TIMEOUT_MS 5000U

struct zfb_waiter {
	struct callback_head work;
	struct list_head node;      /* linked on sess->waiters under zfb_lock */
	struct list_head wake_node; /* local batch list outside zfb_lock */
	wait_queue_head_t wq;
	struct kref ref;
	__u32 pid;
	bool released;
};

struct zfb_session {
	struct list_head node;
	struct list_head waiters;
	wait_queue_head_t wq;
	struct zfb_ring ring;
	bool watch_zygote_exec;
};

#define ZFB_FAST_WATCH_MAX (ZFB_MAX_WATCHED * 2)

static DEFINE_MUTEX(zfb_reg_mutex);
static DEFINE_SPINLOCK(zfb_lock);
static LIST_HEAD(zfb_sessions);
static unsigned int zfb_active_sessions;
static unsigned int zfb_exec_watchers;
static unsigned int zfb_exec_watchers_fast;
static seqcount_t zfb_fast_seq = SEQCNT_ZERO(zfb_fast_seq);
static __u32 zfb_fast_pids[ZFB_FAST_WATCH_MAX];
static unsigned int zfb_fast_count;
static bool zfb_fast_overflow;
static seqcount_t zfb_exec_seq = SEQCNT_ZERO(zfb_exec_seq);
static __u32 zfb_exec_pids[ZFB_MAX_WATCHED];
static unsigned int zfb_exec_pid_count;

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
		/* Rotate oldest slot so long-lived sessions never get stuck on dead PIDs. */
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

static void zfb_on_exec(void *data, struct task_struct *p, pid_t old_pid,
			struct linux_binprm *bprm)
{
	struct zfb_session *sess;
	struct task_struct *parent;
	unsigned long flags;
	__u32 ppid, tgid;

	(void)data;
	(void)old_pid;

	if (likely(READ_ONCE(zfb_exec_watchers_fast) == 0))
		return;
	if (!bprm || !bprm->filename)
		return;
	if (!zfb_is_zygote64_path(bprm->filename))
		return;
	if (task_active_pid_ns(p) != &init_pid_ns)
		return;

	rcu_read_lock();
	parent = rcu_dereference(p->real_parent);
	ppid = parent ? (__u32)task_tgid_nr(parent) : 0;
	rcu_read_unlock();
	if (ppid != 1)
		return;

	tgid = (__u32)task_tgid_nr(p);
	if (tgid == 0)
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

	if (likely(READ_ONCE(zfb_exec_watchers_fast) == 0))
		return;
	if (p->pid != p->tgid)
		return;
	if (task_active_pid_ns(p) != &init_pid_ns)
		return;

	tgid = (__u32)task_tgid_nr(p);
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

static void zfb_on_fork(void *data, struct task_struct *parent,
			struct task_struct *child)
{
	struct zfb_session *sess;
	struct zfb_waiter *w = NULL;
	unsigned long flags;
	__u32 parent_pid, parent_tgid, child_pid, child_tgid;

	/* Fast path: ignore CLONE_THREAD threads and non-init PID namespaces. */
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

	/* trace_sched_process_fork runs inside __DO_TRACE() with preemption disabled. */
	w = kzalloc(sizeof(*w), GFP_ATOMIC);

	spin_lock_irqsave(&zfb_lock, flags);
	list_for_each_entry(sess, &zfb_sessions, node) {
		if (!zfb_ring_should_intercept(&sess->ring, parent_pid,
					       parent_tgid, child_pid,
					       child_tgid))
			continue;

		if (zfb_ring_pending(&sess->ring) >= ZFB_RING_CAP) {
			sess->ring.dropped++;
			continue;
		}
		if (!w) {
			sess->ring.dropped++;
			continue;
		}

		w->pid = child_pid;
		w->released = false;
		kref_init(&w->ref);
		kref_get(&w->ref); /* 1 ref for sess->waiters, 1 ref for task_work */
		init_waitqueue_head(&w->wq);
		INIT_LIST_HEAD(&w->node);
		INIT_LIST_HEAD(&w->wake_node);
		init_task_work(&w->work, zfb_child_pause_work);

		/*
		 * Queue task_work before wake_up_new_task() runs in
		 * kernel_clone(), so the child waits cleanly in kernel mode
		 * before its first userspace instruction while parent Zygote
		 * stays completely untouched (TracerPid == 0, no extra SIGCHLD).
		 */
		if (task_work_add(child, &w->work, TWA_RESUME) == 0) {
			list_add_tail(&w->node, &sess->waiters);
			zfb_ring_push(&sess->ring, parent_tgid, child_pid);
			w = NULL;
			wake_up_interruptible(&sess->wq);
			break;
		} else {
			sess->ring.dropped++;
			continue;
		}
	}
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (w)
		kfree(w);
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
		/* Best-effort wake any children whose events could not be copied. */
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
	bool unreg = false;
	int rc = 0;

	mutex_lock(&zfb_reg_mutex);
	if (enable) {
		if (!sess->watch_zygote_exec) {
			if (zfb_exec_watchers == 0) {
				rc = register_trace_sched_process_exec(zfb_on_exec, NULL);
				if (rc) {
					mutex_unlock(&zfb_reg_mutex);
					return rc;
				}
				rc = register_trace_sched_process_exit(zfb_on_exit, NULL);
				if (rc) {
					unregister_trace_sched_process_exec(zfb_on_exec, NULL);
					tracepoint_synchronize_unregister();
					mutex_unlock(&zfb_reg_mutex);
					return rc;
				}
			}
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
			if (zfb_exec_watchers == 0)
				unreg = true;
		}
		if (unreg) {
			unregister_trace_sched_process_exit(zfb_on_exit, NULL);
			unregister_trace_sched_process_exec(zfb_on_exec, NULL);
			tracepoint_synchronize_unregister();
		}
	}
	mutex_unlock(&zfb_reg_mutex);
	return 0;
}

static long zfb_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct zfb_session *sess = file->private_data;
	unsigned long flags;
	__u32 pid = 0;
	struct zfb_stats st;
	int ret;

	switch (cmd) {
	case ZFB_IOC_WATCH_PID:
		if (copy_from_user(&pid, (void __user *)arg, sizeof(pid)))
			return -EFAULT;
		spin_lock_irqsave(&zfb_lock, flags);
		ret = zfb_ring_watch(&sess->ring, pid);
		if (ret == 0)
			zfb_rebuild_fast_watch_locked();
		spin_unlock_irqrestore(&zfb_lock, flags);
		return ret;

	case ZFB_IOC_UNWATCH_PID:
		if (copy_from_user(&pid, (void __user *)arg, sizeof(pid)))
			return -EFAULT;
		spin_lock_irqsave(&zfb_lock, flags);
		ret = zfb_ring_unwatch(&sess->ring, pid);
		if (ret == 0)
			zfb_rebuild_fast_watch_locked();
		spin_unlock_irqrestore(&zfb_lock, flags);
		return ret;

	case ZFB_IOC_GET_STATS:
		spin_lock_irqsave(&zfb_lock, flags);
		zfb_ring_fill_stats(&sess->ring, &st);
		spin_unlock_irqrestore(&zfb_lock, flags);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;

	case ZFB_IOC_RESUME_PID:
		if (copy_from_user(&pid, (void __user *)arg, sizeof(pid)))
			return -EFAULT;
		return zfb_resume_session_pid(sess, pid);

	case ZFB_IOC_WATCH_ZYGOTE_EXEC:
		if (copy_from_user(&pid, (void __user *)arg, sizeof(pid)))
			return -EFAULT;
		return zfb_set_zygote_exec_watch(sess, pid != 0);

	default:
		return -ENOTTY;
	}
}

static int zfb_release(struct inode *inode, struct file *file)
{
	struct zfb_session *sess = file->private_data;
	struct zfb_waiter *w, *tmp;
	LIST_HEAD(to_wake);
	unsigned long flags;
	bool last = false;
	bool was_exec = false;
	bool unreg_exec = false;

	mutex_lock(&zfb_reg_mutex);

	spin_lock_irqsave(&zfb_lock, flags);
	was_exec = sess->watch_zygote_exec;
	sess->watch_zygote_exec = false;
	list_del(&sess->node);
	zfb_rebuild_fast_watch_locked();
	if (was_exec && zfb_exec_watchers <= 1)
		zfb_exec_pid_clear_locked();
	list_for_each_entry_safe(w, tmp, &sess->waiters, node) {
		list_del_init(&w->node);
		WRITE_ONCE(w->released, true);
		list_add_tail(&w->wake_node, &to_wake);
	}
	spin_unlock_irqrestore(&zfb_lock, flags);

	/* Wake paused children immediately before waiting for tracepoint RCU grace period. */
	list_for_each_entry_safe(w, tmp, &to_wake, wake_node) {
		list_del_init(&w->wake_node);
		wake_up_all(&w->wq);
		kref_put(&w->ref, zfb_waiter_free);
	}

	if (was_exec && zfb_exec_watchers > 0) {
		zfb_exec_watchers--;
		WRITE_ONCE(zfb_exec_watchers_fast, zfb_exec_watchers);
		if (zfb_exec_watchers == 0)
			unreg_exec = true;
	}
	if (zfb_active_sessions > 0) {
		zfb_active_sessions--;
		if (zfb_active_sessions == 0)
			last = true;
	}
	if (unreg_exec) {
		unregister_trace_sched_process_exit(zfb_on_exit, NULL);
		unregister_trace_sched_process_exec(zfb_on_exec, NULL);
	}
	if (last)
		unregister_trace_sched_process_fork(zfb_on_fork, NULL);
	if (unreg_exec || last)
		tracepoint_synchronize_unregister();

	mutex_unlock(&zfb_reg_mutex);

	kfree(sess);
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

long zfb_try_prctl(int option, unsigned long arg2, unsigned long arg3,
		   unsigned long arg4, unsigned long arg5)
{
	struct zfb_session *sess;
	unsigned long flags;
	int fd;
	int rc;

	if (option != ZFB_PRCTL_OPEN_FD)
		return -ENOSYS;
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -ENOSYS;
	if ((u64)arg2 != ZFB_MAGIC_LO || (u64)arg3 != ZFB_MAGIC_HI ||
	    arg4 != 0 || arg5 != 0)
		return -ENOSYS;
	if (!capable(CAP_SYS_ADMIN))
		return -ENOSYS;

	sess = kzalloc(sizeof(*sess), GFP_KERNEL);
	if (!sess)
		return -ENOMEM;
	zfb_ring_init(&sess->ring);
	INIT_LIST_HEAD(&sess->node);
	INIT_LIST_HEAD(&sess->waiters);
	init_waitqueue_head(&sess->wq);

	mutex_lock(&zfb_reg_mutex);
	if (zfb_active_sessions == 0) {
		rc = register_trace_sched_process_fork(zfb_on_fork, NULL);
		if (rc) {
			mutex_unlock(&zfb_reg_mutex);
			kfree(sess);
			return rc;
		}
	}

	fd = anon_inode_getfd("[eventfd]", &zfb_fops, sess,
			      O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) {
		if (zfb_active_sessions == 0) {
			unregister_trace_sched_process_fork(zfb_on_fork, NULL);
			tracepoint_synchronize_unregister();
		}
		mutex_unlock(&zfb_reg_mutex);
		kfree(sess);
		return fd;
	}

	spin_lock_irqsave(&zfb_lock, flags);
	list_add_tail(&sess->node, &zfb_sessions);
	spin_unlock_irqrestore(&zfb_lock, flags);
	zfb_active_sessions++;
	mutex_unlock(&zfb_reg_mutex);

	return fd;
}
