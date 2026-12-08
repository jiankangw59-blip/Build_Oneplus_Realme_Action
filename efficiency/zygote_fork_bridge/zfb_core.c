// SPDX-License-Identifier: GPL-2.0
/*
 * Built-in Zygote fork notification bridge (zero LKM, zero /dev or /proc nodes).
 *
 * Watches explicit Zygote TGIDs via the standard sched_process_fork tracepoint,
 * pauses newly forked child processes (never CLONE_THREAD clones, never the
 * parent Zygote) with SIGSTOP prior to first userspace return, and delivers
 * child PIDs to the authorized root daemon over an anonymous inode fd.
 */

#include <linux/anon_inodes.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <trace/events/sched.h>

#include "zfb_core.h"
#include "zfb_ring.h"

struct zfb_session {
	struct list_head node;
	struct zfb_ring ring;
};

static DEFINE_MUTEX(zfb_reg_mutex);
static DEFINE_SPINLOCK(zfb_lock);
static LIST_HEAD(zfb_sessions);
static DECLARE_WAIT_QUEUE_HEAD(zfb_wq);
static unsigned int zfb_active_sessions;

static void zfb_on_fork(void *data, struct task_struct *parent,
			struct task_struct *child)
{
	struct zfb_session *sess;
	unsigned long flags;
	__u32 parent_pid, parent_tgid, child_pid, child_tgid;
	bool queued = false;

	/* Fast path: ignore CLONE_THREAD threads with zero lock contention. */
	if (child->tgid == parent->tgid)
		return;

	parent_pid = (__u32)task_pid_nr(parent);
	parent_tgid = (__u32)task_tgid_nr(parent);
	child_pid = (__u32)task_pid_nr(child);
	child_tgid = (__u32)task_tgid_nr(child);

	spin_lock_irqsave(&zfb_lock, flags);
	list_for_each_entry(sess, &zfb_sessions, node) {
		if (zfb_ring_should_intercept(&sess->ring, parent_pid,
					      parent_tgid, child_pid,
					      child_tgid)) {
			queued = zfb_ring_push(&sess->ring, parent_tgid,
					       child_pid);
			break;
		}
	}
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (queued) {
		/*
		 * Queue SIGSTOP before wake_up_new_task() runs in kernel_clone(),
		 * so the child pauses before its first userspace instruction while
		 * the parent Zygote continues untouched (TracerPid == 0).
		 */
		send_sig_info(SIGSTOP, SEND_SIG_PRIV, child);
		wake_up_interruptible(&zfb_wq);
	}
}

static void zfb_resume_pid(__u32 pid_nr)
{
	struct pid *pid;
	struct task_struct *task;

	if (pid_nr == 0)
		return;
	pid = find_get_pid((pid_t)pid_nr);
	if (!pid)
		return;
	task = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (task) {
		send_sig_info(SIGCONT, SEND_SIG_PRIV, task);
		put_task_struct(task);
	}
}

static __poll_t zfb_poll(struct file *file, poll_table *wait)
{
	struct zfb_session *sess = file->private_data;
	unsigned long flags;
	__poll_t mask = 0;

	poll_wait(file, &zfb_wq, wait);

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
		while (got > 0)
			zfb_resume_pid(batch[--got].child_pid);
		return -EFAULT;
	}

	return (ssize_t)(got * sizeof(struct zfb_event));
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
		spin_unlock_irqrestore(&zfb_lock, flags);
		return ret;

	case ZFB_IOC_UNWATCH_PID:
		if (copy_from_user(&pid, (void __user *)arg, sizeof(pid)))
			return -EFAULT;
		spin_lock_irqsave(&zfb_lock, flags);
		ret = zfb_ring_unwatch(&sess->ring, pid);
		spin_unlock_irqrestore(&zfb_lock, flags);
		return ret;

	case ZFB_IOC_GET_STATS:
		spin_lock_irqsave(&zfb_lock, flags);
		zfb_ring_fill_stats(&sess->ring, &st);
		spin_unlock_irqrestore(&zfb_lock, flags);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;

	default:
		return -ENOTTY;
	}
}

static int zfb_release(struct inode *inode, struct file *file)
{
	struct zfb_session *sess = file->private_data;
	struct zfb_event ev;
	unsigned long flags;
	bool last = false;

	mutex_lock(&zfb_reg_mutex);

	spin_lock_irqsave(&zfb_lock, flags);
	list_del(&sess->node);
	spin_unlock_irqrestore(&zfb_lock, flags);

	if (zfb_active_sessions > 0) {
		zfb_active_sessions--;
		if (zfb_active_sessions == 0)
			last = true;
	}
	if (last) {
		unregister_trace_sched_process_fork(zfb_on_fork, NULL);
		tracepoint_synchronize_unregister();
	}

	mutex_unlock(&zfb_reg_mutex);

	/* Safety net: resume any unconsumed stopped children so nothing can hang. */
	while (zfb_ring_pop(&sess->ring, &ev))
		zfb_resume_pid(ev.child_pid);

	kfree(sess);
	return 0;
}

static const struct file_operations zfb_fops = {
	.poll = zfb_poll,
	.read = zfb_read,
	.unlocked_ioctl = zfb_ioctl,
	.compat_ioctl = zfb_ioctl,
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
	if ((u64)arg2 != ZFB_MAGIC_LO || (u64)arg3 != ZFB_MAGIC_HI ||
	    arg4 != 0 || arg5 != 0)
		return -ENOSYS;
	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID) || !capable(CAP_SYS_ADMIN))
		return -ENOSYS;

	sess = kzalloc(sizeof(*sess), GFP_KERNEL);
	if (!sess)
		return -ENOMEM;
	zfb_ring_init(&sess->ring);
	INIT_LIST_HEAD(&sess->node);

	mutex_lock(&zfb_reg_mutex);
	if (zfb_active_sessions == 0) {
		rc = register_trace_sched_process_fork(zfb_on_fork, NULL);
		if (rc) {
			mutex_unlock(&zfb_reg_mutex);
			kfree(sess);
			return rc;
		}
	}

	fd = anon_inode_getfd("anon_inode", &zfb_fops, sess,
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
