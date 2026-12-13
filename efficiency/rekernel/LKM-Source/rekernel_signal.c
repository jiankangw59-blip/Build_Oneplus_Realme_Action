/*
 * Copyright (c) Sakion Team. All rights reserved.
 *
 * File name: rekernel_signal.c
 * Description: Re:Kernel signal hook. Emits an event when a fatal signal is
 *              delivered to a frozen task, via the android_vh_do_send_sig_info
 *              vendor hook.
 */
#include <linux/signal.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <trace/hooks/signal.h>
#include "rekernel_internal.h"

#define REKERNEL_SIG_RING_SIZE 16

struct rekernel_sig_event {
	int sig;
	pid_t killer_pid;
	uid_t killer_uid;
	pid_t dst_pid;
	uid_t dst_uid;
};

static DEFINE_SPINLOCK(rekernel_sig_lock);
static struct rekernel_sig_event rekernel_sig_ring[REKERNEL_SIG_RING_SIZE];
static unsigned int rekernel_sig_head;
static unsigned int rekernel_sig_tail;

static void rekernel_sig_workfn(struct work_struct *work)
{
	struct rekernel_sig_event ev;
	unsigned long flags;

	for (;;) {
		spin_lock_irqsave(&rekernel_sig_lock, flags);
		if (rekernel_sig_head == rekernel_sig_tail) {
			spin_unlock_irqrestore(&rekernel_sig_lock, flags);
			break;
		}
		ev = rekernel_sig_ring[rekernel_sig_tail & (REKERNEL_SIG_RING_SIZE - 1)];
		rekernel_sig_tail++;
		spin_unlock_irqrestore(&rekernel_sig_lock, flags);

		if (rekernel_netlink_ready()) {
			char binder_kmsg[PACKET_SIZE];
			int len = scnprintf(binder_kmsg, sizeof(binder_kmsg),
				"type=Signal,signal=%d,killer_pid=%d,killer=%d,dst_pid=%d,dst=%d;",
				ev.sig, ev.killer_pid, ev.killer_uid, ev.dst_pid, ev.dst_uid);
			sendMessage(binder_kmsg, len);
		}
	}
}

static DECLARE_WORK(rekernel_sig_work, rekernel_sig_workfn);

static void line_signal(void *data, int sig, struct task_struct *killer, struct task_struct *dst)
{
	unsigned long flags;

	if (!dst || !killer)
		return;

	if (line_is_frozen(dst) &&
			(sig == SIGKILL
			|| sig == SIGTERM
			|| sig == SIGABRT
			|| sig == SIGQUIT)) {
#ifdef DEBUG
		pr_info("[Re-Kernel LKM] Process Signal! signal=%d\n", sig);
#endif
		if (!rekernel_netlink_ready())
			return;
		spin_lock_irqsave(&rekernel_sig_lock, flags);
		if (rekernel_sig_head - rekernel_sig_tail < REKERNEL_SIG_RING_SIZE) {
			struct rekernel_sig_event *ev =
				&rekernel_sig_ring[rekernel_sig_head & (REKERNEL_SIG_RING_SIZE - 1)];
			ev->sig = sig;
			ev->killer_pid = task_tgid_nr(killer);
			ev->killer_uid = task_uid(killer).val;
			ev->dst_pid = task_tgid_nr(dst);
			ev->dst_uid = task_uid(dst).val;
			rekernel_sig_head++;
			spin_unlock_irqrestore(&rekernel_sig_lock, flags);
			schedule_work(&rekernel_sig_work);
		} else {
			spin_unlock_irqrestore(&rekernel_sig_lock, flags);
		}
	}
}

int register_signal(void)
{
	int rc = LINE_SUCCESS;

	rc = register_trace_android_vh_do_send_sig_info(line_signal, NULL);
	if (rc != LINE_SUCCESS) {
		pr_err("register_trace_android_vh_do_send_sig_info failed, rc=%d\n", rc);
		return rc;
	}

	return LINE_SUCCESS;
}

void unregister_signal(void)
{
	unregister_trace_android_vh_do_send_sig_info(line_signal, NULL);
	cancel_work_sync(&rekernel_sig_work);
}
