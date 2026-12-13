// SPDX-License-Identifier: GPL-2.0
/*
 * Built-in per-caller priority UID scope filter.
 *
 * Enforces per-caller hidden UID visibility for getpriority(PRIO_USER),
 * setpriority(PRIO_USER), ioprio_get(IOPRIO_WHO_USER), and
 * ioprio_set(IOPRIO_WHO_USER) inside kernel space using an RCU-published
 * sorted table and a static-key zero-overhead fast path.
 *
 * Controlled exclusively by root (CAP_SYS_ADMIN) or Android system_server
 * (AID_SYSTEM == 1000 in init_user_ns) via a private prctl() entry with no
 * /dev, /proc, or /sys nodes.
 */

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cpumask.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/jump_label.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>

#include <linux/uid_scope.h>
#include "uid_scope_table.h"

struct uid_scope_snapshot {
	u32 caller_count;
	u32 total_targets;
	u64 generation;
	const struct uid_scope_caller_desc *callers;
	const u32 *targets;
	u8 body[];
};

DEFINE_STATIC_KEY_FALSE(uid_scope_active_key);

static DEFINE_MUTEX(uid_scope_write_lock);
static struct uid_scope_snapshot __rcu *uid_scope_current;
static DEFINE_PER_CPU(u64, uid_scope_hits);
static u64 uid_scope_generation;

static bool uid_scope_is_system_server_ctx(void)
{
	static const char expected[] = "u:r:system_server:s0";
	const u32 expected_len = sizeof(expected) - 1;
	u32 secid = 0;
	char *secctx = NULL;
	u32 seclen = 0;
	bool match = false;

	security_current_getsecid_subj(&secid);
	if (!secid)
		return false;
	if (security_secid_to_secctx(secid, &secctx, &seclen) == 0 && secctx) {
		u32 cmp_len = seclen;

		/* SELinux security_sid_to_context() includes the trailing NUL in seclen. */
		if (cmp_len > 0 && secctx[cmp_len - 1] == '\0')
			cmp_len--;
		match = (cmp_len == expected_len &&
			 memcmp(secctx, expected, expected_len) == 0);
		security_release_secctx(secctx, seclen);
	}
	return match;
}

static bool uid_scope_is_authorized(void)
{
	const struct cred *cred = current_cred();
	char comm[TASK_COMM_LEN];

	if (uid_eq(cred->uid, GLOBAL_ROOT_UID) && capable(CAP_SYS_ADMIN))
		return true;

	if (current_user_ns() == &init_user_ns &&
	    from_kuid(&init_user_ns, cred->uid) == 1000U &&
	    from_kuid(&init_user_ns, cred->euid) == 1000U) {
		get_task_comm(comm, current->group_leader);
		if (strncmp(comm, "system_server", TASK_COMM_LEN) == 0 &&
		    uid_scope_is_system_server_ctx())
			return true;
	}

	return false;
}

bool __uid_scope_is_hidden(kuid_t caller_kuid, kuid_t target_kuid)
{
	struct uid_scope_snapshot *snap;
	u32 caller_uid;
	u32 target_uid;
	bool hidden = false;

	if (!uid_valid(caller_kuid) || !uid_valid(target_kuid) ||
	    uid_eq(caller_kuid, target_kuid))
		return false;

	caller_uid = from_kuid(&init_user_ns, caller_kuid);
	target_uid = from_kuid(&init_user_ns, target_kuid);
	if (caller_uid < UID_SCOPE_MIN_APP_UID ||
	    target_uid < UID_SCOPE_MIN_APP_UID)
		return false;

	rcu_read_lock();
	snap = rcu_dereference(uid_scope_current);
	if (likely(snap) &&
	    uid_scope_lookup_raw(snap->callers, snap->caller_count,
				 snap->targets, caller_uid, target_uid)) {
		this_cpu_inc(uid_scope_hits);
		hidden = true;
	}
	rcu_read_unlock();

	return hidden;
}

static long uid_scope_cmd_clear(void)
{
	struct uid_scope_snapshot *old;

	mutex_lock(&uid_scope_write_lock);
	old = rcu_dereference_protected(uid_scope_current,
					lockdep_is_held(&uid_scope_write_lock));
	rcu_assign_pointer(uid_scope_current, NULL);
	WRITE_ONCE(uid_scope_generation, uid_scope_generation + 1);
	if (old)
		static_branch_disable(&uid_scope_active_key);
	mutex_unlock(&uid_scope_write_lock);

	if (old) {
		synchronize_rcu();
		kvfree(old);
	}

	return 0;
}

static long uid_scope_cmd_set_table(const void __user *user_ptr)
{
	struct uid_scope_blob_hdr hdr;
	struct uid_scope_snapshot *snap;
	struct uid_scope_snapshot *old;
	size_t body_bytes = 0;
	size_t callers_bytes;
	int rc;

	if (!user_ptr)
		return -EINVAL;

	if (copy_from_user(&hdr, user_ptr, sizeof(hdr)))
		return -EFAULT;

	rc = uid_scope_calc_body_bytes(&hdr, &body_bytes);
	if (rc)
		return rc;

	if (hdr.caller_count == 0U)
		return uid_scope_cmd_clear();

	snap = kvzalloc(sizeof(*snap) + body_bytes, GFP_KERNEL);
	if (!snap)
		return -ENOMEM;

	if (copy_from_user(snap->body, (const u8 __user *)user_ptr + sizeof(hdr),
			   body_bytes)) {
		kvfree(snap);
		return -EFAULT;
	}

	callers_bytes = (size_t)hdr.caller_count * sizeof(struct uid_scope_caller_desc);
	snap->caller_count = hdr.caller_count;
	snap->total_targets = hdr.total_targets;
	snap->callers = (const struct uid_scope_caller_desc *)snap->body;
	snap->targets = (const u32 *)(snap->body + callers_bytes);

	rc = uid_scope_validate_body(&hdr, snap->callers, snap->targets);
	if (rc) {
		kvfree(snap);
		return rc;
	}

	mutex_lock(&uid_scope_write_lock);
	old = rcu_dereference_protected(uid_scope_current,
					lockdep_is_held(&uid_scope_write_lock));
	snap->generation = uid_scope_generation + 1;
	WRITE_ONCE(uid_scope_generation, snap->generation);
	rcu_assign_pointer(uid_scope_current, snap);
	if (!old)
		static_branch_enable(&uid_scope_active_key);
	mutex_unlock(&uid_scope_write_lock);

	if (old) {
		synchronize_rcu();
		kvfree(old);
	}

	return 0;
}

static long uid_scope_cmd_get_stats(void __user *user_ptr)
{
	struct uid_scope_stats st;
	struct uid_scope_snapshot *snap;
	u64 hits = 0;
	int cpu;

	if (!user_ptr)
		return -EINVAL;

	for_each_possible_cpu(cpu)
		hits += READ_ONCE(per_cpu(uid_scope_hits, cpu));

	memset(&st, 0, sizeof(st));
	st.abi_version = UID_SCOPE_ABI_VERSION;
	st.hits = hits;

	rcu_read_lock();
	snap = rcu_dereference(uid_scope_current);
	if (snap) {
		st.active = 1U;
		st.caller_count = snap->caller_count;
		st.total_targets = snap->total_targets;
		st.generation = snap->generation;
	} else {
		st.active = 0U;
		st.generation = READ_ONCE(uid_scope_generation);
	}
	rcu_read_unlock();

	if (copy_to_user(user_ptr, &st, sizeof(st)))
		return -EFAULT;

	return 0;
}

long uid_scope_try_prctl(int option, unsigned long arg2, unsigned long arg3,
			 unsigned long arg4, unsigned long arg5)
{
	if (option != UID_SCOPE_PRCTL_OP)
		return -ENOSYS;
	if ((u64)arg2 != UID_SCOPE_MAGIC_LO || (u64)arg3 != UID_SCOPE_MAGIC_HI)
		return -ENOSYS;
	if (!uid_scope_is_authorized())
		return -ENOSYS;

	if (arg4 > U32_MAX)
		return -EINVAL;

	switch ((u32)arg4) {
	case UID_SCOPE_CMD_PING:
		if (arg5 != 0)
			return -EINVAL;
		return UID_SCOPE_ABI_VERSION;
	case UID_SCOPE_CMD_SET_TABLE:
		return uid_scope_cmd_set_table((const void __user *)arg5);
	case UID_SCOPE_CMD_CLEAR:
		if (arg5 != 0)
			return -EINVAL;
		return uid_scope_cmd_clear();
	case UID_SCOPE_CMD_GET_STATS:
		return uid_scope_cmd_get_stats((void __user *)arg5);
	default:
		return -EINVAL;
	}
}
