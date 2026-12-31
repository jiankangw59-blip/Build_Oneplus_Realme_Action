// SPDX-License-Identifier: GPL-2.0
/*
 * Built-in per-caller UID and VFS visibility scope filter.
 *
 * 1. Syscall UID scope (`uid_scope_active_key`):
 *    Enforces per-caller hidden UID visibility for getpriority(PRIO_USER),
 *    setpriority(PRIO_USER), ioprio_get(IOPRIO_WHO_USER), and
 *    ioprio_set(IOPRIO_WHO_USER) inside kernel space using an RCU-published
 *    compiled O(1) bitset table with constant-path branchless UID masking
 *    (`uid_scope_filter_uid`) and no `target_uid < 10000` early-exit branch.
 *
 * 2. VFS visibility scope (`uid_scope_vfs_active_key`):
 *    Enforces per-caller native-conforming filesystem visibility:
 *    - `/data/app` directory `stat` (`st_nlink`, `st_size`, `st_blocks`)
 *      dynamically aligned per caller from true inode metadata minus
 *      `hidden_data_app_dirs`.
 *    - External storage `/storage/emulated/<user>/Android/{data,obb,media}`
 *      (and backing `/data/media/<user>/Android/{data,obb,media}`):
 *      - Matched directly by dentry chain (zero SELinux lookup dependency,
 *        immune to FBE unlock timing and MediaProvider FUSE restarts, ASCII
 *        case-insensitive to match Android FUSE semantics).
 *      - Non-destructive per-caller child hiding on lookup/open/create/mkdir/
 *        rmdir/unlink/rename (zero dcache poisoning; `-ENOENT` on lookup/delete,
 *        `-EACCES` on create/mkdir/rename-target so hidden packages match
 *        non-existent packages identically).
 *      - Per-caller `readdir`/`getdents` entry filtering on watched directories.
 *      - Parent directory `st_nlink`/`st_size`/`st_blocks` dynamically aligned
 *        per caller from actual existing hidden subdirectories under
 *        `/data/media/<user>/Android/{data,obb,media}`, lazily refreshed after
 *        FBE unlock and periodically re-synced so counts never go stale.
 *
 * Controlled exclusively by root (CAP_SYS_ADMIN) or Android system_server
 * (AID_SYSTEM == 1000 in init_user_ns) via a private prctl() entry with no
 * /dev, /proc, or /sys nodes.
 */

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cpumask.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/init_task.h>
#include <linux/jiffies.h>
#include <linux/jump_label.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>

#include <linux/uid_scope.h>
#include "uid_scope_table.h"

#define UID_SCOPE_EXT_REFRESH_INTERVAL (5UL * HZ)

struct uid_scope_snapshot {
	struct rcu_head rcu;
	u32 caller_count;
	u32 total_targets;
	u32 cross_targets_count;
	u64 generation;
	struct uid_scope_caller_compiled *callers;
	u32 *cross_targets;
	u8 body[] __aligned(8);
};

struct uid_scope_vfs_snapshot {
	struct rcu_head rcu;
	u32 caller_count;
	u32 pkg_count;
	u32 total_refs;
	u32 str_bytes;
	u32 user_count;
	u64 generation;
	bool data_app_valid;
	dev_t data_app_dev;
	unsigned long data_app_ino;
	u32 users[UID_SCOPE_VFS_MAX_USERS];
	unsigned long ext_refresh_jiffies;
	bool ext_counts_resolved;
	struct uid_scope_vfs_caller_compiled *callers;
	struct uid_scope_vfs_pkg_desc *pkgs;
	u32 *pkg_refs;
	char *str_pool;
	u8 body[] __aligned(8);
};

DEFINE_STATIC_KEY_FALSE(uid_scope_active_key);
DEFINE_STATIC_KEY_FALSE(uid_scope_vfs_active_key);

static DEFINE_MUTEX(uid_scope_write_lock);
static struct uid_scope_snapshot __rcu *uid_scope_current;
static struct uid_scope_vfs_snapshot __rcu *uid_scope_vfs_current;

static DEFINE_PER_CPU(u64, uid_scope_hits);
static DEFINE_PER_CPU(u64, uid_scope_vfs_stat_hits);
static DEFINE_PER_CPU(u64, uid_scope_vfs_lookup_hits);
static DEFINE_PER_CPU(u64, uid_scope_vfs_readdir_hits);

static u64 uid_scope_generation;
static u64 uid_scope_vfs_generation;

static const char *const uid_scope_ext_cat_names[UID_SCOPE_EXT_CAT_COUNT] = {
	[UID_SCOPE_EXT_DATA] = "data",
	[UID_SCOPE_EXT_OBB] = "obb",
	[UID_SCOPE_EXT_MEDIA] = "media",
};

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

/* ---------------- Priority / ioprio UID scope ---------------- */

static __always_inline u32 uid_scope_check_hidden_bit(kuid_t caller_kuid,
						      kuid_t target_kuid)
{
	struct uid_scope_snapshot *snap;
	u32 caller_uid;
	u32 target_uid;
	u32 bit = 0U;

	/*
	 * Early-exit checks depend ONLY on caller_kuid (never target_kuid) so
	 * target UIDs below and above 10000 follow the exact same constant-path
	 * bitset lookup with zero threshold timing step.
	 */
	if (!uid_valid(caller_kuid))
		return 0U;

	caller_uid = from_kuid(&init_user_ns, caller_kuid);
	if (caller_uid < UID_SCOPE_MIN_APP_UID)
		return 0U;

	target_uid = __kuid_val(target_kuid);

	rcu_read_lock();
	snap = rcu_dereference(uid_scope_current);
	if (likely(snap)) {
		bit = uid_scope_lookup_compiled_ct(snap->callers,
						   snap->caller_count,
						   snap->cross_targets,
						   caller_uid, target_uid);
		this_cpu_add(uid_scope_hits, bit);
	}
	rcu_read_unlock();

	return bit;
}

kuid_t __uid_scope_filter_uid(kuid_t caller_kuid, kuid_t target_kuid)
{
	u32 bit = uid_scope_check_hidden_bit(caller_kuid, target_kuid);
	u32 eff = uid_scope_mask_uid_ct(__kuid_val(target_kuid), bit);

	return KUIDT_INIT(eff);
}

bool __uid_scope_is_hidden(kuid_t caller_kuid, kuid_t target_kuid)
{
	return uid_scope_check_hidden_bit(caller_kuid, target_kuid) != 0U;
}

/* ---------------- VFS visibility scope ---------------- */

static bool uid_scope_resolve_dir(const char *pathname, dev_t *out_dev,
				  unsigned long *out_ino)
{
	struct path p;
	struct inode *inode;
	bool ok = false;

	if (kern_path(pathname, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &p) != 0)
		return false;

	inode = d_backing_inode(p.dentry);
	if (inode && S_ISDIR(inode->i_mode) && inode->i_sb) {
		*out_dev = inode->i_sb->s_dev;
		*out_ino = inode->i_ino;
		ok = true;
	}
	path_put(&p);
	return ok;
}

/*
 * Fast RCU-safe dentry-chain match for:
 *   - FUSE:  /storage/emulated/<user>/Android/{data,obb,media}
 *   - Lower: /data/media/<user>/Android/{data,obb,media}
 *
 * Caller must hold rcu_read_lock() (or a reference/lock on `dentry`).
 */
static __always_inline bool uid_scope_match_ext_dentry(
	const struct dentry *dentry,
	u32 *out_cat)
{
	const struct inode *inode;
	const struct super_block *sb;
	const struct dentry *parent;
	const struct dentry *gp;
	const struct dentry *ggp;
	const char *dname;
	unsigned int dlen;
	const char *pname;
	unsigned int plen;
	unsigned char c0;
	u32 cat;

	if (unlikely(!dentry))
		return false;

	/* Fast reject: 99.5%+ of dentries fail on length/first-char in ~1ns. */
	dlen = READ_ONCE(dentry->d_name.len);
	if (dlen < 3U || dlen > 5U)
		return false;
	dname = (const char *)READ_ONCE(dentry->d_name.name);
	if (unlikely(!dname))
		return false;

	c0 = uid_scope_ascii_tolower((unsigned char)dname[0]);
	if (dlen == 4U && c0 == 'd') {
		if (uid_scope_cmp_ascii_ci(dname, 4U, "data", 4U) != 0)
			return false;
		cat = UID_SCOPE_EXT_DATA;
	} else if (dlen == 3U && c0 == 'o') {
		if (uid_scope_cmp_ascii_ci(dname, 3U, "obb", 3U) != 0)
			return false;
		cat = UID_SCOPE_EXT_OBB;
	} else if (dlen == 5U && c0 == 'm') {
		if (uid_scope_cmp_ascii_ci(dname, 5U, "media", 5U) != 0)
			return false;
		cat = UID_SCOPE_EXT_MEDIA;
	} else {
		return false;
	}

	parent = READ_ONCE(dentry->d_parent);
	if (unlikely(!parent || parent == dentry))
		return false;
	plen = READ_ONCE(parent->d_name.len);
	if (plen != 7U)
		return false;
	pname = (const char *)READ_ONCE(parent->d_name.name);
	if (unlikely(!pname) ||
	    uid_scope_cmp_ascii_ci(pname, 7U, "Android", 7U) != 0)
		return false;

	inode = d_backing_inode(dentry);
	if (unlikely(!inode))
		return false;
	sb = READ_ONCE(inode->i_sb);
	if (unlikely(!sb))
		return false;

	if (sb->s_magic == FUSE_SUPER_MAGIC) {
		if (out_cat)
			*out_cat = cat;
		return true;
	}

	gp = READ_ONCE(parent->d_parent);
	if (!gp || gp == parent)
		return false;
	ggp = READ_ONCE(gp->d_parent);
	if (!ggp || ggp == gp)
		return false;
	if (READ_ONCE(ggp->d_name.len) == 5U) {
		const char *ggname = (const char *)READ_ONCE(ggp->d_name.name);

		if (ggname && memcmp(ggname, "media", 5U) == 0) {
			if (out_cat)
				*out_cat = cat;
			return true;
		}
	}

	return false;
}

/*
 * Permission-free single-component lookup on a local filesystem directory
 * (/data -> media -> <user> -> Android -> {data,obb,media} -> <pkg>).
 *
 * Bypasses SELinux `media_userdir_file` search checks cleanly and never
 * triggers our own `lookup_one_qstr_excl` hook. Drops newly allocated negative
 * dentries so repeated scans never bloat dcache.
 */
static struct dentry *uid_scope_lookup_positive_noperm(struct dentry *base,
						       const char *name,
						       unsigned int len)
{
	struct inode *dir;
	struct qstr q;
	struct dentry *dentry;
	struct dentry *old;

	if (!base || !d_really_is_positive(base))
		return NULL;
	dir = d_inode(base);
	if (!dir || !S_ISDIR(dir->i_mode) || !dir->i_op || !dir->i_op->lookup)
		return NULL;

	q.name = (const unsigned char *)name;
	q.len = len;
	q.hash = full_name_hash(base, name, len);
	if (base->d_flags & DCACHE_OP_HASH) {
		if (base->d_op->d_hash(base, &q) < 0)
			return NULL;
	}

	dentry = d_lookup(base, &q);
	if (dentry) {
		if (d_really_is_positive(dentry))
			return dentry;
		dput(dentry);
		return NULL;
	}

	inode_lock(dir);
	if (unlikely(IS_DEADDIR(dir))) {
		inode_unlock(dir);
		return NULL;
	}
	dentry = d_lookup(base, &q);
	if (!dentry) {
		dentry = d_alloc(base, &q);
		if (dentry) {
			old = dir->i_op->lookup(dir, dentry, 0);
			if (IS_ERR(old)) {
				dput(dentry);
				dentry = NULL;
			} else if (old) {
				dput(dentry);
				dentry = old;
			}
		}
	}
	if (dentry && !d_really_is_positive(dentry)) {
		d_drop(dentry);
		inode_unlock(dir);
		dput(dentry);
		return NULL;
	}
	inode_unlock(dir);

	return dentry;
}

/*
 * Count actual existing hidden subdirectories under
 * `/data/media/<user>/Android/{data,obb,media}` for every scoped caller in
 * `snap`. Must be called with `uid_scope_write_lock` held (or before `snap`
 * is published) in sleepable process context with no RCU read lock.
 */
static void uid_scope_vfs_refresh_ext_counts(struct uid_scope_vfs_snapshot *snap,
					     bool check_interval)
{
	struct cred *kcred;
	const struct cred *old_cred;
	struct path data_path;
	struct dentry *media_d = NULL;
	u8 *exists_mask = NULL;
	bool any_resolved = false;
	u32 u, cat, i, j;
	int path_rc;

	if (!snap || snap->user_count == 0U || snap->pkg_count == 0U)
		return;

	if (check_interval &&
	    READ_ONCE(snap->ext_counts_resolved) &&
	    time_before(jiffies, READ_ONCE(snap->ext_refresh_jiffies) +
				 UID_SCOPE_EXT_REFRESH_INTERVAL))
		return;

	kcred = prepare_kernel_cred(&init_task);
	if (!kcred)
		return;

	old_cred = override_creds(kcred);
	path_rc = kern_path("/data", LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &data_path);
	revert_creds(old_cred);
	put_cred(kcred);
	if (path_rc != 0)
		return;

	exists_mask = kvzalloc((size_t)snap->user_count * snap->pkg_count, GFP_KERNEL);
	if (!exists_mask) {
		path_put(&data_path);
		return;
	}

	media_d = uid_scope_lookup_positive_noperm(data_path.dentry, "media", 5U);
	if (media_d) {
		for (u = 0; u < snap->user_count; u++) {
			char uid_str[16];
			int ulen = snprintf(uid_str, sizeof(uid_str), "%u", snap->users[u]);
			struct dentry *user_d;
			struct dentry *android_d;

			if (ulen <= 0)
				continue;
			user_d = uid_scope_lookup_positive_noperm(media_d, uid_str,
								  (unsigned int)ulen);
			if (!user_d)
				continue;
			android_d = uid_scope_lookup_positive_noperm(user_d, "Android", 7U);
			dput(user_d);
			if (!android_d)
				continue;

			for (cat = 0; cat < UID_SCOPE_EXT_CAT_COUNT; cat++) {
				const char *cname = uid_scope_ext_cat_names[cat];
				struct dentry *cat_d = uid_scope_lookup_positive_noperm(
					android_d, cname, (unsigned int)strlen(cname));

				if (!cat_d)
					continue;
				any_resolved = true;

				for (i = 0; i < snap->pkg_count; i++) {
					const struct uid_scope_vfs_pkg_desc *p = &snap->pkgs[i];
					struct dentry *pkg_d = uid_scope_lookup_positive_noperm(
						cat_d, snap->str_pool + p->str_offset, p->str_len);

					if (pkg_d) {
						exists_mask[(size_t)u * snap->pkg_count + i] |=
							(u8)(1U << cat);
						dput(pkg_d);
					}
				}
				dput(cat_d);
			}
			dput(android_d);
		}
		dput(media_d);
	}

	path_put(&data_path);

	if (any_resolved) {
		for (i = 0; i < snap->caller_count; i++) {
			struct uid_scope_vfs_caller_compiled *c = &snap->callers[i];
			u32 counts[UID_SCOPE_EXT_CAT_COUNT] = { 0, 0, 0 };
			u32 u_idx = snap->user_count;

			for (u = 0; u < snap->user_count; u++) {
				if (snap->users[u] == c->user_id) {
					u_idx = u;
					break;
				}
			}
			if (u_idx < snap->user_count) {
				for (j = 0; j < c->pkg_ref_count; j++) {
					u32 pkg_id = snap->pkg_refs[c->pkg_ref_offset + j];
					u8 mask = exists_mask[(size_t)u_idx * snap->pkg_count + pkg_id];

					for (cat = 0; cat < UID_SCOPE_EXT_CAT_COUNT; cat++) {
						if (mask & (1U << cat))
							counts[cat]++;
					}
				}
			}
			for (cat = 0; cat < UID_SCOPE_EXT_CAT_COUNT; cat++)
				WRITE_ONCE(c->hidden_ext_dirs[cat], counts[cat]);
		}
		WRITE_ONCE(snap->ext_refresh_jiffies, jiffies);
		smp_wmb();
		WRITE_ONCE(snap->ext_counts_resolved, true);
	}

	kvfree(exists_mask);
}

void __uid_scope_adjust_getattr(const struct path *path, struct kstat *stat)
{
	struct uid_scope_vfs_snapshot *snap;
	const struct uid_scope_vfs_caller_compiled *caller;
	struct inode *inode;
	u32 caller_uid;
	u32 cat = 0;
	u32 hidden = 0;
	u32 orig_nlink;
	u64 orig_size;
	u64 orig_blocks;
	u32 blksize;
	u32 new_nlink;
	u64 new_size;
	u64 new_blocks;
	bool is_data_app = false;
	bool need_refresh = false;

	if (unlikely(!path || !path->dentry || !stat || !S_ISDIR(stat->mode)))
		return;

	caller_uid = from_kuid(&init_user_ns, current_uid());
	if (caller_uid < UID_SCOPE_MIN_APP_UID)
		return;

	inode = d_backing_inode(path->dentry);
	if (unlikely(!inode || !inode->i_sb))
		return;

retry:
	rcu_read_lock();
	snap = rcu_dereference(uid_scope_vfs_current);
	if (unlikely(!snap))
		goto out_unlock;

	is_data_app = false;
	if (snap->data_app_valid &&
	    inode->i_ino == snap->data_app_ino &&
	    inode->i_sb->s_dev == snap->data_app_dev) {
		is_data_app = true;
	} else if (!uid_scope_match_ext_dentry(path->dentry, &cat)) {
		goto out_unlock;
	}

	caller = uid_scope_vfs_find_caller(snap->callers, snap->caller_count,
					   caller_uid);
	if (!caller)
		goto out_unlock;

	if (!is_data_app && !need_refresh) {
		bool resolved = READ_ONCE(snap->ext_counts_resolved);

		if (!resolved ||
		    time_after_eq(jiffies, READ_ONCE(snap->ext_refresh_jiffies) +
					   UID_SCOPE_EXT_REFRESH_INTERVAL)) {
			rcu_read_unlock();
			need_refresh = true;
			/* Re-check inside lock against current snapshot pointer. */
			mutex_lock(&uid_scope_write_lock);
			snap = rcu_dereference_protected(
				uid_scope_vfs_current,
				lockdep_is_held(&uid_scope_write_lock));
			if (snap)
				uid_scope_vfs_refresh_ext_counts(snap, true);
			mutex_unlock(&uid_scope_write_lock);
			goto retry;
		}
	}

	if (is_data_app) {
		hidden = caller->hidden_data_app_dirs;
		if (hidden == 0U)
			goto out_unlock;
		/*
		 * Always derive from the true underlying inode metadata so
		 * scoped callers remain accurate even if another layer applied
		 * a static global kstat override on /data/app.
		 */
		orig_nlink = inode->i_nlink;
		orig_size = (u64)i_size_read(inode);
		orig_blocks = (u64)inode->i_blocks;
		blksize = i_blocksize(inode);
	} else {
		hidden = READ_ONCE(caller->hidden_ext_dirs[cat]);
		if (hidden == 0U)
			goto out_unlock;
		orig_nlink = stat->nlink;
		orig_size = (u64)stat->size;
		orig_blocks = (u64)stat->blocks;
		blksize = stat->blksize ? stat->blksize : 4096U;
	}

	uid_scope_scale_dir_stat(orig_nlink, orig_size, orig_blocks, blksize,
				 hidden, &new_nlink, &new_size, &new_blocks);
	stat->nlink = new_nlink;
	stat->size = (loff_t)new_size;
	stat->blocks = new_blocks;
	this_cpu_inc(uid_scope_vfs_stat_hits);

out_unlock:
	rcu_read_unlock();
}

bool __uid_scope_is_watched_dir(const struct dentry *dir)
{
	struct uid_scope_vfs_snapshot *snap;
	u32 caller_uid;
	bool match = false;

	if (unlikely(!dir))
		return false;

	caller_uid = from_kuid(&init_user_ns, current_uid());
	if (caller_uid < UID_SCOPE_MIN_APP_UID)
		return false;

	rcu_read_lock();
	if (uid_scope_match_ext_dentry(dir, NULL)) {
		snap = rcu_dereference(uid_scope_vfs_current);
		if (likely(snap) &&
		    uid_scope_vfs_find_caller(snap->callers, snap->caller_count,
					      caller_uid))
			match = true;
	}
	rcu_read_unlock();

	return match;
}

static bool uid_scope_check_hidden_child_common(const struct dentry *dir,
						const char *name,
						size_t namlen,
						bool is_readdir)
{
	struct uid_scope_vfs_snapshot *snap;
	u32 caller_uid;
	bool hide = false;

	if (unlikely(!dir || !name || namlen < 3U ||
		     namlen > UID_SCOPE_VFS_MAX_PKG_LEN || name[0] == '.'))
		return false;

	caller_uid = from_kuid(&init_user_ns, current_uid());
	if (caller_uid < UID_SCOPE_MIN_APP_UID)
		return false;

	rcu_read_lock();
	if (uid_scope_match_ext_dentry(dir, NULL)) {
		snap = rcu_dereference(uid_scope_vfs_current);
		if (likely(snap)) {
			hide = uid_scope_vfs_is_pkg_hidden(snap->callers,
							   snap->caller_count,
							   snap->pkgs,
							   snap->pkg_count,
							   snap->pkg_refs,
							   snap->str_pool,
							   caller_uid,
							   name, namlen);
			if (hide) {
				if (is_readdir)
					this_cpu_inc(uid_scope_vfs_readdir_hits);
				else
					this_cpu_inc(uid_scope_vfs_lookup_hits);
			}
		}
	}
	rcu_read_unlock();

	return hide;
}

bool __uid_scope_should_hide_name(const struct dentry *dir, const char *name,
				  int namlen)
{
	if (unlikely(namlen <= 0))
		return false;
	return uid_scope_check_hidden_child_common(dir, name, (size_t)namlen, true);
}

bool __uid_scope_should_hide_child(const struct dentry *dir,
				   const struct qstr *name)
{
	if (unlikely(!name))
		return false;
	return uid_scope_check_hidden_child_common(dir, (const char *)name->name,
						   name->len, false);
}

/* ---------------- Control plane (private prctl) ---------------- */

static void uid_scope_vfs_clear_locked(struct uid_scope_vfs_snapshot **out_old)
{
	struct uid_scope_vfs_snapshot *old;

	old = rcu_dereference_protected(uid_scope_vfs_current,
					lockdep_is_held(&uid_scope_write_lock));
	rcu_assign_pointer(uid_scope_vfs_current, NULL);
	WRITE_ONCE(uid_scope_vfs_generation, uid_scope_vfs_generation + 1);
	if (old)
		static_branch_disable(&uid_scope_vfs_active_key);
	*out_old = old;
}

static long uid_scope_cmd_clear(void)
{
	struct uid_scope_snapshot *old;
	struct uid_scope_vfs_snapshot *old_vfs = NULL;

	mutex_lock(&uid_scope_write_lock);
	old = rcu_dereference_protected(uid_scope_current,
					lockdep_is_held(&uid_scope_write_lock));
	rcu_assign_pointer(uid_scope_current, NULL);
	WRITE_ONCE(uid_scope_generation, uid_scope_generation + 1);
	if (old)
		static_branch_disable(&uid_scope_active_key);
	uid_scope_vfs_clear_locked(&old_vfs);
	mutex_unlock(&uid_scope_write_lock);

	if (old)
		kvfree_rcu(old, rcu);
	if (old_vfs)
		kvfree_rcu(old_vfs, rcu);

	return 0;
}

static long uid_scope_cmd_set_table(const void __user *user_ptr)
{
	struct uid_scope_blob_hdr hdr;
	const struct uid_scope_caller_desc *raw_callers;
	const u32 *raw_targets;
	struct uid_scope_snapshot *snap;
	struct uid_scope_snapshot *old;
	u8 *wire_body;
	size_t wire_bytes = 0;
	size_t raw_callers_bytes;
	size_t compiled_callers_bytes;
	size_t cross_bytes;
	u32 cross_count;
	int rc;

	if (!user_ptr)
		return -EINVAL;

	if (copy_from_user(&hdr, user_ptr, sizeof(hdr)))
		return -EFAULT;

	rc = uid_scope_calc_body_bytes(&hdr, &wire_bytes);
	if (rc)
		return rc;

	if (hdr.caller_count == 0U) {
		mutex_lock(&uid_scope_write_lock);
		old = rcu_dereference_protected(uid_scope_current,
						lockdep_is_held(&uid_scope_write_lock));
		rcu_assign_pointer(uid_scope_current, NULL);
		WRITE_ONCE(uid_scope_generation, uid_scope_generation + 1);
		if (old)
			static_branch_disable(&uid_scope_active_key);
		mutex_unlock(&uid_scope_write_lock);
		if (old)
			kvfree_rcu(old, rcu);
		return 0;
	}

	wire_body = kvmalloc(wire_bytes, GFP_KERNEL);
	if (!wire_body)
		return -ENOMEM;

	if (copy_from_user(wire_body, (const u8 __user *)user_ptr + sizeof(hdr),
			   wire_bytes)) {
		kvfree(wire_body);
		return -EFAULT;
	}

	raw_callers_bytes = (size_t)hdr.caller_count * sizeof(struct uid_scope_caller_desc);
	raw_callers = (const struct uid_scope_caller_desc *)wire_body;
	raw_targets = (const u32 *)(wire_body + raw_callers_bytes);

	rc = uid_scope_validate_body(&hdr, raw_callers, raw_targets);
	if (rc) {
		kvfree(wire_body);
		return rc;
	}

	cross_count = uid_scope_count_cross_targets(raw_callers, hdr.caller_count,
						    raw_targets);
	compiled_callers_bytes = (size_t)hdr.caller_count *
				 sizeof(struct uid_scope_caller_compiled);
	cross_bytes = (size_t)cross_count * sizeof(u32);

	snap = kvzalloc(sizeof(*snap) + compiled_callers_bytes + cross_bytes,
			GFP_KERNEL);
	if (!snap) {
		kvfree(wire_body);
		return -ENOMEM;
	}

	snap->caller_count = hdr.caller_count;
	snap->total_targets = hdr.total_targets;
	snap->cross_targets_count = cross_count;
	snap->callers = (struct uid_scope_caller_compiled *)snap->body;
	snap->cross_targets = cross_count ?
		(u32 *)(snap->body + compiled_callers_bytes) : NULL;

	uid_scope_compile_table(raw_callers, hdr.caller_count, raw_targets,
				snap->callers, snap->cross_targets);
	kvfree(wire_body);

	mutex_lock(&uid_scope_write_lock);
	old = rcu_dereference_protected(uid_scope_current,
					lockdep_is_held(&uid_scope_write_lock));
	snap->generation = uid_scope_generation + 1;
	WRITE_ONCE(uid_scope_generation, snap->generation);
	rcu_assign_pointer(uid_scope_current, snap);
	if (!old)
		static_branch_enable(&uid_scope_active_key);
	mutex_unlock(&uid_scope_write_lock);

	if (old)
		kvfree_rcu(old, rcu);

	return 0;
}

static long uid_scope_cmd_set_vfs_table(const void __user *user_ptr)
{
	struct uid_scope_vfs_blob_hdr hdr;
	const struct uid_scope_vfs_caller_desc *raw_callers;
	const struct uid_scope_vfs_pkg_desc *raw_pkgs;
	const u32 *raw_refs;
	const char *raw_strs;
	struct uid_scope_vfs_snapshot *snap;
	struct uid_scope_vfs_snapshot *old = NULL;
	u8 *wire_body;
	size_t wire_bytes = 0;
	size_t raw_callers_bytes;
	size_t pkgs_bytes;
	size_t refs_bytes;
	size_t compiled_callers_bytes;
	size_t snap_bytes;
	u32 i, u;
	int rc;

	if (!user_ptr)
		return -EINVAL;

	if (copy_from_user(&hdr, user_ptr, sizeof(hdr)))
		return -EFAULT;

	rc = uid_scope_vfs_calc_body_bytes(&hdr, &wire_bytes);
	if (rc)
		return rc;

	if (hdr.caller_count == 0U) {
		mutex_lock(&uid_scope_write_lock);
		uid_scope_vfs_clear_locked(&old);
		mutex_unlock(&uid_scope_write_lock);
		if (old)
			kvfree_rcu(old, rcu);
		return 0;
	}

	wire_body = kvmalloc(wire_bytes, GFP_KERNEL);
	if (!wire_body)
		return -ENOMEM;

	if (copy_from_user(wire_body, (const u8 __user *)user_ptr + sizeof(hdr),
			   wire_bytes)) {
		kvfree(wire_body);
		return -EFAULT;
	}

	raw_callers_bytes = (size_t)hdr.caller_count * sizeof(struct uid_scope_vfs_caller_desc);
	pkgs_bytes = (size_t)hdr.pkg_count * sizeof(struct uid_scope_vfs_pkg_desc);
	refs_bytes = (size_t)hdr.total_refs * sizeof(u32);

	raw_callers = (const struct uid_scope_vfs_caller_desc *)wire_body;
	raw_pkgs = hdr.pkg_count ?
		(const struct uid_scope_vfs_pkg_desc *)(wire_body + raw_callers_bytes) : NULL;
	raw_refs = hdr.total_refs ?
		(const u32 *)(wire_body + raw_callers_bytes + pkgs_bytes) : NULL;
	raw_strs = hdr.str_bytes ?
		(const char *)(wire_body + raw_callers_bytes + pkgs_bytes + refs_bytes) : NULL;

	rc = uid_scope_vfs_validate_body(&hdr, raw_callers, raw_pkgs, raw_refs, raw_strs);
	if (rc) {
		kvfree(wire_body);
		return rc;
	}

	compiled_callers_bytes = (size_t)hdr.caller_count *
				 sizeof(struct uid_scope_vfs_caller_compiled);
	snap_bytes = sizeof(*snap) + compiled_callers_bytes + pkgs_bytes +
		     refs_bytes + (size_t)hdr.str_bytes;
	snap = kvzalloc(snap_bytes, GFP_KERNEL);
	if (!snap) {
		kvfree(wire_body);
		return -ENOMEM;
	}

	snap->caller_count = hdr.caller_count;
	snap->pkg_count = hdr.pkg_count;
	snap->total_refs = hdr.total_refs;
	snap->str_bytes = hdr.str_bytes;
	snap->callers = (struct uid_scope_vfs_caller_compiled *)snap->body;
	snap->pkgs = hdr.pkg_count ?
		(struct uid_scope_vfs_pkg_desc *)(snap->body + compiled_callers_bytes) : NULL;
	snap->pkg_refs = hdr.total_refs ?
		(u32 *)(snap->body + compiled_callers_bytes + pkgs_bytes) : NULL;
	snap->str_pool = hdr.str_bytes ?
		(char *)(snap->body + compiled_callers_bytes + pkgs_bytes + refs_bytes) : NULL;

	if (pkgs_bytes)
		memcpy(snap->pkgs, raw_pkgs, pkgs_bytes);
	if (refs_bytes)
		memcpy(snap->pkg_refs, raw_refs, refs_bytes);
	if (hdr.str_bytes)
		memcpy(snap->str_pool, raw_strs, hdr.str_bytes);

	for (i = 0; i < hdr.caller_count; i++) {
		const struct uid_scope_vfs_caller_desc *rc_item = &raw_callers[i];
		struct uid_scope_vfs_caller_compiled *cc = &snap->callers[i];
		u32 uid_user = rc_item->caller_uid / UID_SCOPE_USER_UID_RANGE;
		bool seen = false;

		cc->caller_uid = rc_item->caller_uid;
		cc->user_id = uid_user;
		cc->hidden_data_app_dirs = rc_item->hidden_data_app_dirs;
		cc->pkg_ref_offset = rc_item->pkg_ref_offset;
		cc->pkg_ref_count = rc_item->pkg_ref_count;

		for (u = 0; u < snap->user_count; u++) {
			if (snap->users[u] == uid_user) {
				seen = true;
				break;
			}
		}
		if (!seen && snap->user_count < UID_SCOPE_VFS_MAX_USERS) {
			snap->users[snap->user_count] = uid_user;
			snap->user_count++;
		}
	}

	kvfree(wire_body);

	snap->data_app_valid = uid_scope_resolve_dir("/data/app",
						     &snap->data_app_dev,
						     &snap->data_app_ino);
	uid_scope_vfs_refresh_ext_counts(snap, false);

	mutex_lock(&uid_scope_write_lock);
	old = rcu_dereference_protected(uid_scope_vfs_current,
					lockdep_is_held(&uid_scope_write_lock));
	snap->generation = uid_scope_vfs_generation + 1;
	WRITE_ONCE(uid_scope_vfs_generation, snap->generation);
	rcu_assign_pointer(uid_scope_vfs_current, snap);
	if (!old)
		static_branch_enable(&uid_scope_vfs_active_key);
	mutex_unlock(&uid_scope_write_lock);

	if (old)
		kvfree_rcu(old, rcu);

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

static long uid_scope_cmd_get_vfs_stats(void __user *user_ptr)
{
	struct uid_scope_vfs_stats st;
	struct uid_scope_vfs_snapshot *snap;
	u64 stat_hits = 0;
	u64 lookup_hits = 0;
	u64 readdir_hits = 0;
	int cpu;

	if (!user_ptr)
		return -EINVAL;

	for_each_possible_cpu(cpu) {
		stat_hits += READ_ONCE(per_cpu(uid_scope_vfs_stat_hits, cpu));
		lookup_hits += READ_ONCE(per_cpu(uid_scope_vfs_lookup_hits, cpu));
		readdir_hits += READ_ONCE(per_cpu(uid_scope_vfs_readdir_hits, cpu));
	}

	memset(&st, 0, sizeof(st));
	st.abi_version = UID_SCOPE_VFS_ABI_VERSION;
	st.stat_hits = stat_hits;
	st.lookup_hits = lookup_hits;
	st.readdir_hits = readdir_hits;

	rcu_read_lock();
	snap = rcu_dereference(uid_scope_vfs_current);
	if (snap) {
		st.active = 1U;
		st.caller_count = snap->caller_count;
		st.pkg_count = snap->pkg_count;
		st.generation = snap->generation;
	} else {
		st.active = 0U;
		st.generation = READ_ONCE(uid_scope_vfs_generation);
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
	case UID_SCOPE_CMD_GET_FEATURES:
		if (arg5 != 0)
			return -EINVAL;
		return UID_SCOPE_FEAT_PRIORITY_CT | UID_SCOPE_FEAT_VFS_SCOPE;
	case UID_SCOPE_CMD_SET_VFS_TABLE:
		return uid_scope_cmd_set_vfs_table((const void __user *)arg5);
	case UID_SCOPE_CMD_GET_VFS_STATS:
		return uid_scope_cmd_get_vfs_stats((void __user *)arg5);
	default:
		return -EINVAL;
	}
}
