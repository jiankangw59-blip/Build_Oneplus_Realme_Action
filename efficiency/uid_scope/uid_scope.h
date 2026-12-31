/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_UID_SCOPE_H
#define _LINUX_UID_SCOPE_H

#include <linux/jump_label.h>
#include <linux/types.h>
#include <linux/uidgid.h>

#include <linux/uid_scope_uapi.h>

struct dentry;
struct kstat;
struct path;
struct qstr;

extern struct static_key_false uid_scope_active_key;
extern struct static_key_false uid_scope_vfs_active_key;

bool __uid_scope_is_hidden(kuid_t caller_kuid, kuid_t target_kuid);
kuid_t __uid_scope_filter_uid(kuid_t caller_kuid, kuid_t target_kuid);
void __uid_scope_adjust_getattr(const struct path *path, struct kstat *stat);
bool __uid_scope_is_watched_dir(const struct dentry *dir);
bool __uid_scope_should_hide_name(const struct dentry *dir, const char *name,
				  int namlen);
bool __uid_scope_should_hide_child(const struct dentry *dir,
				   const struct qstr *name);
long uid_scope_try_prctl(int option, unsigned long arg2, unsigned long arg3,
			 unsigned long arg4, unsigned long arg5);

static __always_inline bool uid_scope_is_hidden(kuid_t caller_kuid,
						kuid_t target_kuid)
{
	if (!static_branch_unlikely(&uid_scope_active_key))
		return false;
	return __uid_scope_is_hidden(caller_kuid, target_kuid);
}

static __always_inline kuid_t uid_scope_filter_uid(kuid_t caller_kuid,
						   kuid_t target_kuid)
{
	if (!static_branch_unlikely(&uid_scope_active_key))
		return target_kuid;
	return __uid_scope_filter_uid(caller_kuid, target_kuid);
}

static __always_inline void uid_scope_adjust_getattr(const struct path *path,
						     struct kstat *stat)
{
	if (!static_branch_unlikely(&uid_scope_vfs_active_key))
		return;
	__uid_scope_adjust_getattr(path, stat);
}

static __always_inline bool uid_scope_is_watched_dir(const struct dentry *dir)
{
	if (!static_branch_unlikely(&uid_scope_vfs_active_key))
		return false;
	return __uid_scope_is_watched_dir(dir);
}

static __always_inline bool uid_scope_should_hide_name(const struct dentry *dir,
						       const char *name,
						       int namlen)
{
	if (!static_branch_unlikely(&uid_scope_vfs_active_key))
		return false;
	return __uid_scope_should_hide_name(dir, name, namlen);
}

static __always_inline bool uid_scope_should_hide_child(const struct dentry *dir,
							const struct qstr *name)
{
	if (!static_branch_unlikely(&uid_scope_vfs_active_key))
		return false;
	return __uid_scope_should_hide_child(dir, name);
}

#endif /* _LINUX_UID_SCOPE_H */
