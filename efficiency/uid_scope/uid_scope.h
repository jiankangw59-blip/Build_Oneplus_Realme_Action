/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_UID_SCOPE_H
#define _LINUX_UID_SCOPE_H

#include <linux/jump_label.h>
#include <linux/types.h>
#include <linux/uidgid.h>

#include <linux/uid_scope_uapi.h>

extern struct static_key_false uid_scope_active_key;

bool __uid_scope_is_hidden(kuid_t caller_kuid, kuid_t target_kuid);
kuid_t __uid_scope_filter_uid(kuid_t caller_kuid, kuid_t target_kuid);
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

#endif /* _LINUX_UID_SCOPE_H */
