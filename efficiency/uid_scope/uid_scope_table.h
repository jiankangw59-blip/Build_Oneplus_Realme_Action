/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _UID_SCOPE_TABLE_H
#define _UID_SCOPE_TABLE_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

#include "uid_scope_uapi.h"

static inline int uid_scope_calc_body_bytes(const struct uid_scope_blob_hdr *hdr,
					    size_t *out_bytes)
{
	size_t callers_bytes;
	size_t targets_bytes;

	if (!hdr || !out_bytes)
		return -EINVAL;
	if (hdr->abi_version != UID_SCOPE_ABI_VERSION || hdr->flags != 0U)
		return -EINVAL;
	if (hdr->caller_count > UID_SCOPE_MAX_CALLERS ||
	    hdr->total_targets > UID_SCOPE_MAX_TOTAL_TARGETS)
		return -E2BIG;
	if (hdr->caller_count == 0U && hdr->total_targets != 0U)
		return -EINVAL;

	callers_bytes = (size_t)hdr->caller_count * sizeof(struct uid_scope_caller_desc);
	targets_bytes = (size_t)hdr->total_targets * sizeof(__u32);
	*out_bytes = callers_bytes + targets_bytes;
	return 0;
}

static inline int uid_scope_validate_body(const struct uid_scope_blob_hdr *hdr,
					  const struct uid_scope_caller_desc *callers,
					  const __u32 *targets)
{
	__u32 i;
	__u32 prev_caller = 0;

	if (!hdr)
		return -EINVAL;
	if (hdr->caller_count == 0U)
		return hdr->total_targets == 0U ? 0 : -EINVAL;
	if (!callers || (hdr->total_targets > 0U && !targets))
		return -EINVAL;

	for (i = 0; i < hdr->caller_count; i++) {
		const struct uid_scope_caller_desc *c = &callers[i];
		__u32 j;
		__u32 prev_target = 0;

		if (c->reserved != 0U)
			return -EINVAL;
		if (c->caller_uid < UID_SCOPE_MIN_APP_UID)
			return -EINVAL;
		if (i > 0U && c->caller_uid <= prev_caller)
			return -EINVAL;
		prev_caller = c->caller_uid;

		if (c->target_count == 0U ||
		    c->target_count > UID_SCOPE_MAX_TARGETS_PER_CALLER)
			return -EINVAL;
		if (c->target_offset > hdr->total_targets ||
		    c->target_count > hdr->total_targets - c->target_offset)
			return -EINVAL;

		for (j = 0; j < c->target_count; j++) {
			__u32 t = targets[c->target_offset + j];

			if (t < UID_SCOPE_MIN_APP_UID || t == c->caller_uid)
				return -EINVAL;
			if (j > 0U && t <= prev_target)
				return -EINVAL;
			prev_target = t;
		}
	}

	return 0;
}

static inline bool uid_scope_lookup_raw(const struct uid_scope_caller_desc *callers,
					__u32 caller_count,
					const __u32 *targets,
					__u32 caller_uid,
					__u32 target_uid)
{
	__u32 lo, hi;
	const struct uid_scope_caller_desc *found = NULL;

	if (!callers || !targets || caller_count == 0U)
		return false;
	if (caller_uid < UID_SCOPE_MIN_APP_UID ||
	    target_uid < UID_SCOPE_MIN_APP_UID ||
	    caller_uid == target_uid)
		return false;

	lo = 0;
	hi = caller_count;
	while (lo < hi) {
		__u32 mid = lo + ((hi - lo) >> 1);
		__u32 cur = callers[mid].caller_uid;

		if (cur == caller_uid) {
			found = &callers[mid];
			break;
		}
		if (cur < caller_uid)
			lo = mid + 1U;
		else
			hi = mid;
	}

	if (!found)
		return false;

	lo = found->target_offset;
	hi = lo + found->target_count;
	while (lo < hi) {
		__u32 mid = lo + ((hi - lo) >> 1);
		__u32 cur = targets[mid];

		if (cur == target_uid)
			return true;
		if (cur < target_uid)
			lo = mid + 1U;
		else
			hi = mid;
	}

	return false;
}

#endif /* _UID_SCOPE_TABLE_H */
