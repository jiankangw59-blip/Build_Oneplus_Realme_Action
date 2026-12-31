/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _UID_SCOPE_TABLE_H
#define _UID_SCOPE_TABLE_H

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

#include "uid_scope_uapi.h"

#define UID_SCOPE_APP_UID_SPAN    10000U
#define UID_SCOPE_USER_UID_RANGE  100000U
#define UID_SCOPE_BITSET_WORDS    ((UID_SCOPE_APP_UID_SPAN + 63U) / 64U) /* 157 */
#define UID_SCOPE_ABSENT_UID      0xFFFFFFFEU

/*
 * Compiled per-caller lookup entry built once on UID_SCOPE_CMD_SET_TABLE.
 *
 * Hot-path lookups for same-user targets use a strictly branchless O(1) bitset
 * with NO `target_uid < 10000` early-exit branch, eliminating both UID-10000
 * threshold step oracles (e.g. getpriority(9998) vs getpriority(19998)) and
 * hidden-vs-absent timing skew when paired with constant-path UID masking.
 */
struct uid_scope_caller_compiled {
	__u32 caller_uid;
	__u32 same_user_base;
	__u32 cross_offset;
	__u32 cross_count;
	__u64 same_user_bits[UID_SCOPE_BITSET_WORDS];
};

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

static inline __u32 uid_scope_same_user_base(__u32 caller_uid)
{
	return (caller_uid / UID_SCOPE_USER_UID_RANGE) * UID_SCOPE_USER_UID_RANGE +
	       UID_SCOPE_MIN_APP_UID;
}

static inline __u32 uid_scope_count_cross_targets(
	const struct uid_scope_caller_desc *callers,
	__u32 caller_count,
	const __u32 *targets)
{
	__u32 i;
	__u32 cross_total = 0;

	if (!callers || !targets)
		return 0;

	for (i = 0; i < caller_count; i++) {
		const struct uid_scope_caller_desc *c = &callers[i];
		__u32 base = uid_scope_same_user_base(c->caller_uid);
		__u32 j;

		for (j = 0; j < c->target_count; j++) {
			__u32 t = targets[c->target_offset + j];

			if ((__u32)(t - base) >= UID_SCOPE_APP_UID_SPAN)
				cross_total++;
		}
	}

	return cross_total;
}

/*
 * Compile a validated wire table into O(1) per-caller bitset entries plus
 * tightly packed cross-user target slices (empty for typical same-user tables).
 */
static inline void uid_scope_compile_table(
	const struct uid_scope_caller_desc *raw_callers,
	__u32 caller_count,
	const __u32 *raw_targets,
	struct uid_scope_caller_compiled *out_callers,
	__u32 *out_cross_targets)
{
	__u32 i;
	__u32 cross_pos = 0;

	for (i = 0; i < caller_count; i++) {
		const struct uid_scope_caller_desc *rc = &raw_callers[i];
		struct uid_scope_caller_compiled *cc = &out_callers[i];
		__u32 base = uid_scope_same_user_base(rc->caller_uid);
		__u32 cross_start = cross_pos;
		__u32 j;

		memset(cc, 0, sizeof(*cc));
		cc->caller_uid = rc->caller_uid;
		cc->same_user_base = base;

		for (j = 0; j < rc->target_count; j++) {
			__u32 t = raw_targets[rc->target_offset + j];
			__u32 rel = t - base;

			if (rel < UID_SCOPE_APP_UID_SPAN) {
				cc->same_user_bits[rel >> 6] |= (1ULL << (rel & 63U));
			} else if (out_cross_targets) {
				out_cross_targets[cross_pos++] = t;
			}
		}

		cc->cross_offset = cross_start;
		cc->cross_count = cross_pos - cross_start;
	}
}

static inline const struct uid_scope_caller_compiled *uid_scope_find_caller_compiled(
	const struct uid_scope_caller_compiled *callers,
	__u32 caller_count,
	__u32 caller_uid)
{
	__u32 lo = 0;
	__u32 hi = caller_count;

	if (!callers || caller_count == 0U)
		return NULL;

	while (lo < hi) {
		__u32 mid = lo + ((hi - lo) >> 1);
		__u32 cur = callers[mid].caller_uid;

		if (cur == caller_uid)
			return &callers[mid];
		if (cur < caller_uid)
			lo = mid + 1U;
		else
			hi = mid;
	}

	return NULL;
}

/*
 * Strictly constant-path target check for a resolved caller entry.
 *
 * Returns 1U if target_uid is hidden from `c`, else 0U.
 * Intentionally avoids any `target_uid < 10000` early exit so targets below
 * and above UID 10000 execute the exact same branchless instruction sequence.
 */
static inline __u32 uid_scope_lookup_entry_ct(
	const struct uid_scope_caller_compiled *c,
	const __u32 *cross_targets,
	__u32 target_uid)
{
	__u32 rel = target_uid - c->same_user_base;
	__u32 in_range = (rel < UID_SCOPE_APP_UID_SPAN) ? 1U : 0U;
	__u32 range_mask = 0U - in_range;
	__u32 idx = (rel >> 6) & range_mask;
	__u32 shift = rel & 63U;
	__u32 bit = in_range & (__u32)((c->same_user_bits[idx] >> shift) & 1ULL);

	if (c->cross_count != 0U && cross_targets) {
		__u32 lo = c->cross_offset;
		__u32 hi = lo + c->cross_count;

		while (lo < hi) {
			__u32 mid = lo + ((hi - lo) >> 1);
			__u32 cur = cross_targets[mid];

			if (cur == target_uid) {
				bit = 1U;
				break;
			}
			if (cur < target_uid)
				lo = mid + 1U;
			else
				hi = mid;
		}
	}

	return bit;
}

static inline __u32 uid_scope_lookup_compiled_ct(
	const struct uid_scope_caller_compiled *callers,
	__u32 caller_count,
	const __u32 *cross_targets,
	__u32 caller_uid,
	__u32 target_uid)
{
	const struct uid_scope_caller_compiled *c;

	if (caller_uid < UID_SCOPE_MIN_APP_UID)
		return 0U;

	c = uid_scope_find_caller_compiled(callers, caller_count, caller_uid);
	if (!c)
		return 0U;

	return uid_scope_lookup_entry_ct(c, cross_targets, target_uid);
}

static inline __u32 uid_scope_mask_uid_ct(__u32 target_uid, __u32 hidden_bit)
{
	__u32 mask = 0U - (hidden_bit & 1U);

	return (target_uid & ~mask) | (UID_SCOPE_ABSENT_UID & mask);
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
