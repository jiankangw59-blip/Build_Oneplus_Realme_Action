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

#define UID_SCOPE_EXT_DATA        0U
#define UID_SCOPE_EXT_OBB         1U
#define UID_SCOPE_EXT_MEDIA       2U
#define UID_SCOPE_EXT_CAT_COUNT   3U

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

/* ---------------- VFS visibility table helpers ---------------- */

struct uid_scope_vfs_caller_compiled {
	__u32 caller_uid;
	__u32 user_id;
	__u32 hidden_data_app_dirs;
	__u32 hidden_ext_dirs[UID_SCOPE_EXT_CAT_COUNT];
	__u32 pkg_ref_offset;
	__u32 pkg_ref_count;
};

static inline unsigned char uid_scope_ascii_tolower(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return (unsigned char)(c + ('a' - 'A'));
	return c;
}

static inline bool uid_scope_is_valid_pkg_char(unsigned char c)
{
	return (c >= 'a' && c <= 'z') ||
	       (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') ||
	       c == '.' || c == '_' || c == '-';
}

static inline int uid_scope_cmp_ascii_ci(const char *a, size_t alen,
					 const char *b, size_t blen)
{
	size_t min_len = alen < blen ? alen : blen;
	size_t i;

	for (i = 0; i < min_len; i++) {
		unsigned char ca = uid_scope_ascii_tolower((unsigned char)a[i]);
		unsigned char cb = uid_scope_ascii_tolower((unsigned char)b[i]);

		if (ca != cb)
			return ca < cb ? -1 : 1;
	}
	if (alen != blen)
		return alen < blen ? -1 : 1;
	return 0;
}

static inline int uid_scope_vfs_calc_body_bytes(
	const struct uid_scope_vfs_blob_hdr *hdr,
	size_t *out_bytes)
{
	size_t callers_bytes;
	size_t pkgs_bytes;
	size_t refs_bytes;

	if (!hdr || !out_bytes)
		return -EINVAL;
	if (hdr->abi_version != UID_SCOPE_VFS_ABI_VERSION || hdr->flags != 0U)
		return -EINVAL;
	if (hdr->caller_count > UID_SCOPE_VFS_MAX_CALLERS ||
	    hdr->pkg_count > UID_SCOPE_VFS_MAX_PKGS ||
	    hdr->total_refs > UID_SCOPE_VFS_MAX_REFS ||
	    hdr->str_bytes > UID_SCOPE_VFS_MAX_STR_BYTES)
		return -E2BIG;
	if (hdr->caller_count == 0U &&
	    (hdr->pkg_count != 0U || hdr->total_refs != 0U || hdr->str_bytes != 0U))
		return -EINVAL;
	if (hdr->pkg_count == 0U && (hdr->total_refs != 0U || hdr->str_bytes != 0U))
		return -EINVAL;

	callers_bytes = (size_t)hdr->caller_count * sizeof(struct uid_scope_vfs_caller_desc);
	pkgs_bytes = (size_t)hdr->pkg_count * sizeof(struct uid_scope_vfs_pkg_desc);
	refs_bytes = (size_t)hdr->total_refs * sizeof(__u32);
	*out_bytes = callers_bytes + pkgs_bytes + refs_bytes + (size_t)hdr->str_bytes;
	return 0;
}

static inline int uid_scope_vfs_validate_body(
	const struct uid_scope_vfs_blob_hdr *hdr,
	const struct uid_scope_vfs_caller_desc *callers,
	const struct uid_scope_vfs_pkg_desc *pkgs,
	const __u32 *pkg_refs,
	const char *str_pool)
{
	__u32 i, j;
	__u32 prev_caller = 0;

	if (!hdr)
		return -EINVAL;
	if (hdr->caller_count == 0U) {
		return (hdr->pkg_count == 0U && hdr->total_refs == 0U &&
			hdr->str_bytes == 0U) ? 0 : -EINVAL;
	}
	if (!callers)
		return -EINVAL;
	if (hdr->pkg_count > 0U && (!pkgs || !str_pool))
		return -EINVAL;
	if (hdr->total_refs > 0U && !pkg_refs)
		return -EINVAL;

	for (i = 0; i < hdr->pkg_count; i++) {
		const struct uid_scope_vfs_pkg_desc *p = &pkgs[i];
		const char *s;

		if (p->reserved != 0U)
			return -EINVAL;
		if (p->str_len == 0U || p->str_len > UID_SCOPE_VFS_MAX_PKG_LEN)
			return -EINVAL;
		if (p->str_offset >= hdr->str_bytes ||
		    (size_t)p->str_len + 1U > (size_t)(hdr->str_bytes - p->str_offset))
			return -EINVAL;
		s = str_pool + p->str_offset;
		if (s[0] == '.' || s[p->str_len] != '\0')
			return -EINVAL;
		for (j = 0; j < p->str_len; j++) {
			if (!uid_scope_is_valid_pkg_char((unsigned char)s[j]))
				return -EINVAL;
		}
		if (i > 0U) {
			const struct uid_scope_vfs_pkg_desc *prev = &pkgs[i - 1U];

			if (uid_scope_cmp_ascii_ci(str_pool + prev->str_offset, prev->str_len,
						   s, p->str_len) >= 0)
				return -EINVAL;
		}
	}

	for (i = 0; i < hdr->caller_count; i++) {
		const struct uid_scope_vfs_caller_desc *c = &callers[i];
		__u32 prev_ref = 0;

		if (c->reserved0 != 0U || c->reserved1 != 0U)
			return -EINVAL;
		if (c->caller_uid < UID_SCOPE_MIN_APP_UID)
			return -EINVAL;
		if (i > 0U && c->caller_uid <= prev_caller)
			return -EINVAL;
		prev_caller = c->caller_uid;

		if (c->hidden_data_app_dirs == 0U && c->pkg_ref_count == 0U)
			return -EINVAL;
		if (c->pkg_ref_offset > hdr->total_refs ||
		    c->pkg_ref_count > hdr->total_refs - c->pkg_ref_offset)
			return -EINVAL;

		for (j = 0; j < c->pkg_ref_count; j++) {
			__u32 id = pkg_refs[c->pkg_ref_offset + j];

			if (id >= hdr->pkg_count)
				return -EINVAL;
			if (j > 0U && id <= prev_ref)
				return -EINVAL;
			prev_ref = id;
		}
	}

	return 0;
}

static inline const struct uid_scope_vfs_caller_compiled *
uid_scope_vfs_find_caller(const struct uid_scope_vfs_caller_compiled *callers,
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

static inline int uid_scope_vfs_find_pkg_id(
	const struct uid_scope_vfs_pkg_desc *pkgs,
	__u32 pkg_count,
	const char *str_pool,
	const char *name,
	size_t namlen)
{
	__u32 lo = 0;
	__u32 hi = pkg_count;

	if (!pkgs || !str_pool || !name || pkg_count == 0U ||
	    namlen == 0U || namlen > UID_SCOPE_VFS_MAX_PKG_LEN)
		return -1;

	while (lo < hi) {
		__u32 mid = lo + ((hi - lo) >> 1);
		const struct uid_scope_vfs_pkg_desc *p = &pkgs[mid];
		int cmp = uid_scope_cmp_ascii_ci(str_pool + p->str_offset, p->str_len,
						 name, namlen);

		if (cmp == 0)
			return (int)mid;
		if (cmp < 0)
			lo = mid + 1U;
		else
			hi = mid;
	}

	return -1;
}

static inline bool uid_scope_vfs_caller_hides_pkg_id(
	const struct uid_scope_vfs_caller_compiled *c,
	const __u32 *pkg_refs,
	__u32 pkg_id)
{
	__u32 lo, hi;

	if (!c || !pkg_refs || c->pkg_ref_count == 0U)
		return false;

	lo = c->pkg_ref_offset;
	hi = lo + c->pkg_ref_count;
	while (lo < hi) {
		__u32 mid = lo + ((hi - lo) >> 1);
		__u32 cur = pkg_refs[mid];

		if (cur == pkg_id)
			return true;
		if (cur < pkg_id)
			lo = mid + 1U;
		else
			hi = mid;
	}

	return false;
}

static inline bool uid_scope_vfs_is_pkg_hidden(
	const struct uid_scope_vfs_caller_compiled *callers,
	__u32 caller_count,
	const struct uid_scope_vfs_pkg_desc *pkgs,
	__u32 pkg_count,
	const __u32 *pkg_refs,
	const char *str_pool,
	__u32 caller_uid,
	const char *name,
	size_t namlen)
{
	const struct uid_scope_vfs_caller_compiled *c;
	int pkg_id;

	if (caller_uid < UID_SCOPE_MIN_APP_UID || !name || namlen < 3U || name[0] == '.')
		return false;

	c = uid_scope_vfs_find_caller(callers, caller_count, caller_uid);
	if (!c || c->pkg_ref_count == 0U)
		return false;

	pkg_id = uid_scope_vfs_find_pkg_id(pkgs, pkg_count, str_pool, name, namlen);
	if (pkg_id < 0)
		return false;

	return uid_scope_vfs_caller_hides_pkg_id(c, pkg_refs, (__u32)pkg_id);
}

/*
 * Scale directory metadata (st_nlink, st_size, st_blocks) consistently when
 * deducting `hidden_dirs` from a directory whose real metadata is
 * (orig_nlink, orig_size, orig_blocks, blksize).
 *
 * Preserves native block-aligned f2fs/ext4 directory sizing semantics so
 * st_nlink, st_size, and st_blocks never contradict each other in either
 * blacklist or whitelist modes.
 */
static inline void uid_scope_scale_dir_stat(__u32 orig_nlink,
					    __u64 orig_size,
					    __u64 orig_blocks,
					    __u32 blksize,
					    __u32 hidden_dirs,
					    __u32 *out_nlink,
					    __u64 *out_size,
					    __u64 *out_blocks)
{
	__u32 new_nlink;
	__u64 new_size = orig_size;
	__u64 new_blocks = orig_blocks;

	if (blksize == 0U)
		blksize = 4096U;

	if (hidden_dirs == 0U || orig_nlink <= 2U) {
		*out_nlink = orig_nlink;
		*out_size = orig_size;
		*out_blocks = orig_blocks;
		return;
	}

	new_nlink = (orig_nlink > 2U + hidden_dirs) ? (orig_nlink - hidden_dirs) : 2U;

	if (orig_size > (__u64)blksize) {
		__u64 orig_entries = (__u64)(orig_nlink - 2U);
		__u64 new_entries = (__u64)(new_nlink - 2U);
		__u64 orig_dir_blocks = (orig_size + blksize - 1U) / blksize;
		__u64 new_dir_blocks;

		if (new_entries == 0U) {
			new_dir_blocks = 1U;
		} else {
			new_dir_blocks = (orig_dir_blocks * new_entries + orig_entries - 1U) /
					 orig_entries;
			if (new_dir_blocks == 0U)
				new_dir_blocks = 1U;
			if (new_dir_blocks > orig_dir_blocks)
				new_dir_blocks = orig_dir_blocks;
		}

		new_size = new_dir_blocks * (__u64)blksize;
		if (new_size > orig_size)
			new_size = orig_size;

		if (orig_blocks > 0U && orig_dir_blocks > 0U) {
			new_blocks = (orig_blocks * new_dir_blocks + orig_dir_blocks - 1U) /
				     orig_dir_blocks;
			if (new_blocks == 0U)
				new_blocks = 1U;
			if (new_blocks > orig_blocks)
				new_blocks = orig_blocks;
		}
	}

	*out_nlink = new_nlink;
	*out_size = new_size;
	*out_blocks = new_blocks;
}

#endif /* _UID_SCOPE_TABLE_H */
