#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "uid_scope_table.h"

static void test_valid_multi_caller_and_multi_user(void)
{
	struct uid_scope_blob_hdr hdr = {
		.abi_version = UID_SCOPE_ABI_VERSION,
		.flags = 0,
		.caller_count = 3,
		.total_targets = 8,
	};
	struct uid_scope_caller_desc callers[3] = {
		{ .caller_uid = 10100, .target_offset = 0, .target_count = 3, .reserved = 0 },
		{ .caller_uid = 10200, .target_offset = 3, .target_count = 3, .reserved = 0 },
		{ .caller_uid = 99910100, .target_offset = 6, .target_count = 2, .reserved = 0 },
	};
	__u32 targets[8] = {
		10050, 10300, 19999,
		10000, 10100, 10999,
		10505, 99910250, /* includes a cross-user target 10505 for caller 99910100 */
	};
	struct uid_scope_caller_compiled compiled[3];
	__u32 cross_targets[4];
	__u32 cross_count;
	size_t bytes = 0;

	assert(uid_scope_calc_body_bytes(&hdr, &bytes) == 0);
	assert(bytes == 3 * sizeof(struct uid_scope_caller_desc) + 8 * sizeof(__u32));
	assert(uid_scope_validate_body(&hdr, callers, targets) == 0);

	cross_count = uid_scope_count_cross_targets(callers, 3, targets);
	assert(cross_count == 1U);
	uid_scope_compile_table(callers, 3, targets, compiled, cross_targets);
	assert(compiled[0].cross_count == 0U);
	assert(compiled[1].cross_count == 0U);
	assert(compiled[2].cross_count == 1U);
	assert(cross_targets[compiled[2].cross_offset] == 10505U);

	/* Exhaustive equivalence between raw binary search and compiled constant-path bitset */
	{
		const __u32 test_callers[] = { 0U, 1000U, 9999U, 10100U, 10150U, 10200U, 99910100U, 0xFFFFFFFFU };
		const __u32 special_targets[] = {
			0U, 1000U, 8998U, 9997U, 9998U, 9999U,
			10000U, 10050U, 10100U, 10200U, 10300U, 10505U, 10999U,
			19997U, 19998U, 19999U, 20000U, 100000U,
			99909999U, 99910000U, 99910100U, 99910250U, 99919999U, 99920000U,
			UID_SCOPE_ABSENT_UID, 0xFFFFFFFFU,
		};
		size_t ci, ti;

		for (ci = 0; ci < sizeof(test_callers) / sizeof(test_callers[0]); ci++) {
			__u32 c = test_callers[ci];

			for (ti = 0; ti < sizeof(special_targets) / sizeof(special_targets[0]); ti++) {
				__u32 t = special_targets[ti];
				bool raw = uid_scope_lookup_raw(callers, 3, targets, c, t);
				__u32 bit = uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, c, t);
				__u32 masked = uid_scope_mask_uid_ct(t, bit);

				assert(bit == (raw ? 1U : 0U));
				if (raw)
					assert(masked == UID_SCOPE_ABSENT_UID);
				else
					assert(masked == t);
			}
		}

		/* Full sweep across [9000..20500] for caller 10100 */
		for (__u32 t = 9000U; t <= 20500U; t++) {
			bool raw = uid_scope_lookup_raw(callers, 3, targets, 10100U, t);
			__u32 bit = uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, 10100U, t);

			assert(bit == (raw ? 1U : 0U));
		}
	}

	/* Spot checks */
	assert(uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, 10100U, 10050U) == 1U);
	assert(uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, 10100U, 19999U) == 1U);
	assert(uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, 10100U, 10100U) == 0U);
	assert(uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, 10100U, 9998U) == 0U);
	assert(uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, 10100U, 19998U) == 0U);
	assert(uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, 99910100U, 10505U) == 1U);
	assert(uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, 99910100U, 99910250U) == 1U);
	assert(uid_scope_lookup_compiled_ct(compiled, 3, cross_targets, 99910100U, 99910100U) == 0U);
}

static void test_rejects_malformed_inputs(void)
{
	struct uid_scope_blob_hdr hdr = {
		.abi_version = UID_SCOPE_ABI_VERSION,
		.flags = 0,
		.caller_count = 1,
		.total_targets = 2,
	};
	struct uid_scope_caller_desc callers[2] = {
		{ .caller_uid = 10100, .target_offset = 0, .target_count = 2, .reserved = 0 },
		{ .caller_uid = 10100, .target_offset = 0, .target_count = 1, .reserved = 0 },
	};
	__u32 targets[2] = { 10200, 10300 };
	size_t bytes = 0;

	/* Bad ABI / flags */
	hdr.abi_version = 2;
	assert(uid_scope_calc_body_bytes(&hdr, &bytes) == -EINVAL);
	hdr.abi_version = UID_SCOPE_ABI_VERSION;
	hdr.flags = 1;
	assert(uid_scope_calc_body_bytes(&hdr, &bytes) == -EINVAL);
	hdr.flags = 0;

	/* Empty table valid only with zero targets */
	hdr.caller_count = 0;
	hdr.total_targets = 1;
	assert(uid_scope_calc_body_bytes(&hdr, &bytes) == -EINVAL);
	hdr.total_targets = 0;
	assert(uid_scope_calc_body_bytes(&hdr, &bytes) == 0);
	assert(uid_scope_validate_body(&hdr, NULL, NULL) == 0);

	/* Limits */
	hdr.caller_count = UID_SCOPE_MAX_CALLERS + 1;
	assert(uid_scope_calc_body_bytes(&hdr, &bytes) == -E2BIG);
	hdr.caller_count = 1;
	hdr.total_targets = UID_SCOPE_MAX_TOTAL_TARGETS + 1;
	assert(uid_scope_calc_body_bytes(&hdr, &bytes) == -E2BIG);

	/* Duplicate / unsorted callers */
	hdr.caller_count = 2;
	hdr.total_targets = 2;
	assert(uid_scope_validate_body(&hdr, callers, targets) == -EINVAL);

	/* Self in target list */
	hdr.caller_count = 1;
	targets[0] = 10100;
	assert(uid_scope_validate_body(&hdr, callers, targets) == -EINVAL);

	/* Unsorted targets */
	targets[0] = 10300;
	targets[1] = 10200;
	assert(uid_scope_validate_body(&hdr, callers, targets) == -EINVAL);

	/* Non-app target UID */
	targets[0] = 1000;
	targets[1] = 10200;
	assert(uid_scope_validate_body(&hdr, callers, targets) == -EINVAL);

	/* Out-of-bounds slice */
	targets[0] = 10200;
	targets[1] = 10300;
	callers[0].target_offset = 1;
	callers[0].target_count = 2;
	assert(uid_scope_validate_body(&hdr, callers, targets) == -EINVAL);

	/* Non-zero reserved field */
	callers[0].target_offset = 0;
	callers[0].reserved = 1;
	assert(uid_scope_validate_body(&hdr, callers, targets) == -EINVAL);

	/* System caller rejected */
	callers[0].reserved = 0;
	callers[0].caller_uid = 1000;
	assert(uid_scope_validate_body(&hdr, callers, targets) == -EINVAL);
}

static void test_vfs_table_and_case_insensitive_lookup(void)
{
	/* Sorted ASCII case-insensitively: bin.mt.plus < com.miHoYo.Genshin < com.suqi8.oshin */
	const char str_pool[] = "bin.mt.plus\0com.miHoYo.Genshin\0com.suqi8.oshin\0";
	struct uid_scope_vfs_pkg_desc pkgs[3] = {
		{ .str_offset = 0, .str_len = 11, .reserved = 0 },
		{ .str_offset = 12, .str_len = 18, .reserved = 0 },
		{ .str_offset = 31, .str_len = 15, .reserved = 0 },
	};
	struct uid_scope_vfs_caller_desc raw_callers[2] = {
		{ .caller_uid = 10374, .hidden_data_app_dirs = 24, .pkg_ref_offset = 0, .pkg_ref_count = 2 },
		{ .caller_uid = 10400, .hidden_data_app_dirs = 1, .pkg_ref_offset = 2, .pkg_ref_count = 1 },
	};
	__u32 refs[3] = { 0, 1, 2 };
	struct uid_scope_vfs_blob_hdr hdr = {
		.abi_version = UID_SCOPE_VFS_ABI_VERSION,
		.flags = 0,
		.caller_count = 2,
		.pkg_count = 3,
		.total_refs = 3,
		.str_bytes = sizeof(str_pool) - 1,
	};
	struct uid_scope_vfs_caller_compiled compiled[2];
	size_t bytes = 0;

	assert(uid_scope_vfs_calc_body_bytes(&hdr, &bytes) == 0);
	assert(uid_scope_vfs_validate_body(&hdr, raw_callers, pkgs, refs, str_pool) == 0);

	memset(compiled, 0, sizeof(compiled));
	compiled[0].caller_uid = 10374;
	compiled[0].user_id = 0;
	compiled[0].hidden_data_app_dirs = 24;
	compiled[0].pkg_ref_offset = 0;
	compiled[0].pkg_ref_count = 2;
	compiled[1].caller_uid = 10400;
	compiled[1].user_id = 0;
	compiled[1].hidden_data_app_dirs = 1;
	compiled[1].pkg_ref_offset = 2;
	compiled[1].pkg_ref_count = 1;

	/* Exact + case-folded matches for caller 10374 */
	assert(uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10374, "bin.mt.plus", 11));
	assert(uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10374, "BIN.MT.PLUS", 11));
	assert(uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10374, "com.mihoyo.genshin", 18));
	assert(uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10374, "COM.MIHOYO.GENSHIN", 18));

	/* Not hidden for 10374, but hidden for 10400 */
	assert(!uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10374, "com.suqi8.oshin", 15));
	assert(uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10400, "Com.Suqi8.Oshin", 15));
	assert(!uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10400, "bin.mt.plus", 11));

	/* Unscoped caller & system caller & dot entries */
	assert(!uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10500, "bin.mt.plus", 11));
	assert(!uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 1000, "bin.mt.plus", 11));
	assert(!uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10374, ".", 1));
	assert(!uid_scope_vfs_is_pkg_hidden(compiled, 2, pkgs, 3, refs, str_pool, 10374, "..", 2));

	/* Malformed VFS inputs */
	{
		struct uid_scope_vfs_pkg_desc bad_order[2] = { pkgs[1], pkgs[0] };
		struct uid_scope_vfs_blob_hdr bad_hdr = hdr;

		bad_hdr.pkg_count = 2;
		bad_hdr.caller_count = 1;
		bad_hdr.total_refs = 1;
		assert(uid_scope_vfs_validate_body(&bad_hdr, raw_callers, bad_order, refs, str_pool) == -EINVAL);
	}
	{
		/* Case-insensitive duplicate package rejected */
		const char dup_pool[] = "com.Foo\0com.foo\0";
		struct uid_scope_vfs_pkg_desc dup_pkgs[2] = {
			{ .str_offset = 0, .str_len = 7, .reserved = 0 },
			{ .str_offset = 8, .str_len = 7, .reserved = 0 },
		};
		struct uid_scope_vfs_blob_hdr dup_hdr = {
			.abi_version = UID_SCOPE_VFS_ABI_VERSION,
			.flags = 0,
			.caller_count = 1,
			.pkg_count = 2,
			.total_refs = 1,
			.str_bytes = sizeof(dup_pool) - 1,
		};
		struct uid_scope_vfs_caller_desc one_caller[1] = {
			{ .caller_uid = 10374, .hidden_data_app_dirs = 0, .pkg_ref_offset = 0, .pkg_ref_count = 1 },
		};
		__u32 one_ref[1] = { 0 };

		assert(uid_scope_vfs_validate_body(&dup_hdr, one_caller, dup_pkgs, one_ref, dup_pool) == -EINVAL);
	}
}

static void test_dir_stat_scaling(void)
{
	__u32 nlink = 0;
	__u64 size = 0;
	__u64 blocks = 0;

	/* Blacklist mode: 259 -> 234 (25 hidden) */
	uid_scope_scale_dir_stat(259, 24576, 48, 4096, 25, &nlink, &size, &blocks);
	assert(nlink == 234U);
	assert(size == 24576U);
	assert(blocks == 48U);

	/* Whitelist mode: 259 -> 39 (220 hidden) -> shrinks to 1 dir block (4096B / 8 blocks) */
	uid_scope_scale_dir_stat(259, 24576, 48, 4096, 220, &nlink, &size, &blocks);
	assert(nlink == 39U);
	assert(size == 4096U);
	assert(blocks == 8U);

	/* All hidden: clamps safely to nlink == 2, 1 block */
	uid_scope_scale_dir_stat(259, 24576, 48, 4096, 500, &nlink, &size, &blocks);
	assert(nlink == 2U);
	assert(size == 4096U);
	assert(blocks == 8U);

	/* Small inline dir (Android/obb: 3452B <= 4096B): keeps size/blocks intact, deducts nlink */
	uid_scope_scale_dir_stat(29, 3452, 7, 4096, 4, &nlink, &size, &blocks);
	assert(nlink == 25U);
	assert(size == 3452U);
	assert(blocks == 7U);
}

int main(void)
{
	test_valid_multi_caller_and_multi_user();
	test_rejects_malformed_inputs();
	test_vfs_table_and_case_insensitive_lookup();
	test_dir_stat_scaling();
	printf("test_uid_scope_table: PASS\n");
	return 0;
}
