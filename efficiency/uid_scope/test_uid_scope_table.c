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

int main(void)
{
	test_valid_multi_caller_and_multi_user();
	test_rejects_malformed_inputs();
	printf("test_uid_scope_table: PASS\n");
	return 0;
}
