#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "uid_scope_table.h"

static void test_valid_multi_caller_and_multi_user(void)
{
	struct uid_scope_blob_hdr hdr = {
		.abi_version = UID_SCOPE_ABI_VERSION,
		.flags = 0,
		.caller_count = 3,
		.total_targets = 6,
	};
	struct uid_scope_caller_desc callers[3] = {
		{ .caller_uid = 10100, .target_offset = 0, .target_count = 2, .reserved = 0 },
		{ .caller_uid = 10200, .target_offset = 2, .target_count = 3, .reserved = 0 },
		{ .caller_uid = 99910100, .target_offset = 5, .target_count = 1, .reserved = 0 },
	};
	__u32 targets[6] = {
		10050, 10300,
		10000, 10100, 10999,
		99910250,
	};
	size_t bytes = 0;

	assert(uid_scope_calc_body_bytes(&hdr, &bytes) == 0);
	assert(bytes == 3 * sizeof(struct uid_scope_caller_desc) + 6 * sizeof(__u32));
	assert(uid_scope_validate_body(&hdr, callers, targets) == 0);

	/* Caller 10100 */
	assert(uid_scope_lookup_raw(callers, 3, targets, 10100, 10050));
	assert(uid_scope_lookup_raw(callers, 3, targets, 10100, 10300));
	assert(!uid_scope_lookup_raw(callers, 3, targets, 10100, 10100));
	assert(!uid_scope_lookup_raw(callers, 3, targets, 10100, 10200));
	assert(!uid_scope_lookup_raw(callers, 3, targets, 10100, 1000));

	/* Caller 10200 */
	assert(uid_scope_lookup_raw(callers, 3, targets, 10200, 10000));
	assert(uid_scope_lookup_raw(callers, 3, targets, 10200, 10100));
	assert(uid_scope_lookup_raw(callers, 3, targets, 10200, 10999));
	assert(!uid_scope_lookup_raw(callers, 3, targets, 10200, 10300));

	/* Dual-app / secondary user caller 99910100 */
	assert(uid_scope_lookup_raw(callers, 3, targets, 99910100, 99910250));
	assert(!uid_scope_lookup_raw(callers, 3, targets, 99910100, 10050));
	assert(!uid_scope_lookup_raw(callers, 3, targets, 99910100, 99910100));

	/* Non-scoped callers and privileged callers are never filtered */
	assert(!uid_scope_lookup_raw(callers, 3, targets, 10150, 10050));
	assert(!uid_scope_lookup_raw(callers, 3, targets, 0, 10050));
	assert(!uid_scope_lookup_raw(callers, 3, targets, 1000, 10050));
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
