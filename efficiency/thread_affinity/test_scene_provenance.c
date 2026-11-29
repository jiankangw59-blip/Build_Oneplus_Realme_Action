/* SPDX-License-Identifier: GPL-2.0 */
#include <assert.h>
#include <stddef.h>
#include <stdio.h>

#include "scene_context_wire.h"
#include "scene_provenance.h"

static const char boot_id[] = "11111111-1111-4111-8111-111111111111";
static const char prior_boot_id[] = "22222222-2222-4222-8222-222222222222";

static void line(struct scene_provenance *stamp, const char *value)
{
	char text[128];
	size_t length = strlen(value);

	assert(length < sizeof(text));
	memcpy(text, value, length + 1);
	scene_provenance_line(stamp, text);
}

static struct scene_provenance published(const char *id, const char *elapsed)
{
	struct scene_provenance stamp = {};
	char text[128];

	snprintf(text, sizeof(text), "boot_id=%s\n", id);
	line(&stamp, text);
	line(&stamp, "source=scene_accessibility\n");
	line(&stamp, "producer_pid=1234\n");
	line(&stamp, "producer_uid=11001\n");
	line(&stamp, "producer_start_ticks=2000\n");
	snprintf(text, sizeof(text), "elapsed_realtime_ms=%s\n", elapsed);
	line(&stamp, text);
	return stamp;
}

static void test_foreground_lease(void)
{
	struct scene_provenance legacy = {};
	struct scene_provenance stamp;

	line(&legacy, "source=scene_accessibility\n");
	line(&legacy, "focused_pkg=com.example.launcher\n");
	/* A synthetic previous boot record can overlap the current elapsed time. */
	line(&legacy, "time_sec=1700000000\n");
	line(&legacy, "uptime_ms=50000\n");
	assert(!scene_provenance_fresh(&legacy, boot_id, 17, 49010, false));
	assert(!scene_provenance_fresh(&legacy, boot_id, 17, 50020, false));
	stamp = published(prior_boot_id, "50000");
	line(&stamp, "boot_count=17\n");
	assert(!scene_provenance_fresh(&stamp, boot_id, 17, 50020, false));
	stamp = published(boot_id, "49000");
	assert(scene_provenance_fresh(&stamp, boot_id, 0, 49010, false));
	assert(!scene_provenance_fresh(&stamp, boot_id, 0, 49000 + SCENE_FEEDBACK_ADMISSION_MS, false));
	assert(scene_provenance_fresh(&stamp, boot_id, 0, 49000 + SCENE_FEEDBACK_LEASE_MS - 1, true));
	assert(!scene_provenance_fresh(&stamp, boot_id, 0, 49000 + SCENE_FEEDBACK_LEASE_MS, true));
	assert(!scene_provenance_fresh(&stamp, boot_id, 0, 48999, false));
	stamp = published(boot_id, "54005");
	assert(scene_provenance_fresh(&stamp, boot_id, 0, 54010, false));
	line(&stamp, "producer_pid=1234\n");
	assert(!scene_provenance_fresh(&stamp, boot_id, 0, 54010, false));
	stamp = published(boot_id, "0");
	assert(!scene_provenance_fresh(&stamp, boot_id, 0, 0, false));
	stamp = published(boot_id, "18446744073709551616");
	assert(!scene_provenance_fresh(&stamp, boot_id, 0, 54010, false));
}

static void test_boot_count_and_uid(void)
{
	struct scene_provenance stamp = {};

	line(&stamp, "boot_count=17");
	line(&stamp, "source=scene_accessibility");
	line(&stamp, "producer_pid=1234");
	line(&stamp, "producer_start_ticks=2000");
	line(&stamp, "elapsed_realtime_ms=49000");
	assert(!scene_provenance_fresh(&stamp, boot_id, 17, 49010, false));
	assert(!scene_provenance_owner(&stamp, 11001));
	line(&stamp, "producer_uid=11001");
	assert(scene_provenance_fresh(&stamp, boot_id, 17, 49010, false));
	assert(!scene_provenance_fresh(&stamp, boot_id, 16, 49010, false));
	assert(!scene_provenance_fresh(&stamp, boot_id, 0, 49010, false));
	assert(scene_provenance_owner(&stamp, 11001));
	assert(!scene_provenance_owner(&stamp, 11002));
	assert(!scene_provenance_owner(&stamp, 0));
	line(&stamp, "boot_id=");
	assert(!scene_provenance_fresh(&stamp, boot_id, 17, 49010, false));
}

static void test_process_identity_and_wire(void)
{
	struct scene_context context, renewed;
	char old[] = "com.app\tcom.app\t0\t0\t-\n";
	char current[] = "com.app\tcom.app\t0\t0\t-\t114000000000\n";
	char next[] = "com.app\tcom.app\t0\t0\t-\t119005000000\n";
	char expired[] = "com.app\tcom.app\t0\t0\t-\t0\n";
	char game[] = "com.app\tcom.app\t0\t1\t-\t114000000000\n";
	char screen_off[] = "com.app\tcom.app\t1\t0\t-\t114000000000\n";
	char invalid[] = "com.app\tcom.app\t0\t0\t-\t18446744073709551616\n";
	char negative[] = "com.app\tcom.app\t0\t0\t-\t-5\n";
	char process[] = "1234 (name ) ends) S 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 2000 23";

	assert(scene_producer_start_ticks(process) == 2000);
	assert(!parse_scene_context(old, &context) && !context.feedback_deadline_ns);
	assert(!parse_scene_context(current, &context) && context.feedback_deadline_ns == 114000000000ULL);
	assert(!parse_scene_context(next, &renewed) && renewed.feedback_deadline_ns == 119005000000ULL);
	assert(!memcmp(&context, &renewed, offsetof(struct scene_context, feedback_deadline_ns)));
	assert(!parse_scene_context(expired, &context) && !context.feedback_deadline_ns);
	assert(!parse_scene_context(game, &context) && !context.feedback_deadline_ns);
	assert(!parse_scene_context(screen_off, &context) && !context.feedback_deadline_ns);
	assert(parse_scene_context(invalid, &context) == -EINVAL);
	assert(parse_scene_context(negative, &context) == -EINVAL);
}

int main(void)
{
	test_foreground_lease();
	test_boot_count_and_uid();
	test_process_identity_and_wire();
	puts("scene provenance: current boot, lease expiry, legacy compatibility and wire validation passed");
	return 0;
}
