#include <assert.h>
#include <errno.h>
#include <stdio.h>

#include "xcy_reclaim_lease.h"
#include "xcy_reclaim_protection.h"

static void test_sync_lease(void)
{
	const char boot[] = "01234567-89ab-cdef-0123-456789abcdef";
	const char previous_boot[] = "01234567-89ab-cdef-0123-456789abcdee";
	const char active[] =
		"{\"version\":1,\"uid\":10123,\"pid\":120,\"startTime\":\"95\","
		"\"expiresAt\":3000,\"owner\":\"headless\",\"state\":\"active\","
		"\"bootId\":\"01234567-89ab-cdef-0123-456789abcdef\",\"token\":\"opaque\"}";
	char malformed[sizeof(active) + 9];
	xcy_sync_lease_t lease;
	size_t size = sizeof(active) - 1;

	assert(xcy_parse_sync_lease(active, size, boot, 2000, &lease) == 1);
	assert(lease.uid == 10123 && lease.pid == 120 && lease.start_ticks == 95);
	assert(lease.expires_ms == 3000 && lease.headless);
	{
		const char v2_released[] =
			"{\"version\":2,\"owner\":\"headless\",\"pid\":16676,"
			"\"requestId\":\"req-1\",\"lease\":\"lease-1\",\"uid\":10500,"
			"\"startTime\":3015,\"bootId\":\"01234567-89ab-cdef-0123-456789abcdef\","
			"\"expiresAt\":1500,\"state\":\"released\",\"routeMode\":\"NEEDS_PROXY\"}";
		assert(xcy_parse_sync_lease(v2_released, sizeof(v2_released) - 1, boot, 2000, &lease) == 2);
	}
	assert(xcy_parse_sync_lease(active, size, boot, 3000, &lease) == 2);
	assert(xcy_parse_sync_lease(active, size, previous_boot, 100, &lease) == 2);
	assert(xcy_parse_sync_lease(active, size - 1, boot, 2000, &lease) == 0);
	snprintf(malformed, sizeof(malformed), "%.*s,\"pid\":1}", (int)size - 1, active);
	assert(xcy_parse_sync_lease(malformed, strlen(malformed), boot, 2000, &lease) == 0);
}

static void test_audio(void)
{
	const char valid[] = "XCY_AUDIO_V1 round-12 1000 5100 1\nU 10100\nEND round-12\n";
	const char empty[] = "XCY_AUDIO_V1 round-12 1000 5100 0\nEND round-12\n";
	const char truncated[] = "XCY_AUDIO_V1 round-12 1000 5100 1\nEND round-12\n";
	struct xcy_reclaim_protection_frame frame = {0};

	assert(!xcy_reclaim_audio_parse(valid, sizeof(valid) - 1, "round-12", 1000, 1020, &frame));
	assert(frame.view.ready && frame.view.playback_count == 1 && frame.view.playback_uids[0] == 10100);
	xcy_reclaim_protection_free(&frame);
	assert(!xcy_reclaim_audio_parse(empty, sizeof(empty) - 1, "round-12", 1000, 1020, &frame));
	assert(frame.view.ready && !frame.view.playback_count);
	xcy_reclaim_protection_free(&frame);
	assert(xcy_reclaim_audio_parse(truncated, sizeof(truncated) - 1, "round-12", 1000, 1020, &frame) == -EINVAL);
	assert(xcy_reclaim_audio_parse(valid, sizeof(valid) - 1, "round-13", 1000, 1020, &frame) == -EINVAL);
	assert(xcy_reclaim_audio_parse(valid, sizeof(valid) - 1, "round-12", 1001, 1020, &frame) == -EINVAL);
	assert(xcy_reclaim_audio_parse(valid, sizeof(valid) - 1, "round-12", 1000, 5100, &frame) == -EINVAL);
}

static const char scene_export[] =
	"version=1\nsource=scene_accessibility\ntime_sec=1200\n"
	"scene_foreground_pkg=org.example.active\nfocused_pkg=org.example.active\n"
	"active_pkg=\nvisible_pkgs=org.example.visible,org.example.active\n"
	"mapped_shell_pkgs=org.example.small\nwindowed_pkgs=org.example.small\n"
	"small_window_pkgs=org.example.small\nscene_analyzed_small_window_pkgs=\n"
	"scene_include_system_small_window_pkgs=\nwindow_count=3\n"
	"unmapped_shell_count=0\n";

static void assert_scene_rejected(char *data, int expected)
{
	struct xcy_reclaim_protection_frame frame = {0};

	assert(xcy_reclaim_scene_parse(data, 1201, 1200, 10080, 180000, &frame) == expected);
	assert(!frame.storage && !frame.names && !frame.scene_observed_ms);
	assert(!frame.view.visible.count && !frame.view.active.count);
}

static void test_scene(void)
{
	static const char *const required[] = {
		"version=", "source=", "time_sec=", "scene_foreground_pkg=", "focused_pkg=",
		"active_pkg=", "visible_pkgs=", "mapped_shell_pkgs=", "windowed_pkgs=",
		"small_window_pkgs=", "scene_analyzed_small_window_pkgs=",
		"scene_include_system_small_window_pkgs=", "unmapped_shell_count=",
	};
	static const char *const bad_small_windows[] = {
		" org.example.small", "org.example.bad!", ",org.example.small",
		"org.example.small,", "org.example.small,,org.example.valid",
	};
	struct xcy_reclaim_protection_frame frame = {0};
	char *data = xcy_snapshot_calloc(sizeof(scene_export), 1);
	char malformed[sizeof(scene_export) + 64];
	const char *small_windows = strstr(scene_export, "\nsmall_window_pkgs=") + 1;
	const char *suffix = strchr(small_windows, '\n');
	size_t i;

	assert(data);
	memcpy(data, scene_export, sizeof(scene_export));
	assert(!xcy_reclaim_scene_parse(data, 1201, 0, 10080, 180000, &frame));
	assert(frame.scene_observed_ms == 9080 && frame.scene_valid_ms == 180000);
	assert(frame.view.visible.count == 3 && frame.view.active.count == 1);
	assert(!strcmp(frame.view.active.values[0], "org.example.active"));
	assert(!strcmp(frame.view.visible.values[2], "org.example.small"));
	xcy_reclaim_protection_free(&frame);

	{
		static const char native_export[] =
			"version=1\nsource=task_stack_native\ntime_sec=1200\n"
			"scene_foreground_pkg=org.example.active\nfocused_pkg=org.example.active\n"
			"active_pkg=org.example.active\nvisible_pkgs=org.example.active\n"
			"mapped_shell_pkgs=\nwindowed_pkgs=\nsmall_window_pkgs=\n"
			"scene_analyzed_small_window_pkgs=\nscene_include_system_small_window_pkgs=\n"
			"unmapped_shell_count=0\n";
		char *native_data = xcy_snapshot_calloc(sizeof(native_export), 1);

		assert(native_data);
		memcpy(native_data, native_export, sizeof(native_export));
		assert(!xcy_reclaim_scene_parse(native_data, 1201, 0, 10080, 180000, &frame));
		assert(frame.view.visible.count == 1 && frame.view.active.count == 1);
		xcy_reclaim_protection_free(&frame);
	}

	for (i = 0; i < sizeof(scene_export) - 1; ++i) {
		memcpy(malformed, scene_export, i);
		malformed[i] = '\0';
		assert_scene_rejected(malformed, -EINVAL);
	}
	for (i = 0; i < sizeof(required) / sizeof(*required); ++i) {
		char *line, *next;

		strcpy(malformed, scene_export);
		line = strstr(malformed, required[i]);
		assert(line && (line == malformed || line[-1] == '\n'));
		next = strchr(line, '\n') + 1;
		memmove(line, next, strlen(next) + 1);
		assert_scene_rejected(malformed, -EINVAL);
	}
	for (i = 0; i < sizeof(bad_small_windows) / sizeof(*bad_small_windows); ++i) {
		snprintf(malformed, sizeof(malformed), "%.*ssmall_window_pkgs=%s%s",
			 (int)(small_windows - scene_export), scene_export, bad_small_windows[i], suffix);
		assert_scene_rejected(malformed, -EINVAL);
	}
	snprintf(malformed, sizeof(malformed), "%svisible_pkgs=\n", scene_export);
	assert_scene_rejected(malformed, -EINVAL);
	snprintf(malformed, sizeof(malformed), "%sbroken_line\n", scene_export);
	assert_scene_rejected(malformed, -EINVAL);
	strcpy(malformed, scene_export);
	malformed[sizeof(scene_export) - 3] = '1';
	assert_scene_rejected(malformed, -ESTALE);
	strcpy(malformed, scene_export);
	assert(xcy_reclaim_scene_parse(malformed, 1400, 0, 300000, 180000, &frame) == -ESTALE);
}

int main(void)
{
	test_audio();
	test_scene();
	test_sync_lease();
	puts("Audio, Scene and sync sources enforce freshness and complete observations");
	return 0;
}
