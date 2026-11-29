/* SPDX-License-Identifier: GPL-2.0 */
#ifndef ACE6_SCENE_PROVENANCE_H
#define ACE6_SCENE_PROVENANCE_H

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SCENE_BOOT_ID_SIZE 37
#define SCENE_FEEDBACK_ADMISSION_MS 5000
#define SCENE_FEEDBACK_LEASE_MS 65000

enum scene_stamp_field {
	SCENE_STAMP_BOOT_ID = 1,
	SCENE_STAMP_PID = 2,
	SCENE_STAMP_START = 4,
	SCENE_STAMP_PUBLISHED = 8,
	SCENE_STAMP_SOURCE = 16,
	SCENE_STAMP_BOOT_COUNT = 32,
	SCENE_STAMP_UID = 64,
};

struct scene_provenance {
	char boot_id[SCENE_BOOT_ID_SIZE];
	uint64_t boot_count, pid, uid, start_ticks, published_ms;
	unsigned int fields;
	bool invalid;
};

static inline bool scene_boot_id_valid(const char *value)
{
	if (strlen(value) != SCENE_BOOT_ID_SIZE - 1)
		return false;
	for (unsigned int i = 0; i < SCENE_BOOT_ID_SIZE - 1; i++) {
		char ch = value[i];

		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (ch != '-')
				return false;
		} else if ((ch < '0' || ch > '9') && (ch < 'a' || ch > 'f')) {
			return false;
		}
	}
	return true;
}

static inline uint64_t scene_provenance_number(const char *value)
{
	char *end;
	unsigned long long number;

	if (*value < '0' || *value > '9')
		return 0;
	errno = 0;
	number = strtoull(value, &end, 10);
	return errno || *end ? 0 : number;
}

static inline void scene_provenance_line(struct scene_provenance *stamp, char *line)
{
	const char *value = strchr(line, '=');
	unsigned int bit;

	if (!value)
		return;
	value++;
	line[strcspn(line, "\r\n")] = '\0';
	if (!strncmp(line, "boot_id=", 8)) {
		bit = SCENE_STAMP_BOOT_ID;
		if (scene_boot_id_valid(value))
			memcpy(stamp->boot_id, value, sizeof(stamp->boot_id));
		else
			stamp->invalid = true;
	} else if (!strncmp(line, "boot_count=", 11)) {
		bit = SCENE_STAMP_BOOT_COUNT;
		stamp->boot_count = scene_provenance_number(value);
	} else if (!strncmp(line, "producer_pid=", 13)) {
		bit = SCENE_STAMP_PID;
		stamp->pid = scene_provenance_number(value);
	} else if (!strncmp(line, "producer_uid=", 13)) {
		bit = SCENE_STAMP_UID;
		stamp->uid = scene_provenance_number(value);
	} else if (!strncmp(line, "producer_start_ticks=", 21)) {
		bit = SCENE_STAMP_START;
		stamp->start_ticks = scene_provenance_number(value);
	} else if (!strncmp(line, "elapsed_realtime_ms=", 20)) {
		bit = SCENE_STAMP_PUBLISHED;
		stamp->published_ms = scene_provenance_number(value);
	} else if (!strncmp(line, "source=", 7)) {
		bit = SCENE_STAMP_SOURCE;
		if (strcmp(value, "scene_accessibility"))
			stamp->invalid = true;
	} else {
		return;
	}
	if (stamp->fields & bit)
		stamp->invalid = true;
	stamp->fields |= bit;
}

static inline bool scene_provenance_fresh(const struct scene_provenance *stamp,
					 const char *boot_id, uint64_t boot_count,
					 uint64_t now, bool already_admitted)
{
	const unsigned int required = SCENE_STAMP_PID | SCENE_STAMP_START |
		SCENE_STAMP_PUBLISHED | SCENE_STAMP_SOURCE | SCENE_STAMP_UID;
	bool current_boot = stamp->fields & SCENE_STAMP_BOOT_ID ?
		boot_id[0] && !strcmp(stamp->boot_id, boot_id) :
		boot_count && stamp->boot_count == boot_count;

	uint64_t max_age = already_admitted ? SCENE_FEEDBACK_LEASE_MS : SCENE_FEEDBACK_ADMISSION_MS;

	return !stamp->invalid && current_boot && (stamp->fields & required) == required && stamp->pid &&
		stamp->pid <= INT_MAX && stamp->uid >= 10000 && stamp->start_ticks && stamp->published_ms &&
		stamp->published_ms <= UINT64_MAX / 1000000 - SCENE_FEEDBACK_LEASE_MS &&
		stamp->published_ms <= now &&
		now - stamp->published_ms < max_age;
}

static inline bool scene_provenance_owner(const struct scene_provenance *stamp, uint64_t owner)
{
	return (stamp->fields & SCENE_STAMP_UID) && owner >= 10000 && stamp->uid == owner;
}

/* /proc/[pid]/stat comm can contain spaces and parentheses. */
static inline uint64_t scene_producer_start_ticks(char *stat_line)
{
	char *at = strrchr(stat_line, ')');
	char *end;

	if (!at)
		return 0;
	at++;
	for (unsigned int field = 3; field <= 22; field++) {
		while (*at == ' ')
			at++;
		end = at + strcspn(at, " \t\r\n");
		if (end == at)
			return 0;
		if (field == 22) {
			*end = '\0';
			return scene_provenance_number(at);
		}
		at = end;
	}
	return 0;
}

#endif
