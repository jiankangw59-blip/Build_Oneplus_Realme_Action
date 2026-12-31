// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#include "ace6_affinity_uapi.h"
#include "adaptive_watch.h"
#include "scene_provenance.h"

#define DEVICE "/dev/ace6_thread_affinity"

static int open_affinity_control(void)
{
	int fd = prctl(ACE6_AFF_PRCTL_OPEN_FD, (unsigned long)ACE6_AFF_MAGIC_LO,
		       (unsigned long)ACE6_AFF_MAGIC_HI, 0UL, 0UL);
	if (fd >= 0)
		return fd;
	if (errno != EINVAL)
		return -1;
	return open(DEVICE, O_RDWR | O_CLOEXEC);
}
#define SCENE_APP "com.omarea.vtools"
#define SCENE_APP_DIR "/data/user/0/" SCENE_APP
#define SCENE_RECORD SCENE_APP_DIR "/files/xiaocaiye_a11y_state"
#define PACKAGE_SIZE 128
#define VISIBLE_SIZE 1024
#define NOTICE_SIZE (PACKAGE_SIZE + 2 * VISIBLE_SIZE + 64)
#define SNAPSHOT_EVENTS (IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE | IN_MOVED_FROM)
#define DIRTY_SCENE (1 << 0)
#define DIRTY_PANEL (1 << 1)
#define DIRTY_GAMES (1 << 2)
#define DIRTY_ALL   (DIRTY_SCENE | DIRTY_PANEL | DIRTY_GAMES)

struct source {
	char *directory;
	const char *name;
	int watch;
};
static bool context_windowed_cap, context_feedback_cap;
static bool feedback_initialized;
static char current_boot_id[SCENE_BOOT_ID_SIZE];
static uint64_t current_boot_count;
static int feedback_timer = -1, producer_watch = -1;
static int cached_display_off = -1;
static struct scene_provenance admitted;
static struct stat admitted_record;
static struct {
	bool loaded;
	bool dirty;
	struct stat stamp;
	char (*packages)[PACKAGE_SIZE];
	size_t count;
} game_cache;

static bool read_line(const char *path, char *line, size_t capacity)
{
	FILE *file = fopen(path, "re");
	bool ok = file && fgets(line, capacity, file);

	if (file)
		fclose(file);
	if (ok)
		line[strcspn(line, "\r\n")] = '\0';
	return ok;
}

static uint64_t read_boot_count_once(void)
{
#ifdef __ANDROID__
	char boot_completed[PROP_VALUE_MAX], line[64];
	FILE *settings;
	uint64_t value = 0;

	/* boot-service.sh waits for this before starting the existing watcher. */
	if (__system_property_get("sys.boot_completed", boot_completed) != 1 ||
	    strcmp(boot_completed, "1"))
		return 0;
	settings = popen("/system/bin/timeout -k 1 2 /system/bin/settings get global boot_count", "r");
	if (!settings)
		return 0;
	if (fgets(line, sizeof(line), settings)) {
		line[strcspn(line, "\r\n")] = '\0';
		value = scene_provenance_number(line);
	}
	if (pclose(settings) == 0 && value <= INT_MAX)
		return value;
#endif
	return 0;
}

static void initialize_feedback(void)
{
	if (feedback_initialized)
		return;
	feedback_initialized = true;
	if (!read_line("/proc/sys/kernel/random/boot_id", current_boot_id, sizeof(current_boot_id)) ||
	    !scene_boot_id_valid(current_boot_id))
		current_boot_id[0] = '\0';
	current_boot_count = read_boot_count_once();
	if (current_boot_id[0] || current_boot_count)
		feedback_timer = timerfd_create(CLOCK_BOOTTIME, TFD_CLOEXEC | TFD_NONBLOCK);
	if (feedback_timer < 0)
		fprintf(stderr, "Scene feedback provenance unavailable; static context retained\n");
	else if (!current_boot_count)
		fprintf(stderr, "Scene feedback boot count unavailable; matching boot UUID required\n");
}

static bool scene_producer_matches(pid_t pid, uid_t owner, uint64_t start_ticks)
{
	char path[64], line[4096];
	FILE *status;
	bool match = false;

	snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
	if (!read_line(path, line, sizeof(line)) || strcmp(line, SCENE_APP))
		return false;
	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	if (!read_line(path, line, sizeof(line)) ||
	    scene_producer_start_ticks(line) != start_ticks)
		return false;
	snprintf(path, sizeof(path), "/proc/%d/status", pid);
	status = fopen(path, "re");
	if (!status)
		return false;
	while (fgets(line, sizeof(line), status)) {
		unsigned int real, effective, saved, fs;

		if (sscanf(line, "Uid: %u %u %u %u", &real, &effective, &saved, &fs) == 4) {
			match = real == owner && effective == owner && saved == owner && fs == owner;
			break;
		}
	}
	fclose(status);
	return match;
}

static int scene_live_producer(const struct scene_provenance *stamp, uid_t owner)
{
#ifdef SYS_pidfd_open
	pid_t pid = (pid_t)stamp->pid;
	struct pollfd probe = { .fd = syscall(SYS_pidfd_open, pid, 0), .events = POLLIN };

	if (probe.fd < 0)
		return -1;
	if (scene_producer_matches(pid, owner, stamp->start_ticks) &&
	    poll(&probe, 1, 0) == 0)
		return probe.fd;
	close(probe.fd);
#endif
	return -1;
}

static bool same_record(const struct stat *first, const struct stat *second)
{
	return first->st_dev == second->st_dev && first->st_ino == second->st_ino &&
		first->st_uid == second->st_uid && first->st_size == second->st_size &&
		first->st_ctim.tv_sec == second->st_ctim.tv_sec &&
		first->st_ctim.tv_nsec == second->st_ctim.tv_nsec;
}

static int scene_verify_provenance(const char *path, FILE *file,
		const struct scene_provenance *stamp, const struct stat *before)
{
	struct stat opened, published, app;
	struct timespec now;
	bool same_stamp = producer_watch >= 0 && stamp->pid == admitted.pid &&
		stamp->start_ticks == admitted.start_ticks && stamp->published_ms == admitted.published_ms &&
		same_record(before, &admitted_record);

	if (feedback_timer < 0 || strcmp(path, SCENE_RECORD) ||
	    clock_gettime(CLOCK_BOOTTIME, &now) ||
	    !scene_provenance_fresh(stamp, current_boot_id, current_boot_count,
		(uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000, same_stamp) ||
	    (!same_stamp && producer_watch >= 0 && stamp->published_ms <= admitted.published_ms) ||
	    fstat(fileno(file), &opened) || lstat(path, &published) ||
	    stat(SCENE_APP_DIR, &app) || !S_ISDIR(app.st_mode) ||
	    !S_ISREG(published.st_mode) || (published.st_mode & 022) ||
	    published.st_nlink != 1 || !scene_provenance_owner(stamp, published.st_uid) ||
	    published.st_uid != app.st_uid || !same_record(before, &opened) ||
	    !same_record(&opened, &published))
		return -1;
	return scene_live_producer(stamp, published.st_uid);
}

static bool renew_feedback(int producer, const struct scene_provenance *stamp)
{
	struct itimerspec duration = {};

	if (producer >= 0 && feedback_timer >= 0) {
		uint64_t expires = stamp->published_ms + SCENE_FEEDBACK_LEASE_MS;
		struct timespec now;

		duration.it_value.tv_sec = expires / 1000;
		duration.it_value.tv_nsec = (expires % 1000) * 1000000;
		if (clock_gettime(CLOCK_BOOTTIME, &now) ||
		    (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000 >= expires ||
		    timerfd_settime(feedback_timer, TFD_TIMER_ABSTIME, &duration, NULL)) {
			close(producer);
			producer = -1;
		}
	} else if (feedback_timer >= 0) {
		(void)timerfd_settime(feedback_timer, 0, &duration, NULL);
	}
	if (producer_watch >= 0)
		close(producer_watch);
	producer_watch = producer;
	if (producer_watch >= 0)
		admitted = *stamp;
	else
		memset(&admitted, 0, sizeof(admitted));
	return producer_watch >= 0;
}

static bool package_name(char dst[PACKAGE_SIZE], const char *value)
{
	size_t len = strcspn(value, ":\r\n \t");
	size_t i;

	if (!len || len >= PACKAGE_SIZE)
		return false;
	for (i = 0; i < len; i++)
		if (!isalnum((unsigned char)value[i]) && value[i] != '.' && value[i] != '_')
			return false;
	memcpy(dst, value, len);
	dst[len] = '\0';
	return true;
}

static int compare_names(const void *a, const void *b)
{
	return strcmp(a, b);
}

static int visible_packages(char out[VISIBLE_SIZE], char *value)
{
	char names[32][PACKAGE_SIZE];
	char *next;
	char *token;
	size_t count = 0, used = 0, i;

	out[0] = '\0';
	for (token = strtok_r(value, ", |\t\r\n", &next);
	     token;
	     token = strtok_r(NULL, ", |\t\r\n", &next)) {
		if (count == sizeof(names) / sizeof(names[0])) { errno = E2BIG; return -1; }
		if (!package_name(names[count], token)) { errno = EINVAL; return -1; }
		count++;
	}
	qsort(names, count, sizeof(names[0]), compare_names);
	for (i = 0; i < count; i++) {
		size_t len = strlen(names[i]);

		if (i && !strcmp(names[i], names[i - 1]))
			continue;
		if (used + (used != 0) + len >= VISIBLE_SIZE) { errno = E2BIG; return -1; }
		if (used)
			out[used++] = ',';
		memcpy(out + used, names[i], len + 1);
		used += len;
	}
	return 0;
}

static int read_scene(const char *path, char foreground[PACKAGE_SIZE], char visible[VISIBLE_SIZE],
		       char windowed[VISIBLE_SIZE], bool *feedback_fresh)
{
	char candidates[3][PACKAGE_SIZE] = {};
	char line[4096];
	FILE *file = fopen(path, "re");
	struct scene_provenance stamp = {};
	struct stat before = {};
	int producer = -1;
	size_t i;

	*feedback_fresh = false;
	foreground[0] = '\0';
	visible[0] = '\0';
	windowed[0] = '\0';
	if (!file) {
		renew_feedback(-1, NULL);
		return 0;
	}
	if (context_feedback_cap)
		(void)fstat(fileno(file), &before);
	while (fgets(line, sizeof(line), file)) {
		if (context_feedback_cap)
			scene_provenance_line(&stamp, line);
		if (!strncmp(line, "scene_foreground_pkg=", 21))
			package_name(candidates[0], line + 21);
		else if (!strncmp(line, "focused_pkg=", 12))
			package_name(candidates[1], line + 12);
		else if (!strncmp(line, "active_pkg=", 11))
			package_name(candidates[2], line + 11);
		else if (!strncmp(line, "visible_pkgs=", 13)) {
			if (visible_packages(visible, line + 13)) { fclose(file); return -1; }
		} else if (!strncmp(line, "windowed_pkgs=", 14)) {
			if (visible_packages(windowed, line + 14)) { fclose(file); return -1; }
		}
	}
	if (!ferror(file)) {
		for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
			if (candidates[i][0]) {
				strcpy(foreground, candidates[i]);
				break;
			}
		}
		if (context_feedback_cap && foreground[0] && before.st_ino)
			producer = scene_verify_provenance(path, file, &stamp, &before);
	} else {
		visible[0] = '\0';
		windowed[0] = '\0';
	}
	fclose(file);
	*feedback_fresh = renew_feedback(producer, &stamp);
	if (*feedback_fresh)
		admitted_record = before;
	return 0;
}

static bool display_off(const char *path)
{
	FILE *file = fopen(path, "re");
	unsigned int value;
	bool off;

	if (!file)
		return false;
	off = fscanf(file, "%u", &value) == 1 && value <= 1;
	fclose(file);
	return off;
}

static bool same_game_stamp(const struct stat *first, const struct stat *second)
{
	return first->st_dev == second->st_dev && first->st_ino == second->st_ino &&
		first->st_size == second->st_size &&
		first->st_mtim.tv_sec == second->st_mtim.tv_sec &&
		first->st_mtim.tv_nsec == second->st_mtim.tv_nsec &&
		first->st_ctim.tv_sec == second->st_ctim.tv_sec &&
		first->st_ctim.tv_nsec == second->st_ctim.tv_nsec;
}

static void clear_game_cache(void)
{
	free(game_cache.packages);
	game_cache.packages = NULL;
	game_cache.count = 0;
	game_cache.loaded = false;
	game_cache.dirty = false;
}

static void refresh_game_cache(const char *path)
{
	struct stat st, opened;
	FILE *file;
	char line[4096];
	char (*packages)[PACKAGE_SIZE] = NULL;
	size_t count = 0, capacity = 0;

	if (!path || stat(path, &st) != 0) {
		clear_game_cache();
		return;
	}
	if (game_cache.loaded && !game_cache.dirty && same_game_stamp(&game_cache.stamp, &st))
		return;
	file = fopen(path, "re");
	if (!file) {
		clear_game_cache();
		return;
	}
	if (fstat(fileno(file), &opened) != 0) {
		fclose(file);
		clear_game_cache();
		return;
	}
	while (fgets(line, sizeof(line), file)) {
		const char *attr, *end;
		char pkg[PACKAGE_SIZE];

		if (!strstr(line, "<boolean ") || !strstr(line, "value=\"true\""))
			continue;
		attr = strstr(line, "name=\"");
		if (!attr)
			continue;
		attr += 6;
		end = strchr(attr, '"');
		if (!end || end == attr || (size_t)(end - attr) >= PACKAGE_SIZE)
			continue;
		memcpy(pkg, attr, (size_t)(end - attr));
		pkg[end - attr] = '\0';
		if (!package_name(pkg, pkg))
			continue;
		if (count == capacity) {
			size_t next_cap = capacity ? capacity * 2 : 32;
			char (*grown)[PACKAGE_SIZE] = realloc(packages, next_cap * sizeof(*packages));

			if (!grown) {
				free(packages);
				fclose(file);
				clear_game_cache();
				return;
			}
			packages = grown;
			capacity = next_cap;
		}
		memcpy(packages[count++], pkg, PACKAGE_SIZE);
	}
	fclose(file);
	if (count > 1)
		qsort(packages, count, sizeof(*packages), compare_names);
	free(game_cache.packages);
	game_cache.packages = packages;
	game_cache.count = count;
	game_cache.stamp = opened;
	game_cache.loaded = true;
	game_cache.dirty = false;
}

static bool is_scene_game(const char *path, const char *package)
{
	if (!path || !*package || !strcmp(package, "com.oplus.games") ||
	    !strcmp(package, "com.nearme.gamecenter") || !strcmp(package, "com.xiaoji.egggame") ||
	    !strcmp(package, "com.antutu.ABenchMark") || !strncmp(package, "com.winlator", 12))
		return false;
	refresh_game_cache(path);
	if (!game_cache.count)
		return false;
	return bsearch(package, game_cache.packages, game_cache.count,
		       sizeof(*game_cache.packages), compare_names) != NULL;
}

static int submit_context(int ctl, const char *node, const char *brightness, const char *games,
			  char last[NOTICE_SIZE])
{
	char foreground[PACKAGE_SIZE], visible[VISIBLE_SIZE], windowed[VISIBLE_SIZE], text[NOTICE_SIZE];
	bool off, game, feedback_fresh;
	int len;
	ssize_t wrote;

	if (read_scene(node, foreground, visible, windowed, &feedback_fresh))
		return -1;
	off = display_off(brightness);
	cached_display_off = off ? 1 : 0;
	game = !off && is_scene_game(games, foreground);
	if (feedback_fresh && (off || game))
		feedback_fresh = renew_feedback(-1, NULL);
	len = snprintf(text, sizeof(text), "?context\t%s\t%s\t%d",
		       foreground[0] ? foreground : "-", visible[0] ? visible : "-",
		       off);
	if (games || context_windowed_cap)
		len += snprintf(text + len, sizeof(text) - len, "\t%d", game);
	if (context_windowed_cap)
		len += snprintf(text + len, sizeof(text) - len, "\t%s", windowed[0] ? windowed : "-");
	if (context_feedback_cap)
		len += snprintf(text + len, sizeof(text) - len, "\t%llu", feedback_fresh ?
			(unsigned long long)(admitted.published_ms + SCENE_FEEDBACK_LEASE_MS) * 1000000 : 0ULL);
	text[len++] = '\n';
	text[len] = '\0';
	if (!strcmp(text, last))
		return 0;
	wrote = write(ctl, text, (size_t)len);
	if (wrote != len) {
		if (wrote >= 0)
			errno = EIO;
		return -1;
	}
	memcpy(last, text, (size_t)len + 1);
	return 0;
}

static int refresh_context(int *ctl, const char *node, const char *brightness, const char *games,
			   char last[NOTICE_SIZE], bool *deferred)
{
	if (*ctl < 0) {
		char features[1024];
		ssize_t length;

		*ctl = open_affinity_control();
		if (*ctl < 0)
			return -1;
		length = read(*ctl, features, sizeof(features) - 1);
		if (length < 0)
			return -1;
		features[length] = '\0';
		context_windowed_cap = strstr(features, "\ncontext_windowed=1\n") != NULL;
		context_feedback_cap = context_windowed_cap &&
			strstr(features, "\ncontext_feedback_deadline_v1=1\n") != NULL;
		if (context_feedback_cap)
			initialize_feedback();
	}
	if (!submit_context(*ctl, node, brightness, games, last)) {
		if (*deferred)
			fprintf(stderr, "Scene context recovered\n");
		*deferred = false;
		return 0;
	}
	if (errno != E2BIG && errno != ENOMEM)
		return -1;

	if (!*deferred)
		fprintf(stderr, "Scene context deferred (%s); static rules remain active\n", strerror(errno));
	/* Drop the previous adaptive scene. The next event supplies a fresh one. */
	close(*ctl);
	*ctl = -1;
	renew_feedback(-1, NULL);
	last[0] = '\0';
	*deferred = true;
	return 0;
}

static int watch_parent(int inotify, const char *path, struct source *source)
{
	const char *slash = strrchr(path, '/');

	if (!slash || !slash[1]) {
		errno = EINVAL;
		return -1;
	}
	source->name = slash + 1;
	source->directory = slash == path ? strdup("/") : strndup(path, (size_t)(slash - path));
	if (!source->directory)
		return -1;
	source->watch = inotify_add_watch(inotify, source->directory,
					  SNAPSHOT_EVENTS | IN_DELETE_SELF | IN_MOVE_SELF);
	return source->watch < 0 ? -1 : 0;
}

static int read_events(int fd, const struct source *scene, const struct source *brightness,
		       const struct source *games, int panel_watch)
{
	char buffer[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
	ssize_t size = read(fd, buffer, sizeof(buffer));
	int mask = 0;

	if (size < 0)
		return errno == EINTR || errno == EAGAIN ? 0 : -1;
	for (ssize_t offset = 0; offset < size;) {
		const struct inotify_event *event = (const void *)(buffer + offset);

		offset += sizeof(*event) + event->len;
		if ((event->wd == scene->watch || event->wd == brightness->watch ||
		     event->wd == games->watch) &&
		    (event->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED))) {
			errno = ENOENT;
			return -1;
		}
		if (event->mask & IN_Q_OVERFLOW) {
			game_cache.dirty = true;
			mask |= DIRTY_ALL;
		} else if (event->wd == panel_watch ||
			   (event->len && event->wd == brightness->watch &&
			    !strcmp(event->name, brightness->name))) {
			mask |= DIRTY_PANEL;
		} else if (event->len && event->wd == scene->watch &&
			   !strcmp(event->name, scene->name)) {
			mask |= DIRTY_SCENE;
		} else if (event->len && event->wd == games->watch &&
			   !strcmp(event->name, games->name)) {
			game_cache.dirty = true;
			mask |= DIRTY_GAMES;
		}
	}
	return mask;
}

int watch_context(const char *node, const char *brightness, const char *games)
{
	struct source scene = {}, panel = {}, game_list = { .watch = -2 };
	struct pollfd events[4];
	sigset_t signals;
	char last[NOTICE_SIZE] = "";
	bool deferred = false;
	int notification = -1, signal_fd = -1, ctl = -1, panel_watch = -2;
	int ret = 1;

	sigemptyset(&signals);
	sigaddset(&signals, SIGTERM);
	sigaddset(&signals, SIGINT);
	if (sigprocmask(SIG_BLOCK, &signals, NULL) < 0)
		goto out;
	signal_fd = signalfd(-1, &signals, SFD_CLOEXEC);
	if (signal_fd < 0)
		goto out;
	notification = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
	if (notification < 0 ||
	    watch_parent(notification, node, &scene) < 0 ||
	    watch_parent(notification, brightness, &panel) < 0 ||
	    (games && watch_parent(notification, games, &game_list) < 0))
		goto out;
	if (!strncmp(brightness, "/sys/", 5)) {
		int watch = inotify_add_watch(notification, brightness, IN_MODIFY);

		if (watch >= 0)
			panel_watch = watch;
	}
	if (refresh_context(&ctl, node, brightness, games, last, &deferred) < 0)
		goto out;
	events[0] = (struct pollfd){ .fd = notification, .events = POLLIN };
	events[1] = (struct pollfd){ .fd = signal_fd, .events = POLLIN };
	for (;;) {
		bool context_dirty = false;
		int ready;

		events[2] = (struct pollfd){ .fd = feedback_timer, .events = POLLIN };
		events[3] = (struct pollfd){ .fd = producer_watch, .events = POLLIN };
		ready = poll(events, 4, -1);

		if (ready < 0 && errno == EINTR)
			continue;
		if (ready < 0)
			goto out;
		if (events[1].revents & POLLIN) {
			ret = 0;
			break;
		}
		if (events[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
			errno = EIO;
			goto out;
		}
		if (events[0].revents & POLLIN) {
			int dirty = read_events(notification, &scene, &panel, &game_list, panel_watch);

			if (dirty < 0)
				goto out;
			if (dirty == DIRTY_PANEL && cached_display_off >= 0 &&
			    (display_off(brightness) ? 1 : 0) == cached_display_off)
				dirty = 0;
			context_dirty = dirty != 0;
		}
		if (events[2].revents & (POLLERR | POLLHUP | POLLNVAL)) {
			close(feedback_timer);
			feedback_timer = -1;
			context_dirty = true;
		} else if (events[2].revents & POLLIN) {
			uint64_t expirations;
			ssize_t count = read(feedback_timer, &expirations, sizeof(expirations));

			if (count != (ssize_t)sizeof(expirations) &&
			    (count >= 0 || (errno != EAGAIN && errno != EINTR))) {
				close(feedback_timer);
				feedback_timer = -1;
			}
			context_dirty = true;
		}
		context_dirty = context_dirty || events[3].revents;
		if (context_dirty && refresh_context(&ctl, node, brightness, games, last, &deferred) < 0)
			goto out;
	}
out:
	if (ret)
		perror("watch Scene context");
	if (ctl >= 0)
		close(ctl);
	if (notification >= 0)
		close(notification);
	if (signal_fd >= 0)
		close(signal_fd);
	if (producer_watch >= 0)
		close(producer_watch);
	if (feedback_timer >= 0)
		close(feedback_timer);
	free(scene.directory);
	free(panel.directory);
	free(game_list.directory);
	clear_game_cache();
	return ret;
}
