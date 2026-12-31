#include <linux/anon_inodes.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/fsnotify_backend.h>
#include <linux/kref.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sort.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/workqueue.h>

#include "xcy_reclaim_channel.h"
#include "xcy_reclaim_identity.h"
#include "xcy_reclaim_lease.h"
#include "xcy_reclaim_plan.h"
#include "xcy_reclaim_policy.h"
#include "xcy_reclaim_protection.h"
#include "xcy_reclaim_traffic.h"
#include "xcy_reclaim_uapi.h"

#define XCY_CONFIG_DIR "/data/adb/XiaoCaiYe/proc_guard/"
#define XCY_SYNC_DIR "/data/adb/feedmeboost-sync"
#define XCY_SCENE_ROOT "/data/user/0/com.omarea.vtools"
#define XCY_SCENE_DIR XCY_SCENE_ROOT "/files"
#define XCY_SCENE_NAME "xiaocaiye_a11y_state"
#define XCY_SCENE_AGE_MS 180000U
#define XCY_LIST_LIMIT (1024U * 1024U)
#define XCY_LIST_ROWS 16384U

enum xcy_policy_input {
	XCY_CONFIG, XCY_NORMAL, XCY_FULL, XCY_EXACT, XCY_GAME, XCY_SYNC, XCY_SCENE, XCY_INPUTS,
};

#define XCY_STATIC_INPUTS 4U

struct xcy_policy_file {
	const char *path;
	struct kstat stamp;
	char *data;
	const char **names;
	bool missing;
};

struct xcy_static_policy {
	struct kref ref;
	struct xcy_policy_file files[XCY_STATIC_INPUTS];
	struct xcy_reclaim_names lists[3];
	const char *game_path;
	u64 grace_ms;
	u64 scene_valid_ms;
	u64 authority;
};

struct xcy_reclaim_policy {
	struct xcy_static_policy *static_part;
	struct xcy_policy_file files[XCY_INPUTS];
	struct xcy_reclaim_protection_frame scene;
	u64 authority;
};

static DEFINE_MUTEX(policy_lock);
static atomic_t policy_active = ATOMIC_INIT(0);
static atomic_t last_policy_err = ATOMIC_INIT(0);
static atomic64_t kills_total = ATOMIC64_INIT(0);
static const struct cred *policy_cred;
static struct path policy_root;
static struct xcy_static_policy *cached_static;
static u64 policy_generation;
static bool allow_signals;
static bool scene_ready;
static struct fsnotify_group *scene_watch;
static void (*scene_changed)(const struct xcy_reclaim_protection_frame *frame);

static struct file *xcy_policy_open(const char *path, int flags)
{
	return file_open_root(&policy_root, path + 1, flags | O_NOFOLLOW | O_NONBLOCK, 0);
}

static bool xcy_same_stamp(const struct kstat *a, const struct kstat *b)
{
	return a->dev == b->dev && a->ino == b->ino && a->size == b->size &&
		a->mode == b->mode && uid_eq(a->uid, b->uid) &&
		timespec64_equal(&a->mtime, &b->mtime) && timespec64_equal(&a->ctime, &b->ctime);
}

static int xcy_safe_dir(const char *path, kuid_t uid, umode_t forbidden)
{
	struct file *file = xcy_policy_open(path, O_PATH | O_DIRECTORY);
	struct inode *inode;
	int error;

	if (IS_ERR(file))
		return PTR_ERR(file);
	inode = file_inode(file);
	error = S_ISDIR(inode->i_mode) && uid_eq(inode->i_uid, uid) &&
		!(inode->i_mode & forbidden) ? 0 : -EACCES;
	fput(file);
	return error;
}

static int xcy_read_policy_file_owners(struct xcy_policy_file *input, size_t limit,
				       kuid_t owner, bool allow_root, bool optional,
				       umode_t forbidden)
{
	struct file *file = xcy_policy_open(input->path, O_RDONLY);
	struct kstat after;
	loff_t pos = 0;
	ssize_t count;
	int error;

	if (IS_ERR(file)) {
		error = PTR_ERR(file);
		input->missing = optional && error == -ENOENT;
		return input->missing ? 0 : error;
	}
	error = vfs_getattr(&file->f_path, &input->stamp, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
	if (error)
		goto out;
	if (!S_ISREG(input->stamp.mode) ||
	    (!uid_eq(input->stamp.uid, owner) &&
	     !(allow_root && uid_eq(input->stamp.uid, GLOBAL_ROOT_UID))) ||
	    (input->stamp.mode & forbidden) || input->stamp.size < 0 || input->stamp.size > limit) {
		error = -EACCES;
		goto out;
	}
	input->data = xcy_snapshot_calloc(input->stamp.size + 2, 1);
	if (!input->data) {
		error = -ENOMEM;
		goto out;
	}
	while (pos <= input->stamp.size) {
		count = kernel_read(file, input->data + pos, input->stamp.size + 1 - pos, &pos);
		if (count <= 0) {
			if (count < 0)
				error = count;
			break;
		}
	}
	if (error)
		goto out;
	error = vfs_getattr(&file->f_path, &after, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT);
	if (!error && (pos != input->stamp.size || !xcy_same_stamp(&input->stamp, &after)))
		error = -ESTALE;
	if (!error && memchr(input->data, 0, pos))
		error = -EINVAL;
out:
	fput(file);
	return error;
}

static int xcy_read_policy_file(struct xcy_policy_file *input, size_t limit,
				kuid_t owner, bool optional, umode_t forbidden)
{
	return xcy_read_policy_file_owners(input, limit, owner, false, optional, forbidden);
}

static bool xcy_file_current(const struct xcy_policy_file *input)
{
	struct file *file = xcy_policy_open(input->path, O_PATH);
	struct kstat latest;
	bool valid;

	if (IS_ERR(file))
		return input->missing && PTR_ERR(file) == -ENOENT;
	valid = !input->missing &&
		!vfs_getattr(&file->f_path, &latest, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT) &&
		xcy_same_stamp(&input->stamp, &latest);
	fput(file);
	return valid;
}

static bool xcy_config_path(const char *value)
{
	const char *name;

	if (!strstarts(value, XCY_CONFIG_DIR))
		return false;
	name = value + sizeof(XCY_CONFIG_DIR) - 1;
	return *name && strcmp(name, ".") && strcmp(name, "..") && !strchr(name, '/');
}

static int xcy_configure_static(struct xcy_static_policy *sp)
{
	struct xcy_policy_file *files = sp->files;
	const char *const paths[] = {
		"whitelist_file", "full_whitelist_file", "exact_whitelist_file", "current_game_file",
	};
	char *cursor = files[XCY_CONFIG].data, *line;
	unsigned int grace = 180, scene_age = 180, enabled = 1;
	size_t i;

	while ((line = strsep(&cursor, "\n"))) {
		char *value = strchr(line, '=');
		char *key;

		if (!value)
			continue;
		*value++ = 0;
		key = strim(line);
		value = strim(value);
		for (i = 0; i < ARRAY_SIZE(paths); ++i) {
			if (!strcmp(key, paths[i])) {
				if (!xcy_config_path(value))
					return -EINVAL;
				if (XCY_NORMAL + i < XCY_STATIC_INPUTS)
					files[XCY_NORMAL + i].path = value;
				else
					sp->game_path = value;
				break;
			}
		}
		if (!strcmp(key, "enabled") && kstrtouint(value, 10, &enabled))
			return -EINVAL;
		if (!strcmp(key, "recent_fg_grace_sec") && kstrtouint(value, 10, &grace))
			return -EINVAL;
		if (!strcmp(key, "scene_a11y_max_age_sec") && kstrtouint(value, 10, &scene_age))
			return -EINVAL;
	}
	if (enabled != 1 || !grace || !scene_age || grace > U32_MAX / 1000 || scene_age > U32_MAX / 1000)
		return -EINVAL;
	for (i = XCY_NORMAL; i < XCY_STATIC_INPUTS; ++i)
		if (!files[i].path)
			return -EINVAL;
	if (!sp->game_path)
		return -EINVAL;
	sp->grace_ms = grace * 1000U;
	sp->scene_valid_ms = scene_age * 1000U;
	return 0;
}

static int xcy_name_cmp(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int xcy_policy_names(struct xcy_policy_file *input, struct xcy_reclaim_names *list)
{
	char *cursor = input->data, *line;
	size_t i, count = 1;

	for (i = 0; i < input->stamp.size; ++i)
		count += input->data[i] == '\n';
	if (count > XCY_LIST_ROWS + 1)
		return -E2BIG;
	input->names = xcy_snapshot_calloc(count, sizeof(*input->names));
	if (!input->names)
		return -ENOMEM;
	while ((line = strsep(&cursor, "\n"))) {
		line = strim(line);
		if (!*line)
			continue;
		if (strnlen(line, 512) == 512 || list->count == XCY_LIST_ROWS)
			return -E2BIG;
		input->names[list->count++] = line;
	}
	sort(input->names, list->count, sizeof(*input->names), xcy_name_cmp, NULL);
	list->values = input->names;
	return 0;
}

static char cached_boot_id[64];
static bool cached_boot_id_valid;

static int xcy_read_boot_id(char *buffer, size_t capacity)
{
	struct file *file;
	loff_t pos = 0;
	ssize_t length;

	if (likely(cached_boot_id_valid)) {
		strscpy(buffer, cached_boot_id, capacity);
		return 0;
	}
	file = xcy_policy_open("/proc/sys/kernel/random/boot_id", O_RDONLY);
	if (IS_ERR(file))
		return PTR_ERR(file);
	length = kernel_read(file, buffer, capacity - 1, &pos);
	fput(file);
	if (length != 37 || buffer[36] != '\n')
		return -EIO;
	buffer[36] = 0;
	if (xcy_boot_uuid_relation(buffer, buffer) != 1)
		return -EINVAL;
	strscpy(cached_boot_id, buffer, sizeof(cached_boot_id));
	cached_boot_id_valid = true;
	return 0;
}

static bool xcy_lease_owner(const xcy_sync_lease_t *lease)
{
	struct xcy_reclaim_member member = {
		.pid = lease->pid, .kernel_uid = lease->uid, .starttime = lease->start_ticks,
	};
	const char *process = lease->headless ? "com.feedmeboost:sync" : "com.seazon.feedme";
	const char *root = lease->headless ? "/data/user/0/com.feedmeboost" : "/data/user/0/com.seazon.feedme";
	struct pid *pid = xcy_reclaim_pin_member(&member);
	struct task_struct *task;
	char cmdline[64];
	bool valid = false;
	int length;

	if (!pid)
		return false;
	task = get_pid_task(pid, PIDTYPE_TGID);
	if (task) {
		length = get_cmdline(task, cmdline, sizeof(cmdline));
		valid = length > strlen(process) && !memcmp(cmdline, process, strlen(process) + 1) &&
			!xcy_safe_dir(root, make_kuid(&init_user_ns, lease->uid), 0) &&
			xcy_reclaim_member_current(pid, &member);
		put_task_struct(task);
	}
	put_pid(pid);
	return valid;
}

static int xcy_read_sync(struct xcy_policy_file *input, struct xcy_reclaim_protection *protection)
{
	xcy_sync_lease_t lease = {0};
	char boot_id[64];
	int error, status;

	error = xcy_safe_dir(XCY_SYNC_DIR, GLOBAL_ROOT_UID, 0022);
	if (error)
		return error;
	error = xcy_read_policy_file(input, 4096, GLOBAL_ROOT_UID, true, 0077);
	if (error || input->missing)
		return error;
	error = xcy_read_boot_id(boot_id, sizeof(boot_id));
	if (error)
		return error;
	status = xcy_parse_sync_lease(input->data, input->stamp.size, boot_id,
				     ktime_to_ms(ktime_get_boottime()), &lease);
	if (!status || (status == 1 && !xcy_lease_owner(&lease)))
		return -ESTALE;
	if (status == 1) {
		protection->sync_uid = lease.uid;
		protection->sync_expires_ms = lease.expires_ms;
	}
	return 0;
}

static int xcy_read_scene(struct xcy_policy_file *input, u64 max_age,
			  struct xcy_reclaim_protection_frame *scene)
{
	struct file *app = xcy_policy_open(XCY_SCENE_ROOT, O_PATH | O_DIRECTORY);
	kuid_t uid;
	int error;

	if (IS_ERR(app))
		return PTR_ERR(app);
	uid = file_inode(app)->i_uid;
	fput(app);
	if (__kuid_val(uid) < 10000 || __kuid_val(uid) > 19999)
		return -EACCES;
	input->path = XCY_SCENE_DIR "/" XCY_SCENE_NAME;
	error = xcy_safe_dir(XCY_SCENE_DIR, uid, 0);
	if (!error)
		/* Forbid group/world writes while allowing 0644 from WinStateDaemon (Scene UID or root). */
		error = xcy_read_policy_file_owners(input, 32768, uid, true, false, 0022);
	if (!error)
		error = xcy_reclaim_scene_parse(input->data, ktime_get_real_seconds(),
						input->stamp.mtime.tv_sec, ktime_to_ms(ktime_get_boottime()),
						max_age, scene);
	if (!error)
		input->data = NULL; /* The parsed Scene view owns the bytes. */
	return error;
}

static u64 cached_scene_valid_ms = XCY_SCENE_AGE_MS;
static bool scene_watch_rearm;

static struct fsnotify_group *xcy_watch_scene(void);

static void xcy_refresh_scene(struct work_struct *work)
{
	struct xcy_reclaim_protection_frame frame = {0};
	struct xcy_policy_file input = {0};
	struct fsnotify_group *old_watch = NULL;
	const struct cred *previous;
	bool ready = false;

	mutex_lock(&policy_lock);
	if (policy_cred) {
		previous = override_creds(policy_cred);
		if (scene_watch_rearm) {
			struct fsnotify_group *next_watch = xcy_watch_scene();

			if (!IS_ERR(next_watch)) {
				old_watch = scene_watch;
				scene_watch = next_watch;
				scene_watch_rearm = false;
			}
		}
		ready = !xcy_read_scene(&input, cached_scene_valid_ms, &frame);
		revert_creds(previous);
	}
	scene_ready = ready;
	scene_changed(ready ? &frame : NULL);
	mutex_unlock(&policy_lock);
	if (old_watch)
		fsnotify_destroy_group(old_watch);
	xcy_reclaim_protection_free(&frame);
	xcy_snapshot_free(input.data);
}

static DECLARE_WORK(scene_work, xcy_refresh_scene);

static int xcy_scene_event(struct fsnotify_mark *mark, u32 mask, struct inode *inode, struct inode *directory,
			   const struct qstr *name, u32 cookie)
{
	if (mask & (FS_DELETE_SELF | FS_MOVE_SELF))
		WRITE_ONCE(scene_watch_rearm, true);
	if (!name || (mask & (FS_DELETE_SELF | FS_MOVE_SELF)) ||
	    (name->len == sizeof(XCY_SCENE_NAME) - 1 &&
	     !memcmp(name->name, XCY_SCENE_NAME, name->len)))
		queue_work(system_freezable_power_efficient_wq, &scene_work);
	return 0;
}

static void xcy_scene_free_mark(struct fsnotify_mark *mark)
{
	kfree(mark);
}

static const struct fsnotify_ops xcy_scene_notify_ops = {
	.handle_inode_event = xcy_scene_event,
	.free_mark = xcy_scene_free_mark,
};

static struct fsnotify_group *xcy_watch_scene(void)
{
	struct fsnotify_group *group;
	struct fsnotify_mark *mark;
	struct file *directory = xcy_policy_open(XCY_SCENE_DIR, O_PATH | O_DIRECTORY);
	int error;

	if (IS_ERR(directory))
		return ERR_CAST(directory);
	group = fsnotify_alloc_group(&xcy_scene_notify_ops, 0);
	if (IS_ERR(group))
		goto put_file;
	mark = kzalloc(sizeof(*mark), GFP_KERNEL);
	if (!mark) {
		error = -ENOMEM;
		goto destroy;
	}
	fsnotify_init_mark(mark, group);
	mark->mask = FS_EVENT_ON_CHILD | FS_CLOSE_WRITE | FS_MOVED_TO |
		FS_MOVED_FROM | FS_DELETE | FS_DELETE_SELF | FS_MOVE_SELF;
	error = fsnotify_add_inode_mark(mark, file_inode(directory), 0);
	fsnotify_put_mark(mark);
	if (error)
		goto destroy;
put_file:
	fput(directory);
	return group;
destroy:
	fsnotify_destroy_group(group);
	fput(directory);
	return ERR_PTR(error);
}

static void xcy_static_policy_release(struct kref *ref)
{
	struct xcy_static_policy *sp = container_of(ref, struct xcy_static_policy, ref);
	size_t i;

	for (i = 0; i < XCY_STATIC_INPUTS; ++i) {
		xcy_snapshot_free(sp->files[i].names);
		xcy_snapshot_free(sp->files[i].data);
	}
	kfree(sp);
}

static bool xcy_static_policy_current(const struct xcy_static_policy *sp)
{
	size_t i;

	if (!sp || sp->authority != policy_generation)
		return false;
	for (i = 0; i < XCY_STATIC_INPUTS; ++i)
		if (!xcy_file_current(&sp->files[i]))
			return false;
	return true;
}

static int xcy_static_policy_load(struct xcy_static_policy **out)
{
	struct xcy_static_policy *sp;
	size_t i;
	int error;

	if (xcy_static_policy_current(cached_static)) {
		kref_get(&cached_static->ref);
		*out = cached_static;
		return 0;
	}
	sp = kzalloc(sizeof(*sp), GFP_KERNEL);
	if (!sp)
		return -ENOMEM;
	kref_init(&sp->ref);
	sp->authority = policy_generation;
	sp->files[XCY_CONFIG].path = XCY_CONFIG_DIR "proc_guard.conf";
	error = xcy_read_policy_file(&sp->files[XCY_CONFIG], 16384, GLOBAL_ROOT_UID, false, 0);
	if (!error)
		error = xcy_configure_static(sp);
	for (i = 0; !error && i < ARRAY_SIZE(sp->lists); ++i) {
		error = xcy_read_policy_file(&sp->files[XCY_NORMAL + i], XCY_LIST_LIMIT,
					     GLOBAL_ROOT_UID, false, 0);
		if (!error)
			error = xcy_policy_names(&sp->files[XCY_NORMAL + i], &sp->lists[i]);
	}
	if (!error && !xcy_static_policy_current(sp))
		error = -ESTALE;
	if (error) {
		kref_put(&sp->ref, xcy_static_policy_release);
		return error;
	}
	if (cached_static)
		kref_put(&cached_static->ref, xcy_static_policy_release);
	cached_static = sp;
	kref_get(&sp->ref);
	*out = sp;
	return 0;
}

void xcy_reclaim_policy_put(struct xcy_reclaim_policy *policy)
{
	size_t i;

	if (!policy)
		return;
	xcy_reclaim_protection_free(&policy->scene);
	if (policy->files[XCY_SYNC].data)
		memzero_explicit(policy->files[XCY_SYNC].data, policy->files[XCY_SYNC].stamp.size + 2);
	for (i = XCY_STATIC_INPUTS; i < XCY_INPUTS; ++i) {
		xcy_snapshot_free(policy->files[i].names);
		xcy_snapshot_free(policy->files[i].data);
	}
	if (policy->static_part)
		kref_put(&policy->static_part->ref, xcy_static_policy_release);
	kfree(policy);
}

static bool xcy_policy_files_current(const struct xcy_reclaim_policy *policy,
				     bool check_static)
{
	size_t i;

	if (!policy->static_part)
		return false;
	if (check_static) {
		for (i = 0; i < XCY_STATIC_INPUTS; ++i)
			if (!xcy_file_current(&policy->static_part->files[i]))
				return false;
	}
	for (i = XCY_STATIC_INPUTS; i < XCY_INPUTS; ++i)
		if (!xcy_file_current(&policy->files[i]))
			return false;
	return !xcy_safe_dir(XCY_SYNC_DIR, GLOBAL_ROOT_UID, 0022);
}

int xcy_reclaim_policy_get(struct xcy_reclaim_protection *protection, u64 *grace_ms,
			  struct xcy_reclaim_policy **result)
{
	struct xcy_reclaim_policy *policy;
	struct xcy_policy_file *files;
	const struct cred *previous;
	u64 scene_valid_ms = XCY_SCENE_AGE_MS;
	int error = -ENOKEY;

	policy = kzalloc(sizeof(*policy), GFP_KERNEL);
	if (!policy)
		return -ENOMEM;
	files = policy->files;
	files[XCY_SYNC].path = XCY_SYNC_DIR "/sync-round.json";
	memset(&protection->package_whitelist, 0, sizeof(protection->package_whitelist));
	memset(&protection->full_whitelist, 0, sizeof(protection->full_whitelist));
	memset(&protection->exact_whitelist, 0, sizeof(protection->exact_whitelist));
	protection->current_game = NULL;
	protection->sync_uid = 0;
	protection->sync_expires_ms = 0;
	mutex_lock(&policy_lock);
	if (!policy_cred)
		goto unlock;
	policy->authority = policy_generation;
	previous = override_creds(policy_cred);
	error = xcy_static_policy_load(&policy->static_part);
	if (!error) {
		*grace_ms = policy->static_part->grace_ms;
		scene_valid_ms = policy->static_part->scene_valid_ms;
		protection->package_whitelist = policy->static_part->lists[0];
		protection->full_whitelist = policy->static_part->lists[1];
		protection->exact_whitelist = policy->static_part->lists[2];
		files[XCY_GAME].path = policy->static_part->game_path;
		error = xcy_read_policy_file(&files[XCY_GAME], XCY_MEMORY_PACKAGE_BYTES,
					     GLOBAL_ROOT_UID, true, 0);
	}
	if (!error && files[XCY_GAME].data) {
		char *game = strim(files[XCY_GAME].data);
		xcy_memory_token_t token = { .text = game, .len = strlen(game) };

		if (*game && !xcy_memory_package(token))
			error = -EINVAL;
		else if (*game)
			protection->current_game = game;
	}
	if (!error)
		error = xcy_read_sync(&files[XCY_SYNC], protection);
	if (!error)
		error = xcy_read_scene(&files[XCY_SCENE], scene_valid_ms, &policy->scene);
	if (!error && !xcy_policy_files_current(policy, false))
		error = -ESTALE;
	revert_creds(previous);
	if (!error) {
		cached_scene_valid_ms = scene_valid_ms;
		policy->scene.view.current_game = protection->current_game;
		scene_ready = true;
		scene_changed(&policy->scene);
		protection->visible = policy->scene.view.visible;
		protection->active = policy->scene.view.active;
	}
unlock:
	mutex_unlock(&policy_lock);
	atomic_set(&last_policy_err, error);
	if (error)
		xcy_reclaim_policy_put(policy);
	else
		*result = policy;
	return error;
}

bool xcy_reclaim_policy_active(void)
{
	return atomic_read(&policy_active) != 0;
}

void xcy_reclaim_policy_note_kill(void)
{
	atomic64_inc(&kills_total);
}

bool xcy_reclaim_policy_current(const struct xcy_reclaim_policy *policy)
{
	static u64 last_checked_gen;
	static u64 last_checked_ms;
	const struct cred *previous;
	u64 now = ktime_to_ms(ktime_get_boottime());
	bool valid = false;

	mutex_lock(&policy_lock);
	if (policy_cred && allow_signals && policy->authority == policy_generation &&
	    now - policy->scene.scene_observed_ms <= policy->scene.scene_valid_ms) {
		if (last_checked_gen == policy->authority && now - last_checked_ms < 250ULL) {
			valid = true;
		} else {
			previous = override_creds(policy_cred);
			valid = xcy_policy_files_current(policy, true);
			revert_creds(previous);
			if (valid) {
				last_checked_gen = policy->authority;
				last_checked_ms = now;
			}
		}
	}
	mutex_unlock(&policy_lock);
	return valid;
}

static ssize_t xcy_policy_write(struct file *file, const char __user *buffer,
				size_t length, loff_t *pos)
{
	struct fsnotify_group *old_watch;
	char command[8];
	bool enable, observe;
	int error = 0;

	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || current_user_ns() != &init_user_ns ||
	    !capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (length != 7 && length != 8)
		return -EINVAL;
	if (copy_from_user(command, buffer, length))
		return -EFAULT;
	enable = length == 7 && !memcmp(command, "enable\n", 7);
	observe = length == 8 && !memcmp(command, "observe\n", 8);
	if (!enable && !observe && (length != 8 || memcmp(command, "disable\n", 8)))
		return -EINVAL;
	mutex_lock(&policy_lock);
	old_watch = scene_watch;
	scene_watch = NULL;
	allow_signals = false;
	if (policy_cred) {
		put_cred(policy_cred);
		path_put(&policy_root);
		policy_cred = NULL;
	}
	if (enable || observe) {
		get_fs_root(current->fs, &policy_root);
		scene_watch = xcy_watch_scene();
		if (IS_ERR(scene_watch)) {
			error = PTR_ERR(scene_watch);
			scene_watch = NULL;
			path_put(&policy_root);
		} else {
			policy_cred = get_current_cred();
			allow_signals = enable;
		}
	}
	if (cached_static) {
		kref_put(&cached_static->ref, xcy_static_policy_release);
		cached_static = NULL;
	}
	atomic_set(&policy_active, policy_cred != NULL ? 1 : 0);
	scene_ready = false;
	++policy_generation;
	scene_changed(NULL);
	mutex_unlock(&policy_lock);
	if (old_watch)
		fsnotify_destroy_group(old_watch);
	if ((enable || observe) && !error)
		queue_work(system_freezable_power_efficient_wq, &scene_work);
	xcy_reclaim_channel_policy_changed();
	return error ? error : length;
}

static long xcy_policy_ioctl(struct file *file, unsigned int command, unsigned long arg)
{
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || current_user_ns() != &init_user_ns ||
	    !capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (command != XCY_RECLAIM_BIND_TRAFFIC)
		return -ENOTTY;
	if (arg > INT_MAX)
		return -EINVAL;
	return xcy_reclaim_traffic_bind(arg);
}

static ssize_t xcy_policy_read(struct file *file, char __user *buffer,
			       size_t length, loff_t *pos)
{
	char status[224];
	int len;
	bool signals, ready;

	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || current_user_ns() != &init_user_ns ||
	    !capable(CAP_SYS_ADMIN))
		return -EACCES;
	mutex_lock(&policy_lock);
	signals = allow_signals;
	ready = scene_ready;
	mutex_unlock(&policy_lock);
	len = scnprintf(status, sizeof(status),
			"publisher_connected=%d\nevents_connected=%d\nallow_signals=%d\n"
			"scene_ready=%d\nlast_policy_err=%d\nkills_total=%llu\n",
			xcy_reclaim_channel_connected() ? 1 : 0,
			xcy_reclaim_events_connected() ? 1 : 0,
			signals ? 1 : 0,
			ready ? 1 : 0,
			atomic_read(&last_policy_err),
			(unsigned long long)atomic64_read(&kills_total));
	return simple_read_from_buffer(buffer, length, pos, status, len);
}

static const struct file_operations xcy_policy_fops = {
	.read = xcy_policy_read,
	.write = xcy_policy_write,
	.unlocked_ioctl = xcy_policy_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = compat_ptr_ioctl,
#endif
	.llseek = no_llseek,
};

static long xcy_reclaim_policy_open_fd(void)
{
	if (current_user_ns() != &init_user_ns ||
	    !uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
	    !capable(CAP_SYS_ADMIN))
		return -ENOSYS;
	if (!READ_ONCE(scene_changed))
		return -ENODEV;
	return anon_inode_getfd("[eventfd]", &xcy_policy_fops, NULL, O_RDWR | O_CLOEXEC);
}

long xcy_reclaim_try_prctl(int option, unsigned long arg2, unsigned long arg3,
			   unsigned long arg4, unsigned long arg5)
{
	if (option != XCY_RECLAIM_PRCTL_OPEN_FD)
		return -ENOSYS;
	if (arg2 != XCY_RECLAIM_MAGIC_LO || arg3 != XCY_RECLAIM_MAGIC_HI || arg5 != 0)
		return -ENOSYS;
	switch (arg4) {
	case XCY_RECLAIM_FD_PUBLISHER:
		return xcy_reclaim_channel_open_fd();
	case XCY_RECLAIM_FD_EVENTS:
		return xcy_reclaim_events_open_fd();
	case XCY_RECLAIM_FD_POLICY:
		return xcy_reclaim_policy_open_fd();
	default:
		return -ENOSYS;
	}
}

int xcy_reclaim_policy_register(void (*notify)(const struct xcy_reclaim_protection_frame *frame))
{
	WRITE_ONCE(scene_changed, notify);
	return 0;
}

void xcy_reclaim_policy_unregister(void)
{
	mutex_lock(&policy_lock);
	if (cached_static) {
		kref_put(&cached_static->ref, xcy_static_policy_release);
		cached_static = NULL;
	}
	mutex_unlock(&policy_lock);
	WRITE_ONCE(scene_changed, NULL);
}
