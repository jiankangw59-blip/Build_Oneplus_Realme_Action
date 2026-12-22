#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/ktime.h>
#include <linux/poll.h>
#include <linux/random.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>

#include "xcy_reclaim_channel.h"
#include "xcy_reclaim_mailbox.h"
#include "xcy_reclaim_protection.h"

struct xcy_reclaim_channel {
	struct xcy_reclaim_runtime runtime;
	struct xcy_reclaim_mailbox mailbox;
	struct mutex challenge_lock;
	struct mutex reply_lock;
	struct work_struct retire_work;
	atomic64_t retired_request;
	struct xcy_reclaim_reply expected;
	u64 nonce_sequence;
	u64 boot_session;
	char last_operation;
	u32 publisher_secid;
	bool root_publisher;
	void *context;
};

static const struct xcy_reclaim_channel_ops *channel_ops;
static atomic_t channel_open = ATOMIC_INIT(0);
static DEFINE_SPINLOCK(active_channel_lock);
static struct xcy_reclaim_channel *active_channel;
static atomic_t notice_open_count = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(notice_wait);
static DEFINE_SPINLOCK(notice_lock);
static atomic64_t notice_generation = ATOMIC64_INIT(0);
static u64 notice_count[2];
static char notice_operation[2] = {'-', '-'};

void xcy_reclaim_notify(enum xcy_reclaim_notice notice, char operation)
{
	unsigned long irq;

	spin_lock_irqsave(&notice_lock, irq);
	++notice_count[notice];
	notice_operation[notice] = operation;
	atomic64_inc(&notice_generation);
	spin_unlock_irqrestore(&notice_lock, irq);
	wake_up_interruptible_poll(&notice_wait, EPOLLIN | EPOLLRDNORM);
}

static bool xcy_check_publisher_label(u32 *secid)
{
	static const char label[] = "u:r:system_server:s0";
	u32 length;
	char *context;
	bool allowed;

	if (__kuid_val(current_euid()) != 1000)
		return false;
	security_current_getsecid_subj(secid);
	if (security_secid_to_secctx(*secid, &context, &length))
		return false;
	allowed = (length == sizeof(label) || length == sizeof(label) - 1) &&
		memcmp(context, label, length) == 0;
	security_release_secctx(context, length);
	return allowed;
}

static bool xcy_is_owner(bool root_publisher, u32 publisher_secid)
{
	u32 secid;

	if (current_user_ns() != &init_user_ns)
		return false;
	if (root_publisher)
		return uid_eq(current_euid(), GLOBAL_ROOT_UID) && capable(CAP_SYS_ADMIN);
	if (__kuid_val(current_euid()) != 1000)
		return false;
	security_current_getsecid_subj(&secid);
	return secid == publisher_secid;
}

static int xcy_publish_challenge(struct xcy_reclaim_channel *channel, u64 request,
				 s64 expires_ms, char operation, char diagnostic_stage,
				 const struct xcy_reclaim_member *members, size_t count)
{
	struct xcy_reclaim_reply next = {
		.request = request, .expires_ms = expires_ms, .operation = operation,
		.diagnostic_stage = diagnostic_stage,
		.published_ms = ktime_to_ms(ktime_get_boottime()),
	};
	int error;

	mutex_lock(&channel->challenge_lock);
	if (channel->expected.request > request || next.published_ms >= next.expires_ms) {
		error = -ESTALE;
		goto out;
	}
	snprintf(next.nonce, sizeof(next.nonce), "%016llx-%016llx",
		 (unsigned long long)channel->boot_session,
		 (unsigned long long)++channel->nonce_sequence);
	snprintf(next.epoch, sizeof(next.epoch), "%016llx", (unsigned long long)channel->boot_session);
	error = xcy_reclaim_mailbox_publish(&channel->mailbox, operation, members, count,
					   next.nonce, next.epoch);
	if (!error) {
		channel->expected = next;
		WRITE_ONCE(channel->last_operation, diagnostic_stage);
	}
out:
	mutex_unlock(&channel->challenge_lock);
	return error;
}

static int xcy_begin_round(void *owner, u64 request, s64 expires_ms)
{
	return xcy_publish_challenge(owner, request, expires_ms, 'I', 'I', NULL, 0);
}

static void xcy_retire_work(struct work_struct *work)
{
	struct xcy_reclaim_channel *channel = container_of(work, struct xcy_reclaim_channel, retire_work);
	u64 retired;

	mutex_lock(&channel->reply_lock);
	retired = atomic64_read(&channel->retired_request);
	mutex_lock(&channel->challenge_lock);
	if (channel->expected.request <= retired) {
		channel->expected.operation = 0;
		xcy_reclaim_mailbox_cancel(&channel->mailbox);
	}
	mutex_unlock(&channel->challenge_lock);
	channel_ops->retire(channel->context, retired);
	mutex_unlock(&channel->reply_lock);
}

static void xcy_retire_round(void *owner, u64 request, bool timed_out)
{
	struct xcy_reclaim_channel *channel = owner;

	if (timed_out)
		xcy_reclaim_notify(XCY_RECLAIM_NOTICE_TIMEOUT, READ_ONCE(channel->last_operation));
	atomic64_set(&channel->retired_request, request);
	queue_work(system_freezable_power_efficient_wq, &channel->retire_work);
}

struct xcy_reclaim_runtime *xcy_reclaim_channel_runtime(struct xcy_reclaim_channel *channel)
{
	return &channel->runtime;
}

int xcy_reclaim_channel_next(struct xcy_reclaim_channel *channel, u64 request, char operation,
				const struct xcy_reclaim_member *members, size_t count)
{
	s64 expires_ms;
	int error = xcy_reclaim_runtime_renew(&channel->runtime, request, &expires_ms);

	if (error)
		return error;
	return xcy_publish_challenge(channel, request, expires_ms, operation,
				     operation == 'I' ? 'F' : operation, members, count);
}

static const struct file_operations xcy_channel_fops;

bool xcy_reclaim_channel_connected(void)
{
	return atomic_read(&channel_open) != 0;
}

bool xcy_reclaim_events_connected(void)
{
	return atomic_read(&notice_open_count) > 0;
}

void xcy_reclaim_channel_policy_changed(void)
{
	unsigned long irq;

	spin_lock_irqsave(&active_channel_lock, irq);
	if (active_channel)
		xcy_reclaim_runtime_notify(&active_channel->runtime);
	spin_unlock_irqrestore(&active_channel_lock, irq);
}

static bool xcy_authorize_channel_caller(bool *is_root, u32 *secid)
{
	*is_root = false;
	*secid = 0;
	if (current_user_ns() != &init_user_ns)
		return false;
	if (uid_eq(current_euid(), GLOBAL_ROOT_UID)) {
		if (!capable(CAP_SYS_ADMIN))
			return false;
		*is_root = true;
		return true;
	}
	if (__kuid_val(current_euid()) == 1000)
		return xcy_check_publisher_label(secid);
	return false;
}

long xcy_reclaim_channel_open_fd(void)
{
	struct xcy_reclaim_channel *channel;
	struct file *file;
	u32 secid = 0;
	bool root_publisher = false;
	int fd, error;

	if (!xcy_authorize_channel_caller(&root_publisher, &secid))
		return -ENOSYS;
	if (!READ_ONCE(channel_ops))
		return -ENODEV;
	if (atomic_cmpxchg(&channel_open, 0, 1))
		return -EBUSY;
	channel = kzalloc(sizeof(*channel), GFP_KERNEL);
	if (!channel) {
		error = -ENOMEM;
		goto unclaim;
	}
	channel->boot_session = get_random_u64();
	channel->publisher_secid = secid;
	channel->root_publisher = root_publisher;
	mutex_init(&channel->challenge_lock);
	mutex_init(&channel->reply_lock);
	INIT_WORK(&channel->retire_work, xcy_retire_work);
	error = xcy_reclaim_mailbox_init(&channel->mailbox);
	if (error)
		goto free;
	error = channel_ops->open(channel, &channel->context);
	if (error)
		goto destroy;
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		error = fd;
		goto close;
	}
	file = anon_inode_getfile("[eventfd]", &xcy_channel_fops, channel, O_RDWR | O_CLOEXEC);
	if (IS_ERR(file)) {
		error = PTR_ERR(file);
		put_unused_fd(fd);
		goto close;
	}
	file->f_mode &= ~(FMODE_LSEEK | FMODE_PREAD | FMODE_PWRITE);
	error = xcy_reclaim_runtime_start(&channel->runtime, file, xcy_begin_round, xcy_retire_round, channel);
	if (error) {
		file->private_data = NULL;
		fput(file);
		put_unused_fd(fd);
		goto close;
	}
	{
		unsigned long irq;

		spin_lock_irqsave(&active_channel_lock, irq);
		active_channel = channel;
		spin_unlock_irqrestore(&active_channel_lock, irq);
		xcy_reclaim_runtime_notify(&channel->runtime);
	}
	fd_install(fd, file);
	return fd;
close:
	channel_ops->close(channel->context);
destroy:
	xcy_reclaim_mailbox_destroy(&channel->mailbox);
free:
	kfree(channel);
unclaim:
	atomic_set(&channel_open, 0);
	return error;
}

static int xcy_channel_release(struct inode *inode, struct file *file)
{
	struct xcy_reclaim_channel *channel = file->private_data;
	unsigned long irq;

	if (!channel)
		return 0;
	spin_lock_irqsave(&active_channel_lock, irq);
	if (active_channel == channel)
		active_channel = NULL;
	spin_unlock_irqrestore(&active_channel_lock, irq);
	xcy_reclaim_runtime_stop(&channel->runtime);
	cancel_work_sync(&channel->retire_work);
	xcy_reclaim_mailbox_close(&channel->mailbox);
	channel_ops->close(channel->context);
	xcy_reclaim_mailbox_destroy(&channel->mailbox);
	kfree(channel);
	atomic_set(&channel_open, 0);
	return 0;
}

static ssize_t xcy_channel_read(struct file *file, char __user *buffer, size_t length, loff_t *pos)
{
	struct xcy_reclaim_channel *channel = file->private_data;

	if (!xcy_is_owner(channel->root_publisher, channel->publisher_secid))
		return -EACCES;
	return xcy_reclaim_mailbox_read(&channel->mailbox, buffer, length, file->f_flags & O_NONBLOCK);
}

static ssize_t xcy_channel_protection(struct xcy_reclaim_channel *channel,
				       const char __user *buffer, size_t length)
{
	struct xcy_reclaim_reply expected;
	char *frame;
	int error;

	if (length > XCY_RECLAIM_STATE_BYTES)
		return -EMSGSIZE;
	frame = vmemdup_user(buffer, length);
	if (IS_ERR(frame))
		return PTR_ERR(frame);
	if (length == sizeof(XCY_RECLAIM_AUDIO_LOST) - 1 &&
	    !memcmp(frame, XCY_RECLAIM_AUDIO_LOST, length)) {
		error = channel_ops->publish(NULL, frame, length);
	} else {
		mutex_lock(&channel->challenge_lock);
		expected = channel->expected;
		mutex_unlock(&channel->challenge_lock);
		error = expected.operation == 'I' ? channel_ops->publish(&expected, frame, length) : -ESTALE;
	}
	xcy_snapshot_free(frame);
	return error ? error : length;
}

static ssize_t xcy_channel_write(struct file *file, const char __user *buffer, size_t length, loff_t *pos)
{
	struct xcy_reclaim_channel *channel = file->private_data;
	struct xcy_reclaim_reply challenge;
	xcy_memory_snapshot_t snapshot = {0};
	char prefix[sizeof(XCY_RECLAIM_AUDIO_LOST) - 1];
	int error;

	if (!xcy_is_owner(channel->root_publisher, channel->publisher_secid))
		return -EACCES;
	if (length >= sizeof(prefix)) {
		if (copy_from_user(prefix, buffer, sizeof(prefix)))
			return -EFAULT;
		if (!memcmp(prefix, XCY_RECLAIM_AUDIO_PREFIX, sizeof(XCY_RECLAIM_AUDIO_PREFIX) - 1) ||
		    !memcmp(prefix, XCY_RECLAIM_AUDIO_LOST, sizeof(prefix)))
			return xcy_channel_protection(channel, buffer, length);
	}
	if (mutex_lock_interruptible(&channel->reply_lock))
		return -EINTR;
	mutex_lock(&channel->challenge_lock);
	challenge = channel->expected;
	mutex_unlock(&channel->challenge_lock);
	error = xcy_reclaim_read_reply(&challenge, buffer, length, &snapshot);
	if (error)
		goto out;
	mutex_lock(&channel->challenge_lock);
	if (strcmp(challenge.nonce, channel->expected.nonce) || !channel->expected.operation)
		error = -ESTALE;
	else
		channel->expected.operation = 0;
	mutex_unlock(&channel->challenge_lock);
	if (!error)
		error = channel_ops->receive(channel, channel->context, &challenge, &snapshot);
out:
	xcy_memory_snapshot_free(&snapshot);
	mutex_unlock(&channel->reply_lock);
	/* A stale pressure round is ordinary. The publisher keeps waiting. */
	if (error == -EAGAIN)
		return -ESTALE;
	return error ? error : length;
}

static const struct file_operations xcy_channel_fops = {
	.release = xcy_channel_release,
	.read = xcy_channel_read,
	.write = xcy_channel_write,
	.llseek = no_llseek,
};

struct xcy_notice_reader {
	struct mutex lock;
	atomic64_t cursor;
	u32 secid;
	bool root;
};

static const struct file_operations xcy_notice_fops;

long xcy_reclaim_events_open_fd(void)
{
	struct xcy_notice_reader *reader;
	u32 secid = 0;
	bool root = false;
	int fd;

	if (!xcy_authorize_channel_caller(&root, &secid))
		return -ENOSYS;
	if (!READ_ONCE(channel_ops))
		return -ENODEV;
	reader = kzalloc(sizeof(*reader), GFP_KERNEL);
	if (!reader)
		return -ENOMEM;
	mutex_init(&reader->lock);
	reader->root = root;
	reader->secid = secid;
	atomic_inc(&notice_open_count);
	fd = anon_inode_getfd("[eventfd]", &xcy_notice_fops, reader,
			      O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0) {
		atomic_dec(&notice_open_count);
		kfree(reader);
	}
	return fd;
}

static int xcy_notice_release(struct inode *inode, struct file *file)
{
	if (file->private_data) {
		kfree(file->private_data);
		atomic_dec(&notice_open_count);
	}
	return 0;
}

static __poll_t xcy_notice_poll(struct file *file, poll_table *wait)
{
	struct xcy_notice_reader *reader = file->private_data;

	if (!xcy_is_owner(reader->root, reader->secid))
		return EPOLLERR;
	poll_wait(file, &notice_wait, wait);
	return atomic64_read(&reader->cursor) != atomic64_read(&notice_generation) ? EPOLLIN | EPOLLRDNORM : 0;
}

static ssize_t xcy_notice_read(struct file *file, char __user *target, size_t count, loff_t *pos)
{
	struct xcy_notice_reader *reader = file->private_data;
	char buffer[96];
	unsigned long irq;
	u64 generation, timeouts, identities;
	char timeout_op, identity_op;
	ssize_t result;

	if (!xcy_is_owner(reader->root, reader->secid))
		return -EACCES;
	if (mutex_lock_interruptible(&reader->lock))
		return -EINTR;
	spin_lock_irqsave(&notice_lock, irq);
	generation = atomic64_read(&notice_generation);
	timeouts = notice_count[XCY_RECLAIM_NOTICE_TIMEOUT];
	identities = notice_count[XCY_RECLAIM_NOTICE_IDENTITY];
	timeout_op = notice_operation[XCY_RECLAIM_NOTICE_TIMEOUT];
	identity_op = notice_operation[XCY_RECLAIM_NOTICE_IDENTITY];
	spin_unlock_irqrestore(&notice_lock, irq);
	if (generation == atomic64_read(&reader->cursor)) {
		result = -EAGAIN;
		goto out;
	}
	result = scnprintf(buffer, sizeof(buffer), "XCY_NOTICE_V1 %llu %llu %c %c\n",
			   (unsigned long long)timeouts, (unsigned long long)identities, timeout_op, identity_op);
	if (count < result)
		result = -EMSGSIZE;
	else if (copy_to_user(target, buffer, result))
		result = -EFAULT;
	else
		atomic64_set(&reader->cursor, generation);
out:
	mutex_unlock(&reader->lock);
	return result;
}

static const struct file_operations xcy_notice_fops = {
	.release = xcy_notice_release,
	.read = xcy_notice_read,
	.poll = xcy_notice_poll,
	.llseek = no_llseek,
};

int xcy_reclaim_channel_register(const struct xcy_reclaim_channel_ops *ops)
{
	if (!ops || !ops->open || !ops->close || !ops->retire || !ops->publish || !ops->receive || channel_ops)
		return -EINVAL;
	WRITE_ONCE(channel_ops, ops);
	return 0;
}
