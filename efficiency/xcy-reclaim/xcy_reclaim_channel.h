#ifndef XCY_RECLAIM_CHANNEL_H
#define XCY_RECLAIM_CHANNEL_H

#include <linux/types.h>

#include "xcy_reclaim_reply.h"
#include "xcy_reclaim_runtime.h"

struct xcy_reclaim_channel;
struct xcy_reclaim_member;

enum xcy_reclaim_notice {
	XCY_RECLAIM_NOTICE_TIMEOUT,
	XCY_RECLAIM_NOTICE_IDENTITY,
};

void xcy_reclaim_notify(enum xcy_reclaim_notice notice, char operation);

struct xcy_reclaim_channel_ops {
	int (*open)(struct xcy_reclaim_channel *channel, void **context);
	void (*close)(void *context);
	void (*retire)(void *context, u64 request);
	int (*publish)(const struct xcy_reclaim_reply *reply, const char *frame, size_t length);
	int (*receive)(struct xcy_reclaim_channel *channel, void *context,
		       const struct xcy_reclaim_reply *reply, xcy_memory_snapshot_t *snapshot);
};

/* The finished policy registers one channel provider; prctl opens anon_inode FDs. */
int xcy_reclaim_channel_register(const struct xcy_reclaim_channel_ops *ops);
long xcy_reclaim_channel_open_fd(void);
long xcy_reclaim_events_open_fd(void);
bool xcy_reclaim_channel_connected(void);
bool xcy_reclaim_events_connected(void);
void xcy_reclaim_channel_policy_changed(void);
struct xcy_reclaim_runtime *xcy_reclaim_channel_runtime(struct xcy_reclaim_channel *channel);
int xcy_reclaim_channel_next(struct xcy_reclaim_channel *channel, u64 request, char operation,
				const struct xcy_reclaim_member *members, size_t count);

#endif
