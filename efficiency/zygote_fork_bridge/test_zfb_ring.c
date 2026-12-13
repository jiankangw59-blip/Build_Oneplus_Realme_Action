#include <assert.h>
#include <stdio.h>

#include "zfb_ring.h"

static void test_watch_and_unwatch(void)
{
	struct zfb_ring r;
	zfb_ring_init(&r);

	assert(zfb_ring_watch(&r, 0) == -EINVAL);
	assert(zfb_ring_watch(&r, 2799) == 0);
	assert(zfb_ring_watch(&r, 2799) == 0); /* idempotent dedup */
	assert(r.watched_count == 1);

	for (__u32 i = 1; i < ZFB_MAX_WATCHED; i++)
		assert(zfb_ring_watch(&r, 3000 + i) == 0);
	assert(r.watched_count == ZFB_MAX_WATCHED);
	assert(zfb_ring_watch(&r, 9999) == -ENOSPC);

	assert(zfb_ring_unwatch(&r, 2799) == 0);
	assert(r.watched_count == ZFB_MAX_WATCHED - 1);
	assert(zfb_ring_unwatch(&r, 2799) == -ENOENT);
	assert(zfb_ring_watch(&r, 9999) == 0);
}

static void test_intercept_filter(void)
{
	struct zfb_ring r;
	zfb_ring_init(&r);
	assert(zfb_ring_watch(&r, 2799) == 0);

	/* Real fork from watched zygote: must intercept */
	assert(zfb_ring_should_intercept(&r, 2799, 2799, 4100, 4100));
	/* Real fork from a secondary thread of watched zygote: tgid matches */
	assert(zfb_ring_should_intercept(&r, 2810, 2799, 4101, 4101));
	/* CLONE_THREAD inside watched zygote: MUST NOT intercept */
	assert(!zfb_ring_should_intercept(&r, 2799, 2799, 2811, 2799));
	/* Unwatched process fork: MUST NOT intercept */
	assert(!zfb_ring_should_intercept(&r, 5000, 5000, 5001, 5001));
	/* Invalid zero PIDs */
	assert(!zfb_ring_should_intercept(&r, 0, 2799, 4100, 4100));
	assert(!zfb_ring_should_intercept(&r, 2799, 2799, 0, 4100));
}

static void test_ring_wrap_and_overflow(void)
{
	struct zfb_ring r;
	struct zfb_event ev;
	struct zfb_stats st;

	zfb_ring_init(&r);
	assert(zfb_ring_watch(&r, 2799) == 0);

	/* Fill ring completely */
	for (__u32 i = 0; i < ZFB_RING_CAP; i++)
		assert(zfb_ring_push(&r, 2799, 10000 + i));
	assert(zfb_ring_pending(&r) == ZFB_RING_CAP);

	/* Overflow must fail cleanly without corrupting queued entries */
	assert(!zfb_ring_push(&r, 2799, 99999));
	zfb_ring_fill_stats(&r, &st);
	assert(st.intercepted == ZFB_RING_CAP);
	assert(st.dropped == 1);
	assert(st.pending_count == ZFB_RING_CAP);
	assert(st.watched_count == 1);

	/* Drain half and wrap around */
	for (__u32 i = 0; i < ZFB_RING_CAP / 2; i++) {
		assert(zfb_ring_pop(&r, &ev));
		assert(ev.parent_pid == 2799);
		assert(ev.child_pid == 10000 + i);
	}
	for (__u32 i = 0; i < ZFB_RING_CAP / 2; i++)
		assert(zfb_ring_push(&r, 2799, 20000 + i));
	assert(zfb_ring_pending(&r) == ZFB_RING_CAP);

	for (__u32 i = ZFB_RING_CAP / 2; i < ZFB_RING_CAP; i++) {
		assert(zfb_ring_pop(&r, &ev));
		assert(ev.child_pid == 10000 + i);
	}
	for (__u32 i = 0; i < ZFB_RING_CAP / 2; i++) {
		assert(zfb_ring_pop(&r, &ev));
		assert(ev.child_pid == 20000 + i);
	}
	assert(!zfb_ring_pop(&r, &ev));
}

int main(void)
{
	assert(ZFB_IOC_RESUME_PID != ZFB_IOC_WATCH_PID);
	assert(ZFB_IOC_RESUME_PID != ZFB_IOC_UNWATCH_PID);
	assert(ZFB_IOC_RESUME_PID != ZFB_IOC_GET_STATS);
	assert(ZFB_IOC_WATCH_ZYGOTE_EXEC != ZFB_IOC_WATCH_PID);
	assert(ZFB_IOC_WATCH_ZYGOTE_EXEC != ZFB_IOC_UNWATCH_PID);
	assert(ZFB_IOC_WATCH_ZYGOTE_EXEC != ZFB_IOC_GET_STATS);
	assert(ZFB_IOC_WATCH_ZYGOTE_EXEC != ZFB_IOC_RESUME_PID);
	assert((ZFB_EV_ZYGOTE_EXEC & ZFB_EV_KIND_MASK) == ZFB_EV_ZYGOTE_EXEC);
	assert((ZFB_EV_ZYGOTE_EXIT & ZFB_EV_KIND_MASK) == ZFB_EV_ZYGOTE_EXIT);
	test_watch_and_unwatch();
	test_intercept_filter();
	test_ring_wrap_and_overflow();
	puts("PASS test_zfb_ring");
	return 0;
}
