#include <linux/errno.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/swap.h>

#include "xcy_reclaim_policy.h"
#include "xcy_reclaim_runtime.h"

/* 5 s transport timeout aligned with audio TTL. A timeout never authorizes a signal. */
#define XCY_FRAMEWORK_REQUEST_MS 5000
#define XCY_RECLAIM_MIN_SWAP_PAGES ((s64)(512UL << (20 - PAGE_SHIFT)))

static s64 xcy_now_ms(void)
{
	return ktime_to_ms(ktime_get_boottime());
}

static s64 xcy_awake_now_ms(void)
{
	return ktime_to_ms(ktime_get());
}

static xcy_system_pressure_level_t xcy_ram_pressure(void)
{
	struct sysinfo si;

	si_swapinfo(&si);
	return xcy_system_pressure_classify_with_swap(totalram_pages(), si_mem_available(),
						      (s64)si.totalswap, (s64)si.freeswap,
						      XCY_RECLAIM_MIN_SWAP_PAGES);
}

u64 xcy_reclaim_live_needed_kb(s64 total, s64 available)
{
	u64 needed = (u64)xcy_system_ram_deficit(total, available) << (PAGE_SHIFT - 10);

	if (!needed) {
		struct sysinfo si;

		si_swapinfo(&si);
		if (xcy_system_swap_congested(total, available,
					      (s64)si.totalswap, (s64)si.freeswap,
					      XCY_RECLAIM_MIN_SWAP_PAGES))
			needed = 1; /* Gentle single-package relief when ZRAM is >= 85% full. */
	}
	return needed;
}

static void xcy_schedule_deadline(struct xcy_reclaim_runtime *runtime, s64 now)
{
	s64 deadline = runtime->pending ? runtime->expires_ms :
		xcy_system_reclaim_deadline(&runtime->policy);

	/* Keep a bounded power-efficient retry timer while pressure stays
	 * CRITICAL so persistent ZRAM/RAM saturation recovers without waiting
	 * for the next foreground PSI stutter; cancel immediately when healthy. */
	if (!deadline) {
		cancel_delayed_work(&runtime->deadline);
		return;
	}
	if (!runtime->pending && runtime->policy.phase == XCY_SYSTEM_RECLAIM_RATE_WAIT &&
	    xcy_ram_pressure() != XCY_SYSTEM_PRESSURE_CRITICAL) {
		cancel_delayed_work(&runtime->deadline);
		return;
	}
	mod_delayed_work(system_freezable_power_efficient_wq, &runtime->deadline,
			 msecs_to_jiffies(max_t(s64, 1, deadline - now)));
}

static void xcy_retry_later(struct xcy_reclaim_runtime *runtime, s64 now)
{
	int delay_ms = XCY_SYSTEM_RECLAIM_EPISODE_GAP_MS;

	if (runtime->idle_retries >= 2)
		delay_ms = XCY_SYSTEM_RECLAIM_EPISODE_GAP_MS * 4; /* 120s backoff when only protected apps remain */
	else if (runtime->idle_retries == 1)
		delay_ms = XCY_SYSTEM_RECLAIM_EPISODE_GAP_MS * 2; /* 60s */
	if (runtime->idle_retries < 4)
		++runtime->idle_retries;
	runtime->policy.phase = XCY_SYSTEM_RECLAIM_RATE_WAIT;
	runtime->policy.episode_actions = 0;
	xcy_system_reclaim_set_deadline(&runtime->policy, now, delay_ms);
}

static void xcy_retire_pending(struct xcy_reclaim_runtime *runtime, bool timed_out)
{
	u64 pending = runtime->pending;

	runtime->pending = 0;
	runtime->retire_state(runtime->owner, pending, timed_out);
}

static void xcy_observe(struct xcy_reclaim_runtime *runtime)
{
	xcy_system_reclaim_decision_t decision;
	xcy_system_pressure_level_t pressure;
	s64 now;

	mutex_lock(&runtime->lock);
	if (!runtime->running)
		goto out;
	if (!xcy_reclaim_policy_active()) {
		if (runtime->pending)
			xcy_retire_pending(runtime, false);
		/* Reset transient in-flight phase so re-enabling under persistent
		 * CRITICAL pressure cannot wedge forever in ACTION_PENDING.
		 */
		runtime->policy.phase = XCY_SYSTEM_RECLAIM_IDLE;
		runtime->policy.pending_pressure = XCY_SYSTEM_PRESSURE_HEALTHY;
		runtime->policy.deadline_ms = 0;
		runtime->policy.critical_reclaim_handled = 0;
		runtime->policy.critical_reclaim_rounds = 0;
		runtime->policy.episode_actions = 0;
		runtime->idle_retries = 0;
		cancel_delayed_work(&runtime->deadline);
		goto out;
	}
	now = xcy_now_ms();
	pressure = xcy_ram_pressure();
	if (pressure != XCY_SYSTEM_PRESSURE_CRITICAL)
		runtime->idle_retries = 0;
	if (runtime->pending) {
		if (pressure != XCY_SYSTEM_PRESSURE_CRITICAL) {
			xcy_retire_pending(runtime, false);
			xcy_system_reclaim_observe(&runtime->policy, pressure, now);
		} else if (now >= runtime->expires_ms) {
			s64 awake_ms = xcy_awake_now_ms() - runtime->start_mono_ms;
			bool real_timeout = awake_ms >= XCY_FRAMEWORK_REQUEST_MS;

			xcy_retire_pending(runtime, real_timeout);
			xcy_retry_later(runtime, now);
		}
		goto schedule;
	}
	decision = xcy_reclaim_observe_without_pageout(&runtime->policy, pressure, now);
	if (decision == XCY_SYSTEM_RECLAIM_READY) {
		/* Sequence zero is reserved for no outstanding request. */
		if (!++runtime->sequence)
			++runtime->sequence;
		runtime->pending = runtime->sequence;
		runtime->expires_ms = now + XCY_FRAMEWORK_REQUEST_MS;
		runtime->start_mono_ms = xcy_awake_now_ms();
		if (runtime->request_state(runtime->owner, runtime->pending, runtime->expires_ms)) {
			runtime->pending = 0;
			xcy_retry_later(runtime, now);
		}
	}
schedule:
	xcy_schedule_deadline(runtime, now);
out:
	mutex_unlock(&runtime->lock);
}

static void xcy_pressure_work(struct work_struct *work)
{
	struct xcy_reclaim_runtime *runtime = container_of(work, struct xcy_reclaim_runtime, pressure);

	xcy_observe(runtime);
}

static void xcy_deadline_work(struct work_struct *work)
{
	struct xcy_reclaim_runtime *runtime = container_of(to_delayed_work(work),
							  struct xcy_reclaim_runtime, deadline);

	xcy_observe(runtime);
}

int xcy_reclaim_runtime_start(struct xcy_reclaim_runtime *runtime, struct file *publisher,
			      int (*request_state)(void *owner, u64 request, s64 expires_ms),
			      void (*retire_state)(void *owner, u64 request, bool timed_out),
			      void *owner)
{
	int error;

	if (!publisher || !request_state || !retire_state)
		return -EINVAL;
	mutex_init(&runtime->lock);
	INIT_WORK(&runtime->pressure, xcy_pressure_work);
	INIT_DELAYED_WORK(&runtime->deadline, xcy_deadline_work);
	runtime->request_state = request_state;
	runtime->retire_state = retire_state;
	runtime->owner = owner;
	runtime->running = true;
	error = xcy_reclaim_psi_start(&runtime->psi, publisher, &runtime->pressure);
	if (error) {
		runtime->running = false;
		return error;
	}
	xcy_reclaim_runtime_notify(runtime);
	return 0;
}

void xcy_reclaim_runtime_notify(struct xcy_reclaim_runtime *runtime)
{
	queue_work(system_freezable_power_efficient_wq, &runtime->pressure);
}

void xcy_reclaim_runtime_stop(struct xcy_reclaim_runtime *runtime)
{
	mutex_lock(&runtime->lock);
	runtime->running = false;
	runtime->pending = 0;
	mutex_unlock(&runtime->lock);
	xcy_reclaim_psi_stop(&runtime->psi);
	cancel_work_sync(&runtime->pressure);
	cancel_delayed_work_sync(&runtime->deadline);
}

static int xcy_check_request(struct xcy_reclaim_runtime *runtime, u64 request, s64 now)
{
	xcy_system_pressure_level_t pressure;

	if (!request || !runtime->running || runtime->pending != request || now >= runtime->expires_ms)
		return -ESTALE;
	pressure = xcy_ram_pressure();
	if (pressure == XCY_SYSTEM_PRESSURE_CRITICAL)
		return 0;
	xcy_retire_pending(runtime, false);
	xcy_system_reclaim_observe(&runtime->policy, pressure, now);
	xcy_schedule_deadline(runtime, now);
	return -EAGAIN;
}

static void xcy_finish_request(struct xcy_reclaim_runtime *runtime, enum xcy_reclaim_outcome outcome, s64 now)
{
	runtime->pending = 0;
	if (outcome == XCY_RECLAIM_ACTION_SENT) {
		runtime->idle_retries = 0;
		if (xcy_system_ram_deficit(totalram_pages(), si_mem_available()) == 0) {
			/* Pure ZRAM-congestion relief (RAM >= 12%): enforce 30s RATE_WAIT
			 * instead of 3s OBSERVING loop to avoid cascading background kills.
			 */
			runtime->policy.phase = XCY_SYSTEM_RECLAIM_RATE_WAIT;
			runtime->policy.episode_actions = 0;
			runtime->policy.action_seen = 1;
			runtime->policy.last_action_ms = now;
			xcy_system_reclaim_set_deadline(&runtime->policy, now,
							XCY_SYSTEM_RECLAIM_EPISODE_GAP_MS);
		} else {
			xcy_reclaim_complete_batch(&runtime->policy, now);
		}
	} else {
		xcy_retry_later(runtime, now);
	}
	xcy_schedule_deadline(runtime, now);
}

int xcy_reclaim_runtime_finish(struct xcy_reclaim_runtime *runtime, u64 request,
			       enum xcy_reclaim_outcome outcome)
{
	s64 now;
	int error;

	if (outcome < XCY_RECLAIM_NO_CANDIDATE || outcome >= XCY_RECLAIM_ACTION_SENT)
		return -EINVAL;
	mutex_lock(&runtime->lock);
	now = xcy_now_ms();
	error = xcy_check_request(runtime, request, now);
	if (!error)
		xcy_finish_request(runtime, outcome, now);
	mutex_unlock(&runtime->lock);
	return error;
}

int xcy_reclaim_runtime_renew(struct xcy_reclaim_runtime *runtime, u64 request,
			      s64 *expires_ms)
{
	s64 now;
	int error;
	mutex_lock(&runtime->lock);
	now = xcy_now_ms();
	error = xcy_check_request(runtime, request, now);
	if (!error) {
		runtime->expires_ms = now + XCY_FRAMEWORK_REQUEST_MS;
		runtime->start_mono_ms = xcy_awake_now_ms();
		*expires_ms = runtime->expires_ms;
		xcy_schedule_deadline(runtime, now);
	}
	mutex_unlock(&runtime->lock);
	return error;
}

/* act() uses the already validated state without calling Framework. */
int xcy_reclaim_runtime_act(struct xcy_reclaim_runtime *runtime, u64 request,
			     enum xcy_reclaim_outcome (*act)(void *context, u64 expires_ms), void *context)
{
	int error;

	mutex_lock(&runtime->lock);
	error = xcy_check_request(runtime, request, xcy_now_ms());
	if (!error) {
		enum xcy_reclaim_outcome outcome = act(context, runtime->expires_ms);

		xcy_finish_request(runtime, outcome, xcy_now_ms());
	}
	mutex_unlock(&runtime->lock);
	return error;
}
