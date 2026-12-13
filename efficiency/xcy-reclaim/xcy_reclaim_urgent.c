#include "xcy_reclaim_rank.h"

/*
 * Exact integer rational evaluation of:
 *   score(pss, age) = pss * (0.6 + 0.4 * age / (age + 600000))
 *                   = pss * (age + 360000) / (age + 600000)
 * Eliminates kernel-mode NEON / FPU state switches and -fno-lto.
 */
#define XCY_URGENT_AGE_CAP 600000000000ULL

static uint64_t clamp_age(uint64_t age)
{
	return age > XCY_URGENT_AGE_CAP ? XCY_URGENT_AGE_CAP : age;
}

static int score_greater(const struct xcy_reclaim_rank_entry *a,
			 const struct xcy_reclaim_rank_entry *b)
{
	uint64_t age_a = clamp_age(a->age_ms);
	uint64_t age_b = clamp_age(b->age_ms);
	__uint128_t lhs = (__uint128_t)a->pss_kb * (age_a + 360000ULL) * (age_b + 600000ULL);
	__uint128_t rhs = (__uint128_t)b->pss_kb * (age_b + 360000ULL) * (age_a + 600000ULL);

	return lhs > rhs;
}

static int score_at_least_90pct(const struct xcy_reclaim_rank_entry *item,
				const struct xcy_reclaim_rank_entry *max_item)
{
	uint64_t age_i = clamp_age(item->age_ms);
	uint64_t age_m = clamp_age(max_item->age_ms);
	__uint128_t lhs = (__uint128_t)10 * item->pss_kb * (age_i + 360000ULL) * (age_m + 600000ULL);
	__uint128_t rhs = (__uint128_t)9 * max_item->pss_kb * (age_m + 360000ULL) * (age_i + 600000ULL);

	return lhs >= rhs;
}

size_t xcy_reclaim_rank_urgent_binary64(const struct xcy_reclaim_rank_entry *items,
				       size_t count, uint64_t minimum_pss)
{
	size_t max_idx = SIZE_MAX;
	size_t selected = SIZE_MAX;
	size_t i;

	for (i = 0; i < count; ++i) {
		if (!items[i].valid || items[i].pss_kb < minimum_pss)
			continue;
		if (max_idx == SIZE_MAX || score_greater(&items[i], &items[max_idx]))
			max_idx = i;
	}
	if (max_idx == SIZE_MAX)
		return SIZE_MAX;

	for (i = 0; i < count; ++i) {
		const struct xcy_reclaim_rank_entry *item = &items[i];

		if (!item->valid || item->pss_kb < minimum_pss ||
		    !score_at_least_90pct(item, &items[max_idx]))
			continue;
		if (selected == SIZE_MAX || item->age_ms > items[selected].age_ms ||
		    (item->age_ms == items[selected].age_ms && item->pss_kb > items[selected].pss_kb))
			selected = i;
	}
	return selected;
}
