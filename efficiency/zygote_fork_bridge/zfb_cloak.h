/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_ZFB_CLOAK_H
#define _LINUX_ZFB_CLOAK_H

#include <linux/atomic.h>
#include <linux/mm_types.h>
#include <linux/types.h>

extern atomic_t zfb_cloak_active_count;

bool __zfb_mm_is_cloaked(struct mm_struct *mm);
bool __zfb_vma_is_cloaked(struct mm_struct *mm, struct vm_area_struct *vma);
bool __zfb_addr_is_cloaked(struct mm_struct *mm, unsigned long start, unsigned long end);
void __zfb_cloak_mask_pagemap(struct mm_struct *mm, unsigned long start_vaddr,
			      u64 *entries, unsigned long count);
bool __zfb_vma_is_coalesced_tail(struct mm_struct *mm, struct vm_area_struct *vma);
unsigned long __zfb_vma_coalesced_end(struct mm_struct *mm,
				      struct vm_area_struct *vma,
				      unsigned long cur_end);
struct vm_area_struct *__zfb_resolve_map_files_vma(struct mm_struct *mm,
						   struct vm_area_struct *vma,
						   unsigned long vm_start,
						   unsigned long vm_end);

static inline bool zfb_mm_is_cloaked(struct mm_struct *mm)
{
	if (likely(atomic_read(&zfb_cloak_active_count) == 0))
		return false;
	return __zfb_mm_is_cloaked(mm);
}

static inline bool zfb_vma_is_cloaked(struct mm_struct *mm, struct vm_area_struct *vma)
{
	if (likely(atomic_read(&zfb_cloak_active_count) == 0))
		return false;
	return __zfb_vma_is_cloaked(mm, vma);
}

static inline bool zfb_addr_is_cloaked(struct mm_struct *mm,
				       unsigned long start, unsigned long end)
{
	if (likely(atomic_read(&zfb_cloak_active_count) == 0))
		return false;
	return __zfb_addr_is_cloaked(mm, start, end);
}

static inline void zfb_cloak_mask_pagemap(struct mm_struct *mm,
					  unsigned long start_vaddr,
					  u64 *entries, unsigned long count)
{
	if (likely(atomic_read(&zfb_cloak_active_count) == 0))
		return;
	__zfb_cloak_mask_pagemap(mm, start_vaddr, entries, count);
}

static inline bool zfb_vma_is_coalesced_tail(struct mm_struct *mm,
					     struct vm_area_struct *vma)
{
	if (likely(atomic_read(&zfb_cloak_active_count) == 0))
		return false;
	return __zfb_vma_is_coalesced_tail(mm, vma);
}

static inline unsigned long zfb_vma_coalesced_end(struct mm_struct *mm,
						  struct vm_area_struct *vma,
						  unsigned long cur_end)
{
	if (likely(atomic_read(&zfb_cloak_active_count) == 0))
		return cur_end;
	return __zfb_vma_coalesced_end(mm, vma, cur_end);
}

static inline struct vm_area_struct *
zfb_resolve_map_files_vma(struct mm_struct *mm, struct vm_area_struct *vma,
			  unsigned long vm_start, unsigned long vm_end)
{
	if (likely(atomic_read(&zfb_cloak_active_count) == 0))
		return vma;
	return __zfb_resolve_map_files_vma(mm, vma, vm_start, vm_end);
}

#endif /* _LINUX_ZFB_CLOAK_H */
