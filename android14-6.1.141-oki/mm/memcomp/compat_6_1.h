/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _MM_MEMCOMP_COMPAT_6_1_H
#define _MM_MEMCOMP_COMPAT_6_1_H

/*
 * Compatibility helpers for the Linux 6.1 vendor tree, adapting interfaces
 * used by memcomp from Linux 6.11/6.12.
 *
 * Reservation limits are enforced by MEMCOMP_MAX_COMPRESS_PAGES. The fault
 * path separately checks PMD geometry; this header does not provide mTHP
 * batching or expand the set of supported folio orders.
 */

#include "internal.h"

#ifndef PMD_ORDER
#define PMD_ORDER	(PMD_SHIFT - PAGE_SHIFT)
#endif

/* 6.12 gfp_has_io_fs() */
static inline bool mc16_gfp_has_io_fs(gfp_t gfp)
{
	return (gfp & (__GFP_IO | __GFP_FS)) == (__GFP_IO | __GFP_FS);
}

/* 6.12 pte_needs_soft_dirty_wp() */
static inline bool mc16_pte_needs_soft_dirty_wp(struct vm_area_struct *vma,
						pte_t pte)
{
	return vma_soft_dirty_enabled(vma) && !pte_soft_dirty(pte);
}

/*
 * This adapter performs no explicit range cache maintenance. Architecture
 * PTE installation provides its own executable-mapping synchronization;
 * callers must not infer an explicit flush from this helper. The ordinary
 * swap fault path also has separate flush_icache_page() calls.
 */
static inline void mc16_flush_icache_pages(struct vm_area_struct *vma,
					   struct page *page, unsigned int nr)
{
}

/* 6.12 pte_move_swp_offset() */
static inline pte_t mc16_pte_move_swp_offset(pte_t pte, long delta)
{
	swp_entry_t entry = pte_to_swp_entry(pte);
	pte_t moved = swp_entry_to_pte(swp_entry(swp_type(entry),
						swp_offset(entry) + delta));

	if (pte_swp_soft_dirty(pte))
		moved = pte_swp_mksoft_dirty(moved);
	if (pte_swp_exclusive(pte))
		moved = pte_swp_mkexclusive(moved);
	if (pte_swp_uffd_wp(pte))
		moved = pte_swp_mkuffd_wp(moved);
	return moved;
}

/* 6.12 set_ptes(): installs one PTE per page of the folio. */
static inline void mc16_set_ptes(struct mm_struct *mm, unsigned long addr,
				 pte_t *ptep, pte_t pte, unsigned int nr)
{
	unsigned int i;

	for (i = 0; i < nr; i++) {
		set_pte_at(mm, addr + (unsigned long)i * PAGE_SIZE, ptep + i, pte);
		pte = __pte(pte_val(pte) + PAGE_SIZE);
	}
}

/* 6.12 folio_add_new_anon_rmap(folio, vma, addr, flags) */
static inline void mc16_folio_add_new_anon_rmap(struct folio *folio,
						struct vm_area_struct *vma,
						unsigned long addr, rmap_t flags)
{
	page_add_new_anon_rmap(&folio->page, vma, addr);
	if (!(flags & RMAP_EXCLUSIVE))
		ClearPageAnonExclusive(&folio->page);
}

/* 6.12 folio_add_anon_rmap_pte(folio, page, vma, addr, flags) */
static inline void mc16_folio_add_anon_rmap_pte(struct folio *folio,
						struct page *page,
						struct vm_area_struct *vma,
						unsigned long addr, rmap_t flags)
{
	page_add_anon_rmap(page, vma, addr, flags & RMAP_COMPOUND);
	if (flags & RMAP_EXCLUSIVE)
		SetPageAnonExclusive(page);
}

/* 6.12 arch_do_swap_page_nr(); 6.1 has the single-page hook. */
static inline void mc16_arch_do_swap_page(struct mm_struct *mm,
					  struct vm_area_struct *vma,
					  unsigned long addr, pte_t pte,
					  pte_t old_pte, unsigned int nr)
{
	arch_do_swap_page(mm, vma, addr, pte, old_pte);
}

/* 6.12 update_mmu_cache_range(); 6.1 has the single-page hook. */
static inline void mc16_update_mmu_cache_range(struct vm_fault *vmf,
					       struct vm_area_struct *vma,
					       unsigned long addr, pte_t *ptep,
					       unsigned int nr)
{
	update_mmu_cache(vma, addr, ptep);
}

/*
 * These adapters do not enqueue deferred splits. The generic THP deferred
 * split mechanism remains separate; memcomp eligibility and fault geometry
 * checks determine which folios this path can process.
 */
static inline void mc16_deferred_split_folio(struct folio *folio, bool freeze)
{
}

static inline void mc16_deferred_split_folio_remapped(struct folio *folio)
{
}

/* 6.12 vmf_anon_prepare(): 6.1 keeps this static in mm/memory.c. */
static inline vm_fault_t mc16_vmf_anon_prepare(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = vmf->vma;

	if (likely(vma->anon_vma))
		return 0;
	if (vmf->flags & FAULT_FLAG_VMA_LOCK) {
		vma_end_read(vma);
		return VM_FAULT_RETRY;
	}
	if (__anon_vma_prepare(vma))
		return VM_FAULT_OOM;
	return 0;
}

/* 6.12 vma_alloc_zeroed_movable_folio() */
static inline struct folio *
mc16_vma_alloc_zeroed_movable_folio(struct vm_area_struct *vma,
				    unsigned long addr)
{
	struct page *page = alloc_zeroed_user_highpage_movable(vma, addr);

	return page ? page_folio(page) : NULL;
}

/* 6.12 get_obj_cgroup_from_folio() */
static inline struct obj_cgroup *mc16_get_obj_cgroup_from_folio(struct folio *f)
{
	return get_obj_cgroup_from_page(&f->page);
}


/* Allocate/free a shrinker; registration uses register_shrinker(). */
static inline struct shrinker *mc16_shrinker_alloc(unsigned int flags,
						   const char *name)
{
	struct shrinker *s = kzalloc(sizeof(*s), GFP_KERNEL);

	if (s) {
		s->flags = flags;
		s->seeks = DEFAULT_SEEKS;
	}
	return s;
}

static inline void mc16_shrinker_free(struct shrinker *s)
{
	if (!s)
		return;
	if (s->flags & SHRINKER_REGISTERED)
		unregister_shrinker(s);
	kfree(s);
}

#endif /* _MM_MEMCOMP_COMPAT_6_1_H */
