/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_MEMCOMP_H
#define _LINUX_MEMCOMP_H

#include <linux/errno.h>
#include <linux/mm_types.h>
#include <linux/swap.h>
#include <linux/swapops.h>
#include <linux/highmem.h>
#include <linux/mmdebug.h>
#include <linux/stddef.h>
#include <linux/types.h>
#include <linux/xxhash.h>

struct folio;
struct mem_cgroup;
struct mc16_slot;
struct mc16_cluster;
struct memcomp_async;
struct memcomp_reclaim_ctx;
struct vm_fault;

/*
 * This tree stores the swap entry in folio->private. Expose it as an
 * swp_entry_t lvalue to the memcomp helpers.
 */
#define memcomp_folio_swap(f)	(*(swp_entry_t *)&(f)->private)

/*
 * Caller-owned lookup guard.  Initialize to zero and test only @slot for a
 * held guard; storage fields are opaque to callers.  Release consumes and
 * clears the whole guard, including when the underlying put is not final.
 */
struct memcomp_ref {
	struct mc16_slot *slot;
	struct mc16_cluster *cluster;
	u32 token;
};

/* The most pages one asynchronous compression batch takes. */
#define MEMCOMP_ASYNC_PAGES 32

/*
 * Minimum compressible pages for starting a software-worker batch. Smaller
 * software batches use the synchronous path; hardware requests may already
 * have been submitted independently of this threshold.
 */
#define MEMCOMP_ASYNC_MIN_COMPRESSIBLE_PAGES 8

enum memcomp_reclaim_source {
	MEMCOMP_RECLAIM_DIRECT,
	MEMCOMP_RECLAIM_KSWAPD,
	MEMCOMP_RECLAIM_PROACTIVE,
	MEMCOMP_RECLAIM_SOURCE_NR,
};

enum memcomp_anon_fail_event {
	MEMCOMP_ANON_UNMAP_FAIL,
	MEMCOMP_ANON_FINISH_FAIL,
	/* Skip unchanged data after a previous incompressible result. */
	MEMCOMP_ANON_INCOMPRESSIBLE_SKIP,
};

#ifdef CONFIG_MEMCOMP

/* Runtime switch: allow memcg proactive reclaim to use async batches. */
extern bool memcomp_async_proactive;
/* Runtime switch: the async pool is initialized and may be selected. */
bool memcomp_async_enabled(void);

#ifdef CONFIG_MEMCOMP_PROACTIVE_CONTROLLER
/* Called from the kswapd wakeup path; safe in atomic context. */
void memcomp_proactive_notify(void);
#else
static inline void memcomp_proactive_notify(void)
{
}
#endif

bool memcomp_available(void);
/* tmpfs/ashmem compression; opt out via memcomp.shmem=0. */
bool memcomp_shmem_enabled(void);
/* Process context only, with no PTL or XArray lock held. */
bool memcomp_mincore(unsigned long token);
bool memcomp_release_folio_reclaim(struct folio *folio,
				   struct mem_cgroup *target_memcg);
void memcomp_publish_cache_eviction(struct folio *folio, struct memcomp_ref *ref);
int memcomp_charge_folio(struct memcomp_ref *ref, struct folio *folio,
			 struct mm_struct *mm, gfp_t gfp);
#ifdef CONFIG_MEMCOMP_DEBUG_STATS
void memcomp_count_initial_compress(void);
void memcomp_count_normal_swap_fallback(void);
void memcomp_count_early_free(unsigned int sync_pages,
			      unsigned int deferred_pages);
void memcomp_count_partial_harvest(unsigned int pages);
#else
static inline void memcomp_count_initial_compress(void)
{
}

static inline void memcomp_count_normal_swap_fallback(void)
{
}

static inline void memcomp_count_early_free(unsigned int sync_pages,
					   unsigned int deferred_pages)
{
}

static inline void memcomp_count_partial_harvest(unsigned int pages)
{
}
#endif
void memcomp_reclaim_writeback_begin(int nid, int reclaim_idx);
void memcomp_reclaim_writeback_end(int nid);
#ifdef CONFIG_MEMCOMP_DEBUG_STATS
void memcomp_count_anon_fail(enum memcomp_anon_fail_event event,
			     unsigned int nr_pages);
void memcomp_count_split_refused(struct folio *folio);
#else

static inline void
memcomp_count_anon_fail(enum memcomp_anon_fail_event event,
			unsigned int nr_pages)
{
}

static inline void memcomp_count_split_refused(struct folio *folio)
{
}
#endif
/*
 * Reject fresh foreground reservations early when no context can currently
 * be admitted.  A true result is advisory; acquisition can still race.
 */
bool memcomp_reclaim_ctx_precheck(unsigned int nr_pages,
				  enum memcomp_reclaim_source source);
/* Acquire after reserving tokens and release before rollback or finish. */
struct memcomp_reclaim_ctx *
memcomp_reclaim_ctx_get(unsigned int nr_pages,
			enum memcomp_reclaim_source source);
void memcomp_reclaim_ctx_put(struct memcomp_reclaim_ctx *ctx);
/* Set the lease's accounted page count to the whole stored batch. */
void memcomp_reclaim_ctx_set_pages(struct memcomp_reclaim_ctx *ctx,
				   unsigned int nr_pages);
void memcomp_reclaim_ctx_store_start(struct memcomp_reclaim_ctx *ctx);
void memcomp_reclaim_ctx_store_end(struct memcomp_reclaim_ctx *ctx,
				   bool success);
/* Read-only reservation preflight; allocation can still fail afterwards. */
bool memcomp_reserve_eligible(struct folio *folio);
/* Reserve tokens for an eligible folio before unmapping it. */
bool memcomp_reserve(struct folio *folio);
/* A non-NULL *@ctxp lease is consumed and cleared on every return. */
bool memcomp_store_after_unmap(struct folio *folio,
			       struct memcomp_reclaim_ctx **ctxp);
/* Store with a context lease retained by the caller for the whole batch. */
bool memcomp_store_after_unmap_retain(struct folio *folio,
				      struct memcomp_reclaim_ctx *ctx);
/* Select page-at-a-time or synchronous batch execution. */
bool memcomp_batch_sync_enabled(void);
unsigned int memcomp_sync_batch_depth(void);
void memcomp_sync_batch_account(unsigned int nr_pages);
/*
 * Acquire an asynchronous batch, or NULL when unavailable. Submit unmapped
 * folios and start deferred work with memcomp_async_start(). Either wait for
 * the whole batch and store each folio, or consume completed requests through
 * ready-prefix/indexed interfaces. Release the batch after all requests are
 * settled. A spare is available only while another batch remains free.
 */
struct memcomp_async *memcomp_async_get(void);
struct memcomp_async *memcomp_async_get_spare(void);
bool memcomp_async_submit(struct memcomp_async *async,
			  struct folio *folio);
#define MEMCOMP_ASYNC_NO_REQ MEMCOMP_ASYNC_PAGES
unsigned int memcomp_async_submit_index(struct memcomp_async *async,
				       struct folio *folio);
unsigned int memcomp_async_ready_prefix(struct memcomp_async *async);
bool memcomp_store_after_unmap_index(struct folio *folio,
				    struct memcomp_reclaim_ctx **ctxp,
				    struct memcomp_async *async,
				    unsigned int first);
bool memcomp_async_start(struct memcomp_async *async);
bool memcomp_async_worth_start(struct memcomp_async *async);
void memcomp_async_discard(struct memcomp_async *async);
void memcomp_async_wait(struct memcomp_async *async);
bool memcomp_async_complete(struct memcomp_async *async);
bool memcomp_store_after_unmap_async(struct folio *folio,
				     struct memcomp_reclaim_ctx **ctxp,
					 struct memcomp_async *async);
void memcomp_async_put(struct memcomp_async *async);
void memcomp_rollback_folio(struct folio *folio);
bool memcomp_folio_dirty(struct folio *folio);
bool memcomp_folio_incompressible(struct folio *folio);
/* Return fault flags (or zero to retry), never negative errno. */
vm_fault_t memcomp_load(struct vm_fault *vmf, bool *locked);
/* Return 1 if resident, 0 if movable/absent, or -EAGAIN if busy. */
int memcomp_entry_resident(unsigned long token);
/*
 * Return 1 if resident, 0 if movable/absent, or -EAGAIN if busy.
 * A successful lookup holds a guard even for a nonresident token; absent
 * and busy lookups clear it.  The caller must put any held guard.
 */
int memcomp_entry_resident_get(unsigned long token, struct memcomp_ref *ref);
void memcomp_entry_resident_put(struct memcomp_ref *ref);
/* Consumes and clears the held guard on every return. */
int memcomp_restore_resident(struct vm_fault *vmf, struct memcomp_ref *ref);
void memcomp_invalidate(unsigned long token);
void memcomp_invalidate_cache(unsigned long token);
/* Called only by the winning zero-cache XA replacement while locked. */
void memcomp_publish_cache_zero(void);
void memcomp_invalidate_nr(unsigned long token, unsigned int nr_pages);
void memcomp_invalidate_folio(struct folio *folio);
bool memcomp_release_folio(struct folio *folio);
int memcomp_migrate_folio(struct folio *dst, struct folio *src);
void memcomp_migrate_folio_rollback(struct folio *dst, struct folio *src);
unsigned int memcomp_entry_nr_pages(unsigned long token,
				    unsigned long *base_token);
/*
 * Mapcount approximates unified references, including temporary guards.
 * A compressed-size query may return false when busy and clears outputs;
 * compressed == NULL is a refs-only observation permitted under PTL.
 */
bool memcomp_entry_stat(unsigned long token, unsigned long *compressed,
			int *mapcount);
/* Internal guards, not PTE references; a failed get clears the output. */
bool memcomp_entry_get_ref(unsigned long token, struct memcomp_ref *ref);
void memcomp_entry_put_ref(struct memcomp_ref *ref);
bool memcomp_entry_set_refresh_pending(unsigned long token);
void memcomp_entry_clear_refresh_pending(unsigned long token);
bool memcomp_entry_get(unsigned long token);
bool memcomp_entry_present(unsigned long token);
#ifdef CONFIG_SWAP
int memcomp_swapoff(unsigned int type);
#else
static inline int memcomp_swapoff(unsigned int type)
{
	return 0;
}
#endif

/*
 * Page-cache variants for shmem/tmpfs pages. A zero store result prepares
 * a value only: its winning XA replacement must publish the cache owner
 * before unlocking. An aborted zero preparation creates no owner to drop.
 */
bool memcomp_store_cache(struct folio *folio, unsigned long *token);
/*
 * Pin rejects token0 with an empty guard. Explicit zero load consumes no
 * owner; the winning shadow replacement drops its cache owner separately.
 * Pin must be resolved with exactly one abort or commit call.  Commit also
 * drops the shadow owner and is valid only after replacing the expected
 * shadow in the page cache.  Failed pins clear the output; abort and commit
 * consume and clear the guard.  Load keeps the guard on every return.
 */
bool memcomp_load_folio_pin(unsigned long token, struct memcomp_ref *ref);
int memcomp_load_folio_wait(struct memcomp_ref *ref, struct vm_fault *vmf,
			    bool wait_for_publish);
int memcomp_load_folio(struct memcomp_ref *ref, struct folio *folio);
int memcomp_load_folio_zero(struct folio *folio);
void memcomp_load_folio_abort(struct memcomp_ref *ref);
void memcomp_load_folio_commit(struct memcomp_ref *ref, struct folio *folio);

/* Check if a page-cache xa_value is a memcomp entry. */
bool is_memcomp_shadow(void *shadow);
unsigned long memcomp_shadow_token(void *shadow);

#else

static inline bool memcomp_mincore(unsigned long token)
{
	return false;
}

static inline bool memcomp_available(void)
{
	return false;
}

static inline void memcomp_count_initial_compress(void)
{
}

static inline void memcomp_count_normal_swap_fallback(void)
{
}

static inline void memcomp_reclaim_writeback_begin(int nid, int reclaim_idx)
{
}

static inline void memcomp_reclaim_writeback_end(int nid)
{
}

static inline void
memcomp_count_anon_fail(enum memcomp_anon_fail_event event,
			unsigned int nr_pages)
{
}

static inline void memcomp_count_split_refused(struct folio *folio)
{
}

static inline struct memcomp_reclaim_ctx *
memcomp_reclaim_ctx_get(unsigned int nr_pages,
			enum memcomp_reclaim_source source)
{
	return NULL;
}

static inline bool
memcomp_reclaim_ctx_precheck(unsigned int nr_pages,
			     enum memcomp_reclaim_source source)
{
	return true;
}

static inline void
memcomp_reclaim_ctx_put(struct memcomp_reclaim_ctx *ctx)
{
}

static inline void
memcomp_reclaim_ctx_set_pages(struct memcomp_reclaim_ctx *ctx,
			      unsigned int nr_pages)
{
}

static inline void
memcomp_reclaim_ctx_store_start(struct memcomp_reclaim_ctx *ctx)
{
}

static inline void
memcomp_reclaim_ctx_store_end(struct memcomp_reclaim_ctx *ctx, bool success)
{
}

static inline bool memcomp_reserve_eligible(struct folio *folio)
{
	return false;
}

static inline bool memcomp_reserve(struct folio *folio)
{
	return false;
}

static inline bool
memcomp_store_after_unmap(struct folio *folio,
			  struct memcomp_reclaim_ctx **ctxp)
{
	if (ctxp)
		*ctxp = NULL;
	return false;
}

static inline bool
memcomp_store_after_unmap_retain(struct folio *folio,
				 struct memcomp_reclaim_ctx *ctx)
{
	return false;
}

static inline bool memcomp_batch_sync_enabled(void)
{
	return false;
}

static inline bool memcomp_async_enabled(void)
{
	return false;
}

static inline unsigned int memcomp_sync_batch_depth(void)
{
	return MEMCOMP_ASYNC_PAGES;
}

static inline void memcomp_sync_batch_account(unsigned int nr_pages)
{
}


static inline struct memcomp_async *memcomp_async_get(void)
{
	return NULL;
}

static inline struct memcomp_async *
memcomp_async_get_spare(void)
{
	return NULL;
}

static inline bool memcomp_async_submit(struct memcomp_async *async,
					struct folio *folio)
{
	return false;
}

static inline bool memcomp_async_worth_start(struct memcomp_async *async)
{
	return false;
}

static inline void memcomp_async_discard(struct memcomp_async *async)
{
}

static inline void memcomp_async_wait(struct memcomp_async *async)
{
}

static inline bool memcomp_async_complete(struct memcomp_async *async)
{
	return true;
}

static inline bool
memcomp_store_after_unmap_async(struct folio *folio,
				struct memcomp_reclaim_ctx **ctxp,
				    struct memcomp_async *async)
{
	return memcomp_store_after_unmap(folio, ctxp);
}

static inline void memcomp_async_put(struct memcomp_async *async)
{
}

static inline void memcomp_rollback_folio(struct folio *folio)
{
}

static inline vm_fault_t memcomp_load(struct vm_fault *vmf, bool *locked)
{
	return VM_FAULT_SIGBUS;
}

static inline int memcomp_entry_resident(unsigned long token)
{
	return 0;
}

static inline int memcomp_entry_resident_get(unsigned long token,
					     struct memcomp_ref *ref)
{
	*ref = (struct memcomp_ref) { };
	return 0;
}

static inline void memcomp_entry_resident_put(struct memcomp_ref *ref)
{
	*ref = (struct memcomp_ref) { };
}

static inline int memcomp_restore_resident(struct vm_fault *vmf,
					   struct memcomp_ref *ref)
{
	*ref = (struct memcomp_ref) { };
	return 0;
}

static inline void memcomp_invalidate(unsigned long token)
{
}

static inline void memcomp_invalidate_cache(unsigned long token)
{
}

static inline void memcomp_publish_cache_zero(void)
{
}

static inline void memcomp_invalidate_nr(unsigned long token,
					 unsigned int nr_pages)
{
}

static inline void memcomp_invalidate_folio(struct folio *folio)
{
}

static inline bool memcomp_folio_incompressible(struct folio *folio)
{
	return false;
}

static inline bool memcomp_release_folio(struct folio *folio)
{
	return false;
}

static inline int memcomp_migrate_folio(struct folio *dst,
					struct folio *src)
{
	return 0;
}

static inline void memcomp_migrate_folio_rollback(struct folio *dst,
						  struct folio *src)
{
}

static inline unsigned int memcomp_entry_nr_pages(unsigned long token,
						  unsigned long *base_token)
{
	if (base_token)
		*base_token = token;
	return 0;
}

static inline bool memcomp_entry_stat(unsigned long token,
				      unsigned long *compressed,
					  int *mapcount)
{
	return false;
}

static inline bool memcomp_entry_get_ref(unsigned long token,
					 struct memcomp_ref *ref)
{
	*ref = (struct memcomp_ref) { };
	return false;
}

static inline void memcomp_entry_put_ref(struct memcomp_ref *ref)
{
	*ref = (struct memcomp_ref) { };
}

static inline bool memcomp_entry_set_refresh_pending(unsigned long token)
{
	return false;
}

static inline void memcomp_entry_clear_refresh_pending(unsigned long token)
{
}

static inline bool memcomp_entry_get(unsigned long token)
{
	return false;
}

static inline bool memcomp_entry_present(unsigned long token)
{
	return false;
}

static inline int memcomp_swapoff(unsigned int type)
{
	return 0;
}

static inline bool memcomp_store_cache(struct folio *folio,
				       unsigned long *token)
{
	return false;
}

static inline bool memcomp_load_folio_pin(unsigned long token,
					  struct memcomp_ref *ref)
{
	*ref = (struct memcomp_ref) { };
	return false;
}

static inline int memcomp_load_folio_wait(struct memcomp_ref *ref,
					  struct vm_fault *vmf,
					  bool wait_for_publish)
{
	return 0;
}

static inline int memcomp_load_folio(struct memcomp_ref *ref,
				     struct folio *folio)
{
	*ref = (struct memcomp_ref) { };
	return -ENOENT;
}

static inline int memcomp_load_folio_zero(struct folio *folio)
{
	return -ENOENT;
}

static inline void memcomp_load_folio_abort(struct memcomp_ref *ref)
{
	*ref = (struct memcomp_ref) { };
}

static inline void memcomp_load_folio_commit(struct memcomp_ref *ref,
					     struct folio *folio)
{
	*ref = (struct memcomp_ref) { };
}

static inline bool is_memcomp_shadow(void *shadow)
{
	return false;
}

static inline unsigned long memcomp_shadow_token(void *shadow)
{
	return 0;
}

#endif

#ifdef CONFIG_MEMCOMP
/*
 * Outside the swap cache, the swap field of an anonymous folio is memcomp's:
 * it names the first token of the span reclaim reserved for the folio, if
 * any.  Tokens are 32-bit, so an offset with MEMCOMP_INCOMPRESSIBLE set is
 * never one.  That bit, and a hash of the contents below it, mark a folio
 * whose contents did not compress, so that reclaim stops compressing them
 * while they hash the same.
 */
#define MEMCOMP_INCOMPRESSIBLE	BIT_ULL(32)

static inline bool memcomp_entry_is_mark(swp_entry_t entry)
{
	return is_memcomp_entry(entry) &&
	       (swp_offset(entry) & MEMCOMP_INCOMPRESSIBLE);
}

static inline bool folio_memcomp_reserved(struct folio *folio)
{
	return is_memcomp_entry(memcomp_folio_swap(folio)) &&
	       !memcomp_entry_is_mark(memcomp_folio_swap(folio));
}

static inline bool folio_test_incompressible(struct folio *folio)
{
	return folio_test_anon(folio) &&
	       memcomp_entry_is_mark(memcomp_folio_swap(folio));
}

static inline void folio_set_incompressible(struct folio *folio, u32 hash)
{
	VM_WARN_ON_ONCE_FOLIO(!folio_test_anon(folio) ||
			      folio_test_swapcache(folio), folio);
	memcomp_folio_swap(folio) = make_memcomp_entry(MEMCOMP_INCOMPRESSIBLE | hash);
}

static inline u32 memcomp_folio_hash(struct folio *folio)
{
	void *src = kmap_local_folio(folio, 0);
	u32 hash;

	hash = xxh64(src, folio_size(folio), 0);
	kunmap_local(src);
	return hash;
}

static inline u32 folio_incompressible_hash(struct folio *folio)
{
	return (u32)swp_offset(memcomp_folio_swap(folio));
}

static inline void folio_clear_incompressible(struct folio *folio)
{
	VM_WARN_ON_ONCE_FOLIO(!folio_test_incompressible(folio), folio);
	memcomp_folio_swap(folio).val = 0;
}
#else
static inline bool folio_memcomp_reserved(struct folio *folio)
{
	return false;
}
#endif

#endif
