// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 */

#include <linux/types.h>
#include <linux/cgroup.h>
#include <linux/bpf_cgrp_storage.h>
#include <linux/bpf_mem_alloc.h>
#include <linux/hashtable.h>
#include <linux/slab.h>
#include <linux/rcupdate_trace.h>
#include <linux/bpf.h>
#include <linux/bpf_local_storage.h>
#include <uapi/linux/btf.h>
#include <linux/btf_ids.h>

DEFINE_BPF_STORAGE_CACHE(cgroup_cache);

static DEFINE_PER_CPU(int, bpf_cgrp_storage_busy);

static void bpf_cgrp_storage_lock(void)
{
	migrate_disable();
	this_cpu_inc(bpf_cgrp_storage_busy);
}

static void bpf_cgrp_storage_unlock(void)
{
	this_cpu_dec(bpf_cgrp_storage_busy);
	migrate_enable();
}

static bool bpf_cgrp_storage_trylock(void)
{
	migrate_disable();
	if (unlikely(this_cpu_inc_return(bpf_cgrp_storage_busy) != 1)) {
		this_cpu_dec(bpf_cgrp_storage_busy);
		migrate_enable();
		return false;
	}
	return true;
}

/*
 * Android 6.1 keeps struct cgroup and its trailing ancestors[] layout fixed.
 * Each cgroup owns this private BPF object from publication until final free.
 * local_storage's opaque owner is this object, never a transient hash lookup.
 */
struct bpf_cgrp_storage_owner {
	struct hlist_node node;
	struct cgroup *cgrp;
	struct bpf_local_storage __rcu *storage;
	struct rcu_head rcu;
};

struct bpf_cgrp_storage_map {
	struct bpf_local_storage_map smap;
	struct bpf_mem_alloc selem_ma;
	struct bpf_mem_alloc storage_ma;
};

static DEFINE_HASHTABLE(cgroup_storage_owners, 8);
static DEFINE_RAW_SPINLOCK(cgroup_storage_owners_lock);

static struct bpf_cgrp_storage_owner *cgroup_storage_owner(struct cgroup *cgrp)
{
	struct bpf_cgrp_storage_owner *owner;

	hash_for_each_possible_rcu(cgroup_storage_owners, owner, node,
				  (unsigned long)cgrp, bpf_rcu_lock_held())
		if (owner->cgrp == cgrp)
			return owner;
	return NULL;
}

int bpf_cgrp_storage_alloc_owner(struct cgroup *cgrp)
{
	struct bpf_cgrp_storage_owner *owner, *existing;
	unsigned long flags;

	owner = kzalloc(sizeof(*owner), GFP_KERNEL);
	if (!owner)
		return -ENOMEM;
	owner->cgrp = cgrp;

	raw_spin_lock_irqsave(&cgroup_storage_owners_lock, flags);
	hash_for_each_possible(cgroup_storage_owners, existing, node,
			       (unsigned long)cgrp) {
		if (existing->cgrp == cgrp) {
			raw_spin_unlock_irqrestore(&cgroup_storage_owners_lock, flags);
			kfree(owner);
			return -EEXIST;
		}
	}
	hash_add_rcu(cgroup_storage_owners, &owner->node, (unsigned long)cgrp);
	raw_spin_unlock_irqrestore(&cgroup_storage_owners_lock, flags);
	return 0;
}

static struct bpf_local_storage __rcu **cgroup_storage_ptr(void *ptr)
{
	struct bpf_cgrp_storage_owner *owner = ptr;

	return &owner->storage;
}

static void cgroup_storage_owner_free_trace(struct rcu_head *rcu)
{
	struct bpf_cgrp_storage_owner *owner;

	owner = container_of(rcu, struct bpf_cgrp_storage_owner, rcu);
	kfree_rcu(owner, rcu);
}

/* Called on construction unwind, or after the cgroup's last ref and RCU GP.
 * Map destruction may still be removing elements, under the same storage lock.
 */
void bpf_cgrp_storage_free(struct cgroup *cgroup)
{
	struct bpf_cgrp_storage_owner *owner;
	struct bpf_local_storage *storage;
	bool free_storage = false;
	unsigned long flags;

	rcu_read_lock();
	owner = cgroup_storage_owner(cgroup);
	if (!owner)
		goto out;

	bpf_cgrp_storage_lock();
	storage = rcu_dereference(owner->storage);
	if (storage) {
		raw_spin_lock_irqsave(&storage->lock, flags);
		free_storage = bpf_local_storage_unlink_nolock(storage);
		raw_spin_unlock_irqrestore(&storage->lock, flags);
		if (free_storage)
			bpf_cgrp_storage_free_local(storage);
	}
	bpf_cgrp_storage_unlock();

	/* The last unlink clears owner->storage before the owner is detached.
	 * A concurrent map_free cannot retain the owner beyond its RCU section.
	 */
	WARN_ON_ONCE(rcu_access_pointer(owner->storage));
	raw_spin_lock_irqsave(&cgroup_storage_owners_lock, flags);
	hash_del_rcu(&owner->node);
	raw_spin_unlock_irqrestore(&cgroup_storage_owners_lock, flags);
	call_rcu_tasks_trace(&owner->rcu, cgroup_storage_owner_free_trace);
out:
	rcu_read_unlock();
}

/* The existing 6.1 element has cacheline alignment. The BPF allocator
 * returns a pointer after its llist prefix, which alone only guarantees
 * pointer alignment. Preserve the old structure layout with a private raw
 * allocation pointer immediately before the aligned payload.
 */
static size_t cgroup_storage_mem_size(bool storage, size_t size)
{
	size_t alignment = storage ? __alignof__(struct bpf_local_storage) :
				     __alignof__(struct bpf_local_storage_elem);

	return size + sizeof(void *) + alignment - 1;
}

void bpf_cgrp_storage_raw_free(void *ptr)
{
	if (ptr)
		bpf_mem_cache_raw_free(((void **)ptr)[-1]);
}

void *bpf_cgrp_storage_alloc_mem(struct bpf_local_storage_map *smap,
				bool storage, gfp_t flags)
{
	struct bpf_cgrp_storage_map *map =
		container_of(smap, struct bpf_cgrp_storage_map, smap);
	struct bpf_mem_alloc *ma = storage ? &map->storage_ma : &map->selem_ma;
	size_t alignment = storage ? __alignof__(struct bpf_local_storage) :
				     __alignof__(struct bpf_local_storage_elem);
	void *raw, *ptr;

	migrate_disable();
	raw = bpf_mem_cache_alloc_flags(ma, flags);
	migrate_enable();
	if (!raw)
		return NULL;
	ptr = PTR_ALIGN(raw + sizeof(void *), alignment);
	((void **)ptr)[-1] = raw;
	memset(ptr, 0, storage ? sizeof(struct bpf_local_storage) : smap->elem_size);
	return ptr;
}

void bpf_cgrp_storage_exit_allocators(struct bpf_local_storage_map *smap)
{
	struct bpf_cgrp_storage_map *map =
		container_of(smap, struct bpf_cgrp_storage_map, smap);

	/* Published objects use raw free after both RCU GPs, without retaining
	 * this map or either cache. Unpublished objects have no external reader.
	 */
	bpf_mem_alloc_destroy(&map->storage_ma);
	bpf_mem_alloc_destroy(&map->selem_ma);
}

static struct bpf_local_storage_data *
cgroup_storage_update(struct cgroup *cgroup, struct bpf_map *map, void *value,
		      u64 flags, gfp_t gfp_flags)
{
	struct bpf_cgrp_storage_owner *owner = cgroup_storage_owner(cgroup);

	if (!owner)
		return ERR_PTR(-ENOENT);
	return bpf_local_storage_update(owner, (struct bpf_local_storage_map *)map,
					value, flags, gfp_flags);
}

static struct bpf_local_storage_data *
cgroup_storage_lookup(struct cgroup *cgroup, struct bpf_map *map, bool cacheit_lockit)
{
	struct bpf_local_storage *cgroup_storage;
	struct bpf_local_storage_map *smap;

	struct bpf_cgrp_storage_owner *owner = cgroup_storage_owner(cgroup);

	if (!owner)
		return NULL;
	cgroup_storage = rcu_dereference_check(owner->storage, bpf_rcu_lock_held());
	if (!cgroup_storage)
		return NULL;

	smap = (struct bpf_local_storage_map *)map;
	return bpf_local_storage_lookup(cgroup_storage, smap, cacheit_lockit);
}

static void *bpf_cgrp_storage_lookup_elem(struct bpf_map *map, void *key)
{
	struct bpf_local_storage_data *sdata;
	struct cgroup *cgroup;
	int fd;

	fd = *(int *)key;
	cgroup = cgroup_v1v2_get_from_fd(fd);
	if (IS_ERR(cgroup))
		return ERR_CAST(cgroup);

	bpf_cgrp_storage_lock();
	sdata = cgroup_storage_lookup(cgroup, map, true);
	bpf_cgrp_storage_unlock();
	cgroup_put(cgroup);
	return sdata ? sdata->data : NULL;
}

static int bpf_cgrp_storage_update_elem(struct bpf_map *map, void *key,
					 void *value, u64 map_flags)
{
	struct bpf_local_storage_data *sdata;
	struct cgroup *cgroup;
	int fd;

	fd = *(int *)key;
	cgroup = cgroup_v1v2_get_from_fd(fd);
	if (IS_ERR(cgroup))
		return PTR_ERR(cgroup);

	bpf_cgrp_storage_lock();
	sdata = cgroup_storage_update(cgroup, map, value, map_flags, GFP_ATOMIC);
	bpf_cgrp_storage_unlock();
	cgroup_put(cgroup);
	return PTR_ERR_OR_ZERO(sdata);
}

static int cgroup_storage_delete(struct cgroup *cgroup, struct bpf_map *map)
{
	struct bpf_local_storage_data *sdata;

	sdata = cgroup_storage_lookup(cgroup, map, false);
	if (!sdata)
		return -ENOENT;

	bpf_selem_unlink(SELEM(sdata), false);
	return 0;
}

static int bpf_cgrp_storage_delete_elem(struct bpf_map *map, void *key)
{
	struct cgroup *cgroup;
	int err, fd;

	fd = *(int *)key;
	cgroup = cgroup_v1v2_get_from_fd(fd);
	if (IS_ERR(cgroup))
		return PTR_ERR(cgroup);

	bpf_cgrp_storage_lock();
	err = cgroup_storage_delete(cgroup, map);
	bpf_cgrp_storage_unlock();
	cgroup_put(cgroup);
	return err;
}

static int notsupp_get_next_key(struct bpf_map *map, void *key, void *next_key)
{
	return -ENOTSUPP;
}

static struct bpf_map *cgroup_storage_map_alloc(union bpf_attr *attr)
{
	struct bpf_local_storage_map *smap;
	struct bpf_cgrp_storage_map *map;
	struct bpf_map *base;
	int err;

	base = bpf_local_storage_map_alloc_size(attr, &cgroup_cache, sizeof(*map));
	if (IS_ERR(base))
		return base;
	smap = (struct bpf_local_storage_map *)base;
	map = container_of(smap, struct bpf_cgrp_storage_map, smap);
	err = bpf_mem_alloc_init(&map->selem_ma,
				 cgroup_storage_mem_size(false, smap->elem_size), false);
	if (!err)
		err = bpf_mem_alloc_init(&map->storage_ma,
			 cgroup_storage_mem_size(true, sizeof(struct bpf_local_storage)), false);
	if (err) {
		bpf_local_storage_map_free(base, &cgroup_cache, &bpf_cgrp_storage_busy);
		return ERR_PTR(err);
	}
	return base;
}

static void cgroup_storage_map_free(struct bpf_map *map)
{
	bpf_local_storage_map_free(map, &cgroup_cache, &bpf_cgrp_storage_busy);
}

/* *gfp_flags* is a hidden argument provided by the verifier */
BPF_CALL_5(bpf_cgrp_storage_get, struct bpf_map *, map, struct cgroup *, cgroup,
	   void *, value, u64, flags, gfp_t, gfp_flags)
{
	struct bpf_local_storage_data *sdata;
	bool nobusy;

	WARN_ON_ONCE(!bpf_rcu_lock_held());
	if (flags & ~(BPF_LOCAL_STORAGE_GET_F_CREATE))
		return (unsigned long)NULL;

	if (!cgroup)
		return (unsigned long)NULL;

	nobusy = bpf_cgrp_storage_trylock();

	sdata = cgroup_storage_lookup(cgroup, map, nobusy);
	if (sdata)
		goto unlock;

	/* only allocate new storage, when the cgroup is refcounted */
	if (!percpu_ref_is_dying(&cgroup->self.refcnt) &&
	    (flags & BPF_LOCAL_STORAGE_GET_F_CREATE) && nobusy)
		sdata = cgroup_storage_update(cgroup, map, value, BPF_NOEXIST, gfp_flags);

unlock:
	if (nobusy)
		bpf_cgrp_storage_unlock();
	return IS_ERR_OR_NULL(sdata) ? (unsigned long)NULL : (unsigned long)sdata->data;
}

BPF_CALL_2(bpf_cgrp_storage_delete, struct bpf_map *, map, struct cgroup *, cgroup)
{
	int ret;

	WARN_ON_ONCE(!bpf_rcu_lock_held());
	if (!cgroup)
		return -EINVAL;

	if (!bpf_cgrp_storage_trylock())
		return -EBUSY;

	ret = cgroup_storage_delete(cgroup, map);
	bpf_cgrp_storage_unlock();
	return ret;
}

BTF_ID_LIST_SINGLE(cgrp_storage_map_btf_ids, struct, bpf_local_storage_map)
BTF_ID_LIST_SINGLE(cgrp_storage_btf_ids, struct, cgroup)
const struct bpf_map_ops cgrp_storage_map_ops = {
	.map_meta_equal = bpf_map_meta_equal,
	.map_alloc_check = bpf_local_storage_map_alloc_check,
	.map_alloc = cgroup_storage_map_alloc,
	.map_free = cgroup_storage_map_free,
	.map_get_next_key = notsupp_get_next_key,
	.map_lookup_elem = bpf_cgrp_storage_lookup_elem,
	.map_update_elem = bpf_cgrp_storage_update_elem,
	.map_delete_elem = bpf_cgrp_storage_delete_elem,
	.map_check_btf = bpf_local_storage_map_check_btf,
	.map_btf_id = &cgrp_storage_map_btf_ids[0],
	.map_owner_storage_ptr = cgroup_storage_ptr,
};

const struct bpf_func_proto bpf_cgrp_storage_get_proto = {
	.func		= bpf_cgrp_storage_get,
	.gpl_only	= false,
	.ret_type	= RET_PTR_TO_MAP_VALUE_OR_NULL,
	.arg1_type	= ARG_CONST_MAP_PTR,
	.arg2_type	= ARG_PTR_TO_BTF_ID_OR_NULL,
	.arg2_btf_id	= &cgrp_storage_btf_ids[0],
	.arg3_type	= ARG_PTR_TO_MAP_VALUE_OR_NULL,
	.arg4_type	= ARG_ANYTHING,
};

const struct bpf_func_proto bpf_cgrp_storage_delete_proto = {
	.func		= bpf_cgrp_storage_delete,
	.gpl_only	= false,
	.ret_type	= RET_INTEGER,
	.arg1_type	= ARG_CONST_MAP_PTR,
	.arg2_type	= ARG_PTR_TO_BTF_ID_OR_NULL,
	.arg2_btf_id	= &cgrp_storage_btf_ids[0],
};
