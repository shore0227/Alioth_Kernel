/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_BPF_CGRP_STORAGE_H
#define _LINUX_BPF_CGRP_STORAGE_H

#include <linux/types.h>
#include <linux/gfp_types.h>

struct cgroup;
struct bpf_local_storage_map;
struct bpf_local_storage;

#if defined(CONFIG_BPF_SYSCALL) && defined(CONFIG_CGROUPS)
int bpf_cgrp_storage_alloc_owner(struct cgroup *cgrp);
void bpf_cgrp_storage_free(struct cgroup *cgrp);
void *bpf_cgrp_storage_alloc_mem(struct bpf_local_storage_map *smap,
                               bool storage, gfp_t flags);
void bpf_cgrp_storage_exit_allocators(struct bpf_local_storage_map *smap);
void bpf_cgrp_storage_raw_free(void *ptr);
#else
static inline int bpf_cgrp_storage_alloc_owner(struct cgroup *cgrp) { return 0; }
static inline void bpf_cgrp_storage_free(struct cgroup *cgrp) { }
static inline void *bpf_cgrp_storage_alloc_mem(struct bpf_local_storage_map *smap,
                                             bool storage, gfp_t flags)
{
    return NULL;
}
static inline void bpf_cgrp_storage_raw_free(void *ptr) { }
static inline void bpf_cgrp_storage_exit_allocators(struct bpf_local_storage_map *smap) { }
#endif

/* Published cgroup storage memory survives both kinds of BPF RCU reader. */
void bpf_cgrp_storage_free_local(struct bpf_local_storage *storage);
#endif
