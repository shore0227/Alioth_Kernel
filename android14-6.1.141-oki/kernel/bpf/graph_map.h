/* SPDX-License-Identifier: GPL-2.0 */
/* Private graph map metadata and lifetime interfaces. */
#ifndef _BPF_GRAPH_MAP_STAGE_H
#define _BPF_GRAPH_MAP_STAGE_H
#include "graph.h"
#include <linux/btf.h>

/* Both metadata and all recursively linked records are borrowed from BTF.
 * The caller retains BTF across every use, including backend map_free.
 */
struct bpf_graph_meta *graph_btf_find_meta(const struct btf *, u32);
int graph_btf_meta_status(const struct btf *, u32);

const struct bpf_graph_record *bpf_map_graph_record(const struct bpf_map *);
int bpf_map_graph_record_init(struct bpf_map *, const struct btf *, u32);
void bpf_map_graph_record_free(struct bpf_map *);
bool bpf_map_has_local_kptrs(const struct bpf_map *);
int bpf_map_graph_record_copy(struct bpf_map *, const struct bpf_map *);
bool bpf_map_graph_record_equal(const struct bpf_map *, const struct bpf_map *);
void bpf_map_graph_init_value(const struct bpf_map *, void *);
void bpf_map_graph_free_fields(const struct bpf_map *, void *);

/* Runtime interface: free fields only, never the outer map-value allocation.
 * Map records exclude LOCAL_KPTR: old descriptors own their sole cleanup path.
 * Ordinary allocated-object records retain LOCAL_KPTR and recursive cleanup.
 */
void bpf_graph_free_fields(const struct bpf_graph_record *, void *);
#endif
