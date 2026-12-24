/* SPDX-License-Identifier: GPL-2.0 */
/* Private graph metadata and runtime interfaces. Records are generated
 * from validated local BTF and retain their owning BTF lifetime.
 */
#ifndef _BPF_GRAPH_STAGE_H
#define _BPF_GRAPH_STAGE_H
#include <linux/bpf.h>
#include <linux/bpf_mem_alloc.h>
#include <linux/irq_work.h>
#include <linux/llist.h>
#include <linux/rbtree.h>
#include <linux/refcount.h>
#include <linux/rcupdate_trace.h>
struct bpf_rb_root {
	__u64 __opaque[2];
} __attribute__((aligned(8)));
struct bpf_rb_node {
	__u64 __opaque[4];
} __attribute__((aligned(8)));
struct bpf_refcount {
	__u32 __opaque[1];
} __attribute__((aligned(4)));
struct bpf_rb_node_kern {
    struct rb_node rb_node;
    void *owner;
} __attribute__((aligned(8)));

/* Independent metadata flags avoid changing existing enum bpf_kptr_type.
 * Values follow the matching v6.18 fields; unsupported field kinds fail closed.
 */
enum bpf_graph_kind {
    BPF_GRAPH_SPIN_LOCK = 1 << 0,
    BPF_GRAPH_LOCAL_KPTR = 1 << 3,
    BPF_GRAPH_RB_ROOT = 1 << 7,
    BPF_GRAPH_RB_NODE = 1 << 8,
    BPF_GRAPH_REFCOUNT = 1 << 9,
};
struct bpf_graph_record;
struct bpf_graph_field {
    u32 offset;
    enum bpf_graph_kind kind;
    struct bpf_graph_record *value_record;
    u32 value_size;
    u32 node_offset;
    u32 value_btf_id;
};
struct bpf_graph_record {
    u32 count;
    int spin_lock_off;
    int refcount_off;
    struct bpf_graph_field fields[];
};
struct bpf_graph_meta {
    u32 btf_id;
    struct bpf_graph_record *record;
};
int bpf_graph_validate_record(const struct bpf_graph_record *, u32, u32);
int graph_validate_record(const struct bpf_graph_record *, u32, u32, u32 *);
int bpf_graph_runtime_init(void);
void *bpf_obj_new_impl(u64 local_type_id__k, void *meta__ign);
void bpf_obj_drop_impl(void *p__alloc, void *meta__ign);
void __bpf_obj_drop_impl(void *, const struct bpf_graph_record *, bool);
int bpf_rbtree_add_impl(struct bpf_rb_root *, struct bpf_rb_node *,
                      bool (*)(struct bpf_rb_node *, const struct bpf_rb_node *),
                      void *, u64);
struct bpf_rb_node *bpf_rbtree_remove(struct bpf_rb_root *, struct bpf_rb_node *);
struct bpf_rb_node *bpf_rbtree_first(struct bpf_rb_root *);
u32 bpf_graph_alloc_size_max(void);
u32 bpf_graph_field_size(enum bpf_graph_kind);
struct bpf_graph_meta *graph_btf_find_meta(const struct btf *, u32);
int graph_btf_meta_status(const struct btf *, u32);
void bpf_graph_free_fields(const struct bpf_graph_record *, void *);
#endif
