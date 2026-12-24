/* SPDX-License-Identifier: GPL-2.0 */
/* Graph metadata ownership for map allocation and destruction. */
struct map_graph_storage {
	struct bpf_map_off_arr off_arr;
	struct bpf_graph_record *record;
};

static struct map_graph_storage *map_graph_storage(const struct bpf_map *map)
{
	BUILD_BUG_ON(offsetof(struct map_graph_storage, off_arr) != 0);
	return map->off_arr ? container_of(map->off_arr, struct map_graph_storage,
					  off_arr) : NULL;
}

const struct bpf_graph_record *bpf_map_graph_record(const struct bpf_map *map)
{
	struct map_graph_storage *storage = map_graph_storage(map);

	return storage ? storage->record : NULL;
}

bool bpf_map_has_local_kptrs(const struct bpf_map *map)
{
	u32 i;

	if (!map_value_has_kptrs(map))
		return false;
	for (i = 0; i < map->kptr_off_tab->nr_off; i++)
		if (!btf_is_kernel(map->kptr_off_tab->off[i].kptr.btf))
			return true;
	return false;
}

static void map_graph_storage_free(struct map_graph_storage *storage)
{
	if (!storage)
		return;
	kfree(storage->record);
	kfree(storage);
}

/* Only detached/unpublished metadata may be freed this way. Backend value
 * cleanup must precede this call while the map is still alive.
 */
void bpf_map_graph_record_free(struct bpf_map *map)
{
	map_graph_storage_free(map_graph_storage(map));
	map->off_arr = NULL;
}

/* map_free releases the map allocation itself. Save both dependencies first,
 * then drop them only after all backend value destructors have completed.
 */
static void map_graph_backend_free(struct bpf_map *map)
{
	struct map_graph_storage *storage = map_graph_storage(map);
	struct btf *btf = map->btf;

	map->ops->map_free(map);
	map_graph_storage_free(storage);
	btf_put(btf);
}

int bpf_map_graph_record_copy(struct bpf_map *dst, const struct bpf_map *src)
{
	struct map_graph_storage *old = map_graph_storage(src), *copy;
	size_t bytes;

	if (!old)
		return 0;
	copy = kmemdup(old, sizeof(*copy), GFP_KERNEL | __GFP_NOWARN);
	if (!copy)
		return -ENOMEM;
	copy->record = NULL;
	if (old->record) {
		bytes = struct_size(old->record, fields, old->record->count);
		copy->record = kmemdup(old->record, bytes, GFP_KERNEL | __GFP_NOWARN);
		if (!copy->record) {
			kfree(copy);
			return -ENOMEM;
		}
	}
	dst->off_arr = &copy->off_arr;
	return 0;
}

bool bpf_map_graph_record_equal(const struct bpf_map *a, const struct bpf_map *b)
{
	const struct bpf_graph_record *ra = bpf_map_graph_record(a);
	const struct bpf_graph_record *rb = bpf_map_graph_record(b);

	if (!ra || !rb)
		return ra == rb;
	/* Child metadata is BTF-owned; require identity rather than assuming
	 * distinct local type IDs or same-named types are interchangeable.
	 */
	return a->btf == b->btf && ra->count == rb->count &&
	       !memcmp(ra, rb, struct_size(ra, fields, ra->count));
}

void bpf_map_graph_init_value(const struct bpf_map *map, void *value)
{
	const struct bpf_graph_record *rec = bpf_map_graph_record(map);
	u32 i;

	if (!rec)
		return;
	/* Temporary copy-out buffers only. Real ARRAY values start zeroed and
	 * their live roots/locks are never reinitialized by a copy operation.
	 */
	for (i = 0; i < rec->count; i++) {
		const struct bpf_graph_field *f = &rec->fields[i];
		u32 bytes = f->kind == BPF_GRAPH_SPIN_LOCK ?
			    sizeof(struct bpf_spin_lock) : sizeof(struct bpf_rb_root);

		memset(value + f->offset, 0, bytes);
	}
}

void bpf_map_graph_free_fields(const struct bpf_map *map, void *value)
{
	const struct bpf_graph_record *rec = bpf_map_graph_record(map);

	if (rec)
		bpf_graph_free_fields(rec, value);
}

static u32 map_graph_field_size(enum bpf_graph_kind kind)
{
	switch (kind) {
	case BPF_GRAPH_SPIN_LOCK: return sizeof(struct bpf_spin_lock);
	case BPF_GRAPH_LOCAL_KPTR: return sizeof(u64);
	case BPF_GRAPH_RB_ROOT: return sizeof(struct bpf_rb_root);
	default: return 0;
	}
}

static int map_graph_append(struct bpf_graph_field *out, u32 *count,
			    const struct bpf_graph_field *field, u32 base,
			    u32 object_size, u32 map_size)
{
	u32 bytes = map_graph_field_size(field->kind);
	struct bpf_graph_field *dst;

	if (!bytes)
		return -EOPNOTSUPP;
	if (field->offset > object_size || bytes > object_size - field->offset ||
	    base > map_size || object_size > map_size - base ||
	    (base + field->offset) % (field->kind == BPF_GRAPH_SPIN_LOCK ? 4 : 8))
		return -EINVAL;
	if (*count == BPF_MAP_OFF_ARR_MAX)
		return -E2BIG;
	dst = &out[(*count)++];
	*dst = *field;
	dst->offset += base;
	return 0;
}

/* map_btf_* helpers below are private copies of the already-reviewed parser
 * primitives. They charge all repeated scans against one map-build budget.
 */
static int map_btf_charge(u32 *work)
{
    if (!*work)
        return -E2BIG;
    --*work;
    if (!(*work & 1023))
        cond_resched();
    return 0;
}

static unsigned map_btf_kind(const struct btf_type *t)
{
    return t ? BTF_INFO_KIND(t->info) : BTF_KIND_UNKN;
}

static const struct btf_type *map_btf_skip(const struct btf *btf, u32 *id)
{
    const struct btf_type *t;
    unsigned i;

    for (i = 0; i < 32; i++) {
        t = btf_type_by_id(btf, *id);
        if (!t)
            return NULL;
        switch (map_btf_kind(t)) {
        case BTF_KIND_TYPEDEF:
        case BTF_KIND_CONST:
        case BTF_KIND_VOLATILE:
        case BTF_KIND_RESTRICT:
            *id = t->type;
            continue;
        default:
            return t;
        }
    }
    return NULL;
}

/* The type names/sizes follow official v6.18 UAPI. Unsupported special
 * fields fail explicitly, including when hidden in nested arrays/unions.
 */
static int map_btf_field_kind(const struct btf *btf, u32 id, u32 *target)
{
    const struct btf_type *t = map_btf_skip(btf, &id);
    const char *name;
    u32 expected = 0;
    int kind = 0;

    if (!t)
        return -EINVAL;
    /* TYPE_TAG outside a pointer can hide a special field behind a node
     * that ordinary BTF validation accepts. This subset must not omit it.
     */
    if (map_btf_kind(t) == BTF_KIND_TYPE_TAG)
        return -EOPNOTSUPP;
    if (map_btf_kind(t) == BTF_KIND_PTR) {
        id = t->type;
        t = map_btf_skip(btf, &id);
        if (!t)
            return -EINVAL;
        if (map_btf_kind(t) != BTF_KIND_TYPE_TAG)
            return 0;
        name = btf_name_by_offset(btf, t->name_off);
        if (!strcmp(name, "kptr_untrusted"))
            return 0;
        /* Unrecognized pointer annotations do not confer kptr ownership. */
        if (strcmp(name, "kptr") && strcmp(name, "kptr_ref"))
            return 0;
        id = t->type;
        t = map_btf_skip(btf, &id);
        if (map_btf_kind(t) != BTF_KIND_STRUCT || !t->size)
            return -EINVAL;
        *target = id;
        return BPF_GRAPH_LOCAL_KPTR;
    }
    if (map_btf_kind(t) != BTF_KIND_STRUCT)
        return 0;
    name = btf_name_by_offset(btf, t->name_off);
    if (!strcmp(name, "bpf_spin_lock")) {
        kind = BPF_GRAPH_SPIN_LOCK;
        expected = sizeof(struct bpf_spin_lock);
    } else if (!strcmp(name, "bpf_rb_root")) {
        kind = BPF_GRAPH_RB_ROOT;
        expected = sizeof(struct bpf_rb_root);
    } else if (!strcmp(name, "bpf_rb_node")) {
        kind = BPF_GRAPH_RB_NODE;
        expected = sizeof(struct bpf_rb_node);
    } else if (!strcmp(name, "bpf_refcount")) {
        kind = BPF_GRAPH_REFCOUNT;
        expected = sizeof(struct bpf_refcount);
    } else if (!strcmp(name, "bpf_list_head") ||
               !strcmp(name, "bpf_list_node") ||
               !strcmp(name, "bpf_wq") ||
               !strcmp(name, "bpf_task_work") ||
               !strcmp(name, "bpf_res_spin_lock")) {
        return -EOPNOTSUPP;
    }
    return kind && t->size != expected ? -EINVAL : kind;
}

static int map_btf_nested_special(const struct btf *btf, u32 id, u32 depth,
                                    u32 *budget, u32 *work)
{
    const struct btf_type *t;
    const struct btf_member *m;
    u32 ignored, i;
    int ret;

    if (depth > 32 || !*budget || map_btf_charge(work))
        return -E2BIG;
    --*budget;
    t = map_btf_skip(btf, &id);
    if (!t)
        return -EINVAL;
    if (map_btf_kind(t) == BTF_KIND_TYPE_TAG)
        return map_btf_nested_special(btf, t->type, depth + 1, budget, work);
    if (map_btf_kind(t) == BTF_KIND_STRUCT &&
        !strcmp(btf_name_by_offset(btf, t->name_off), "bpf_timer"))
        return 1;
    if (map_btf_kind(t) == BTF_KIND_PTR) {
        const struct btf_type *tag;
        u32 pointee = t->type;

        tag = map_btf_skip(btf, &pointee);
        if (map_btf_kind(tag) == BTF_KIND_TYPE_TAG &&
            !strcmp(btf_name_by_offset(btf, tag->name_off), "kptr_untrusted"))
            return 1;
    }
    ret = map_btf_field_kind(btf, id, &ignored);
    if (ret)
        return ret < 0 ? ret : 1;
    if (map_btf_kind(t) == BTF_KIND_ARRAY) {
        const struct btf_array *a = (const void *)(t + 1);

        return map_btf_nested_special(btf, a->type, depth + 1, budget, work);
    }
    if (map_btf_kind(t) != BTF_KIND_STRUCT &&
        map_btf_kind(t) != BTF_KIND_UNION)
        return 0;
    m = (const void *)(t + 1);
    for (i = 0; i < BTF_INFO_VLEN(t->info); i++) {
        ret = map_btf_nested_special(btf, m[i].type, depth + 1, budget, work);
        if (ret)
            return ret;
    }
    return 0;
}

/* Exact v6.18 declaration-tag iteration and duplicate detection, renamed
 * only to remain private to this stage.
 */
static int map_btf_next_decl_tag(const struct btf *btf,
                                 const struct btf_type *parent, int component,
                                 const char *key, int last, u32 *work)
{
    int i, n = btf_nr_types(btf), len = strlen(key);

    for (i = last + 1; i < n; i++) {
        const struct btf_type *t = btf_type_by_id(btf, i);
        const struct btf_decl_tag *tag;

        if (map_btf_charge(work))
            return -E2BIG;
        if (map_btf_kind(t) != BTF_KIND_DECL_TAG ||
            parent != btf_type_by_id(btf, t->type))
            continue;
        tag = (const void *)(t + 1);
        if (tag->component_idx != component ||
            strncmp(btf_name_by_offset(btf, t->name_off), key, len))
            continue;
        return i;
    }
    return -ENOENT;
}

static const char *map_btf_decl_value(const struct btf *btf,
                                      const struct btf_type *parent,
                                      int component, const char *key, u32 *work)
{
    const struct btf_type *t;
    int id = map_btf_next_decl_tag(btf, parent, component, key, 0, work);

    if (id < 0)
        return ERR_PTR(id);
    t = btf_type_by_id(btf, id);
    id = map_btf_next_decl_tag(btf, parent, component, key, id, work);
    if (id >= 0)
        return ERR_PTR(-EEXIST);
    if (id != -ENOENT)
        return ERR_PTR(id);
    return btf_name_by_offset(btf, t->name_off) + strlen(key);
}

static int map_btf_root(const struct btf *btf, const struct btf_type *parent,
                          int component, struct bpf_graph_field *field, u32 *work)
{
    const char *value = map_btf_decl_value(btf, parent, component, "contains:", work);
    const struct btf_type *child = NULL;
    const struct btf_member *m;
    const char *colon;
    u32 i, target = 0, node_count = 0;
    size_t name_len;

    if (IS_ERR(value))
        return PTR_ERR(value);
    colon = strchr(value, ':');
    if (!colon || colon == value || !colon[1] || strchr(colon + 1, ':'))
        return -EINVAL;
    name_len = colon - value;
    for (i = 1; i < btf_nr_types(btf); i++) {
        const struct btf_type *t = btf_type_by_id(btf, i);
        const char *name;

        if (map_btf_charge(work))
            return -E2BIG;
        if (map_btf_kind(t) != BTF_KIND_STRUCT)
            continue;
        name = btf_name_by_offset(btf, t->name_off);
        if (strlen(name) != name_len || strncmp(name, value, name_len))
            continue;
        if (target)
            return -EEXIST;
        target = i;
        child = t;
    }
    if (!target)
        return -ENOENT;
    m = (const void *)(child + 1);
    for (i = 0; i < BTF_INFO_VLEN(child->info); i++) {
        const struct btf_type *node;
        u32 bits, offset;

        if (map_btf_charge(work))
            return -E2BIG;
        if (strcmp(btf_name_by_offset(btf, m[i].name_off), colon + 1))
            continue;
        if (++node_count != 1)
            return -EEXIST;
        node = btf_type_by_id(btf, m[i].type);
        if (map_btf_kind(node) != BTF_KIND_STRUCT ||
            strcmp(btf_name_by_offset(btf, node->name_off), "bpf_rb_node") ||
            node->size != sizeof(struct bpf_rb_node))
            return -EINVAL;
        bits = m[i].offset;
        if (BTF_INFO_KFLAG(child->info)) {
            if (BTF_MEMBER_BITFIELD_SIZE(bits))
                return -EINVAL;
            bits = BTF_MEMBER_BIT_OFFSET(bits);
        }
        if (bits % 8)
            return -EINVAL;
        offset = bits / 8;
        if (offset % __alignof__(struct bpf_rb_node) ||
            offset > child->size || node->size > child->size - offset)
            return -EINVAL;
        field->node_offset = offset;
    }
    if (!node_count)
        return -ENOENT;
    field->value_btf_id = target;
    return 0;
}


static int map_graph_metadata_error(const struct btf *btf, u32 id)
{
	int err = graph_btf_meta_status(btf, id);

	return err < 0 ? err : -EINVAL;
}

/* Timers retain the existing offset and backend lifecycle. This also composes
 * the offset of a direct timer inside a DATASEC's STRUCT variable.
 */
static int map_graph_timer(struct bpf_map *map, u32 base, u32 size)
{
	if (size != sizeof(struct bpf_timer) || base % __alignof__(struct bpf_timer) ||
	    base > map->value_size || size > map->value_size - base)
		return -EINVAL;
	if (map_value_has_timer(map) && map->timer_off != base)
		return -E2BIG;
	map->timer_off = base;
	return 0;
}

/* An unsupported typed-object entry may still describe an ordinary legacy
 * map (for example one containing a timer or kernel kptr). Inspect all its
 * direct fields, never treating missing metadata as an empty graph record.
 * Any graph field in such an entry retains the parser's negative status.
 */
static int map_graph_legacy_record(struct bpf_map *map, const struct btf *btf,
				   u32 id, const struct btf_type *t, u32 base,
				   u32 size, struct bpf_graph_field *out,
				   u32 *count, u32 *work)
{
	const struct btf_member *members = (const void *)(t + 1);
	int meta_err = map_graph_metadata_error(btf, id);
	u32 i;

	for (i = 0; i < btf_type_vlen(t); i++) {
		const struct btf_member *member = &members[i];
		const struct btf_type *mt;
		struct bpf_map_value_off_desc *desc;
		struct bpf_graph_field field = {};
		u32 mid = member->type, bits = member->offset, off, target = 0;
		u32 nested_budget = 4096;
		int kind, err;

		if (map_btf_charge(work))
			return -E2BIG;
		mt = map_btf_skip(btf, &mid);
		if (!mt)
			return -EINVAL;
		if (btf_type_kflag(t)) {
			if (BTF_MEMBER_BITFIELD_SIZE(bits)) {
				err = map_btf_nested_special(btf, member->type, 0,
							     &nested_budget, work);
				if (err)
					return err < 0 ? err : meta_err;
				continue;
			}
			bits = BTF_MEMBER_BIT_OFFSET(bits);
		}
		if (bits % 8)
			return -EINVAL;
		off = bits / 8;
		if (off > size || base > map->value_size ||
		    size > map->value_size - base)
			return -EINVAL;
		desc = bpf_map_kptr_off_contains(map, base + off);
		if (map_btf_kind(mt) == BTF_KIND_PTR && desc &&
		    btf_is_kernel(desc->kptr.btf))
			continue;
		if (map_btf_kind(mt) == BTF_KIND_STRUCT &&
		    !strcmp(btf_name_by_offset(btf, mt->name_off), "bpf_timer")) {
			if (mt->size > size - off)
				return -EINVAL;
			err = map_graph_timer(map, base + off, mt->size);
			if (err)
				return err;
			continue;
		}
		kind = map_btf_field_kind(btf, mid, &target);
		if (kind == BPF_GRAPH_SPIN_LOCK) {
			field.kind = kind;
			field.offset = off;
			err = map_graph_append(out, count, &field, base, size, map->value_size);
			if (err)
				return err;
			continue;
		}
		if (kind > 0)
			return meta_err;
		/* Scalar TYPE_TAGs may be legacy-only. Unwrap them for this
		 * presence check; tagged ownership fields still fail closed.
		 */
		if (kind < 0 && map_btf_kind(mt) != BTF_KIND_TYPE_TAG)
			return kind;
		err = map_btf_nested_special(btf, member->type, 0, &nested_budget, work);
		if (err)
			return err < 0 ? err : meta_err;
	}
	return 0;
}

static int map_graph_collect(struct bpf_map *map, const struct btf *btf, u32 id,
			     const struct btf_type *parent, int component,
			     u32 base, u32 size, u32 map_size,
			     struct bpf_graph_field *out, u32 *count, u32 *work)
{
	const struct btf_type *t = map_btf_skip(btf, &id);
	struct bpf_map_value_off_desc *desc;
	struct bpf_graph_meta *meta;
	struct bpf_graph_field field = {};
	u32 target = 0, nested_budget = 4096, i;
	int kind, err;

	if (map_btf_charge(work))
		return -E2BIG;
	if (!t)
		return -EINVAL;
	desc = bpf_map_kptr_off_contains(map, base);
	if (map_btf_kind(t) == BTF_KIND_PTR && desc && btf_is_kernel(desc->kptr.btf))
		return 0;
	if (map_btf_kind(t) == BTF_KIND_STRUCT &&
	    !strcmp(btf_name_by_offset(btf, t->name_off), "bpf_timer"))
		return map_graph_timer(map, base, size);
	kind = map_btf_field_kind(btf, id, &target);
	if (kind < 0) {
		if (map_btf_kind(t) != BTF_KIND_TYPE_TAG)
			return kind;
		err = map_btf_nested_special(btf, id, 0, &nested_budget, work);
		return err > 0 ? -EOPNOTSUPP : err;
	}
	if (kind) {
		field.kind = kind;
		field.value_btf_id = target;
		if (kind == BPF_GRAPH_RB_ROOT) {
			if (!parent)
				return -EOPNOTSUPP;
			err = map_btf_root(btf, parent, component, &field, work);
			if (err)
				return err;
			target = field.value_btf_id;
		}
		if (kind == BPF_GRAPH_RB_ROOT || kind == BPF_GRAPH_LOCAL_KPTR) {
			const struct btf_type *value = btf_type_by_id(btf, target);

			meta = graph_btf_find_meta(btf, target);
			if (!meta)
				return map_graph_metadata_error(btf, target);
			if (!value || BTF_INFO_KIND(value->info) != BTF_KIND_STRUCT || !value->size)
				return -EINVAL;
			field.value_size = value->size;
			field.value_record = meta->record;
		}
		return map_graph_append(out, count, &field, base, size, map_size);
	}
	if (map_btf_kind(t) == BTF_KIND_STRUCT) {
		meta = graph_btf_find_meta(btf, id);
		if (meta) {
			if (!meta->record)
				return 0;
			for (i = 0; i < meta->record->count; i++) {
				if (map_btf_charge(work))
					return -E2BIG;
				err = map_graph_append(out, count, &meta->record->fields[i],
						       base, size, map_size);
				if (err)
					return err;
			}
			return 0;
		}
		return map_graph_legacy_record(map, btf, id, t, base, size, out, count, work);
	}
	/* By-value nested ownership outside a direct STRUCT is unsupported. */
	err = map_btf_nested_special(btf, id, 0, &nested_budget, work);
	return err > 0 ? -EOPNOTSUPP : err;
}
int bpf_map_graph_record_init(struct bpf_map *map, const struct btf *btf,
			      u32 value_id)
{
	struct bpf_graph_field fields[BPF_MAP_OFF_ARR_MAX] = {};
	const struct btf_type *t = map_btf_skip(btf, &value_id);
	struct map_graph_storage *storage;
	struct bpf_graph_record *rec;
	u32 count = 0, kept = 0, roots = 0, work = 1U << 20, i, j;
	int err, lock = -1;

	if (!t || map->off_arr)
		return -EINVAL;
	if (map_btf_kind(t) == BTF_KIND_DATASEC) {
		const struct btf_var_secinfo *vsi = (const void *)(t + 1);

		for (i = 0; i < btf_type_vlen(t); i++) {
			const struct btf_type *var = btf_type_by_id(btf, vsi[i].type);
			const struct btf_type *value;
			u32 id, bytes;

			if (map_btf_charge(&work))
				return -E2BIG;
			if (!var || !btf_type_is_var(var) || vsi[i].offset > map->value_size ||
			    vsi[i].size > map->value_size - vsi[i].offset)
				return -EINVAL;
			id = var->type;
			value = btf_type_id_size(btf, &id, &bytes);
			if (!value || bytes != vsi[i].size)
				return -EINVAL;
			err = map_graph_collect(map, btf, var->type, var, -1,
						vsi[i].offset, bytes, map->value_size,
						fields, &count, &work);
			if (err)
				return err;
		}
	} else {
		err = map_graph_collect(map, btf, value_id, NULL, -1, 0, map->value_size,
					map->value_size, fields, &count, &work);
		if (err)
			return err;
	}
	/* Sort before filtering kptrs so their overlaps are checked as well. */
	for (i = 1; i < count; i++)
		for (j = i; j && fields[j].offset < fields[j - 1].offset; j--)
			swap(fields[j], fields[j - 1]);
	for (i = 0; i < count; i++) {
		struct bpf_graph_field *field = &fields[i];

		if (i && field->offset < fields[i - 1].offset +
					  map_graph_field_size(fields[i - 1].kind))
			return -EINVAL;
		if (field->kind == BPF_GRAPH_SPIN_LOCK) {
			if (lock >= 0)
				return -E2BIG;
			lock = field->offset;
		} else if (field->kind == BPF_GRAPH_LOCAL_KPTR) {
			struct bpf_map_value_off_desc *desc;

			desc = bpf_map_kptr_off_contains(map, field->offset);
			if (!desc || desc->type != BPF_KPTR_REF)
				return -EINVAL;
			/* The legacy parser resolves kernel BTF first. A kernel
			 * descriptor keeps its original destructor unchanged.
			 */
			if (!btf_is_kernel(desc->kptr.btf) &&
			    (desc->kptr.btf != btf || desc->kptr.btf_id != field->value_btf_id))
				return -EINVAL;
		} else if (field->kind == BPF_GRAPH_RB_ROOT) {
			roots++;
		}
	}
	if (lock >= 0) {
		if (map_value_has_spin_lock(map) && map->spin_lock_off != lock)
			return -EINVAL;
		map->spin_lock_off = lock;
	}
	if (!roots)
		return 0;
	/* ARRAY has zeroed storage, copy protection, update-time detachment and
	 * final-free hooks connected below. Other root backends fail closed.
	 * BPF_F_MMAPABLE allocation is allowed; actual mmap is denied centrally.
	 */
	if (map->map_type != BPF_MAP_TYPE_ARRAY || map->ops == &bpf_map_offload_ops)
		return -EOPNOTSUPP;
	if (map->map_flags & (BPF_F_RDONLY_PROG | BPF_F_WRONLY_PROG))
		return -EACCES;
	if (!bpf_capable())
		return -EPERM;
	if (lock < 0)
		return -EINVAL;
	for (i = 0; i < count; i++)
		if (fields[i].kind != BPF_GRAPH_LOCAL_KPTR)
			kept++;
	rec = kzalloc(struct_size(rec, fields, kept), GFP_KERNEL | __GFP_NOWARN);
	if (!rec)
		return -ENOMEM;
	rec->count = kept;
	rec->spin_lock_off = lock;
	rec->refcount_off = -1;
	for (i = 0, j = 0; i < count; i++)
		if (fields[i].kind != BPF_GRAPH_LOCAL_KPTR)
			rec->fields[j++] = fields[i];
	err = bpf_graph_validate_record(rec, map->value_size, 0);
	if (err)
		goto free_record;
	storage = kzalloc(sizeof(*storage), GFP_KERNEL | __GFP_NOWARN);
	if (!storage) {
		err = -ENOMEM;
		goto free_record;
	}
	storage->record = rec;
	map->off_arr = &storage->off_arr;
	return 0;
free_record:
	kfree(rec);
	return err;
}
