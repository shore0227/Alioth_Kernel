/* SPDX-License-Identifier: GPL-2.0 */
/* Only these tags create legacy kptr descriptors. Other pointer tags remain
 * ordinary scalar map bytes and must not acquire an ownership interpretation.
 */
static int map_btf_find_one_kptr(const struct btf *btf, const struct btf_type *t,
				u32 off, struct btf_field_info *info)
{
	const struct btf_type *tag;
	const char *name;

	if (!t || !btf_type_is_ptr(t))
		return BTF_FIELD_IGNORE;
	tag = btf_type_by_id(btf, t->type);
	if (!tag || !btf_type_is_type_tag(tag))
		return BTF_FIELD_IGNORE;
	name = __btf_name_by_offset(btf, tag->name_off);
	if (strcmp(name, "kptr") && strcmp(name, "kptr_ref") &&
	    strcmp(name, "kptr_untrusted"))
		return BTF_FIELD_IGNORE;
	return btf_find_kptr(btf, t, off, sizeof(u64), info);
}

static int map_btf_find_struct_kptrs(const struct btf *btf,
				     const struct btf_type *t,
				     struct btf_field_info *info, u32 capacity)
{
	const struct btf_member *member = (const void *)(t + 1);
	u32 i, count = 0;

	for (i = 0; i < btf_type_vlen(t); i++) {
		const struct btf_type *type;
		struct btf_field_info field;
		u32 id = member[i].type, bits, off;
		int found;

		type = btf_type_skip_modifiers(btf, id, &id);
		/* Classify before checking 8-byte alignment. Ordinary u32
		 * members at offset 4 must not make a map's BTF invalid.
		 */
		found = map_btf_find_one_kptr(btf, type, 0, &field);
		if (found < 0)
			return found;
		if (!found)
			continue;
		bits = member[i].offset;
		if (btf_type_kflag(t)) {
			if (BTF_MEMBER_BITFIELD_SIZE(bits))
				return -EINVAL;
			bits = BTF_MEMBER_BIT_OFFSET(bits);
		}
		if (bits % 8)
			return -EINVAL;
		off = bits / 8;
		if (off % 8 || off > t->size || sizeof(u64) > t->size - off)
			return -EINVAL;
		if (count == capacity)
			return -E2BIG;
		field.off = off;
		info[count++] = field;
	}
	return count;
}

/* Preserve the old descriptor ABI while composing one STRUCT level inside
 * DATASEC VAR entries. Raw/non-aggregate map values simply have no kptrs.
 */
static int map_btf_find_kptrs(const struct btf *btf, const struct btf_type *t,
			     struct btf_field_info *info, u32 capacity)
{
	const struct btf_var_secinfo *vsi;
	u32 count = 0, i, j;

	if (__btf_type_is_struct(t))
		return map_btf_find_struct_kptrs(btf, t, info, capacity);
	if (!btf_type_is_datasec(t))
		return 0;
	vsi = (const void *)(t + 1);
	for (i = 0; i < btf_type_vlen(t); i++) {
		const struct btf_type *var = btf_type_by_id(btf, vsi[i].type), *type;
		struct btf_field_info tmp;
		u32 id, bytes;
		int n;

		if (!var || !btf_type_is_var(var) || vsi[i].offset > t->size ||
		    vsi[i].size > t->size - vsi[i].offset)
			return -EINVAL;
		id = var->type;
		type = btf_type_id_size(btf, &id, &bytes);
		if (!type || bytes != vsi[i].size)
			return -EINVAL;
		type = btf_type_skip_modifiers(btf, var->type, &id);
		if (__btf_type_is_struct(type)) {
			n = map_btf_find_struct_kptrs(btf, type, info + count, capacity - count);
			if (n < 0)
				return n;
			for (j = 0; j < n; j++) {
				struct btf_field_info *f = &info[count + j];

				if (f->off > bytes || sizeof(u64) > bytes - f->off ||
				    (vsi[i].offset + f->off) % 8)
					return -EINVAL;
				f->off += vsi[i].offset;
			}
		} else {
			n = map_btf_find_one_kptr(btf, type, vsi[i].offset, &tmp);
			if (n < 0)
				return n;
			if (n) {
				if (bytes != sizeof(u64) || vsi[i].offset % 8)
					return -EINVAL;
				if (count == capacity)
					return -E2BIG;
				info[count] = tmp;
			}
		}
		count += n;
	}
	return count;
}


/* DATASEC entries need not arrive in offset order. Descriptor lookup uses
 * bsearch, so normalize the bounded array and reject overlapping ownership.
 * Every kptr is eight-byte aligned and sized; overlap means equal offsets.
 */
static int map_btf_sort_kptrs(struct btf_field_info *info, u32 count)
{
	u32 i, j;

	for (i = 1; i < count; i++)
		for (j = i; j && info[j].off < info[j - 1].off; j--)
			swap(info[j], info[j - 1]);
	for (i = 1; i < count; i++)
		if (info[i].off == info[i - 1].off)
			return -EINVAL;
	return 0;
}
