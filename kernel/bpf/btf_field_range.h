/* SPDX-License-Identifier: GPL-2.0-only */
/* field:umax:N supplies declaration metadata, not a sampled live value. */
/* Kernel BTF deliberately omits the user-BTF resolved-id/size caches. */
static const struct btf_type *btf_field_range_type(const struct btf *btf,
						 u32 *id, u32 *bytes)
{
	const struct btf_type *type = btf_type_skip_modifiers(btf, *id, id);

	return !type || IS_ERR(btf_resolve_size(btf, type, bytes)) ? NULL : type;
}

/* Capture the store source before a reload can overwrite it. A jump to
 * the load could bypass the store. The storing instruction itself may be
 * reached on several paths, so preserve the source bounds during pruning.
 */
static int btf_private_store_bound(struct bpf_verifier_env *env,
				   const struct bpf_reg_state *reg, u64 *bound)
{
	int idx = env->insn_idx;
	const struct bpf_insn *load = &env->prog->insnsi[idx];
	const struct bpf_insn *store;
	const struct bpf_reg_state *src;

	if (reg->type != (PTR_TO_BTF_ID | MEM_ALLOC) || !reg->ref_obj_id ||
	    reg_btf_record(reg) || !idx || env->prev_insn_idx != idx - 1 ||
	    bpf_is_jmp_point(env, idx) || BPF_CLASS(load->code) != BPF_LDX ||
	    BPF_MODE(load->code) != BPF_MEM)
		return 0;
	store = load - 1;
	if (store->dst_reg != load->src_reg || store->off != load->off ||
	    BPF_SIZE(store->code) != BPF_SIZE(load->code) ||
	    BPF_MODE(store->code) != BPF_MEM)
		return 0;
	if (BPF_CLASS(store->code) == BPF_ST) {
		*bound = (s64)store->imm;
		return 0;
	}
	if (BPF_CLASS(store->code) != BPF_STX)
		return 0;
	src = &cur_regs(env)[store->src_reg];
	if (src->type != SCALAR_VALUE)
		return 0;
	*bound = src->umax_value;
	return mark_chain_precision(env, store->src_reg);
}

static bool btf_scalar_field_max(struct bpf_verifier_env *env,
				 const struct btf *btf, u32 id, u32 member,
				 u64 stored_max, u64 *maximum)
{
	const struct btf_type *record = btf_type_by_id(btf, id);
	const struct btf *program = env->prog->aux->btf;
	const char *tag;
	s32 local;

	tag = btf_find_decl_tag_value(btf, record, member, "field:umax:");
	if (IS_ERR(tag) && PTR_ERR(tag) == -ENOENT && program && program != btf) {
		local = btf_find_by_name_kind(program,
			btf_name_by_offset(btf, record->name_off), BTF_KIND_STRUCT);
		if (local > 0 && btf_same_scalar_layout(btf, id, program, local))
			tag = btf_find_decl_tag_value(program,
				btf_type_by_id(program, local), member, "field:umax:");
	}
	if (IS_ERR(tag))
		return false;
	if (kstrtou64(tag, 10, maximum)) {
		/* A malformed tag supplies no bound. Other profiles may still
		 * recover the value directly from a proved private store.
		 */
		if ((env->prog->aux->ebpfos_component &&
		     env->prog->aux->safety_policy == BPF_POLICY_SAFE) || stored_max == U64_MAX)
			return false;
		*maximum = stored_max;
	}
	if (env->prog->aux->safety_policy == BPF_POLICY_SAFE) {
		if (stored_max > *maximum)
			return false;
		*maximum = stored_max;
	}
	return true;
}

/* Only an exact scalar read can consume a range. Follow the single
 * containing array element and named or embedded record members.
 */
static void check_btf_field_ranges(struct bpf_verifier_env *env,
				   const struct bpf_reg_state *reg, int off, int size,
				   struct bpf_reg_state *value, u64 stored_max)
{
	const struct btf *btf = reg->btf;
	const struct btf_type *type;
	u32 id = reg->btf_id, bytes, i;
	s64 pos;

	if (env->prog->aux->safety_policy == BPF_POLICY_SAFE && stored_max == U64_MAX)
		return;
	if (value->type != SCALAR_VALUE || size <= 0 ||
	    !tnum_is_const(reg->var_off) || !is_trusted_reg(reg) ||
	    reg->type & (PTR_UNTRUSTED | PTR_MAYBE_NULL | MEM_USER | MEM_PERCPU) ||
	    (reg->type & MEM_RCU && !in_rcu_cs(env)) ||
	    (type_is_alloc(reg->type) && !reg->ref_obj_id) ||
	    (reg->ref_obj_id && !find_reference_state(env->cur_state, reg->ref_obj_id)))
		return;
	pos = off + (s64)reg->var_off.value;
	if (pos < 0)
		return;

	while ((type = btf_field_range_type(btf, &id, &bytes))) {
		const struct btf_member *m;

		if ((u64)pos + size > bytes)
			return;
		if (btf_type_is_array(type)) {
			id = btf_array(type)->type;
			if (!btf_field_range_type(btf, &id, &bytes) || !bytes)
				return;
			pos %= bytes;
			continue;
		}
		if (!__btf_type_is_struct(type))
			return;
		for_each_member(i, type, m) {
			u32 member = m->type, start = __btf_member_bit_offset(type, m);
			u64 maximum;

			if (start % 8 || __btf_member_bitfield_size(type, m) ||
			    pos < start / 8 || !btf_field_range_type(btf, &member, &bytes) ||
			    pos - start / 8 + size > bytes)
				continue;
			pos -= start / 8;
			if (!pos && size == bytes &&
			    btf_scalar_field_max(env, btf, id, i, stored_max, &maximum)) {
				value->umax_value = min(value->umax_value, maximum);
				value->var_off = tnum_intersect(value->var_off,
								tnum_range(0, maximum));
				reg_bounds_sync(value);
			}
			id = member;
			break;
		}
		if (i == btf_type_vlen(type))
			return;
	}
}
