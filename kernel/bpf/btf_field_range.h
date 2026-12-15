/* SPDX-License-Identifier: GPL-2.0-only */
/* field:umax:N supplies declaration metadata, not a sampled live value. */
/* Kernel BTF deliberately omits the user-BTF resolved-id/size caches. */
static const struct btf_type *btf_field_range_type(const struct btf *btf,
						 u32 *id, u32 *bytes)
{
	const struct btf_type *type = btf_type_skip_modifiers(btf, *id, id);

	return !type || IS_ERR(btf_resolve_size(btf, type, bytes)) ? NULL : type;
}

/* A component's declaration cannot constrain other writers. Only use a
 * bound on a private allocation when the same bytes were just initialized
 * from a constant or a masked scalar. Neither instruction may be bypassed.
 */
static bool btf_private_store_bound(struct bpf_verifier_env *env, u64 maximum)
{
	int idx = env->insn_idx;
	const struct bpf_insn *load = &env->prog->insnsi[idx];
	const struct bpf_insn *store, *def;

	if (idx < env->subprog_info[cur_func(env)->subprogno].start + 2 ||
	    bpf_is_jmp_point(env, idx) || bpf_is_jmp_point(env, idx - 1) ||
	    BPF_CLASS(load->code) != BPF_LDX || BPF_MODE(load->code) != BPF_MEM)
		return false;
	store = load - 1;
	if (store->code != (BPF_STX | BPF_MEM | BPF_SIZE(load->code)) ||
	    store->dst_reg != load->src_reg || store->off != load->off)
		return false;
	def = store - 1;
	if (def->dst_reg != store->src_reg || def->imm < 0 || def->imm > maximum)
		return false;
	return def->code == (BPF_ALU64 | BPF_MOV | BPF_K) ||
	       def->code == (BPF_ALU | BPF_MOV | BPF_K) ||
	       def->code == (BPF_ALU64 | BPF_AND | BPF_K) ||
	       def->code == (BPF_ALU | BPF_AND | BPF_K);
}

static int btf_scalar_field_max(struct bpf_verifier_env *env,
			      const struct btf *btf, u32 id, u32 member,
			      u64 *maximum)
{
	const struct btf_type *record = btf_type_by_id(btf, id), *field;
	const struct btf *program = env->prog->aux->btf;
	const char *tag;
	u32 field_id = btf_members(record)[member].type;
	u32 bytes;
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
		return 0;
	field = btf_field_range_type(btf, &field_id, &bytes);
	if (env->prog->aux->ebpfos_component &&
	    env->prog->aux->safety_policy == BPF_POLICY_SAFE) {
		if (kstrtou64(tag, 10, maximum) || !btf_private_store_bound(env, *maximum))
			return 0;
	} else {
		kstrtou64(tag, 10, maximum);
	}
	return bytes;
}

/* An exact field read supplies the declared range. Nested by-value objects
 * are visited too. The former write-contract refusals are absent. */
static int btf_field_ranges(struct bpf_verifier_env *env, struct bpf_reg_state *regs,
			    int regno, const struct btf *btf, u32 id, s64 base,
			    s64 off, int size, enum bpf_access_type access,
			    int value_regno, unsigned int depth)
{
	const struct btf_type *type;
	u32 bytes, i;
	int err;

	type = btf_field_range_type(btf, &id, &bytes);
	if (!type)
		return 0;
	if (btf_type_is_array(type)) {
		const struct btf_array *array = btf_array(type);
		u32 element_id = array->type, element_bytes;
		s64 first, last;

		if (!array->nelems || !btf_field_range_type(btf, &element_id, &element_bytes) ||
		    !element_bytes)
			return 0;
		/* All elements have the same declaration contracts. Visit the
		 * boundary elements and one fully covered middle element; a large
		 * plain byte buffer must not acquire a new access-size limit.
		 */
		first = off < 0 ? 0 : max_t(s64, 0, (off - base) / element_bytes);
		last = off < 0 ? first :
			min_t(s64, array->nelems - 1, (off + size - 1 - base) / element_bytes);
		if (first > last)
			return 0;
		err = btf_field_ranges(env, regs, regno, btf, array->type,
			base + first * element_bytes, off, size, access, value_regno, depth + 1);
		if (err || first == last)
			return err;
		err = btf_field_ranges(env, regs, regno, btf, array->type,
			base + last * element_bytes, off, size, access, value_regno, depth + 1);
		if (err || first + 1 == last)
			return err;
		return btf_field_ranges(env, regs, regno, btf, array->type,
			base + (first + 1) * element_bytes, -1, size, access, value_regno, depth + 1);
	}
	if (!btf_type_is_struct(type))
		return 0;
	for (i = 0; i < btf_type_vlen(type); i++) {
		const struct btf_member *member = &btf_members(type)[i];
		u32 member_id = member->type, member_bytes;
		s64 start = base + btf_member_bit_offset(type, i) / 8;
		u64 maximum;
		int width;

		if (!btf_field_range_type(btf, &member_id, &member_bytes))
			continue;
		if (off >= 0 && (off >= start + member_bytes || off + size <= start))
			continue;
		width = btf_scalar_field_max(env, btf, id, i, &maximum);
		if (width && access == BPF_READ && value_regno >= 0 &&
			   off == start && size == width && regs[value_regno].type == SCALAR_VALUE) {
			struct bpf_reg_state *value = &regs[value_regno];

			value->umax_value = min(value->umax_value, maximum);
			value->var_off = tnum_intersect(value->var_off, tnum_range(0, maximum));
			reg_bounds_sync(value);
		}
		err = btf_field_ranges(env, regs, regno, btf, member->type, start,
				      off, size, access, value_regno, depth + 1);
		if (err)
			return err;
	}
	return 0;
}

static int check_btf_field_ranges(struct bpf_verifier_env *env,
				 struct bpf_reg_state *regs, int regno, int off,
				 int size, enum bpf_access_type access, int value_regno,
				 const struct bpf_reg_state *source)
{
	const struct bpf_reg_state *reg = source ? source : &regs[regno];
	s64 address;

	if (env->prog->aux->ebpfos_component &&
	    env->prog->aux->safety_policy == BPF_POLICY_SAFE &&
	    (access != BPF_READ || !type_is_ptr_alloc_obj(reg->type) ||
	     !reg->ref_obj_id || reg_btf_record(reg)))
		return 0;
	if (size <= 0 || (access == BPF_READ && value_regno < 0))
		return 0;
	if (access == BPF_READ &&
	    (!is_trusted_reg(reg) || reg->type & (PTR_UNTRUSTED | PTR_MAYBE_NULL | MEM_USER | MEM_PERCPU) ||
	     (reg->type & MEM_RCU && !in_rcu_cs(env)) ||
	     (type_is_alloc(reg->type) && !reg->ref_obj_id) ||
	     (reg->ref_obj_id && !find_reference_state(env->cur_state, reg->ref_obj_id))))
		return 0;
	address = tnum_is_const(reg->var_off) ? off + (s64)reg->var_off.value : -1;
	if (address < 0 && access == BPF_READ)
		return 0;
	return btf_field_ranges(env, regs, regno, reg->btf, reg->btf_id,
				0, address, size, access, value_regno, 0);
}
