// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2020 Facebook */
#include <test_progs.h>
#include "test_global_func1.skel.h"
#include "test_global_func2.skel.h"
#include "test_global_func3.skel.h"
#include "test_global_func4.skel.h"
#include "test_global_func5.skel.h"
#include "test_global_func6.skel.h"
#include "test_global_func7.skel.h"
#include "test_global_func8.skel.h"
#include "test_global_func9.skel.h"
#include "test_global_func10.skel.h"
#include "test_global_func11.skel.h"
#include "test_global_func12.skel.h"
#include "test_global_func13.skel.h"
#include "test_global_func14.skel.h"
#include "test_global_func15.skel.h"
#include "test_global_func16.skel.h"
#include "test_global_func17.skel.h"
#include "test_global_func_deep_stack.skel.h"
#include "test_global_func_ctx_args.skel.h"
#include "test_global_func_record.skel.h"

#include "bpf/libbpf_internal.h"
#include "btf_helpers.h"

static void check_ctx_arg_type(const struct btf *btf, const struct btf_param *p)
{
	const struct btf_type *t;
	const char *s;

	t = btf__type_by_id(btf, p->type);
	if (!ASSERT_EQ(btf_kind(t), BTF_KIND_PTR, "ptr_t"))
		return;

	s = btf_type_raw_dump(btf, t->type);
	if (!ASSERT_HAS_SUBSTR(s, "STRUCT 'bpf_perf_event_data' size=0 vlen=0",
			       "ctx_struct_t"))
		return;
}

static void subtest_ctx_arg_rewrite(void)
{
	struct test_global_func_ctx_args *skel = NULL;
	struct bpf_prog_info info;
	char func_info_buf[1024] __attribute__((aligned(8)));
	struct bpf_func_info_min *rec;
	struct btf *btf = NULL;
	__u32 info_len = sizeof(info);
	int err, fd, i;
	struct btf *kern_btf = NULL;

	kern_btf = btf__load_vmlinux_btf();
	if (!ASSERT_OK_PTR(kern_btf, "kern_btf_load"))
		return;

	/* simple detection of kernel native arg:ctx tag support */
	if (btf__find_by_name_kind(kern_btf, "bpf_subprog_arg_info", BTF_KIND_STRUCT) > 0) {
		test__skip();
		btf__free(kern_btf);
		return;
	}
	btf__free(kern_btf);

	skel = test_global_func_ctx_args__open();
	if (!ASSERT_OK_PTR(skel, "skel_open"))
		return;

	bpf_program__set_autoload(skel->progs.arg_tag_ctx_perf, true);

	err = test_global_func_ctx_args__load(skel);
	if (!ASSERT_OK(err, "skel_load"))
		goto out;

	memset(&info, 0, sizeof(info));
	info.func_info = ptr_to_u64(&func_info_buf);
	info.nr_func_info = 3;
	info.func_info_rec_size = sizeof(struct bpf_func_info_min);

	fd = bpf_program__fd(skel->progs.arg_tag_ctx_perf);
	err = bpf_prog_get_info_by_fd(fd, &info, &info_len);
	if (!ASSERT_OK(err, "prog_info"))
		goto out;

	if (!ASSERT_EQ(info.nr_func_info, 3, "nr_func_info"))
		goto out;

	btf = btf__load_from_kernel_by_id(info.btf_id);
	if (!ASSERT_OK_PTR(btf, "obj_kern_btf"))
		goto out;

	rec = (struct bpf_func_info_min *)func_info_buf;
	for (i = 0; i < info.nr_func_info; i++, rec = (void *)rec + info.func_info_rec_size) {
		const struct btf_type *fn_t, *proto_t;
		const char *name;

		if (rec->insn_off == 0)
			continue; /* main prog, skip */

		fn_t = btf__type_by_id(btf, rec->type_id);
		if (!ASSERT_OK_PTR(fn_t, "fn_type"))
			goto out;
		if (!ASSERT_EQ(btf_kind(fn_t), BTF_KIND_FUNC, "fn_type_kind"))
			goto out;
		proto_t = btf__type_by_id(btf, fn_t->type);
		if (!ASSERT_OK_PTR(proto_t, "proto_type"))
			goto out;

		name = btf__name_by_offset(btf, fn_t->name_off);
		if (strcmp(name, "subprog_ctx_tag") == 0) {
			/* int subprog_ctx_tag(void *ctx __arg_ctx) */
			if (!ASSERT_EQ(btf_vlen(proto_t), 1, "arg_cnt"))
				goto out;

			/* arg 0 is PTR -> STRUCT bpf_perf_event_data */
			check_ctx_arg_type(btf, &btf_params(proto_t)[0]);
		} else if (strcmp(name, "subprog_multi_ctx_tags") == 0) {
			/* int subprog_multi_ctx_tags(void *ctx1 __arg_ctx,
			 *			      struct my_struct *mem,
			 *			      void *ctx2 __arg_ctx)
			 */
			if (!ASSERT_EQ(btf_vlen(proto_t), 3, "arg_cnt"))
				goto out;

			/* arg 0 is PTR -> STRUCT bpf_perf_event_data */
			check_ctx_arg_type(btf, &btf_params(proto_t)[0]);
			/* arg 2 is PTR -> STRUCT bpf_perf_event_data */
			check_ctx_arg_type(btf, &btf_params(proto_t)[2]);
		} else {
			ASSERT_FAIL("unexpected subprog %s", name);
			goto out;
		}
	}

out:
	btf__free(btf);
	test_global_func_ctx_args__destroy(skel);
}

enum record_case {
	RECORD_BAD_OWNER, RECORD_BAD_TYPE, RECORD_BAD_SPAN, RECORD_BAD_WIDTH, RECORD_SPLIT_PTR,
	RECORD_BITFIELD, RECORD_CALLBACK, RECORD_CONST_SLOT, RECORD_UNION_FIELD,
	RECORD_BASE, RECORD_WIDE_BOOL, RECORD_PARTIAL_INT,
	RECORD_CHAR, RECORD_CHAR_EXCESS, RECORD_POINTER_WORD,
	RECORD_SIGNED_ENUM, RECORD_UNSIGNED_ENUM, RECORD_POINTER_ENUM,
	RECORD_NARROW_RESULT, RECORD_RESIDENT_BOOL,
	RECORD_RESIDENT_NULL, RECORD_RESIDENT_ADDRESS, RECORD_LOCAL_SLOT,
	RECORD_STACK_VALUE, RECORD_STACK_CONFLICT,
	RECORD_STACK_OVERFLOW, RECORD_STACK_RESULT, RECORD_WIDE, RECORD_WIDE_EXCESS,
	RECORD_BOOL_RESULT, RECORD_WIDE_RESULT, RECORD_POINTER_RESULT,
	RECORD_EXTRA_FRAME, RECORD_MIXED_TRUST, RECORD_ADDRESS, RECORD_POINTER_MAX,
	RECORD_READONLY_TASK, RECORD_FORWARD_STORE, RECORD_READONLY_STORE,
	RECORD_RESULT_INDEX, RECORD_RESULT_OFFSET, RECORD_RESULT_SUFFIX,
	RECORD_SOURCE_CONFLICT, RECORD_OFFSET_CONFLICT, RECORD_RESULT_TYPE,
	RECORD_SCALAR_RESULT, RECORD_UNION_RESULT, RECORD_USER_FIELD, RECORD_HOOK_RESULT,
	RECORD_HOOK_ALIAS, RECORD_HOOK_OFFSET, RECORD_USER_ALIAS, RECORD_PERCPU_RESULT,
	RECORD_SHIFTED,
	RECORD_SIGNED_COUNT, RECORD_DATA_COUNT, RECORD_SIGNED_SPAN, RECORD_HOOK_SPAN,
	RECORD_USER_SPAN, RECORD_OPTIONAL_HOOK, RECORD_CALLEE_STORE,
	RECORD_FIELD_READ, RECORD_FIELD_STORE, RECORD_HOOK_DATA,
	RECORD_UPDATE, RECORD_ACCOUNT, RECORD_INSTALL,
	RECORD_WEIGHT, RECORD_WEIGHTED_TIME, RECORD_QUEUE, RECORD_PARTIAL,
	RECORD_OBSERVE, RECORD_INTERIOR, RECORD_UNGUARDED, RECORD_FIXED_CPU,
	RECORD_ROOT, RECORD_ADJACENT, RECORD_OTHER, RECORD_UNCHECKED,
};

static void subtest_selected_record(enum record_case which)
{
	char log[65536] = {};
	struct test_global_func_record *skel;
	struct bpf_ebpfos_field_access rows[2] = {};
	bool bad_count = which >= RECORD_SIGNED_COUNT && which <= RECORD_USER_SPAN;
	bool bad_request = which < RECORD_BASE;
	const char *target = NULL;
	struct bpf_program *prog;
	struct btf *btf;
	int err;

	btf = btf__load_vmlinux_btf();
	if (!ASSERT_OK_PTR(btf, "vmlinux"))
		return;
	err = btf__find_by_name_kind(btf, "ebpfos_record_lock", BTF_KIND_STRUCT);
	if (err > 0 && which == RECORD_BITFIELD)
		err = btf__find_by_name_kind(btf, "bpf_insn", BTF_KIND_STRUCT);
	else if (err > 0 && which == RECORD_CALLBACK)
		err = btf__find_by_name_kind(btf, "callback_head", BTF_KIND_STRUCT);
	else if (err > 0 && which == RECORD_UNION_FIELD)
		err = btf__find_by_name_kind(btf, "btf_type", BTF_KIND_STRUCT);
	else if (err > 0 && bad_request)
		err = btf__find_by_name_kind(btf, "list_head", BTF_KIND_STRUCT);
	if (err > 0 && (which == RECORD_OBSERVE || which == RECORD_INTERIOR))
		err = btf__find_by_name_kind(btf, "__do_trace_pelt_cfs_policy_tp", BTF_KIND_FUNC);
	if (err > 0 && which == RECORD_UNGUARDED)
		err = btf__find_by_name_kind(btf, "__dequeue_entity", BTF_KIND_FUNC);
	if (err > 0 && which == RECORD_FIXED_CPU)
		err = btf__find_by_name_kind(btf, "sched_clock_cpu", BTF_KIND_FUNC);
	if (err > 0 && which == RECORD_CONST_SLOT) {
		int id = btf__find_by_name_kind(btf, "cpu_attr", BTF_KIND_STRUCT);
		const struct btf_type *t = id > 0 ? btf__type_by_id(btf, id) : NULL;

		if (!t || btf_vlen(t) != 2)
			err = -ENOENT;
		else {
			rows[1].btf_id = id;
			rows[1].offset = btf_member_bit_offset(t, 1) / 8; /* map */
		}
	}
	btf__free(btf);
	if (err == -ENOENT) {
		test__skip();
		return;
	}
	if (!ASSERT_GT(err, 0, "record support"))
		return;
	if (bad_request)
		rows[0].btf_id = err;

	skel = test_global_func_record__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	if (which == RECORD_QUEUE || bad_count) {
		bool span = which >= RECORD_SIGNED_SPAN && which <= RECORD_USER_SPAN;
		const char *tag = span ? "arg:sz:1" : "arg:nonnull-if-count:1";
		const struct btf_type *proto;
		int type = 0;

		btf = bpf_object__btf(skel->obj);
		if (which == RECORD_USER_SPAN) {
			type = btf__add_type_tag(btf, "user", 0);
			if (!ASSERT_GT(type, 0, "user tag"))
				goto out;
		}
		if (which == RECORD_DATA_COUNT || which == RECORD_SIGNED_SPAN ||
		    which == RECORD_USER_SPAN) {
			type = btf__add_ptr(btf, type);
			if (!ASSERT_GT(type, 0, "data pointer"))
				goto out;
		}
		err = btf__find_by_name_kind(btf, "counted_hook", BTF_KIND_FUNC);
		if (!ASSERT_GT(err, 0, "counted hook") ||
		    !ASSERT_GT(btf__add_decl_tag(btf, tag, err, 0), 0, "count tag"))
			goto out;
		proto = btf__type_by_id(btf, btf__type_by_id(btf, err)->type);
		if (which == RECORD_SIGNED_COUNT || which == RECORD_SIGNED_SPAN)
			btf_params(proto)[1].type = proto->type;
		if (type)
			btf_params(proto)[0].type = type;
	}
	skel->rodata->wide = which == RECORD_WIDE ? 1 : which == RECORD_WIDE_EXCESS ? 2 : 0;
	if (which >= RECORD_BOOL_RESULT && which <= RECORD_POINTER_RESULT) {
		const struct btf_type *proto;
		int id;

		/* Keep the input in range and vary only the return contract and R3. */
		skel->rodata->pointer_result = which == RECORD_POINTER_RESULT;
		skel->rodata->wide = 1;
		btf = bpf_object__btf(skel->obj);
		id = btf__find_by_name_kind(btf, "bounded_wide", BTF_KIND_FUNC);
		if (!ASSERT_GT(id, 0, "wide function"))
			goto out;
		proto = btf__type_by_id(btf, btf__type_by_id(btf, id)->type);
		id = which == RECORD_BOOL_RESULT ?
		     btf__find_by_name_kind(btf, "_Bool", BTF_KIND_INT) : btf_params(proto)[0].type;
		if (!ASSERT_GT(id, 0, "result type"))
			goto out;
		((struct btf_type *)proto)->type = id;
	}
	skel->rodata->local_slot = which == RECORD_LOCAL_SLOT;
	skel->rodata->shifted = which == RECORD_SHIFTED;
	skel->rodata->update = which == RECORD_UPDATE || which == RECORD_FIELD_STORE;
	skel->rodata->unguarded = which == RECORD_UNGUARDED;
	skel->rodata->weight = which == RECORD_WEIGHT;
	skel->rodata->weighted_time = which == RECORD_WEIGHTED_TIME;
	skel->rodata->account = which == RECORD_ACCOUNT || which == RECORD_READONLY_STORE ||
				which == RECORD_READONLY_TASK || which == RECORD_CALLEE_STORE;
	skel->rodata->install = which == RECORD_INSTALL;
	skel->rodata->queue = bad_request || which == RECORD_QUEUE ||
			      (which >= RECORD_SIGNED_COUNT && which <= RECORD_HOOK_DATA);
	skel->rodata->partial = which == RECORD_PARTIAL || which == RECORD_HOOK_DATA;
	skel->rodata->observe = which == RECORD_OBSERVE || which == RECORD_INTERIOR ||
				which == RECORD_READONLY_TASK || which == RECORD_FIELD_READ;
	if (which == RECORD_FORWARD_STORE) {
		skel->rodata->account = true;
		skel->rodata->observe = true;
		skel->rodata->update = true;
	}
	skel->rodata->interior = which == RECORD_INTERIOR;
	skel->rodata->root = which >= RECORD_ROOT;
	skel->rodata->adjacent = which == RECORD_ADJACENT;
	skel->rodata->other = which == RECORD_OTHER;
	skel->rodata->unchecked = which == RECORD_UNCHECKED;
	prog = skel->progs.set_next_task_fair;
	if (which == RECORD_WIDE_BOOL || which == RECORD_PARTIAL_INT) {
		struct btf_type *proto;
		bool input = which == RECORD_WIDE_BOOL;
		int fn, id;

		btf = bpf_object__btf(skel->obj);
		fn = btf__find_by_name_kind(btf, bpf_program__name(prog), BTF_KIND_FUNC);
		id = btf__add_int(btf, "native_int", input ? 4 : 2, input ? BTF_INT_BOOL : 0);
		if (!ASSERT_GT(fn, 0, "entry") || !ASSERT_GT(id, 0, "integer"))
			goto out;
		proto = (struct btf_type *)btf__type_by_id(btf, btf__type_by_id(btf, fn)->type);
		if (input) {
			btf_params(proto)[2].type = id;
		} else {
			/* Keep the 16-bit encoding in a four-byte result slot. */
			((struct btf_type *)btf__type_by_id(btf, id))->size = 4;
			proto->type = id;
		}
	}
	if (which >= RECORD_STACK_VALUE && which <= RECORD_STACK_RESULT) {
		struct btf_type *proto;
		int func, record;

		btf = bpf_object__btf(skel->obj);
		func = btf__find_by_name_kind(btf, bpf_program__name(prog), BTF_KIND_FUNC);
		record = btf__add_struct(btf, "stack_value", which >= RECORD_STACK_OVERFLOW ? ~0U : 32);
		if (!ASSERT_GT(func, 0, "entry") || !ASSERT_GT(record, 0, "stack record") ||
		    !ASSERT_GT(btf__add_decl_tag(btf, "bpf:abi-align:8", record, -1), 0, "alignment"))
			goto out;
		if (which == RECORD_STACK_CONFLICT &&
		    !ASSERT_GT(btf__add_decl_tag(btf, "bpf:abi-align:16", record, -1), 0, "second alignment"))
			goto out;
		proto = (struct btf_type *)btf__type_by_id(btf, btf__type_by_id(btf, func)->type);
		if (which == RECORD_STACK_RESULT)
			proto->type = record;
		else
			btf_params(proto)[2].type = record;
	}
	if (which >= RECORD_EXTRA_FRAME && which <= RECORD_SCALAR_RESULT) {
		static const char * const tags[] = {
			[RECORD_EXTRA_FRAME] = "bpf:stack-args:8:0:0:16",
			[RECORD_MIXED_TRUST] = "arg:untrusted",
			[RECORD_ADDRESS] = "arg:address",
			[RECORD_POINTER_MAX] = "arg:max:1",
			[RECORD_READONLY_TASK] = "arg:readonly",
			[RECORD_FORWARD_STORE] = "arg:readonly",
			[RECORD_READONLY_STORE] = "arg:readonly",
			[RECORD_RESULT_INDEX] = "ret:arg:4294967296:0",
			[RECORD_RESULT_OFFSET] = "ret:arg_or_null:1:-2147483649",
			[RECORD_RESULT_SUFFIX] = "ret:arg:1:0\n",
			[RECORD_SOURCE_CONFLICT] = "ret:arg_or_null:0:0",
			[RECORD_OFFSET_CONFLICT] = "ret:arg_or_null:1:8",
			[RECORD_RESULT_TYPE] = "ret:arg:1:0",
			[RECORD_SCALAR_RESULT] = "ret:record-ro:0:4",
		};
		int index = which >= RECORD_MIXED_TRUST && which <= RECORD_READONLY_STORE ? 1 : -1;

		btf = bpf_object__btf(skel->obj);
		err = btf__find_by_name_kind(btf, bpf_program__name(prog), BTF_KIND_FUNC);
		if (!ASSERT_GT(err, 0, "entry") ||
		    !ASSERT_GT(btf__add_decl_tag(btf, tags[which], err, index), 0, "extra tag"))
			goto out;
		if ((which == RECORD_SOURCE_CONFLICT || which == RECORD_OFFSET_CONFLICT) &&
		    !ASSERT_GT(btf__add_decl_tag(btf, "ret:arg:1:0", err, -1), 0, "paired tag"))
			goto out;
	}
	if (which >= RECORD_UNION_RESULT && which <= RECORD_PERCPU_RESULT) {
		const char *tag = "ret:record-ro:0:4";
		struct btf_type *proto;
		int func, ptr, result, id, type = 0;

		btf = bpf_object__btf(skel->obj);
		func = btf__find_by_name_kind(btf, "read_queue", BTF_KIND_FUNC);
		if (!ASSERT_GT(func, 0, "callee"))
			goto out;
		id = btf__type_by_id(btf, func)->type;
		if (which >= RECORD_HOOK_RESULT && which <= RECORD_HOOK_OFFSET) {
			tag = which == RECORD_HOOK_RESULT ? "ret:ro_mem:4" :
			      which == RECORD_HOOK_ALIAS ? "ret:arg:0:0" : "ret:arg:0:1";
			type = btf__add_func_proto(btf, 0);
		} else if (which == RECORD_USER_FIELD || which == RECORD_USER_ALIAS) {
			if (which == RECORD_USER_ALIAS)
				tag = "ret:arg_or_null:0:0";
			type = btf__add_type_tag(btf, "user", 0);
		} else if (which == RECORD_PERCPU_RESULT) {
			tag = "ret:ro_kernel_btf";
			type = btf__find_by_name_kind(btf, "cfs_rq", BTF_KIND_STRUCT);
			if (!ASSERT_GT(type, 0, "record type"))
				goto out;
			type = btf__add_type_tag(btf, "percpu", type);
		}
		if (!ASSERT_GE(type, 0, "pointee"))
			goto out;
		ptr = btf__add_ptr(btf, type);
		if (!ASSERT_GT(ptr, 0, "pointer"))
			goto out;
		result = ptr;
		if (which == RECORD_UNION_RESULT || which == RECORD_USER_FIELD) {
			result = which == RECORD_UNION_RESULT ?
				 btf__add_union(btf, "mixed_result", 8) :
				 btf__add_struct(btf, "user_result", 8);
			if (!ASSERT_GT(result, 0, "record") ||
			    !ASSERT_OK(btf__add_field(btf, "p", ptr, 0, 0), "pointer field"))
				goto out;
		}
		if (which == RECORD_UNION_RESULT) {
			err = btf__add_field(btf, "value", btf__type_by_id(btf, id)->type, 0, 0);
			if (!ASSERT_OK(err, "integer field"))
				goto out;
		}
		if (!ASSERT_GT(btf__add_decl_tag(btf, tag, func, -1), 0, "tag"))
			goto out;
		proto = (struct btf_type *)btf__type_by_id(btf, id);
		proto->type = result;
		if (which == RECORD_HOOK_OFFSET)
			btf_params(proto)[0].type = result;
	}
	if (which == RECORD_RESIDENT_BOOL)
		target = "call_function_single_prep_ipi";
	else if (which == RECORD_NARROW_RESULT)
		target = "bpf_fentry_test1";
	if (which == RECORD_RESIDENT_NULL || which == RECORD_RESIDENT_ADDRESS) {
		skel->rodata->pointer_result = which == RECORD_RESIDENT_ADDRESS;
		prog = skel->progs.bpf_fexit_test_ret_ppfile;
	} else if (which >= RECORD_CHAR && which <= RECORD_POINTER_ENUM) {
		bool pointer = which == RECORD_POINTER_WORD || which == RECORD_POINTER_ENUM;

		target = pointer ? "bpf_fentry_test7" : "bpf_fentry_test3";
		skel->rodata->wide = which == RECORD_CHAR_EXCESS ? 256 : 127;
		prog = skel->progs.promoted_char;
		if (which >= RECORD_SIGNED_ENUM) {
			const struct btf_type *proto;
			int fn, id;

			btf = bpf_object__btf(skel->obj);
			fn = btf__find_by_name_kind(btf, bpf_program__name(prog), BTF_KIND_FUNC);
			id = btf__add_enum64(btf, "native_enum", pointer ? 8 : 1,
					     which == RECORD_SIGNED_ENUM);
			if (!ASSERT_GT(fn, 0, "entry") || !ASSERT_GT(id, 0, "enum type") ||
			    !ASSERT_OK(btf__add_enum64_value(btf, "ZERO", 0), "enum value"))
				goto out;
			proto = btf__type_by_id(btf, btf__type_by_id(btf, fn)->type);
			btf_params(proto)[0].type = id;
		}
	} else if (which == RECORD_FIXED_CPU) {
		prog = skel->progs.update_rq_clock;
	} else if (target) {
		prog = skel->progs.narrow_result;
	}
	if (prog != skel->progs.set_next_task_fair) {
		bpf_program__set_autoload(skel->progs.set_next_task_fair, false);
		bpf_program__set_autoload(prog, true);
	}
	if (!ASSERT_OK(bpf_program__set_flags(prog, BPF_F_EBPFOS_COMPONENT), "component") ||
	    !ASSERT_OK(bpf_program__set_safety_policy(prog, BPF_POLICY_SAFE), "safe"))
		goto out;
	err = bpf_program__set_attach_target(prog, 0, target ?: bpf_program__name(prog));
	if (!ASSERT_OK(err, "target"))
		goto out;
	/* Keep verbose program logs separate from the object's BTF load. */
	if (!ASSERT_OK(bpf_program__set_log_buf(prog, log, sizeof(log)), "log") ||
	    !ASSERT_OK(bpf_program__set_log_level(prog, 2), "log level"))
		goto out;
	if (bad_request) {
		/* A read-only entry still has to supply well-formed requests. */
		rows[0].size = which == RECORD_BITFIELD ? 1 : sizeof(void *);
		if (which == RECORD_CONST_SLOT)
			rows[1].size = sizeof(void *);
		else
			rows[1] = rows[0];
		if (which == RECORD_UNION_FIELD) {
			/* name_off is unique. size and type share the same word. */
			rows[0].size = rows[1].size = sizeof(__u32);
			rows[1].offset = offsetof(struct btf_type, size);
		}
		if (which == RECORD_BAD_OWNER)
			rows[1].func_info_idx = ~0U;
		if (which == RECORD_BAD_TYPE)
			rows[1].btf_id = 0;
		if (which == RECORD_BAD_SPAN)
			rows[1].offset = ~0U - 1;
		if (which == RECORD_BAD_WIDTH)
			rows[1].size = 3;
		if (which == RECORD_SPLIT_PTR)
			rows[1].offset = sizeof(void *) / 2;
		if (which == RECORD_BITFIELD)
			rows[1].offset = 1; /* dst_reg and src_reg share this byte. */
		if (which == RECORD_CALLBACK)
			rows[1].offset = sizeof(void *); /* next is data, func is callable. */
		if (!ASSERT_OK(bpf_program__set_ebpfos_field_accesses(prog, rows, 2), "requests"))
			goto out;
	}
	err = test_global_func_record__load(skel);
	if (bad_request) {
		ASSERT_EQ(err, -EINVAL, "malformed request");
		ASSERT_HAS_SUBSTR(log, "invalid field request #1", "second request");
	} else if (which == RECORD_WIDE_BOOL || which == RECORD_PARTIAL_INT) {
		ASSERT_EQ(err, -EINVAL, "native integer layout");
		ASSERT_HAS_SUBSTR(log, which == RECORD_WIDE_BOOL ? "invalid native integer arg#2" :
				  "invalid native integer result", "integer encoding");
	} else if (which == RECORD_WIDE) {
		ASSERT_OK(err, "bounded wide argument");
	} else if (which == RECORD_WIDE_EXCESS) {
		ASSERT_EQ(err, -EACCES, "wide high word");
		ASSERT_HAS_SUBSTR(log, "native argument exceeds maximum at byte 8", "high word bound");
	} else if (which == RECORD_BOOL_RESULT || which == RECORD_RESIDENT_BOOL) {
		ASSERT_EQ(err, -EACCES, "boolean result");
		ASSERT_HAS_SUBSTR(log, "invalid native boolean result", "boolean range");
	} else if (which == RECORD_WIDE_RESULT) {
		ASSERT_OK(err, "scalar high result");
	} else if (which == RECORD_POINTER_RESULT) {
		ASSERT_EQ(err, -EACCES, "pointer high result");
		ASSERT_HAS_SUBSTR(log, "non-scalar result in R3", "high result type");
	} else if (which == RECORD_RESIDENT_NULL) {
		ASSERT_OK(err, "resident null");
	} else if (which == RECORD_RESIDENT_ADDRESS) {
		ASSERT_EQ(err, -EACCES, "resident integer");
		ASSERT_HAS_SUBSTR(log, "unproven resident pointer result", "resident address");
	} else if (which == RECORD_CHAR || which == RECORD_UNSIGNED_ENUM) {
		ASSERT_OK(err, "promoted character");
	} else if (which == RECORD_CHAR_EXCESS) {
		ASSERT_EQ(err, -EACCES, "wide character");
		ASSERT_HAS_SUBSTR(log, "arg#1 outside native scalar range", "resident character range");
	} else if (which == RECORD_POINTER_WORD || which == RECORD_POINTER_ENUM ||
		   which == RECORD_SIGNED_ENUM) {
		ASSERT_EQ(err, -EACCES, "resident scalar mismatch");
		ASSERT_HAS_SUBSTR(log, "arg#0 does not match resident scalar range",
				  "scalar input");
	} else if (which == RECORD_NARROW_RESULT) {
		ASSERT_EQ(err, -EACCES, "short return");
		ASSERT_HAS_SUBSTR(log, "incompatible resident result layout", "resident result");
	} else if (which == RECORD_LOCAL_SLOT) {
		ASSERT_EQ(err, -EACCES, "undeclared local");
		ASSERT_HAS_SUBSTR(log, "outside native stack region 0", "local bounds");
	} else if (which == RECORD_STACK_RESULT) {
		ASSERT_EQ(err, -E2BIG, "oversized result");
		ASSERT_HAS_SUBSTR(log, "native frame exceeds tracked stack", "result extent");
	} else if (which == RECORD_STACK_VALUE) {
		ASSERT_EQ(err, -EINVAL, "missing stack bytes");
		ASSERT_HAS_SUBSTR(log, "native input size differs from ABI", "stack extent");
	} else if (which == RECORD_STACK_CONFLICT || which == RECORD_STACK_OVERFLOW) {
		ASSERT_EQ(err, which == RECORD_STACK_CONFLICT ? -EINVAL : -EOVERFLOW, "stack layout");
		ASSERT_HAS_SUBSTR(log, "invalid native ABI layout", "stack declaration");
	} else if (which == RECORD_EXTRA_FRAME) {
		ASSERT_EQ(err, -EINVAL, "conflicting frames");
		ASSERT_HAS_SUBSTR(log, "invalid native frame declaration", "duplicate frame");
	} else if (which >= RECORD_MIXED_TRUST && which <= RECORD_POINTER_MAX) {
		ASSERT_EQ(err, -EACCES, "conflicting tags");
		ASSERT_HAS_SUBSTR(log, "arg#1 has conflicting argument contracts", "task contract");
	} else if (which == RECORD_READONLY_TASK) {
		ASSERT_OK(err, "read-only task read");
	} else if (which == RECORD_FIELD_READ) {
		ASSERT_OK(err, "read-only field read");
		ASSERT_HAS_SUBSTR(log, "in caller context: callback argument", "field reader");
	} else if (which == RECORD_FORWARD_STORE) {
		ASSERT_EQ(err, -EACCES, "forwarded read-only store");
		ASSERT_HAS_SUBSTR(log, "write through a read-only BTF pointer", "forwarded permission");
	} else if (which == RECORD_READONLY_STORE || which == RECORD_CALLEE_STORE ||
		   which == RECORD_FIELD_STORE) {
		ASSERT_EQ(err, -EACCES, "read-only store");
		if (which != RECORD_READONLY_STORE)
			ASSERT_HAS_SUBSTR(log, "in caller context: callback argument", "callee");
		ASSERT_HAS_SUBSTR(log, "write through a read-only BTF pointer", "task permission");
	} else if (which >= RECORD_RESULT_INDEX && which <= RECORD_RESULT_TYPE) {
		ASSERT_EQ(err, -EACCES, "invalid result");
		ASSERT_HAS_SUBSTR(log, which == RECORD_RESULT_TYPE ?
				  "invalid argument result prototype" :
				  "invalid argument result declaration", "argument result");
	} else if (which >= RECORD_HOOK_ALIAS && which <= RECORD_USER_ALIAS) {
		ASSERT_EQ(err, -EACCES, "invalid alias");
		ASSERT_HAS_SUBSTR(log, "invalid argument result prototype", "alias type");
	} else if (which == RECORD_PERCPU_RESULT) {
		ASSERT_EQ(err, -EACCES, "percpu result");
		ASSERT_HAS_SUBSTR(log, "invalid nullable result contract", "typed result");
	} else if (which == RECORD_HOOK_RESULT) {
		ASSERT_EQ(err, -EACCES, "callback result");
		ASSERT_HAS_SUBSTR(log, "conflicting read-only result contract", "byte result");
	} else if (which >= RECORD_SCALAR_RESULT && which <= RECORD_USER_FIELD) {
		ASSERT_EQ(err, -EACCES, "invalid record layout");
		ASSERT_HAS_SUBSTR(log, "invalid read-only record result contract", "record result");
	} else if (bad_count) {
		ASSERT_EQ(err, -EACCES, "bad count");
		ASSERT_HAS_SUBSTR(log, "invalid count contract", "count contract");
	} else if (which == RECORD_SHIFTED) {
		ASSERT_EQ(err, -EACCES, "interior pointer");
		ASSERT_HAS_SUBSTR(log, "access beyond struct cfs_rq at off 8", "offset");
		ASSERT_HAS_SUBSTR(log, "unsatisfied argument contract for read_queue", "extent");
	} else if (which == RECORD_UPDATE || which == RECORD_ACCOUNT ||
		   which == RECORD_INSTALL || which == RECORD_WEIGHT ||
		   which == RECORD_WEIGHTED_TIME) {
		ASSERT_EQ(err, -EACCES, "unrequested update");
		ASSERT_HAS_SUBSTR(log, "write to non-allowlisted shared field", "field");
	} else if (which == RECORD_UNGUARDED) {
		ASSERT_EQ(err, -EACCES, "unguarded dequeue");
		ASSERT_HAS_SUBSTR(log, "unproven guarded entry pair", "guard");
	} else if (which == RECORD_FIXED_CPU) {
		ASSERT_EQ(err, -EACCES, "unrelated CPU");
		ASSERT_HAS_SUBSTR(log, "unproven guarded entry CPU", "owner");
	} else if (which == RECORD_QUEUE || which == RECORD_OPTIONAL_HOOK) {
		ASSERT_OK(err, "live runqueue");
		ASSERT_HAS_SUBSTR(log, "in caller context: callback argument", "callback proof");
	} else if (which == RECORD_HOOK_DATA) {
		ASSERT_EQ(err, -EACCES, "data as callback");
		ASSERT_HAS_SUBSTR(log, "unsatisfied argument contract for counted_hook arg#0",
				  "callback type");
	} else if (which == RECORD_PARTIAL) {
		ASSERT_EQ(err, -EACCES, "partial unlink");
		ASSERT_HAS_SUBSTR(log, "ptr_or_null", "nullable neighbor");
	} else if (which == RECORD_OBSERVE) {
		ASSERT_OK(err, "selected trace record");
	} else if (which == RECORD_INTERIOR) {
		ASSERT_EQ(err, -EACCES, "interior trace argument");
		ASSERT_HAS_SUBSTR(log, "unproven per-CPU trace member", "record base");
	} else if (which == RECORD_ROOT) {
		ASSERT_OK(err, "root scalar");
	} else if (which == RECORD_UNCHECKED) {
		ASSERT_EQ(err, -EACCES, "nullable root");
		ASSERT_HAS_SUBSTR(log, "ptr_or_null", "null check");
	} else if (which == RECORD_ADJACENT || which == RECORD_OTHER) {
		ASSERT_EQ(err, -EACCES, "unregistered read");
		ASSERT_HAS_SUBSTR(log, "outside verified rb_node object", "member boundary");
	} else {
		ASSERT_OK(err, "selected record");
		ASSERT_HAS_SUBSTR(log, "in caller context: resident member", "caller");
	}
out:
	test_global_func_record__destroy(skel);
}

static void subtest_scalar_output(bool safe)
{
	struct test_global_func_record *skel;
	struct bpf_program *prog;
	char log[65536] = {};
	int err;

	skel = test_global_func_record__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	bpf_program__set_autoload(skel->progs.set_next_task_fair, false);
	prog = skel->progs.scalar_output;
	bpf_program__set_autoload(prog, true);
	if (!ASSERT_OK(bpf_program__set_flags(prog, BPF_F_EBPFOS_COMPONENT), "component") ||
	    !ASSERT_OK(bpf_program__set_log_buf(prog, log, sizeof(log)), "log") ||
	    !ASSERT_OK(bpf_program__set_log_level(prog, 2), "log level"))
		goto out;
	if (safe && !ASSERT_OK(bpf_program__set_safety_policy(prog, BPF_POLICY_SAFE), "safe"))
		goto out;
	err = test_global_func_record__load(skel);
	if (safe) {
		ASSERT_ERR(err, "scalar output denied");
		ASSERT_HAS_SUBSTR(log, "invalid mem access 'scalar'", "scalar context");
	} else {
		ASSERT_OK(err, "livepatch scalar output");
	}
out:
	test_global_func_record__destroy(skel);
}

static void check_projection_at(const char *target, const char *name, bool safe, const char *reason)
{
	struct test_global_func_record *skel;
	struct bpf_program *prog;
	char log[65536] = {};
	int err;

	skel = test_global_func_record__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	prog = bpf_object__find_program_by_name(skel->obj, name);
	if (!ASSERT_OK_PTR(prog, name) ||
	    !ASSERT_OK(bpf_program__set_autoload(skel->progs.set_next_task_fair, false), "disable") ||
	    !ASSERT_OK(bpf_program__set_autoload(prog, true), "enable") ||
	    !ASSERT_OK(bpf_program__set_flags(prog, BPF_F_EBPFOS_COMPONENT), "component") ||
	    !ASSERT_OK(bpf_program__set_attach_target(prog, 0, target), "target") ||
	    !ASSERT_OK(bpf_program__set_log_buf(prog, log, sizeof(log)), "log") ||
	    !ASSERT_OK(bpf_program__set_log_level(prog, 2), "log level"))
		goto out;
	if (safe && !ASSERT_OK(bpf_program__set_safety_policy(prog, BPF_POLICY_SAFE), "safe"))
		goto out;

	err = test_global_func_record__load(skel);
	if (reason) {
		ASSERT_ERR(err, name);
		ASSERT_HAS_SUBSTR(log, reason, name);
	} else {
		ASSERT_OK(err, name);
	}
out:
	test_global_func_record__destroy(skel);
}

static void check_projection(const char *name, bool safe, const char *reason)
{
	check_projection_at("double_rq_lock", name, safe, reason);
}

static void check_kfunc(const char *name, bool safe, const char *reason)
{
	struct test_global_func_record *skel;
	struct bpf_program *prog;
	char log[65536] = {};
	int err;

	skel = test_global_func_record__open();
	if (!ASSERT_OK_PTR(skel, "open"))
		return;
	prog = bpf_object__find_program_by_name(skel->obj, name);
	if (!ASSERT_OK_PTR(prog, name) ||
	    !ASSERT_OK(bpf_program__set_autoload(skel->progs.set_next_task_fair, false), "disable") ||
	    !ASSERT_OK(bpf_program__set_autoload(prog, true), "enable") ||
	    !ASSERT_OK(bpf_program__set_flags(prog, BPF_F_EBPFOS_COMPONENT | BPF_F_SLEEPABLE),
		       "component") ||
	    !ASSERT_OK(bpf_program__set_attach_target(prog, 0, "double_rq_lock"), "target") ||
	    !ASSERT_OK(bpf_program__set_log_buf(prog, log, sizeof(log)), "log") ||
	    !ASSERT_OK(bpf_program__set_log_level(prog, 2), "log level"))
		goto out;
	if (safe && !ASSERT_OK(bpf_program__set_safety_policy(prog, BPF_POLICY_SAFE), "safe"))
		goto out;
	err = test_global_func_record__load(skel);
	if (reason) {
		ASSERT_ERR(err, name);
		ASSERT_HAS_SUBSTR(log, reason, name);
	} else {
		ASSERT_OK(err, name);
	}
out:
	test_global_func_record__destroy(skel);
}

static void subtest_address_projections(bool safe)
{
	const char *nullable = safe ? "invalid mem access 'rdonly_mem_or_null'" :
				      "invalid mem access 'mem_or_null'";
	static const struct {
		const char *name, *read, *denial;
		bool livepatch_ok;
	} cases[] = {
		{ "mixed_spill", "mixed_spill_read", "invalid size of register spill", true },
		{ "word_spill", "word_spill_read", "invalid size of register spill" },
		{ "word_alu", "word_alu_read", "32-bit pointer arithmetic prohibited" },
		{ "variable_mask", "variable_mask_read", "bitwise operator |= on pointer prohibited" },
		{ "address_product", "address_product_read", "pointer arithmetic with *= operator prohibited" },
		{ "address_shift", "address_shift_read", "pointer arithmetic with >>= operator prohibited" },
		{ "address_sum", "address_sum_read", "register with unbounded min value" },
		{ "reverse_sum", "reverse_sum_read", "register with unbounded min value" },
		{ "address_delta", "address_delta_read", "pointer and 536870912 is not allowed" },
		{ "negative_offset", "negative_offset_read", "pointer and -536870912 is not allowed" },
		{ "address_union", "address_union_read", "pointer |= pointer prohibited" },
		{ "two_addresses", "two_addresses_read", "pointer += pointer prohibited" },
		{ "reverse_delta", "reverse_delta_read", "tried to subtract pointer from scalar" },
	};

	check_projection("input_address", safe, safe ? "safe policy:" : NULL);
	check_projection("input_address_store", safe, safe ? "safe policy:" : NULL);
	check_projection("typed_last", safe, safe ? "trusted_ptr_or_null_" : NULL);
	check_projection("typed_cross", safe, "trusted_ptr_or_null_");
	check_projection("typed_other", safe, safe ? "safe policy:" : "trusted_ptr_or_null_");
	check_projection("typed_adjust", safe, "trusted_ptr_or_null_");
	check_projection("typed_store", safe, safe ? "trusted_ptr_or_null_" : NULL);
	check_projection("typed_before_load", safe, safe ? "access outside verified rq object" : NULL);
	check_projection("typed_before_store", safe, safe ? "access outside verified rq object" : NULL);
	check_projection("typed_past_store", safe,
			 safe ? "access outside verified rq object" : NULL);
	check_projection("typed_past_atomic", safe,
			 safe ? "access outside verified rq object" : NULL);
	check_projection("typed_past_fetch", safe,
			 safe ? "access outside verified rq object" : NULL);
	check_projection("typed_past_null_store", safe,
			 safe ? "trusted_ptr_or_null_" : NULL);
	check_projection("typed_index_read", safe,
			 safe ? "access outside verified rq object" : NULL);
	check_projection("typed_index_store", safe,
			 safe ? "access outside verified rq object" : NULL);
	check_projection("typed_index_wide", safe,
			 safe ? "access outside verified rq object" : NULL);
	check_projection("typed_atomic_displaced", safe,
			 safe ? "misaligned access" : NULL);
	check_projection("typed_before_null_store", safe, "trusted_ptr_or_null_");
	check_projection("typed_atomic", safe, "trusted_ptr_or_null_");
	check_projection("typed_chain", safe, safe ? "trusted_ptr_or_null_" :
			 "R2 invalid mem access 'scalar'");
	check_projection("typed_guard", safe, safe ? "pointer |= pointer prohibited" : NULL);
	check_projection("typed_merge_first", safe, safe ? "pointer |= pointer prohibited" :
			 "R1 invalid mem access 'trusted_ptr_or_null_'");
	check_projection("typed_merge_last", safe, "R1 invalid mem access 'trusted_ptr_or_null_'");
	check_projection("typed_sum_spill", safe, safe ? "pointer += pointer prohibited" :
			 "R2 invalid mem access 'trusted_ptr_or_null_'");
	check_projection("typed_spill_guard", safe, NULL);
	check_projection("typed_sum_guard", safe, safe ? "pointer += pointer prohibited" : NULL);
	check_projection("typed_sum_other", safe, safe ? "pointer += pointer prohibited" :
			 "R2 invalid mem access 'trusted_ptr_or_null_'");
	check_projection_at("fput", "inode_last", safe, safe ? "trusted_ptr_or_null_" : NULL);
	check_projection_at("fput", "inode_cross", safe,
			    safe ? "trusted_ptr_or_null_" : NULL);
	check_projection_at("fput", "inode_store", safe,
			    safe ? "trusted_ptr_or_null_" : NULL);
	check_projection_at("fput", "inode_atomic", safe, "trusted_ptr_or_null_");
	check_projection_at("fput", "inode_first", safe,
			    safe ? "trusted_ptr_or_null_" : NULL);
	check_projection_at("fput", "inode_last_path", safe,
			    safe ? "trusted_ptr_or_null_" : NULL);
	check_projection_at("fput", "sb_magic", safe, safe ? "trusted_ptr_or_null_" : NULL);
	check_projection_at("fput", "sb_partial", safe, safe ? "trusted_ptr_or_null_" :
			    "R2 invalid mem access 'scalar'");
	check_projection_at("fput", "sb_store", safe, safe ? "trusted_ptr_or_null_" :
			    "R2 invalid mem access 'scalar'");
	check_projection_at("fput", "sb_reuse", safe, safe ? "trusted_ptr_or_null_" :
			    "R2 invalid mem access 'scalar'");
	check_projection_at("fput", "sb_skip", safe, safe ? "trusted_ptr_or_null_" :
			    "R2 invalid mem access 'scalar'");
	check_projection_at("fput", "sb_bdev", safe, safe ? "trusted_ptr_or_null_" : NULL);
	check_projection_at("fput", "sb_bdev_half", safe, safe ? "trusted_ptr_or_null_" :
			    "invalid mem access 'scalar'");
	check_projection_at("fput", "sb_bdev_reuse", safe, safe ? "trusted_ptr_or_null_" : NULL);
	check_projection_at("fput", "sb_bdev_store", safe, safe ? "trusted_ptr_or_null_" : NULL);
	check_projection("node_last", safe, safe ? "invalid mem access 'ptr_or_null_'" : NULL);
	check_projection("node_cross", safe,
			 safe ? "invalid mem access 'ptr_or_null_'" : NULL);
	check_projection("node_chain", safe, safe ? "invalid mem access 'ptr_or_null_'" : NULL);
	check_projection("node_store", safe,
			 safe ? "invalid mem access 'ptr_or_null_'" : NULL);
	check_projection("static_branch_good", safe, safe ? "" : NULL);
	check_projection("static_branch_bit", safe,
			 safe ? "" : "program of this type cannot use helper bpf_unspec");
	check_projection("static_branch_off", safe,
			 safe ? "" : "program of this type cannot use helper bpf_unspec");
	check_projection("address_percpu", safe,
			 safe ? "expected=percpu_ptr_" : NULL);
	check_projection("probe_percpu_fixed", safe, NULL);
	check_projection("probe_percpu_past", safe,
			 safe ? "safe policy: access outside verified __percpu_layout object" :
				"invalid mem access 'ptr_or_null_'");
	check_projection("leader_unguarded", safe, "invalid mem access 'rcu_ptr_or_null_'");
	check_projection("leader_guarded", safe, NULL);
	check_projection("leader_reload", safe, "invalid mem access 'rcu_ptr_or_null_'");
	check_projection("probe_field", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_alias", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_copy", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_guard_copy", safe, NULL);
	check_projection("probe_guard_other", safe,
			 safe ? "R2 invalid mem access 'untrusted_ptr_or_null_'" : NULL);
	check_projection("probe_join_checked", safe, NULL);
	check_projection("probe_join_first", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_join_last", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_adjusted", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_sub_indexed", safe, "untrusted_ptr_or_null_");
	check_projection("probe_sub_const", safe, "untrusted_ptr_or_null_");
	check_projection("probe_adjust_first", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_adjust_last", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_far_first", safe,
			 safe ? "R1 pointer arithmetic on untrusted_ptr_or_null_ prohibited" :
				"R1 invalid mem access 'untrusted_ptr_or_null_'");
	check_projection("probe_far_last", safe, "R1 invalid mem access 'untrusted_ptr_or_null_'");
	check_projection("probe_copy_store", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_store", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_atomic", safe, "untrusted_ptr_or_null_");
	check_projection("probe_then_store", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_as_ptr", safe, safe ? "untrusted_ptr_or_null_" :
			 "invalid mem access 'scalar'");
	check_projection("probe_before", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_acquire", safe, "invalid mem access 'untrusted_ptr_or_null_'");
	check_projection("probe_percpu", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_percpu_index", safe, safe ? "untrusted_ptr_or_null_" :
			 "expected=percpu_ptr_");
	check_projection("probe_last", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_cross", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_past", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_index_ptr", safe, safe ? "untrusted_ptr_or_null_" :
			 "invalid mem access 'scalar'");
	check_projection("probe_negative_ptr", safe, safe ? "untrusted_ptr_or_null_" :
			 "invalid mem access 'scalar'");
	check_projection("probe_index_first", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_index_last", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("probe_global", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("global_partial", safe, "invalid mem access 'scalar'");
	check_projection("global_chain", safe, safe ? "untrusted_ptr_or_null_" :
			 "invalid mem access 'scalar'");
	check_projection("global_adjust", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("global_nullable", safe,
			 safe ? "invalid mem access 'untrusted_ptr_or_null_'" : NULL);
	check_projection("global_nullable_adjust", safe,
			 safe ? "pointer arithmetic on untrusted_ptr_or_null_ prohibited" : NULL);
	check_projection("global_nullable_last", safe,
			 safe ? "invalid mem access 'untrusted_ptr_or_null_'" : NULL);
	check_projection("global_store", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("global_last", safe, safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("global_cross", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("global_past", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("cpu_sum", safe, safe ? "register with unbounded min value" : NULL);
	check_projection("cpu_wrong_field", safe, safe ? "register with unbounded min value" :
			 "invalid mem access 'scalar'");
	check_projection("cpu_reverse", safe, safe ? "register with unbounded min value" : NULL);
	check_projection("cpu_narrow", safe, safe ? "access outside verified __percpu_layout object" :
			 "invalid variable offset");
	check_projection("cpu_modified", safe, safe ? "register with unbounded min value" :
			 "invalid mem access 'scalar'");
	check_projection("cpu_reused", safe, safe ? "register with unbounded min value" :
			 "invalid mem access 'scalar'");
	check_projection("cpu_last_byte", safe, safe ? "register with unbounded min value" : NULL);
	check_projection("cpu_one_past", safe, safe ? "register with unbounded min value" :
			 "invalid mem access 'scalar'");
	check_projection("cpu_join_load", safe, safe ? "register with unbounded min value" : NULL);
	check_projection("cpu_join_add", safe, safe ? "register with unbounded min value" :
			 "invalid mem access 'scalar'");
	check_projection("cpu_delayed", safe, safe ? "register with unbounded min value" : NULL);
	check_projection("cpu_test_sum", safe, safe ? "register with unbounded min value" : NULL);
	check_projection("cpu_overwrite", safe, safe ? "register with unbounded min value" :
			 "invalid mem access 'scalar'");
	check_projection("cpu_reload", safe, safe ? "access outside native stack region" :
			 "invalid mem access 'scalar'");
	check_projection("cpu_stack_copy", safe, safe ? "access outside native stack region" : NULL);
	check_projection("cpu_spill_offset", safe, safe ? "access outside native stack region" :
			 "invalid mem access 'scalar'");
	check_projection("callx_unreadable", safe, "R6 !read_ok");
	check_projection("callx_unknown_result", safe, safe ? "verified -> unverified" :
			 "R0 invalid mem access 'scalar'");
	check_projection("cpu_mask_four", safe, safe ? "register with unbounded min value" : NULL);
	check_projection("cpu_mask_eight", safe,
			 safe ? "register with unbounded min value" : NULL);
	check_projection("cpu_index_last", safe, safe ? "verified -> unverified" : NULL);
	check_projection("cpu_index_past", safe, safe ? "verified -> unverified" : NULL);
	check_projection("cpu_index_before", safe, safe ? "verified -> unverified" : NULL);
	check_projection("cpu_index_unaligned", safe, safe ? "verified -> unverified" : NULL);
	check_projection("cpu_index_scaled", safe, safe ? "verified -> unverified" : NULL);
	check_projection("cpu_index_negative", safe, safe ? "verified -> unverified" :
			 "invalid mem access 'scalar'");
	check_projection("array_byte", safe, safe ? "invalid variable offset" : NULL);
	check_projection("array_zero", safe, safe ? "invalid variable offset" : NULL);
	check_projection("array_tail", safe, safe ? "invalid variable offset" : NULL);
	check_projection("array_tail_past", safe, safe ? "invalid variable offset" : NULL);
	check_projection("array_past", safe, safe ? "invalid variable offset" : NULL);
	check_projection("array_before", safe, "invalid variable offset");
	check_projection("array_after", safe, safe ? "invalid variable offset" : NULL);
	check_projection("array_wide", safe, safe ? "invalid variable offset" : NULL);
	check_projection("array_record", safe, safe ? "invalid variable offset" : NULL);
	check_projection("array_pointer", safe, "invalid variable offset");
	check_projection("array_shift_first", safe, safe ? "invalid variable offset" : NULL);
	check_projection("array_shift_last", safe, safe ? "invalid variable offset" : NULL);
	check_projection("join_imm", safe, safe ? "write to non-allowlisted shared field" : NULL);
	check_projection("join_reg", safe, safe ? "write to non-allowlisted shared field" : NULL);
	check_projection("join_nullable", safe,
			 safe ? "invalid mem access 'trusted_ptr_or_null_'" : NULL);
	check_projection("join_nullable_reg", safe,
			 safe ? "write to non-allowlisted shared field" : NULL);
	check_projection("nullable_union", safe, safe ? "pointer |= pointer prohibited" :
			 "invalid mem access 'trusted_ptr_or_null_'");
	check_projection("store_pointer", safe, safe ? "cannot write into rdonly_mem" : NULL);
	check_projection("mixed_mem_store", safe, safe ? "cannot write into rdonly_mem" : NULL);
	check_projection("mem_past_store", safe,
			 safe ? "R2 cannot write into rdonly_mem" : NULL);
	check_projection("mem_wide_store", safe,
			 safe ? "R2 cannot write into rdonly_mem" : NULL);
	check_projection("mem_scaled_store", safe,
			 safe ? "R2 cannot write into rdonly_mem" : NULL);
	check_projection("mixed_mem_load", safe, NULL);
	check_projection("store_scalar", safe, safe ? "cannot write into rdonly_mem" :
			 "R3 invalid mem access 'scalar'");
	check_projection("word_source_add", safe, safe ? "R1 invalid mem access 'scalar'" : NULL);
	check_projection("word_source_sub", safe, "R1 invalid mem access 'scalar'");
	check_projection("word_source_add32", safe, "R1 invalid mem access 'scalar'");
	check_projection("narrow_source_add", safe, "R1 invalid mem access 'scalar'");
	check_projection("word_both_paths", safe, safe ? "R1 invalid mem access 'scalar'" : NULL);
	check_projection("word_trunc_first", safe, "R1 invalid mem access 'scalar'");
	check_projection("word_trunc_last", safe, "R1 invalid mem access 'scalar'");
	check_kfunc("kfunc_untrusted_ok", safe,
		    safe ? "must be referenced or trusted" : NULL);
	check_projection("untrusted_checked_add", safe, NULL);
	check_projection("untrusted_checked_add_id", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_kfunc("kfunc_untrusted_null", safe, "must be referenced or trusted");
	check_kfunc("kfunc_untrusted_oob", safe, "must be referenced or trusted");
	check_kfunc("kfunc_untrusted_release", safe, "must be referenced or trusted");
	check_projection("kfunc_sleepable_livepatch", safe,
			 safe ? "program must be sleepable" : NULL);
	check_projection("intact_spill", safe, NULL);
	check_projection("sum_bounded", safe, safe ? "be out of bounds" : NULL);
	check_projection("sum_bounded_read", safe, safe ? "be out of bounds" : NULL);
	check_projection("sum_nullable", safe,
			 safe ? "trusted_ptr_or_null_" : "invalid mem access 'scalar'");
	check_projection("sum_nullable_inplace", safe,
			 safe ? "trusted_ptr_or_null_" : "invalid mem access 'scalar'");
	check_projection("sum_unbounded", safe,
			 safe ? "register with unbounded min value" :
				"invalid mem access 'scalar'");
	check_projection("sum_percpu", safe,
			 safe ? "be out of bounds" : NULL);
	check_projection("sum_scalar_ptr", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("sum_scalar_ptr_id", safe,
			 safe ? "untrusted_ptr_or_null_" : NULL);
	check_projection("stack_or_object", safe, safe ? "same insn cannot be used" : NULL);
	check_projection("map_first", safe, safe ? "same insn cannot be used" : NULL);
	check_projection("map_last", safe, safe ? "same insn cannot be used" : NULL);
	check_projection("map_field_first", safe, safe ? "same insn cannot be used" : NULL);
	check_projection("map_field_last", safe, safe ? "same insn cannot be used" : NULL);
	check_projection("map_nullable_first", safe, safe ? "untrusted_ptr_or_null_" :
			 "same insn cannot be used");
	check_projection("map_nullable_last", safe, safe ? "untrusted_ptr_or_null_" :
			 "same insn cannot be used");
	check_projection("map_past", safe, "invalid access to map value");
	check_projection("map_cross", safe, "invalid access to map value");
	check_projection("map_record_range", safe,
			 safe ? "access outside verified rq object" : NULL);
	check_projection("map_record_word", safe, safe ? "access outside verified rq object" :
			 "R0 invalid mem access 'scalar'");
	check_projection("map_store", safe, safe ? "write to non-allowlisted shared field" :
			 "same insn cannot be used");
	check_projection("object_or_stack", safe, safe ? "write to non-allowlisted shared field" : NULL);
	check_projection("object_or_oob", safe, "invalid read from stack R2 off=0 size=4");
	check_projection("stack_or_nullable", safe,
			 safe ? "invalid mem access 'trusted_ptr_or_null_'" : NULL);
	check_projection("input_last", safe, safe ? nullable : NULL);
	check_projection("input_copy", safe, safe ? nullable : NULL);
	check_projection("input_before", safe, nullable);
	check_projection("input_cross", safe, safe ? nullable : NULL);
	check_projection("input_past", safe, safe ? nullable : NULL);
	check_projection("input_adjusted", safe, safe ? "pointer arithmetic on rdonly_mem_or_null" : NULL);
	check_projection("input_shift", safe,
			 safe ? "pointer arithmetic on rdonly_mem_or_null" : NULL);
	check_projection("input_oversized", safe, safe ? "exceeds resident record extent" : nullable);
	check_projection("input_store", safe,
			 safe ? "R1 invalid mem access 'rdonly_mem_or_null'" : NULL);
	check_projection("input_store_past", safe, safe ? "R1 invalid mem access 'rdonly_mem_or_null'" : NULL);
	check_projection("input_store_index", safe, safe ? nullable : NULL);
	check_projection("input_alias_store", safe,
			 safe ? "R1 invalid mem access 'rdonly_mem_or_null'" : NULL);
	check_projection("input_atomic", safe, safe ? "R1 invalid mem access 'rdonly_mem_or_null'" :
			 "R1 invalid mem access 'mem_or_null'");
	check_projection("input_deref", safe, safe ? nullable : "R2 invalid mem access 'scalar'");
	check_projection("input_user", safe, safe ? "safe policy: arg#0 address space differs" :
			 "R1 invalid mem access 'user_mem_or_null'");
	check_projection("input_percpu", safe, safe ? "safe policy: arg#0 address space differs" :
			 "R1 invalid mem access 'percpu_mem_or_null'");
	check_projection("input_ref", safe, "invalid access to memory, mem_size=8 off=8 size=4");
	for (int i = 0; i < ARRAY_SIZE(cases); i++) {
		check_projection(cases[i].name, safe, safe ? cases[i].denial : NULL);
		check_projection(cases[i].read, safe,
				 safe ? cases[i].denial :
				 (cases[i].livepatch_ok ? NULL : "invalid mem access 'scalar'"));
	}
}

void test_test_global_funcs(void)
{
	RUN_TESTS(test_global_func1);
	RUN_TESTS(test_global_func2);
	RUN_TESTS(test_global_func3);
	RUN_TESTS(test_global_func4);
	RUN_TESTS(test_global_func5);
	RUN_TESTS(test_global_func6);
	RUN_TESTS(test_global_func7);
	RUN_TESTS(test_global_func8);
	RUN_TESTS(test_global_func9);
	RUN_TESTS(test_global_func10);
	RUN_TESTS(test_global_func11);
	RUN_TESTS(test_global_func12);
	RUN_TESTS(test_global_func13);
	RUN_TESTS(test_global_func14);
	RUN_TESTS(test_global_func15);
	RUN_TESTS(test_global_func16);
	RUN_TESTS(test_global_func17);
	RUN_TESTS(test_global_func_deep_stack);
	RUN_TESTS(test_global_func_ctx_args);

	if (test__start_subtest("safe_address_projections"))
		subtest_address_projections(true);
	if (test__start_subtest("livepatch_address_projections"))
		subtest_address_projections(false);
	if (test__start_subtest("safe_scalar_output"))
		subtest_scalar_output(true);
	if (test__start_subtest("livepatch_scalar_output"))
		subtest_scalar_output(false);
	if (test__start_subtest("bad_field_owner"))
		subtest_selected_record(RECORD_BAD_OWNER);
	if (test__start_subtest("bad_field_type"))
		subtest_selected_record(RECORD_BAD_TYPE);
	if (test__start_subtest("bad_field_span"))
		subtest_selected_record(RECORD_BAD_SPAN);
	if (test__start_subtest("bad_field_width"))
		subtest_selected_record(RECORD_BAD_WIDTH);
	if (test__start_subtest("split_pointer_request"))
		subtest_selected_record(RECORD_SPLIT_PTR);
	if (test__start_subtest("bitfield_request"))
		subtest_selected_record(RECORD_BITFIELD);
	if (test__start_subtest("callback_field_request"))
		subtest_selected_record(RECORD_CALLBACK);
	if (test__start_subtest("const_pointer_request"))
		subtest_selected_record(RECORD_CONST_SLOT);
	if (test__start_subtest("union_field_request"))
		subtest_selected_record(RECORD_UNION_FIELD);
	if (test__start_subtest("selected_record"))
		subtest_selected_record(RECORD_BASE);
	if (test__start_subtest("wide_boolean_input"))
		subtest_selected_record(RECORD_WIDE_BOOL);
	if (test__start_subtest("partial_integer_result"))
		subtest_selected_record(RECORD_PARTIAL_INT);
	if (test__start_subtest("promoted_character"))
		subtest_selected_record(RECORD_CHAR);
	if (test__start_subtest("wide_character"))
		subtest_selected_record(RECORD_CHAR_EXCESS);
	if (test__start_subtest("pointer_as_integer"))
		subtest_selected_record(RECORD_POINTER_WORD);
	if (test__start_subtest("signed_enum_input"))
		subtest_selected_record(RECORD_SIGNED_ENUM);
	if (test__start_subtest("unsigned_enum_input"))
		subtest_selected_record(RECORD_UNSIGNED_ENUM);
	if (test__start_subtest("pointer_as_enum"))
		subtest_selected_record(RECORD_POINTER_ENUM);
	if (test__start_subtest("narrow_entry_result"))
		subtest_selected_record(RECORD_NARROW_RESULT);
	if (test__start_subtest("resident_boolean_result"))
		subtest_selected_record(RECORD_RESIDENT_BOOL);
	if (test__start_subtest("resident_null_result"))
		subtest_selected_record(RECORD_RESIDENT_NULL);
	if (test__start_subtest("resident_integer_result"))
		subtest_selected_record(RECORD_RESIDENT_ADDRESS);
	if (test__start_subtest("undeclared_native_local"))
		subtest_selected_record(RECORD_LOCAL_SLOT);
	if (test__start_subtest("native_result_extent"))
		subtest_selected_record(RECORD_STACK_RESULT);
	if (test__start_subtest("bounded_wide_argument"))
		subtest_selected_record(RECORD_WIDE);
	if (test__start_subtest("excess_wide_argument"))
		subtest_selected_record(RECORD_WIDE_EXCESS);
	if (test__start_subtest("native_boolean_result"))
		subtest_selected_record(RECORD_BOOL_RESULT);
	if (test__start_subtest("wide_scalar_result"))
		subtest_selected_record(RECORD_WIDE_RESULT);
	if (test__start_subtest("wide_pointer_result"))
		subtest_selected_record(RECORD_POINTER_RESULT);
	if (test__start_subtest("native_stack_value"))
		subtest_selected_record(RECORD_STACK_VALUE);
	if (test__start_subtest("conflicting_stack_alignment"))
		subtest_selected_record(RECORD_STACK_CONFLICT);
	if (test__start_subtest("native_stack_extent_overflow"))
		subtest_selected_record(RECORD_STACK_OVERFLOW);
	if (test__start_subtest("conflicting_native_frames"))
		subtest_selected_record(RECORD_EXTRA_FRAME);
	if (test__start_subtest("conflicting_task_trust"))
		subtest_selected_record(RECORD_MIXED_TRUST);
	if (test__start_subtest("trusted_task_address"))
		subtest_selected_record(RECORD_ADDRESS);
	if (test__start_subtest("scalar_bound_on_task"))
		subtest_selected_record(RECORD_POINTER_MAX);
	if (test__start_subtest("read_only_trusted_task"))
		subtest_selected_record(RECORD_READONLY_TASK);
	if (test__start_subtest("store_to_forwarded_read_only_task"))
		subtest_selected_record(RECORD_FORWARD_STORE);
	if (test__start_subtest("store_to_read_only_task"))
		subtest_selected_record(RECORD_READONLY_STORE);
	if (test__start_subtest("store_to_read_only_callee_argument"))
		subtest_selected_record(RECORD_CALLEE_STORE);
	if (test__start_subtest("read_only_field_argument"))
		subtest_selected_record(RECORD_FIELD_READ);
	if (test__start_subtest("store_to_read_only_field_argument"))
		subtest_selected_record(RECORD_FIELD_STORE);
	if (test__start_subtest("overflow_result_index"))
		subtest_selected_record(RECORD_RESULT_INDEX);
	if (test__start_subtest("overflow_result_offset"))
		subtest_selected_record(RECORD_RESULT_OFFSET);
	if (test__start_subtest("trailing_result_newline"))
		subtest_selected_record(RECORD_RESULT_SUFFIX);
	if (test__start_subtest("conflicting_result_source"))
		subtest_selected_record(RECORD_SOURCE_CONFLICT);
	if (test__start_subtest("conflicting_result_offset"))
		subtest_selected_record(RECORD_OFFSET_CONFLICT);
	if (test__start_subtest("argument_result_on_integer"))
		subtest_selected_record(RECORD_RESULT_TYPE);
	if (test__start_subtest("record_pointer_on_integer"))
		subtest_selected_record(RECORD_SCALAR_RESULT);
	if (test__start_subtest("record_pointer_on_union"))
		subtest_selected_record(RECORD_UNION_RESULT);
	if (test__start_subtest("record_bytes_on_user_pointer"))
		subtest_selected_record(RECORD_USER_FIELD);
	if (test__start_subtest("bytes_on_callback_result"))
		subtest_selected_record(RECORD_HOOK_RESULT);
	if (test__start_subtest("data_argument_as_callback_result"))
		subtest_selected_record(RECORD_HOOK_ALIAS);
	if (test__start_subtest("callback_result_with_offset"))
		subtest_selected_record(RECORD_HOOK_OFFSET);
	if (test__start_subtest("argument_result_changes_address_space"))
		subtest_selected_record(RECORD_USER_ALIAS);
	if (test__start_subtest("percpu_as_permanent_result"))
		subtest_selected_record(RECORD_PERCPU_RESULT);
	if (test__start_subtest("data_as_callback"))
		subtest_selected_record(RECORD_HOOK_DATA);
	if (test__start_subtest("optional_callback"))
		subtest_selected_record(RECORD_OPTIONAL_HOOK);
	if (test__start_subtest("signed_callback_count"))
		subtest_selected_record(RECORD_SIGNED_COUNT);
	if (test__start_subtest("count_on_data_pointer"))
		subtest_selected_record(RECORD_DATA_COUNT);
	if (test__start_subtest("signed_buffer_size"))
		subtest_selected_record(RECORD_SIGNED_SPAN);
	if (test__start_subtest("size_on_callback"))
		subtest_selected_record(RECORD_HOOK_SPAN);
	if (test__start_subtest("size_on_user_pointer"))
		subtest_selected_record(RECORD_USER_SPAN);
	if (test__start_subtest("shifted_record"))
		subtest_selected_record(RECORD_SHIFTED);
	if (test__start_subtest("unrequested_update"))
		subtest_selected_record(RECORD_UPDATE);
	if (test__start_subtest("unrequested_entry_store"))
		subtest_selected_record(RECORD_ACCOUNT);
	if (test__start_subtest("unrequested_member_store"))
		subtest_selected_record(RECORD_INSTALL);
	if (test__start_subtest("unrequested_weight"))
		subtest_selected_record(RECORD_WEIGHT);
	if (test__start_subtest("unrequested_weighted_time"))
		subtest_selected_record(RECORD_WEIGHTED_TIME);
	if (test__start_subtest("unguarded_dequeue"))
		subtest_selected_record(RECORD_UNGUARDED);
	if (test__start_subtest("fixed_clock_cpu"))
		subtest_selected_record(RECORD_FIXED_CPU);
	if (test__start_subtest("selected_queue"))
		subtest_selected_record(RECORD_QUEUE);
	if (test__start_subtest("partial_unlink"))
		subtest_selected_record(RECORD_PARTIAL);
	if (test__start_subtest("selected_trace_record"))
		subtest_selected_record(RECORD_OBSERVE);
	if (test__start_subtest("interior_trace_argument"))
		subtest_selected_record(RECORD_INTERIOR);
	if (test__start_subtest("timeline_root"))
		subtest_selected_record(RECORD_ROOT);
	if (test__start_subtest("adjacent_word"))
		subtest_selected_record(RECORD_ADJACENT);
	if (test__start_subtest("other_slot"))
		subtest_selected_record(RECORD_OTHER);
	if (test__start_subtest("nullable_root"))
		subtest_selected_record(RECORD_UNCHECKED);
	if (test__start_subtest("ctx_arg_rewrite"))
		subtest_ctx_arg_rewrite();
}
