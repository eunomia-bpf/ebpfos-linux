// SPDX-License-Identifier: GPL-2.0
#define BPF_NO_KFUNC_PROTOTYPES
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#define READ_ONLY __attribute__((btf_decl_tag("arg:readonly")))
#define NATIVE __attribute__((btf_decl_tag("bpf:stack-args:0:0:0:16")))

struct __percpu_layout___local {
	struct rq runqueues;
	unsigned long cpu_current_top_of_stack;
	unsigned long this_cpu_off;
	struct pt_regs __perf_regs[4];
} __attribute__((preserve_access_index));

extern struct __percpu_layout___local __percpu_area __ksym;
extern int perf_swevent_get_recursion_context(void) __ksym;
const volatile unsigned int wide;
const volatile bool pointer_result;
const volatile bool shifted, update, root, adjacent, other, unchecked, account, install;
const volatile bool local_slot, queue, partial, observe, interior, weight, weighted_time, unguarded;
extern void __dequeue_entity(struct cfs_rq *q, struct sched_entity *se) __ksym __weak;
extern struct tracepoint __tracepoint_pelt_cfs_tp __ksym __weak;
extern void __do_trace_pelt_cfs_policy_tp(struct cfs_rq *q) __ksym __weak;

static __noinline NATIVE int private_queue(struct cfs_rq *q)
{
	if (weight)
		q->sum_weight -= q->nr_queued;
	if (weighted_time)
		q->sum_w_vruntime -= q->nr_queued;
	if (interior)
		q = (void *)q + 8;
	asm volatile("" : "+r"(q) :: "r1");
	if (__tracepoint_pelt_cfs_tp.key.key.enabled.counter > 0)
		__do_trace_pelt_cfs_policy_tp(q);
	return 0;
}

__noinline NATIVE int read_queue(struct cfs_rq *q __arg_nonnull)
{
	if (update)
		q->avg.load_avg += q->nr_queued;
	return q->nr_queued;
}

__noinline NATIVE int read_deadline(struct task_struct *p __arg_trusted READ_ONLY)
{
	if (update)
		p->se.vprot = p->se.deadline;
	return p->se.deadline;
}

__noinline NATIVE int counted_hook(int (*hook)(void), unsigned int count,
				   struct task_struct *p __arg_trusted READ_ONLY,
				   u64 *field __arg_nonnull READ_ONLY)
{
	if (update)
		*field = p->se.deadline;
	if (observe)
		return *field;
	if (account)
		p->se.vprot = p->se.deadline;
	return count && hook;
}

__noinline NATIVE int bounded_wide(unsigned __int128 value __attribute__((btf_decl_tag("arg:max:4"))))
{
	/* A two-word native return also supplies R3. */
	if (pointer_result)
		asm volatile("r3 = r10" ::: "r3");
	else
		asm volatile("r3 = 0" ::: "r3");
	return (int)value + (int)(value >> 64);
}

SEC("component/set_next_task_fair")
NATIVE int set_next_task_fair(struct rq *rq __arg_trusted __arg_nullable,
			      struct task_struct *p __arg_trusted, bool first)
{
	struct __percpu_layout___local *area;

	if (wide)
		return bounded_wide(((unsigned __int128)(wide - 1) << 64) | 3);
	if (queue)
		return rq->cpu + counted_hook(partial ? (void *)p : NULL, 0, p, &p->se.vprot);
	if (partial) {
		struct list_head *node = &p->se.group_node;

		if (p->on_rq == 1)
			node->next->prev = node->prev;
		return 0;
	}

	if (local_slot) {
		volatile int copy = first;

		return copy;
	}
	if (account && observe)
		return p->se.vprot + read_deadline(p);

	/* Keep the task live across the CPU selection. */
	asm volatile("" : "+r"(p) :: "r0", "r1", "r2", "r3", "r4", "r5", "memory");
	area = bpf_per_cpu_ptr(&__percpu_area, p->thread_info.cpu);
	if (!area)
		return 0;
	if (unguarded) {
		__dequeue_entity(&area->runqueues.cfs, &p->se);
		return 0;
	}
	if (observe || weight || weighted_time)
		return private_queue(&area->runqueues.cfs);
	if (install) {
		struct sched_entity **slot = &area->runqueues.cfs.curr;

		/* The per-CPU relocation may exceed a 16-bit store offset. */
		barrier_var(slot);
		*slot = &p->se;
		return 0;
	}
	if (account) {
		p->se.vprot = p->se.deadline;
		return 0;
	}
	if (root) {
		struct rb_root_cached *tree = &area->runqueues.cfs.tasks_timeline;
		struct rb_node *node = other ? tree->rb_leftmost : tree->rb_root.rb_node;
		struct sched_entity *se;

		if (!unchecked && !node)
			return 0;
		se = container_of(node, struct sched_entity, run_node);
		return adjacent ? se->max_slice : se->min_slice;
	}
	return read_queue((void *)&area->runqueues.cfs + (shifted ? 8 : 0));
}

extern u64 sched_clock_cpu(int cpu) __ksym __weak;

SEC("?component/update_rq_clock")
NATIVE int update_rq_clock(struct rq *rq __arg_trusted)
{
	/* CPU zero is in range but need not own this runqueue. */
	sched_clock_cpu(0);
	return 0;
}

SEC("?component/bpf_fexit_test_ret_ppfile")
NATIVE __u64 bpf_fexit_test_ret_ppfile(void)
{
	return pointer_result;
}

/* The caller declares a full word but the resident parameter is a char. */
extern int bpf_strchr(const char *s, int c) __weak __ksym;
extern struct fd fdget(unsigned int fd) __weak __ksym;

/* A callee's one-word integer record (struct fd) carries a kernel address
 * the caller masks and dereferences.
 */
SEC("?component/double_rq_lock")
NATIVE void word_record_return(struct rq *a, struct rq *b)
{
	struct fd f = fdget(0);
	struct file *file;

	if (!f.word)
		return;
	file = (struct file *)(f.word & ~3UL);
	asm volatile("" :: "r" (file->f_mode) : "memory");
}

SEC("?component/bpf_fentry_test1")
NATIVE int promoted_char(int value)
{
	return bpf_strchr("word", wide);
}

SEC("?component/bpf_fentry_test1")
NATIVE __u8 narrow_result(int value)
{
	return value;
}

SEC("?fentry/bpf_fentry_test9")
__attribute__((btf_decl_tag("ctx:scalar_rw:0:4")))
int scalar_output(__u64 *ctx)
{
	*(__u32 *)ctx[0] = 1;
	return 0;
}

/* STX must preserve the register it stores, even for a narrow store.
 * A full-width store of a scalar must not turn it into an address.
 */
SEC("?component/double_rq_lock")
NATIVE void store_pointer(struct rq *a __arg_trusted, __u64 *out __arg_nonnull READ_ONLY)
{
	asm volatile("*(u32 *)(r2 + 0) = r1; r0 = *(u32 *)(r1 + 0)"
		     ::: "r0", "memory");
}

SEC("?component/double_rq_lock")
NATIVE void store_scalar(struct rq *a __arg_trusted, __u64 *out __arg_nonnull READ_ONLY)
{
	asm volatile("r3 = *(u32 *)(r1 + 0); *(u64 *)(r2 + 0) = r3; r0 = *(u32 *)(r3 + 0)"
		     ::: "r0", "r3", "memory");
}

/* A livepatch component reaches the shared access through a typed record
 * pointer on one path and an untyped memory pointer on the other.
 */
SEC("?component/double_rq_lock")
NATIVE void mixed_mem_store(struct rq *a __arg_trusted, __u64 *b __arg_nonnull READ_ONLY)
{
	asm volatile("r4 = r2; r3 = *(u32 *)(r1 + 0); r2 = r1; "
		     "if r3 == 0 goto 1f; r2 = r4; "
		     "1: *(u32 *)(r2 + 0) = r3" ::: "r2", "r3", "r4", "memory");
}

/* A livepatch store through a writable memory pointer past the nominal extent. */
SEC("?component/double_rq_lock")
NATIVE void mem_past_store(struct rq *a __arg_trusted, __u64 *b __arg_nonnull)
{
	asm volatile("r3 = 1; *(u32 *)(r2 + 8) = r3" ::: "r2", "r3", "memory");
}

/* A livepatch store through a memory pointer at a 32-bit byte offset. */
SEC("?component/double_rq_lock")
NATIVE void mem_wide_store(struct rq *a __arg_trusted, __u64 *b __arg_nonnull)
{
	asm volatile("r3 = *(u32 *)(r2 + 0); r3 &= -1; r2 += r3; r3 = 1; "
		     "*(u32 *)(r2 + 0) = r3" ::: "r2", "r3", "memory");
}

/* Same shared access, loading: both pointer kinds read the same word. */
SEC("?component/double_rq_lock")
NATIVE void mixed_mem_load(struct rq *a __arg_trusted, __u64 *b __arg_nonnull READ_ONLY)
{
	asm volatile("r4 = r2; r3 = *(u32 *)(r1 + 0); r2 = r1; "
		     "if r3 == 0 goto 1f; r2 = r4; "
		     "1: r0 = *(u32 *)(r2 + 0)" ::: "r0", "r2", "r3", "r4", "memory");
}

/* Use the resident field offset even when it exceeds the LDX displacement. */
#define CPU_SUM_AT(name, field, ops)						\
	SEC("?component/double_rq_lock")					\
	NATIVE void name(struct rq *a, struct rq *b)				\
	{									\
		struct __percpu_layout___local *area = bpf_this_cpu_ptr(&__percpu_area); \
		unsigned long off = __builtin_preserve_field_info(area->field, 0); \
		unsigned long size = __builtin_preserve_type_info(*area, 1);	\
										\
		asm volatile("r2 = %[base]; r3 = %[area]; r3 += %[off]; " ops	\
			     "; r2 += %[off]; r0 = *(u64 *)(r2 + 0)"		\
			     :: [base] "r" (&__percpu_area), [area] "r" (area),	\
				[off] "r" (off), [size] "r" (size)		\
			     : "r0", "r2", "r3", "memory");			\
	}

#define CPU_SUM(name, ops) CPU_SUM_AT(name, this_cpu_off, ops)

CPU_SUM(cpu_sum, "r3 = *(u64 *)(r3 + 0); r2 += r3")
CPU_SUM_AT(cpu_wrong_field, cpu_current_top_of_stack, "r3 = *(u64 *)(r3 + 0); r2 += r3")
CPU_SUM(cpu_reverse, "r3 = *(u64 *)(r3 + 0); r3 += r2; r2 = r3")
CPU_SUM(cpu_narrow, "r3 = *(u32 *)(r3 + 0); r2 += r3")
CPU_SUM(cpu_modified, "r3 = *(u64 *)(r3 + 0); r3 += 1; r2 += r3")
CPU_SUM(cpu_reused, "r0 = r2; r3 = *(u64 *)(r3 + 0); r0 += r3; r2 += r3")

/* Both reads end at the same field. Only the template offset at the add differs. */
CPU_SUM(cpu_last_byte, "r2 += %[size]; r2 -= 1; r3 = *(u64 *)(r3 + 0); r2 += r3; "
		       "r2 += 1; r2 -= %[size]")
CPU_SUM(cpu_one_past, "r2 += %[size]; r3 = *(u64 *)(r3 + 0); r2 += r3; r2 -= %[size]")

/* A join before the load preserves its proof. A jump to the add skips it. */
CPU_SUM(cpu_join_load, "r0 = *(u64 *)(r3 + 0); if r0 == 0 goto +1; r0 = 0; "
		       "r0 = *(u64 *)(r3 + 0); r2 += r0")
CPU_SUM(cpu_join_add, "r0 = *(u64 *)(r3 + 0); if r0 == 0 goto +1; "
		      "r0 = *(u64 *)(r3 + 0); r2 += r0")
CPU_SUM(cpu_delayed, "r3 = *(u64 *)(r3 + 0); r0 = r3; r0 *= 8; r2 += r3")
CPU_SUM(cpu_overwrite, "r3 = *(u64 *)(r3 + 0); r0 = r3; r3 *= 8; r2 += r3")
CPU_SUM(cpu_reload, "r3 = *(u64 *)(r3 + 0); *(u64 *)(r10 -8) = r3; "
		    "r3 = *(u64 *)(r10 -8); r2 += r3")
CPU_SUM(cpu_stack_copy, "r0 = 1; r3 = *(u64 *)(r3 + 0); *(u32 *)(r10 -8) = r0; "
			"r0 = *(u32 *)(r10 -8); w0 &= 1; *(u32 *)(r10 -8) = r0; r2 += r3")
CPU_SUM(cpu_spill_offset, "r3 = *(u64 *)(r3 + 0); *(u64 *)(r10 -8) = r3; r2 += r3")

#undef CPU_SUM
#undef CPU_SUM_AT

/* Testing the sum must leave the original CPU displacement intact. */
SEC("?component/double_rq_lock")
NATIVE void cpu_test_sum(struct rq *a, struct rq *b)
{
	struct __percpu_layout___local *area = bpf_this_cpu_ptr(&__percpu_area);
	unsigned long off = __builtin_preserve_field_info(area->this_cpu_off, 0);

	if (!a)
		return;
	asm volatile("r2 = %[base]; r3 = %[area]; r3 += %[off]; "
		     "r3 = *(u64 *)(r3 + 0); r0 = r3; r0 += %[ptr]; "
		     "if r0 == 0 goto 1f; r2 += r3; r2 += %[off]; "
		     "r0 = *(u64 *)(r2 + 0); 1:"
		     :: [base] "r" (&__percpu_area), [area] "r" (area),
			[off] "r" (off), [ptr] "r" (a->idle)
		     : "r0", "r2", "r3", "memory");
}

/* Load only. Keep the signed failure path and the array endpoint distinct. */
#define CPU_ARRAY_FROM(name, input, check, delta)				\
	SEC("?component/double_rq_lock")						\
	NATIVE void name(struct rq *a, struct rq *b)				\
	{									\
		int index = (input);						\
		struct __percpu_layout___local *area = bpf_this_cpu_ptr(&__percpu_area); \
		unsigned long off = __builtin_preserve_field_info(area->this_cpu_off, 0); \
		unsigned long start = __builtin_preserve_field_info(area->__perf_regs, 0); \
										\
		asm volatile("r1 = %[index]; w1 = w1; " check				\
			     "r2 = %[base]; r3 = %[area]; r3 += %[off]; "	\
			     "r3 = *(u64 *)(r3 + 0); r1 *= %[stride]; r2 += r1; " \
			     "r2 += r3; r2 += %[start]; r2 += %[shift]; "	\
			     "*(u64 *)(r2 + 0) = 0; 1:"			\
			     :: [index] "r" (index), [base] "r" (&__percpu_area), \
				[area] "r" (area), [off] "r" (off), [start] "r" (start), \
				[stride] "i" (sizeof(struct pt_regs)),		\
				[shift] "i" (delta)				\
			     : "r1", "r2", "r3", "memory");			\
	}

/* A mask can prove the range without any resident call result. */
CPU_ARRAY_FROM(cpu_mask_four, a ? a->nr_running : 0, "w1 &= 3; ", sizeof(struct pt_regs) - 8)
CPU_ARRAY_FROM(cpu_mask_eight, a ? a->nr_running : 0, "w1 &= 7; ", sizeof(struct pt_regs) - 8)

#define CPU_ARRAY(name, check, delta)						\
	CPU_ARRAY_FROM(name, perf_swevent_get_recursion_context(), check, delta)
CPU_ARRAY(cpu_index_last, "if w1 s< 0 goto 1f; ", sizeof(struct pt_regs) - 8)
CPU_ARRAY(cpu_index_past, "if w1 s< 0 goto 1f; ", sizeof(struct pt_regs))
CPU_ARRAY(cpu_index_before, "if w1 s< 0 goto 1f; ", -8)
CPU_ARRAY(cpu_index_unaligned, "if w1 s< 0 goto 1f; ", 4)
CPU_ARRAY(cpu_index_scaled, "if w1 s< 0 goto 1f; w1 <<= 1; ", 0)
CPU_ARRAY(cpu_index_negative, "", 0)
#undef CPU_ARRAY
#undef CPU_ARRAY_FROM

/* Load only. Vary the store while retaining the same trusted owner. */
#define TASK_ARRAY(name, member, bits, store)					\
	SEC("?component/double_rq_lock")					\
	NATIVE void name(struct rq *a, struct rq *b)				\
	{									\
		asm volatile("call %[get]; r1 = *(u32 *)(r0 + %[pid]); "	\
			     "w1 &= %[mask]; r0 += r1; " store			\
			     :: [get] "i" (BPF_FUNC_get_current_task_btf),	\
				[pid] "i" (__builtin_offsetof(struct task_struct, pid)), \
				[mask] "i" (bits),				\
				[slot] "i" (__builtin_offsetof(struct task_struct, member)) \
			     : "r0", "r1", "r2", "r3", "r4", "r5", "memory"); \
	}

TASK_ARRAY(array_byte, comm, 15, "*(u8 *)(r0 + %[slot]) = r1")
TASK_ARRAY(array_zero, comm, 15, "*(u8 *)(r0 + %[slot]) = 0")
TASK_ARRAY(array_tail, comm, 7, "r0 += 8; *(u8 *)(r0 + %[slot]) = r1")
TASK_ARRAY(array_tail_past, comm, 7, "r0 += 9; *(u8 *)(r0 + %[slot]) = r1")
TASK_ARRAY(array_past, comm, 31, "*(u8 *)(r0 + %[slot]) = 0")
TASK_ARRAY(array_before, comm, 15, "r0 -= 1; *(u8 *)(r0 + %[slot]) = 0")
TASK_ARRAY(array_after, comm, 15, "r0 += 1; *(u8 *)(r0 + %[slot]) = 0")
TASK_ARRAY(array_wide, comm, 14, "*(u16 *)(r0 + %[slot]) = 0")
TASK_ARRAY(array_record, pid_links, 16, "*(u64 *)(r0 + %[slot]) = 0")
TASK_ARRAY(array_pointer, comm, 15, "*(u8 *)(r0 + %[slot]) = r0")
TASK_ARRAY(array_shift_first, comm, 15, "if w1 < 8 goto 1f; r0 += 1; "
				      "1: *(u8 *)(r0 + %[slot]) = 0")
TASK_ARRAY(array_shift_last, comm, 15, "if w1 >= 8 goto 1f; goto 2f; "
				     "1: r0 += 1; 2: *(u8 *)(r0 + %[slot]) = 0")
#undef TASK_ARRAY

/* Load only. Check both inputs before varying the load and ALU widths. */
#define WORD_SOURCE(name, width, op)						\
	SEC("?component/double_rq_lock")					\
	NATIVE void name(__u32 *index, __u64 *word)				\
	{									\
		asm volatile("if r1 == 0 goto 1f; if r2 == 0 goto 1f; "		\
			     "r1 = *(u32 *)(r1 + 0); r2 = *(" #width " *)(r2 + 0); " \
			     op "; r0 = *(u32 *)(r1 + 0); 1:"			\
			     ::: "r0", "r1", "r2", "memory");			\
	}

WORD_SOURCE(word_source_add, u64, "r1 += r2")
WORD_SOURCE(word_source_sub, u64, "r1 -= r2")
WORD_SOURCE(word_source_add32, u64, "w1 += w2")
WORD_SOURCE(narrow_source_add, u32, "r1 += r2")

/* Reach the same add with a truncated source on either branch. */
WORD_SOURCE(word_both_paths, u64, "if r1 == 1 goto +1; r2 += 8; r1 += r2")
WORD_SOURCE(word_trunc_first, u64, "if r1 == 1 goto +1; w2 = w2; r1 += r2")
WORD_SOURCE(word_trunc_last, u64, "if r1 == 1 goto +1; goto +1; w2 = w2; r1 += r2")

/* A typed entry probe requires the exact resident argument. */
#define TYPED_INPUT(name, type, ops)						\
	SEC("?component/double_rq_lock")						\
	NATIVE void name(type *a __arg_trusted __arg_nullable, struct rq *b)	\
	{										\
		asm volatile(ops :: [last] "i" (sizeof(struct rq) - 1)			\
			     : "r0", "r1", "r2", "memory");				\
	}

TYPED_INPUT(typed_last, struct rq, "r2 = r1; r2 = *(u8 *)(r2 + %[last])")
TYPED_INPUT(typed_cross, struct rq, "r0 = *(u16 *)(r1 + %[last])")
TYPED_INPUT(typed_other, struct task_struct, "r0 = *(u32 *)(r1 + 0)")
TYPED_INPUT(typed_adjust, struct rq, "r1 += 8; r0 = *(u32 *)(r1 - 8)")
TYPED_INPUT(typed_store, struct rq, "r2 = r1; r0 = *(u32 *)(r1 + 0); *(u32 *)(r2 + 0) = r0")
TYPED_INPUT(typed_atomic, struct rq, "r2 = 1; lock *(u32 *)(r1 + 0) += r2")
TYPED_INPUT(typed_chain, struct rq, "r2 = *(u64 *)(r1 + 0); r0 = *(u8 *)(r2 + 0)")
TYPED_INPUT(typed_guard, struct rq, "r2 = r1; r2 |= r1; if r1 == 0 goto +1; r0 = *(u32 *)(r1 + 0)")
/* Only one path retains the entry origin at the shared load. */
TYPED_INPUT(typed_merge_first, struct rq, "r0 = r1; if r2 == 0 goto +1; r0 |= r1; "
	    "r0 = *(u32 *)(r1 + 0)")
TYPED_INPUT(typed_merge_last, struct rq, "r0 = r1; if r2 == 0 goto +1; goto +1; r0 |= r1; "
	    "r0 = *(u32 *)(r1 + 0)")
/* A nullable loaded pointer keeps its bound at a negative displacement. */
SEC("?component/double_rq_lock")
NATIVE void typed_before_null_store(struct rq *a __arg_trusted __arg_nullable,
				  struct rq *b)
{
	asm volatile("r1 = *(u64 *)(r1 + %[idle]); *(u64 *)(r1 - 8) = 0"
		     :: [idle] "i" (__builtin_offsetof(struct rq, idle))
		     : "r0", "r1", "memory");
}
#undef TYPED_INPUT

/* After combining addresses, only a guard on the saved input proves
 * that the reloaded pointer is non-NULL.
 */
#define TYPED_SPILL(name, ops)							\
	SEC("?component/double_rq_lock")						\
	__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))				\
	void name(struct rq *a __arg_trusted __arg_nullable,				\
		  struct rq *b __arg_trusted __arg_nullable)				\
	{										\
		asm volatile("*(u64 *)(r10 - 8) = r2; " ops "; "				\
			     "r2 = *(u64 *)(r10 - 8); r0 = *(u32 *)(r2 + 0)"		\
			     ::: "r0", "r1", "r2", "memory");				\
	}

TYPED_SPILL(typed_sum_spill, "r1 += r2")
TYPED_SPILL(typed_spill_guard, "if r2 == 0 goto +2")
TYPED_SPILL(typed_sum_guard, "r0 = r1; r0 += r2; if r2 == 0 goto +2")
TYPED_SPILL(typed_sum_other, "r0 = r1; r0 += r2; if r1 == 0 goto +2")
#undef TYPED_SPILL

/* A trusted field can still be NULL. A probe must leave the alias nullable. */
#define INODE_PROBE(name, ops)							\
	SEC("?component/fput")							\
	NATIVE void name(struct file *file __arg_trusted)			\
	{									\
		asm volatile("r1 = *(u64 *)(r1 + %[inode]); " ops		\
			     :: [inode] "i" (__builtin_offsetof(struct file, f_inode)), \
				[sb] "i" (__builtin_offsetof(struct inode, i_sb)), \
				[magic] "i" (__builtin_offsetof(struct super_block, s_magic)), \
				[bdev] "i" (__builtin_offsetof(struct super_block, s_bdev)), \
				[sect] "i" (__builtin_offsetof(struct block_device, bd_start_sect)), \
				[last] "i" (sizeof(struct inode) - 1)		\
			     : "r0", "r1", "r2", "memory");			\
	}

INODE_PROBE(inode_last, "r0 = *(u8 *)(r1 + %[last])")
INODE_PROBE(inode_cross, "r0 = *(u16 *)(r1 + %[last])")
INODE_PROBE(inode_store, "r2 = r1; r0 = *(u32 *)(r1 + 0); *(u32 *)(r2 + 0) = r0")
INODE_PROBE(inode_atomic, "r2 = 1; lock *(u32 *)(r1 + 0) += r2")
INODE_PROBE(inode_first, "r2 = *(u32 *)(r1 + 0); if r2 == 0 goto +1; r1 += 8; "
			 "r0 = *(u8 *)(r1 + 0)")
INODE_PROBE(inode_last_path, "r2 = *(u32 *)(r1 + 0); if r2 == 0 goto +1; goto +1; "
			     "r1 += 8; r0 = *(u8 *)(r1 + 0)")
INODE_PROBE(sb_magic, "r1 = *(u64 *)(r1 + %[sb]); r0 = *(u64 *)(r1 + %[magic])")
INODE_PROBE(sb_partial, "r2 = *(u64 *)(r1 + %[sb]); r0 = *(u32 *)(r2 + %[magic])")
INODE_PROBE(sb_store, "r2 = *(u64 *)(r1 + %[sb]); *(u64 *)(r2 + %[magic]) = 0")
INODE_PROBE(sb_reuse, "r2 = *(u64 *)(r1 + %[sb]); r0 = *(u64 *)(r2 + %[magic]); "
		      "r0 = *(u64 *)(r2 + %[magic])")
INODE_PROBE(sb_skip, "r0 = *(u32 *)(r1 + 0); r2 = 0; if r0 == 0 goto +1; "
		     "r2 = *(u64 *)(r1 + %[sb]); "
		     "r0 = *(u64 *)(r2 + %[magic])")
INODE_PROBE(sb_bdev, "r2 = *(u64 *)(r1 + %[sb]); r3 = *(u64 *)(r2 + %[bdev]); "
		     "r0 = *(u64 *)(r3 + %[sect])")
INODE_PROBE(sb_bdev_half, "r2 = *(u64 *)(r1 + %[sb]); r3 = *(u32 *)(r2 + %[bdev]); "
			  "r0 = *(u32 *)(r3 + %[sect])")
INODE_PROBE(sb_bdev_reuse, "r2 = *(u64 *)(r1 + %[sb]); r3 = *(u64 *)(r2 + %[bdev]); "
			   "r0 = *(u64 *)(r3 + %[sect]); r0 = *(u64 *)(r3 + %[sect])")
INODE_PROBE(sb_bdev_store, "r2 = *(u64 *)(r1 + %[sb]); r3 = *(u64 *)(r2 + %[bdev]); "
			   "*(u64 *)(r3 + %[sect]) = 0")
#undef INODE_PROBE

/* A plain pointer field supplies the layout of one list node. */
extern struct task_struct init_task __ksym;

#define NODE_PROBE(name, ops)							\
	SEC("?component/double_rq_lock")					\
	NATIVE void name(struct rq *a, struct rq *b)				\
	{									\
		asm volatile("r1 = *(u64 *)(%[task] + %[next]); " ops		\
			     :: [task] "r" (&init_task),				\
				[next] "i" (__builtin_offsetof(struct task_struct, tasks.next)), \
				[last] "i" (sizeof(struct list_head) - 1)		\
			     : "r0", "r1", "r2", "memory");				\
	}

NODE_PROBE(node_last, "r0 = *(u8 *)(r1 + %[last])")
NODE_PROBE(node_cross, "r0 = *(u16 *)(r1 + %[last])")
NODE_PROBE(node_chain, "r2 = *(u64 *)(r1 + 0); r0 = *(u64 *)(r2 + 0)")
NODE_PROBE(node_store, "r2 = r1; r0 = *(u64 *)(r1 + 0); *(u64 *)(r2 + 0) = r0")
#undef NODE_PROBE

/* The read lock protects the lifetime, but the pointer still needs a guard. */
extern void bpf_rcu_read_lock(void) __ksym;
extern void bpf_rcu_read_unlock(void) __ksym;

#define LEADER_READ(name, guard)						\
	SEC("?component/double_rq_lock")					\
	NATIVE void name(struct rq *a, struct rq *b)				\
	{									\
		bpf_rcu_read_lock();						\
		asm volatile("r1 = *(u64 *)(%[task] + %[leader]); " guard		\
			     "r0 = *(u32 *)(r1 + %[pid])"				\
			     :: [task] "r" (&init_task),				\
				[leader] "i" (__builtin_offsetof(struct task_struct, group_leader)), \
				[pid] "i" (__builtin_offsetof(struct task_struct, pid)) \
			     : "r0", "r1", "r2", "memory");				\
		bpf_rcu_read_unlock();						\
	}

LEADER_READ(leader_unguarded, "")
LEADER_READ(leader_guarded, "r2 = r1; if r2 == 0 goto +1; ")
LEADER_READ(leader_reload, "r2 = *(u64 *)(%[task] + %[leader]); if r2 == 0 goto +1; ")
#undef LEADER_READ

/* A read of rq->idle must leave the nullable base unchanged. */
#define NULLABLE_READ(name, ops)							\
	SEC("?component/double_rq_lock")						\
	NATIVE void name(struct rq *a __arg_trusted, struct rq *b)			\
	{										\
		asm volatile("r1 = *(u64 *)(r1 + %[idle]); " ops			\
			     :: [idle] "i" (__builtin_offsetof(struct rq, idle)),	\
				[gl] "i" (__builtin_offsetof(struct task_struct, group_leader)),	\
				[pid] "i" (__builtin_offsetof(struct task_struct, pid)),	\
				[state] "i" (__builtin_offsetof(struct task_struct, __state)),	\
				[scp] "i" (__builtin_offsetof(struct task_struct, trc_reader_scp)), \
				[this_cpu] "i" (BPF_FUNC_this_cpu_ptr),			\
				[last] "i" (sizeof(struct task_struct) - 1),		\
				[end] "i" (sizeof(struct task_struct))			\
			     : "r0", "r1", "r2", "memory");				\
	}

NULLABLE_READ(probe_field, "r0 = *(u32 *)(r1 + %[state])")
NULLABLE_READ(probe_alias, "r1 = *(u64 *)(r1 + 0)")
NULLABLE_READ(probe_copy, "r2 = r1; r0 = *(u32 *)(r2 + %[state])")
NULLABLE_READ(probe_guard_copy, "r2 = r1; if r1 == 0 goto +1; r0 = *(u32 *)(r2 + %[state])")
NULLABLE_READ(probe_adjusted, "r1 += 8; r0 = *(u32 *)(r1 + 0)")
/* A scalar SUB displaces the nullable base without changing its var_off. */
NULLABLE_READ(probe_sub_indexed, "r2 = *(u32 *)(r1 + %[state]); r1 -= r2; "
	      "r0 = *(u32 *)(r1 + 0)")
NULLABLE_READ(probe_sub_const, "r1 -= 8; r0 = *(u32 *)(r1 + 0)")
NULLABLE_READ(probe_copy_store, "r2 = r1; r0 = *(u32 *)(r2 + %[state]); *(u32 *)(r1 + %[state]) = r0")
NULLABLE_READ(probe_store, "*(u32 *)(r1 + %[state]) = 1")
NULLABLE_READ(probe_atomic, "r2 = 1; lock *(u32 *)(r1 + %[state]) += r2")
NULLABLE_READ(probe_then_store, "r0 = *(u32 *)(r1 + %[state]); *(u32 *)(r1 + %[state]) = r0")
NULLABLE_READ(probe_as_ptr, "r2 = *(u64 *)(r1 + 0); r0 = *(u32 *)(r2 + 0)")
NULLABLE_READ(probe_before, "r0 = *(u32 *)(r1 - 4)")
/* load-acquire on a nullable record pointer is not a plain probe load */
NULLABLE_READ(probe_acquire, ".byte 0xdb,0x10,0,0, 0,1,0,0")
NULLABLE_READ(probe_percpu, "r2 = *(u64 *)(r1 + %[scp]); r1 = r2; "
	       "call %[this_cpu]; r0 = *(u32 *)(r0 + 0)")
NULLABLE_READ(probe_percpu_index, "r2 = *(u32 *)(r1 + %[state]); r1 += r2; "
	       "r2 = *(u64 *)(r1 + %[scp]); r1 = r2; "
	       "call %[this_cpu]; r0 = *(u32 *)(r0 + 0)")
NULLABLE_READ(probe_last, "r0 = *(u8 *)(r1 + %[last])")
NULLABLE_READ(probe_cross, "r0 = *(u16 *)(r1 + %[last])")
NULLABLE_READ(probe_past, "r0 = *(u8 *)(r1 + %[end])")
NULLABLE_READ(probe_index_ptr, "r2 = *(u32 *)(r1 + %[state]); r1 += r2; "
	       "r2 = *(u64 *)(r1 + %[gl]); r0 = *(u32 *)(r2 + %[pid])")
NULLABLE_READ(probe_negative_ptr, "r2 = *(u64 *)(r1 - 8); r0 = *(u32 *)(r2 + 0)")
#undef NULLABLE_READ

/* Reach one load with a guard on both paths, then on either path alone. */
#define PROBE_JOIN(name, branches)							\
	SEC("?component/double_rq_lock")						\
	NATIVE void name(struct rq *a __arg_trusted, struct rq *b)			\
	{										\
		asm volatile("r2 = *(u32 *)(r1 + %[count]); r1 = *(u64 *)(r1 + %[idle]); " \
			     branches "; r0 = *(u32 *)(r1 + %[state])"			\
			     :: [count] "i" (__builtin_offsetof(struct rq, nr_running)), \
				[idle] "i" (__builtin_offsetof(struct rq, idle)),	\
				[state] "i" (__builtin_offsetof(struct task_struct, __state)) \
			     : "r0", "r1", "r2", "memory");				\
	}

PROBE_JOIN(probe_join_checked, "if r2 == 0 goto +2; if r1 == 0 goto +3; "
			       "goto +1; if r1 == 0 goto +1")
PROBE_JOIN(probe_join_first, "if r2 == 0 goto +1; if r1 == 0 goto +1")
PROBE_JOIN(probe_join_last, "if r2 == 0 goto +1; goto +1; if r1 == 0 goto +1")
PROBE_JOIN(probe_adjust_first, "if r2 == 0 goto +1; r1 += 8")
PROBE_JOIN(probe_adjust_last, "if r2 == 0 goto +1; goto +1; r1 += 8")
PROBE_JOIN(probe_far_first, "if r2 == 0 goto +1; r1 += 32760")
PROBE_JOIN(probe_far_last, "if r2 == 0 goto +1; goto +1; r1 += 32760")
PROBE_JOIN(probe_index_first, "if r2 == 0 goto +1; r1 += r2")
PROBE_JOIN(probe_index_last, "if r2 == 0 goto +1; goto +1; r1 += r2")
#undef PROBE_JOIN

/* A guard on idle cannot establish that stop is non-NULL. */
SEC("?component/double_rq_lock")
NATIVE void probe_guard_other(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r2 = *(u64 *)(r1 + %[stop]); r1 = *(u64 *)(r1 + %[idle]); "
		     "if r1 == 0 goto +1; r0 = *(u32 *)(r2 + %[state])"
		     :: [stop] "i" (__builtin_offsetof(struct rq, stop)),
			[idle] "i" (__builtin_offsetof(struct rq, idle)),
			[state] "i" (__builtin_offsetof(struct task_struct, __state))
		     : "r0", "r1", "r2", "memory");
}

extern struct kobject *kernel_kobj __ksym;

#define GLOBAL_READ(name, width, ops)						\
	SEC("?component/double_rq_lock")					\
	NATIVE void name(struct rq *a, struct rq *b)				\
	{									\
		asm volatile("r1 = *(" #width " *)(%[cell] + 0); " ops		\
			     :: [cell] "r" (&kernel_kobj),			\
				[last] "i" (sizeof(struct kobject) - 1),	\
				[end] "i" (sizeof(struct kobject))		\
			     : "r0", "r1", "memory");				\
	}

GLOBAL_READ(probe_global, u64, "r1 = *(u64 *)(r1 + 0)")
GLOBAL_READ(global_partial, u32, "r0 = *(u64 *)(r1 + 0)")
GLOBAL_READ(global_chain, u64, "r1 = *(u64 *)(r1 + 0); r0 = *(u64 *)(r1 + 0)")
GLOBAL_READ(global_adjust, u64, "r1 += 8; r0 = *(u64 *)(r1 + 0)")
GLOBAL_READ(global_store, u64, "r0 = *(u64 *)(r1 + 0); *(u64 *)(r1 + 0) = r0")
GLOBAL_READ(global_last, u64, "r0 = *(u8 *)(r1 + %[last])")
GLOBAL_READ(global_cross, u64, "r0 = *(u16 *)(r1 + %[last])")
GLOBAL_READ(global_past, u64, "r0 = *(u8 *)(r1 + %[end])")
#undef GLOBAL_READ

/* A nullable record loaded from a vmlinux global, the caller's null check
 * already done: fixed reads inside the record are probe-safe. */
#define GLOBAL_NULLABLE(name, ops)						\
	SEC("?component/double_rq_lock")					\
	NATIVE void name(struct rq *a, struct rq *b)				\
	{									\
		asm volatile("r1 = *(u64 *)(%[cell] + 0); " ops		\
			     :: [cell] "r" (&kernel_kobj),			\
				[last] "i" (sizeof(struct kobject) - 1)		\
			     : "r0", "r1", "r2", "memory");			\
	}

GLOBAL_NULLABLE(global_nullable, "r0 = *(u32 *)(r1 + 0)")
GLOBAL_NULLABLE(global_nullable_adjust, "r1 += 8; r0 = *(u32 *)(r1 + 0)")
GLOBAL_NULLABLE(global_nullable_last, "r0 = *(u8 *)(r1 + %[last])")
#undef GLOBAL_NULLABLE

/* Load only. An indirect call must read its target, and the caller's
 * return type alone cannot give a result pointer authority.
 */
SEC("?component/double_rq_lock")
NATIVE void callx_unreadable(struct rq *a, struct rq *b)
{
	register void (*fn)(void) asm("r6");

	asm volatile("" : "=r"(fn));
	fn();
}

SEC("?component/double_rq_lock")
NATIVE void callx_unknown_result(struct rq *a, struct rq *b)
{
	struct rq *(*fn)(void) = (void *)a;

	asm volatile("" : "+r"(fn));
	asm volatile("r1 = *(u32 *)(%0 + 0);" :: "r"(fn()) : "r1");
}

/* Load only. Each pair differs by a single use of the result as a pointer. */
#define PROJECTION(name, ops)							\
	SEC("?component/double_rq_lock")					\
	__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))		\
	void name(struct rq *a __arg_trusted, struct rq *b __arg_trusted)	\
	{									\
		asm volatile(ops ::: "r0", "r1", "r2", "r3", "memory");	\
	}

#define PROJECTION_PAIR(name, ops)			\
	PROJECTION(name, ops)				\
	PROJECTION(name##_read, ops "; r0 = *(u32 *)(r1 + 0)")

SEC("?component/double_rq_lock")
__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))
void stack_or_nullable(struct rq *a __arg_trusted, struct rq *b __arg_trusted __arg_nullable)
{
	asm volatile("r3 = *(u32 *)(r1 + 0); if r3 == 0 goto +2; "
		     "r2 = r10; r2 += -4; *(u32 *)(r2 + 0) = r3"
		     ::: "r2", "r3", "memory");
}

/* The shared access sees both a local slot and a typed object. */
PROJECTION(stack_or_object, "*(u32 *)(r10 - 4) = 0; r3 = *(u32 *)(r1 + 0); "
			    "if r3 == 0 goto +2; r2 = r10; r2 += -4; r0 = *(u32 *)(r2 + 0)")
PROJECTION(object_or_stack, "r3 = *(u32 *)(r1 + 0); r2 = r10; r2 += -4; "
			    "if r3 == 0 goto +1; r2 = r1; *(u32 *)(r2 + 0) = r3")
PROJECTION(object_or_oob, "r3 = *(u32 *)(r1 + 0); r2 = r10; "
			  "if r3 == 0 goto +1; r2 = r1; r0 = *(u32 *)(r2 + 0)")

/* Exercise both visit orders and check each side against its own extent. */
volatile unsigned int map_word;

#define MAP_ACCESS(name, word, ops)						\
	SEC("?component/double_rq_lock")					\
	__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))		\
	void name(struct rq *a __arg_trusted, struct rq *b __arg_trusted)	\
	{									\
		asm volatile("r3 = *(u32 *)(r1 + 0); " ops			\
			     :: [table] "r" (&word), [end] "i" (sizeof(struct rq)), \
				[idle] "i" (__builtin_offsetof(struct rq, idle)) \
			     : "r0", "r1", "r2", "r3", "memory");		\
	}

#define MAP_LOAD(name, select) MAP_ACCESS(name, wide, select "; r0 = *(u32 *)(r2 + 0)")

MAP_LOAD(map_first, "if r3 == 0 goto +1; r2 = %[table]")
MAP_LOAD(map_last, "r2 = %[table]; if r3 == 0 goto +1; r2 = r1")
/* A checked field may share the load. The map path cannot supply its guard. */
MAP_LOAD(map_field_first, "r2 = *(u64 *)(r1 + %[idle]); if r2 == 0 goto +3; "
			  "if r3 == 0 goto +1; r2 = %[table]")
MAP_LOAD(map_field_last, "r1 = *(u64 *)(r1 + %[idle]); if r1 == 0 goto +4; "
			 "r2 = %[table]; if r3 == 0 goto +1; r2 = r1")
MAP_LOAD(map_nullable_first, "r2 = *(u64 *)(r1 + %[idle]); if r3 == 0 goto +1; r2 = %[table]")
MAP_LOAD(map_nullable_last, "r2 = %[table]; if r3 == 0 goto +1; r2 = *(u64 *)(r1 + %[idle])")
MAP_LOAD(map_past, "if r3 == 0 goto +2; r2 = %[table]; r2 += 256")
MAP_LOAD(map_cross, "r2 = %[table]; r2 += 256; if r3 == 0 goto +1; r2 = r1")
MAP_LOAD(map_record_range, "r0 = r3; r0 &= 1; r0 *= %[end]; r2 += r0; "
			   "if r3 != 0 goto +1; r2 = %[table]")
#undef MAP_LOAD

/* A scalar probe outside the record cannot supply a pointer. */
MAP_ACCESS(map_record_word, wide, "r2 += %[end]; if r3 == 0 goto +1; goto +1; r2 = %[table]; "
	   "r0 = *(u32 *)(r2 + 0); r0 = *(u32 *)(r0 + 0)")
MAP_ACCESS(map_store, map_word, "if r3 == 0 goto +1; r2 = %[table]; *(u32 *)(r2 + 0) = r3")
#undef MAP_ACCESS

struct oversized_window {
	struct rq rq;
	u64 extra;
};

#define INPUT_WINDOW(name, type, ops)						\
	SEC("?component/double_rq_lock")						\
	NATIVE void name(type *a, struct rq *b)					\
	{									\
		asm volatile(ops ::: "r0", "r1", "r2", "memory");		\
	}

INPUT_WINDOW(input_last, u64, "r0 = *(u32 *)(r1 + 4)")
INPUT_WINDOW(input_copy, struct rq, "r2 = r1; r2 = *(u64 *)(r2 + 0)")
INPUT_WINDOW(input_before, u64, "r0 = *(u32 *)(r1 - 4)")
INPUT_WINDOW(input_cross, u64, "r0 = *(u64 *)(r1 + 4)")
INPUT_WINDOW(input_past, u64, "r0 = *(u32 *)(r1 + 8)")
INPUT_WINDOW(input_adjusted, u64, "r1 += 8; r0 = *(u32 *)(r1 + 0)")
INPUT_WINDOW(input_oversized, struct oversized_window, "r0 = *(u32 *)(r1 + 0)")
INPUT_WINDOW(input_store, u64, "r0 = *(u32 *)(r1 + 0); *(u32 *)(r1 + 0) = r0")
INPUT_WINDOW(input_alias_store, u64, "r2 = r1; r0 = *(u32 *)(r1 + 0); *(u32 *)(r2 + 0) = r0")
INPUT_WINDOW(input_atomic, u64, "r2 = 1; lock *(u32 *)(r1 + 0) += r2")
INPUT_WINDOW(input_deref, u64, "r2 = *(u64 *)(r1 + 0); r0 = *(u32 *)(r2 + 0)")
INPUT_WINDOW(input_store_past, u64, "*(u32 *)(r1 + 8) = 1")
/* Load-acquire has no fault-handled fixup; a nullable window stays denied. */
INPUT_WINDOW(input_acquire, u64, ".byte 0xdb,0x10,0,0, 0,1,0,0")
#undef INPUT_WINDOW

#define INPUT_TAG(name, tag, ops)						\
	SEC("?component/double_rq_lock")						\
	NATIVE void name(u64 __attribute__((btf_type_tag(tag))) *a, struct rq *b)\
	{									\
		asm volatile(ops ::: "r0", "r1", "r2", "memory");		\
	}

INPUT_TAG(input_user, "user", "r0 = *(u32 *)(r1 + 8)")
INPUT_TAG(input_percpu, "percpu", "r0 = *(u32 *)(r1 + 8)")
#undef INPUT_TAG

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} ringbuf SEC(".maps");

SEC("?component/double_rq_lock")
NATIVE void input_ref(struct rq *a, struct rq *b)
{
	asm volatile("r1 = %[map]; r2 = 8; r3 = 0; call %[reserve]; "
		     "if r0 == 0 goto 1f; r1 = r0; r0 = *(u32 *)(r1 + 8); 1:"
		     :: [map] "r" (&ringbuf),
			[reserve] "i" (BPF_FUNC_ringbuf_reserve)
		     : "r0", "r1", "r2", "r3", "memory");
}

PROJECTION_PAIR(mixed_spill, "*(u64 *)(r10 - 8) = r1; *(u16 *)(r10 - 8) = r2; "
			    "r1 = *(u64 *)(r10 - 8)")
PROJECTION_PAIR(word_spill, "*(u32 *)(r10 - 4) = r1; r1 = *(u32 *)(r10 - 4)")
PROJECTION_PAIR(word_alu, "w1 += 1; *(u64 *)(r10 - 8) = r1; r1 = *(u64 *)(r10 - 8)")
PROJECTION_PAIR(variable_mask, "r3 = *(u32 *)(r2 + 0); r3 |= r1; r1 = r3")
PROJECTION_PAIR(address_product, "r1 *= 7")
PROJECTION_PAIR(address_shift, "r1 >>= 32")
PROJECTION_PAIR(address_sum, "r3 = r2; r3 -= r1; r1 += r3")
PROJECTION_PAIR(reverse_sum, "r3 = r2; r3 -= r1; r3 += r1; r1 = r3")
PROJECTION_PAIR(address_delta, "r1 -= 536870912")
PROJECTION_PAIR(negative_offset, "r1 += -536870912")
PROJECTION_PAIR(address_union, "r1 |= r2")
PROJECTION_PAIR(two_addresses, "r1 += r2")
PROJECTION_PAIR(reverse_delta, "r3 = 8; r3 -= r1; r1 = r3")
PROJECTION(intact_spill, "*(u64 *)(r10 - 8) = r1; r1 = *(u64 *)(r10 - 8); r0 = *(u32 *)(r1 + 0)")

/* A compiled definition reaches the containing record through a fixed
 * negative displacement; safe still requires the resident field view.
 */
PROJECTION(typed_before_load, "r0 = *(u32 *)(r1 - 8)")
PROJECTION(typed_before_store, "*(u32 *)(r1 - 8) = 0")

/* A livepatch atomic op may sit at a constant interior displacement. */
SEC("?component/double_rq_lock")
NATIVE void typed_atomic_displaced(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r1 += 1; r2 = 1; lock *(u32 *)(r1 + 0) += r2"
		     ::: "r1", "r2", "memory");
}

/* A bounded variable index into a record reads through a probe. */
SEC("?component/double_rq_lock")
__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))
void typed_index_read(struct rq *a __arg_trusted, struct rq *b __arg_trusted)
{
	asm volatile("r2 = *(u32 *)(r1 + 0); r2 &= 1; r2 *= %[end]; r1 += r2; "
		     "r0 = *(u32 *)(r1 + 0)"
		     :: [end] "i" (sizeof(struct rq)) : "r0", "r1", "r2", "memory");
}

/* A 32-bit index scaled by a stride keeps its lower bound at zero. */
SEC("?component/double_rq_lock")
__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))
void typed_index_wide(struct rq *a __arg_trusted, struct rq *b __arg_trusted)
{
	asm volatile("r2 = *(u32 *)(r1 + 0); r2 <<= 3; r1 += r2; "
		     "r0 = *(u32 *)(r1 + 0)"
		     :: : "r0", "r1", "r2", "memory");
}

/* A bounded variable index into a record writes as the native code did. */
SEC("?component/double_rq_lock")
__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))
void typed_index_store(struct rq *a __arg_trusted, struct rq *b __arg_trusted)
{
	asm volatile("r2 = *(u32 *)(r1 + 0); r2 &= 1; r2 *= %[end]; r1 += r2; "
		     "*(u32 *)(r1 + 0) = 0"
		     :: [end] "i" (sizeof(struct rq)) : "r1", "r2", "memory");
}

/* An atomic fetch's old value is a scalar, even past the named layout. */
SEC("?component/double_rq_lock")
__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))
void typed_past_fetch(struct rq *a __arg_trusted, struct rq *b __arg_trusted)
{
	asm volatile("r1 += %[end]; r2 = 1; r2 = atomic_fetch_add((u64 *)(r1 + 0), r2); "
		     "r0 = r2; r0 &= 1"
		     :: [end] "i" (sizeof(struct rq)) : "r0", "r1", "r2", "memory");
}

/* A fixed positive displacement past the named record reaches the containing
 * object's next field (the page after list_head). */
SEC("?component/double_rq_lock")
__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))
void typed_past_store(struct rq *a __arg_trusted, struct rq *b __arg_trusted)
{
	asm volatile("r1 += %[end]; *(u32 *)(r1 + 0) = 0"
		     :: [end] "i" (sizeof(struct rq)) : "r1", "memory");
}

SEC("?component/double_rq_lock")
__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))
void typed_past_atomic(struct rq *a __arg_trusted, struct rq *b __arg_trusted)
{
	asm volatile("r1 += %[end]; r2 = 1; lock *(u32 *)(r1 + 0) += r2"
		     :: [end] "i" (sizeof(struct rq)) : "r1", "r2", "memory");
}

SEC("?component/double_rq_lock")
__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))
void nullable_union(struct rq *a __arg_trusted __arg_nullable,
		    struct rq *b __arg_trusted __arg_nullable)
{
	asm volatile("r3 = r1; r3 |= r2; if r3 == 0 goto +1; r0 = *(u32 *)(r1 + 0)"
		     ::: "r0", "r3", "memory");
}

/* Reach one store with both trust qualifiers, in either visit order. */
#define JOIN_STORE(name, qualifier, store)					\
	SEC("?component/double_rq_lock")					\
	__attribute__((btf_decl_tag("bpf:stack-args:0:0:8:8")))		\
	void name(struct rq *a __arg_trusted, struct rq *b qualifier)		\
	{									\
		asm volatile("r3 = *(u32 *)(r1 + 0); if r3 == 0 goto +1; " store \
			     ::: "r1", "r2", "r3", "memory");			\
	}

JOIN_STORE(join_imm, __arg_untrusted, "r1 = r2; *(u32 *)(r1 + 0) = 1")
JOIN_STORE(join_reg, __arg_untrusted, "r2 = r1; *(u32 *)(r2 + 0) = r3")
JOIN_STORE(join_nullable, __arg_trusted __arg_nullable, "r1 = r2; *(u32 *)(r1 + 0) = 1")
JOIN_STORE(join_nullable_reg, __arg_trusted __arg_nullable, "r2 = r1; *(u32 *)(r2 + 0) = r3")




/* static_cpu_has(): .text jumps to .altinstr_aux, whose boot_cpu_data bit
 * selects one of two goto targets. Two records alter one field each.
 */
asm(".pushsection .bpf.native,\"a\",@progbits\n.balign 8\n"
    ".balign 8\n"
    ".byte 78,83,81,49,40,6,0,0,1,0,64,0,5,0,0,0,80,0,0,0,213,5,0,0,64,0,0,0,0,0,0,0,64,0,0,0,2,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0\n"
    ".byte 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,1,0,62,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 213,2,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,64,0,12,0,11,0,233,0,0,0,0,1,0,0,0,0,0,0,0,4,0,0\n"
    ".byte 0,2,0,0,0,252,255,255,255,255,255,255,255,246,4,37,0,0,0,0,1,15,133,0,0,0,0,233,0,0,0,0,3,0,0,0,0,0,0,0\n"
    ".byte 11,0,0,0,4,0,0,0,48,0,0,0,0,0,0,0,10,0,0,0,0,0,0,0,4,0,0,0,5,0,0,0,252,255,255,255,255,255,255,255\n"
    ".byte 15,0,0,0,0,0,0,0,4,0,0,0,6,0,0,0,252,255,255,255,255,255,255,255,233,0,0,0,0,1,0,0,0,0,0,0,0,4,0,0\n"
    ".byte 0,6,0,0,0,252,255,255,255,255,255,255,255,0,0,0,0,0,0,0,0,117,0,0,0,5,5,0,0,0,0,0,0,0,0,0,0,0,0,5\n"
    ".byte 0,0,0,0,0,0,0,0,0,2,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,2,0,0,0,3,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,14,0,0,0,0,0,0,0,2,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,18,0,0,0,0,0,0\n"
    ".byte 0,2,0,0,0,3,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,3,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,3,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,16,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,15,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,35,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,98,111,111,116,95,99,112,117,95,100,97,116,97,0\n"
    ".byte 95,95,98,112,102,95,110,97,116,105,118,101,95,103,111,116,111,95,48,0,95,95,98,112,102,95,110,97,116,105,118,101,95,103,111,116,111,95,49,0\n"
    ".byte 0,46,116,101,120,116,0,46,114,101,108,97,46,116,101,120,116,0,46,97,108,116,105,110,115,116,114,95,97,117,120,0,46,114,101,108,97,46,97,108\n"
    ".byte 116,105,110,115,116,114,95,97,117,120,0,46,97,108,116,105,110,115,116,114,95,114,101,112,108,97,99,101,109,101,110,116,0,46,114,101,108,97,46,97\n"
    ".byte 108,116,105,110,115,116,114,95,114,101,112,108,97,99,101,109,101,110,116,0,46,97,108,116,105,110,115,116,114,117,99,116,105,111,110,115,0,46,114,101\n"
    ".byte 108,97,46,97,108,116,105,110,115,116,114,117,99,116,105,111,110,115,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116\n"
    ".byte 114,116,97,98,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0,6,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0\n"
    ".byte 0,0,0,0,0,4,0,0,0,0,0,0,0,7,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,69,0,0\n"
    ".byte 0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,1,0,0,0,1,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,18,0,0\n"
    ".byte 0,1,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,93,0,0,0,0,0,0,0,19,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,32,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,112,0,0,0,0,0,0,0,72,0,0,0,0,0,0,0,9,0,0,0,3,0,0,0,1,0,0,0,0,0,0,0,24,0,0\n"
    ".byte 0,0,0,0,0,51,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,184,0,0,0,0,0,0,0,5,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,73,0,0,0,4,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,189,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,5,0,0,0,1,0,0\n"
    ".byte 0,0,0,0,0,24,0,0,0,0,0,0,0,100,0,0,0,1,0,0,0,18,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,213,0,0\n"
    ".byte 0,0,0,0,0,28,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,14,0,0,0,0,0,0,0,117,0,0\n"
    ".byte 0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,241,0,0,0,0,0,0,0,96,0,0,0,0,0,0,0,9,0,0\n"
    ".byte 0,7,0,0,0,1,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,139,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,81,1,0,0,0,0,0,0,168,0,0,0,0,0,0,0,10,0,0,0,4,0,0,0,1,0,0,0,0,0,0,0,24,0,0\n"
    ".byte 0,0,0,0,0,147,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,249,1,0,0,0,0,0,0,55,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,155,0,0,0,3,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,48,2,0,0,0,0,0,0,165,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"    ".balign 8\n"
    ".byte 78,83,81,49,40,6,0,0,1,0,64,0,5,0,0,0,80,0,0,0,213,5,0,0,64,0,0,0,0,0,0,0,64,0,0,0,2,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0\n"
    ".byte 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,1,0,62,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 213,2,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,64,0,12,0,11,0,233,0,0,0,0,1,0,0,0,0,0,0,0,4,0,0\n"
    ".byte 0,2,0,0,0,252,255,255,255,255,255,255,255,246,4,37,0,0,0,0,2,15,133,0,0,0,0,233,0,0,0,0,3,0,0,0,0,0,0,0\n"
    ".byte 11,0,0,0,4,0,0,0,48,0,0,0,0,0,0,0,10,0,0,0,0,0,0,0,4,0,0,0,5,0,0,0,252,255,255,255,255,255,255,255\n"
    ".byte 15,0,0,0,0,0,0,0,4,0,0,0,6,0,0,0,252,255,255,255,255,255,255,255,233,0,0,0,0,1,0,0,0,0,0,0,0,4,0,0\n"
    ".byte 0,6,0,0,0,252,255,255,255,255,255,255,255,0,0,0,0,0,0,0,0,117,0,0,0,5,5,0,0,0,0,0,0,0,0,0,0,0,0,5\n"
    ".byte 0,0,0,0,0,0,0,0,0,2,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,2,0,0,0,3,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,14,0,0,0,0,0,0,0,2,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,18,0,0,0,0,0,0\n"
    ".byte 0,2,0,0,0,3,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,3,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,3,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,16,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,15,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,35,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,98,111,111,116,95,99,112,117,95,100,97,116,97,0\n"
    ".byte 95,95,98,112,102,95,110,97,116,105,118,101,95,103,111,116,111,95,48,0,95,95,98,112,102,95,110,97,116,105,118,101,95,103,111,116,111,95,49,0\n"
    ".byte 0,46,116,101,120,116,0,46,114,101,108,97,46,116,101,120,116,0,46,97,108,116,105,110,115,116,114,95,97,117,120,0,46,114,101,108,97,46,97,108\n"
    ".byte 116,105,110,115,116,114,95,97,117,120,0,46,97,108,116,105,110,115,116,114,95,114,101,112,108,97,99,101,109,101,110,116,0,46,114,101,108,97,46,97\n"
    ".byte 108,116,105,110,115,116,114,95,114,101,112,108,97,99,101,109,101,110,116,0,46,97,108,116,105,110,115,116,114,117,99,116,105,111,110,115,0,46,114,101\n"
    ".byte 108,97,46,97,108,116,105,110,115,116,114,117,99,116,105,111,110,115,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116\n"
    ".byte 114,116,97,98,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0,6,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0\n"
    ".byte 0,0,0,0,0,4,0,0,0,0,0,0,0,7,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,69,0,0\n"
    ".byte 0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,1,0,0,0,1,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,18,0,0\n"
    ".byte 0,1,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,93,0,0,0,0,0,0,0,19,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,32,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,112,0,0,0,0,0,0,0,72,0,0,0,0,0,0,0,9,0,0,0,3,0,0,0,1,0,0,0,0,0,0,0,24,0,0\n"
    ".byte 0,0,0,0,0,51,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,184,0,0,0,0,0,0,0,5,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,73,0,0,0,4,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,189,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,5,0,0,0,1,0,0\n"
    ".byte 0,0,0,0,0,24,0,0,0,0,0,0,0,100,0,0,0,1,0,0,0,18,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,213,0,0\n"
    ".byte 0,0,0,0,0,28,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,14,0,0,0,0,0,0,0,117,0,0\n"
    ".byte 0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,241,0,0,0,0,0,0,0,96,0,0,0,0,0,0,0,9,0,0\n"
    ".byte 0,7,0,0,0,1,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,139,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,81,1,0,0,0,0,0,0,168,0,0,0,0,0,0,0,10,0,0,0,4,0,0,0,1,0,0,0,0,0,0,0,24,0,0\n"
    ".byte 0,0,0,0,0,147,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,249,1,0,0,0,0,0,0,55,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,155,0,0,0,3,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,48,2,0,0,0,0,0,0,165,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"    ".balign 8\n"
    ".byte 78,83,81,49,40,6,0,0,1,0,64,0,5,0,0,0,80,0,0,0,213,5,0,0,64,0,0,0,0,0,0,0,64,0,0,0,2,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0\n"
    ".byte 127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,1,0,62,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 213,2,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,64,0,12,0,11,0,233,0,0,0,0,1,0,0,0,0,0,0,0,4,0,0\n"
    ".byte 0,2,0,0,0,252,255,255,255,255,255,255,255,246,4,37,0,0,0,0,1,15,133,0,0,0,0,233,0,0,0,0,3,0,0,0,0,0,0,0\n"
    ".byte 11,0,0,0,4,0,0,0,52,0,0,0,0,0,0,0,10,0,0,0,0,0,0,0,4,0,0,0,5,0,0,0,252,255,255,255,255,255,255,255\n"
    ".byte 15,0,0,0,0,0,0,0,4,0,0,0,6,0,0,0,252,255,255,255,255,255,255,255,233,0,0,0,0,1,0,0,0,0,0,0,0,4,0,0\n"
    ".byte 0,6,0,0,0,252,255,255,255,255,255,255,255,0,0,0,0,0,0,0,0,117,0,0,0,5,5,0,0,0,0,0,0,0,0,0,0,0,0,5\n"
    ".byte 0,0,0,0,0,0,0,0,0,2,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,2,0,0,0,3,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,14,0,0,0,0,0,0,0,2,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,18,0,0,0,0,0,0\n"
    ".byte 0,2,0,0,0,3,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,3,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,3,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,3,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,16,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,15,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,35,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,98,111,111,116,95,99,112,117,95,100,97,116,97,0\n"
    ".byte 95,95,98,112,102,95,110,97,116,105,118,101,95,103,111,116,111,95,48,0,95,95,98,112,102,95,110,97,116,105,118,101,95,103,111,116,111,95,49,0\n"
    ".byte 0,46,116,101,120,116,0,46,114,101,108,97,46,116,101,120,116,0,46,97,108,116,105,110,115,116,114,95,97,117,120,0,46,114,101,108,97,46,97,108\n"
    ".byte 116,105,110,115,116,114,95,97,117,120,0,46,97,108,116,105,110,115,116,114,95,114,101,112,108,97,99,101,109,101,110,116,0,46,114,101,108,97,46,97\n"
    ".byte 108,116,105,110,115,116,114,95,114,101,112,108,97,99,101,109,101,110,116,0,46,97,108,116,105,110,115,116,114,117,99,116,105,111,110,115,0,46,114,101\n"
    ".byte 108,97,46,97,108,116,105,110,115,116,114,117,99,116,105,111,110,115,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116\n"
    ".byte 114,116,97,98,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0,6,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0\n"
    ".byte 0,0,0,0,0,4,0,0,0,0,0,0,0,7,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,69,0,0\n"
    ".byte 0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,1,0,0,0,1,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,18,0,0\n"
    ".byte 0,1,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,93,0,0,0,0,0,0,0,19,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,32,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,112,0,0,0,0,0,0,0,72,0,0,0,0,0,0,0,9,0,0,0,3,0,0,0,1,0,0,0,0,0,0,0,24,0,0\n"
    ".byte 0,0,0,0,0,51,0,0,0,1,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,184,0,0,0,0,0,0,0,5,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,73,0,0,0,4,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,189,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,9,0,0,0,5,0,0,0,1,0,0\n"
    ".byte 0,0,0,0,0,24,0,0,0,0,0,0,0,100,0,0,0,1,0,0,0,18,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,213,0,0\n"
    ".byte 0,0,0,0,0,28,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,14,0,0,0,0,0,0,0,117,0,0\n"
    ".byte 0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,241,0,0,0,0,0,0,0,96,0,0,0,0,0,0,0,9,0,0\n"
    ".byte 0,7,0,0,0,1,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,139,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,81,1,0,0,0,0,0,0,168,0,0,0,0,0,0,0,10,0,0,0,4,0,0,0,1,0,0,0,0,0,0,0,24,0,0\n"
    ".byte 0,0,0,0,0,147,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,249,1,0,0,0,0,0,0,55,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,155,0,0,0,3,0,0,0,0,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,48,2,0,0,0,0,0,0,165,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0\n"
    ".byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"    ".popsection\n");

SEC("?component/double_rq_lock")
NATIVE void static_branch_good(struct rq *a __arg_trusted, struct rq *b __arg_trusted)
{
	asm volatile(".byte 0x85,0x50,0,0,0,0,0,0; r0 = 0; r0 = 1; exit"
		     ::: "r0", "memory");
}

SEC("?component/double_rq_lock")
NATIVE void static_branch_bit(struct rq *a __arg_trusted, struct rq *b __arg_trusted)
{
	asm volatile(".byte 0x85,0x50,0,0,0x28,0x06,0,0; r0 = 0; r0 = 1; exit"
		     ::: "r0", "memory");
}

SEC("?component/double_rq_lock")
NATIVE void static_branch_off(struct rq *a __arg_trusted, struct rq *b __arg_trusted)
{
	asm volatile(".byte 0x85,0x50,0,0,0x50,0x0c,0,0; r0 = 0; r0 = 1; exit"
		     ::: "r0", "memory");
}

char _license[] SEC("license") = "GPL";

/* A full resident integer word is an address word to the per-CPU helper. */
SEC("?component/double_rq_lock")
NATIVE void address_percpu(struct rq *a, struct rq *b)
{
	asm volatile("call %[get]; r1 = *(u64 *)(r0 + %[flags]); "
		     "call %[this_cpu]; r0 = *(u32 *)(r0 + 0)"
		     :: [get] "i" (BPF_FUNC_get_current_task_btf),
			[flags] "i" (__builtin_offsetof(struct task_struct, thread_info.flags)),
			[this_cpu] "i" (BPF_FUNC_this_cpu_ptr)
		     : "r0", "r1", "r2", "r3", "r4", "r5", "memory");
}

/* A per-CPU helper result may already be displaced inside the record. */
SEC("?component/double_rq_lock")
NATIVE void probe_percpu_fixed(struct rq *a, struct rq *b)
{
	asm volatile("r1 = %[base]; r2 = 0; call %[per]; "
		     "r1 = r0; r0 = *(u32 *)(r1 + 0)"
		     :: [base] "r" (&__percpu_area), [per] "i" (BPF_FUNC_per_cpu_ptr)
		     : "r0", "r1", "r2", "memory");
}

SEC("?component/double_rq_lock")
NATIVE void probe_percpu_past(struct rq *a, struct rq *b)
{
	asm volatile("r1 = %[base]; r2 = 0; call %[per]; "
		     "r1 = r0; r1 += 1048576; r0 = *(u32 *)(r1 + 0)"
		     :: [base] "r" (&__percpu_area), [per] "i" (BPF_FUNC_per_cpu_ptr)
		     : "r0", "r1", "r2", "memory");
}

/* The prototype rewrites a pointer parameter as an integer word. */
#define INPUT_ADDRESS(name, ops)						\
	SEC("?component/double_rq_lock")					\
	NATIVE void name(__u64 a, __u64 b)					\
	{									\
		asm volatile(ops ::: "r0", "r1", "r2", "memory");		\
	}

INPUT_ADDRESS(input_address, "r0 = *(u32 *)(r1 + 0)")
INPUT_ADDRESS(input_address_store, "*(u64 *)(r1 + 0) = 0")

extern int bpf_send_signal_task(struct task_struct *task, int sig, enum pid_type type, u64 value) __ksym;
extern void bpf_task_release(struct task_struct *p) __ksym;
extern int bpf_copy_from_user_str(void *dst, u32 dst__sz, const void *unsafe_ptr__ign,
				u64 flags) __weak __ksym;

/* A livepatch body runs in the native caller's context, which could sleep. */
SEC("?component/double_rq_lock")
NATIVE void kfunc_sleepable_livepatch(struct rq *a __arg_trusted, struct rq *b)
{
	char buf[8];

	bpf_copy_from_user_str(buf, sizeof(buf), (const void *)0, 0);
}

/* Livepatch passes an untrusted record pointer to a non-destructive,
 * non-release native kfunc as the source did.
 */
SEC("?component/double_rq_lock")
NATIVE void kfunc_untrusted_ok(struct rq *a __arg_trusted, struct rq *b)
{
	struct task_struct *p = a->idle;

	if (p)
		bpf_send_signal_task(p, 0, PIDTYPE_PID, 0);
}

/* A null-checked untrusted pointer keeps its fixed offset. */
SEC("?component/double_rq_lock")
NATIVE void untrusted_checked_add(struct rq *a __arg_trusted, struct rq *b)
{
	struct task_struct *p = a->idle;

	if (!p)
		return;
	p = (void *)p + 8;
	b = (struct rq *)((char *)b);
	asm volatile("r0 = *(u32 *)(%[p] + 0)"
		     :: [p] "r" (p) : "r0", "memory");
}

/* A loop advancing a fixed displacement on a record pointer must converge. */
SEC("?component/double_rq_lock")
NATIVE void untrusted_fixed_loop(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r1 = *(u64 *)(r1 + %[idle]); if r1 == 0 goto 2f; "
		     "r3 = 0; "
		     "1: r1 += 8; r3 += 1; if r3 < 8 goto 1b; "
		     "r0 = *(u32 *)(r1 + 0); 2:"
		     :: [idle] "i" (__builtin_offsetof(struct rq, idle))
		     : "r0", "r1", "r3", "memory");
}

/* A non-NULL displaced copy does not prove the nullable base non-NULL. */
SEC("?component/double_rq_lock")
NATIVE void untrusted_checked_add_id(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r3 = *(u64 *)(r1 + %[idle]); "
		     "r2 = 8; r2 += r3; if r2 == 0 goto 1f; "
		     "*(u32 *)(r3 + %[state]) = 0; 1:"
		     :: [idle] "i" (__builtin_offsetof(struct rq, idle)),
			[state] "i" (__builtin_offsetof(struct task_struct, __state))
		     : "r0", "r2", "r3", "memory");
}

/* An unguarded nullable pointer needs a nullable kfunc parameter. */
SEC("?component/double_rq_lock")
NATIVE void kfunc_untrusted_null(struct rq *a __arg_trusted, struct rq *b)
{
	struct task_struct *p = a->idle;

	bpf_send_signal_task(p, 0, PIDTYPE_PID, 0);
}

/* A fixed offset past the record is outside the passed object. */
SEC("?component/double_rq_lock")
NATIVE void kfunc_untrusted_oob(struct rq *a __arg_trusted, struct rq *b)
{
	struct task_struct *p = a->idle;

	if (!p)
		return;
	p = (void *)p + sizeof(struct task_struct);
	bpf_send_signal_task(p, 0, PIDTYPE_PID, 0);
}

/* Release consumes a reference the untrusted pointer does not carry. */
SEC("?component/double_rq_lock")
NATIVE void kfunc_untrusted_release(struct rq *a __arg_trusted, struct rq *b)
{
	struct task_struct *p = a->idle;

	if (p)
		bpf_task_release(p);
}

/* A bounded scalar sum on a non-null livepatch record pointer stays an
 * address; a nullable base would allow an unchecked store through NULL.
 */
SEC("?component/double_rq_lock")
NATIVE void sum_bounded(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r2 = *(s32 *)(r1 + 0); r2 <<= 3; r2 += r1; "
		     "*(u64 *)(r2 + 0) = 0" ::: "r0", "r2", "memory");
}

SEC("?component/double_rq_lock")
NATIVE void sum_bounded_read(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r2 = *(s32 *)(r1 + 0); r2 <<= 3; r2 += r1; "
		     "r0 = *(u32 *)(r2 + 0)" ::: "r0", "r2", "memory");
}

SEC("?component/double_rq_lock")
NATIVE void sum_nullable(struct rq *a __arg_trusted __arg_nullable, struct rq *b)
{
	asm volatile("r2 = *(s32 *)(r1 + 0); r2 <<= 3; r2 += r1; "
		     "*(u64 *)(r2 + 0) = 0" ::: "r0", "r2", "memory");
}

/* In-place r1 += r2 overwrites dst_reg == ptr_reg. */
SEC("?component/double_rq_lock")
NATIVE void sum_nullable_inplace(struct rq *a __arg_trusted __arg_nullable, struct rq *b)
{
	asm volatile("r2 = *(s32 *)(r1 + 0); r2 <<= 3; r1 += r2; "
		     "*(u64 *)(r1 + 0) = 0" ::: "r0", "r1", "r2", "memory");
}
/* `scalar += untrusted pointer` keeps the probe address. */
SEC("?component/double_rq_lock")
NATIVE void sum_scalar_ptr(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r2 = *(s32 *)(r1 + 0); r2 <<= 3; "
		     "r3 = *(u64 *)(%[task] + %[gl]); "
		     "if r3 == 0 goto 1f; "
		     "r2 += r3; r0 = *(u32 *)(r2 + %[pid]); 1:"
		     :: [task] "r" (&init_task),
			[gl] "i" (__builtin_offsetof(struct task_struct, group_leader)),
			[pid] "i" (__builtin_offsetof(struct task_struct, pid))
		     : "r0", "r2", "r3", "memory");
}

/* A bounded scalar index on a per-CPU pointer is a per-CPU address. */
SEC("?component/double_rq_lock")
NATIVE void sum_percpu(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r2 = *(s32 *)(r1 + 0); r2 <<= 3; r1 = %[base]; "
		     "r1 += r2; call %[this_cpu]; r0 = *(u32 *)(r0 + 0)"
		     :: [base] "r" (&__percpu_area),
			[this_cpu] "i" (BPF_FUNC_this_cpu_ptr)
		     : "r0", "r1", "r2", "memory");
}

SEC("?component/double_rq_lock")
NATIVE void sum_unbounded(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r2 = *(u64 *)(r1 + 0); r2 += r1; "
		     "r0 = *(u32 *)(r2 + 0)" ::: "r0", "r2", "memory");
}

/* A non-NULL sum does not prove the nullable addend non-NULL: a store
 * still needs the addend's own check, since probe reads alone would not
 * observe the stale ID.
 */
SEC("?component/double_rq_lock")
NATIVE void sum_scalar_ptr_id(struct rq *a __arg_trusted, struct rq *b)
{
	asm volatile("r2 = *(s32 *)(r1 + 0); "
		     "r3 = *(u64 *)(r1 + %[idle]); "
		     "r2 += r3; if r2 == 0 goto 1f; "
		     "*(u32 *)(r3 + %[pid]) = 0; 1:"
		     :: [idle] "i" (__builtin_offsetof(struct rq, idle)),
			[pid] "i" (__builtin_offsetof(struct task_struct, pid))
		     : "r0", "r2", "r3", "memory");
}
