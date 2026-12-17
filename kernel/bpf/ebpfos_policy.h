/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _KERNEL_BPF_EBPFOS_POLICY_H
#define _KERNEL_BPF_EBPFOS_POLICY_H
/*
 * Safe-policy (BPF_F_SAFETY_POLICY) static checks shared by the verifier's
 * native-call and memory-access paths. The livepatch policy (flag unset)
 * takes none of them: its admission and publication semantics are unchanged.
 */
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/string.h>

/* The per-CPU ABI describes the whole resident section with one variable.
 * A same-named struct alone cannot identify the object used by the linker.
 */
static inline u32 ebpfos_percpu_layout(const struct btf *btf, u32 var_id)
{
	const struct btf_type *sec, *var, *layout;
	const struct btf_var_secinfo *v;
	int id;

	id = btf_find_by_name_kind(btf, ".data..percpu", BTF_KIND_DATASEC);
	if (id <= 0)
		return 0;
	sec = btf_type_by_id(btf, id);
	if (btf_type_vlen(sec) != 1 || !sec->size ||
	    sec->size != (unsigned long)__per_cpu_end - (unsigned long)__per_cpu_start)
		return 0;
	v = btf_type_var_secinfo(sec);
	if (v->offset || v->size != sec->size || (var_id && v->type != var_id))
		return 0;
	var = btf_type_by_id(btf, v->type);
	if (!var || !btf_type_is_var(var) ||
	    strcmp(btf_name_by_offset(btf, var->name_off), "__percpu_area"))
		return 0;
	layout = btf_type_by_id(btf, var->type);
	if (!layout || !__btf_type_is_struct(layout) || layout->size != sec->size ||
	    strcmp(btf_name_by_offset(btf, layout->name_off), "__percpu_layout"))
		return 0;
	return var->type;
}

/* A grant by name cannot substitute a different word for the counter. */
static inline bool ebpfos_counter_access(const struct btf *btf, u32 id, u32 off,
					 const char *field, bool count)
{
	if (strcmp(field, "__percpu_layout.__preempt_count"))
		return !count;
#ifdef CONFIG_X86_64
	return count && id && id == ebpfos_percpu_layout(btf, 0) &&
	       off == (unsigned long)&__preempt_count - (unsigned long)__per_cpu_start;
#else
	return false;
#endif
}

/* B1: classify the symbol used for native resolution, even when neither
 * the import nor the kernel provides a sleepability annotation. A tag can
 * add a blocking wrapper but cannot remove a primitive from this set.
 */
static inline bool ebpfos_blocking_primitive(const char *name)
{
	static const char *const blocking[] = {
		"might_sleep", "__might_sleep", "___might_sleep", "might_fault",
		"__might_fault", "might_resched", "__might_resched",
		"cond_resched", "__cond_resched", "_cond_resched",
		"__schedule", "schedule", "schedule_preempt_disabled",
		"schedule_timeout", "schedule_timeout_interruptible",
		"schedule_timeout_uninterruptible", "schedule_timeout_killable",
		"schedule_timeout_idle", "schedule_hrtimeout",
		"schedule_hrtimeout_range", "schedule_hrtimeout_range_clock",
		"io_schedule", "io_schedule_timeout",
		"mutex_lock", "mutex_lock_nested", "mutex_lock_io",
		"mutex_lock_interruptible", "mutex_lock_killable",
		"_mutex_lock", "__mutex_lock", "__mutex_lock_slowpath",
		"down", "down_interruptible", "down_killable", "down_timeout",
		"down_read", "down_read_killable", "down_write", "down_write_killable",
		"wait_event", "__wait_event", "wait_event_interruptible",
		"wait_event_killable", "wait_event_timeout",
		"wait_event_interruptible_timeout", "__wait_event_interruptible_timeout",
		"wait_for_completion", "wait_for_completion_timeout",
		"wait_for_completion_interruptible", "wait_for_completion_interruptible_timeout",
		"wait_for_completion_killable", "wait_for_completion_killable_timeout",
		"wait_for_completion_io", "wait_for_completion_io_timeout",
		"wait_for_completion_state",
	};

	for (size_t i = 0; i < ARRAY_SIZE(blocking); i++)
		if (!strcmp(name, blocking[i]))
			return true;
	return false;
}

static inline bool ebpfos_fn_is_sleepable(const struct btf *btf,
					 const struct btf_type *fn,
					 const char *name)
{
	const char *tag;

	if (ebpfos_blocking_primitive(name))
		return true;
	if (!btf || !fn || !btf_type_is_func(fn))
		return false;
	tag = btf_find_decl_tag_value(btf, fn, -1, "fn:");
	return !IS_ERR(tag) && !strcmp(tag, "sleepable");
}

/* Both lookups return the same table-owned pointer for a lock family.
 * Only unconditional acquisitions belong here.
 */
static const struct ebpfos_lock_pair {
	const char *acquire;
	const char *release;
} ebpfos_lock_pairs[] = {
	{ "spin_lock", "spin_unlock" },
	{ "spin_lock_bh", "spin_unlock_bh" },
	{ "spin_lock_irq", "spin_unlock_irq" },
	{ "raw_spin_lock", "raw_spin_unlock" },
	{ "raw_spin_lock_bh", "raw_spin_unlock_bh" },
	{ "raw_spin_lock_irq", "raw_spin_unlock_irq" },
	{ "_raw_spin_lock", "_raw_spin_unlock" },
	{ "_raw_spin_lock_bh", "_raw_spin_unlock_bh" },
	{ "_raw_spin_lock_irq", "_raw_spin_unlock_irq" },
	{ "mutex_lock", "mutex_unlock" },
	{ "read_lock", "read_unlock" },
	{ "read_lock_bh", "read_unlock_bh" },
	{ "_raw_read_lock", "_raw_read_unlock" },
	{ "write_lock", "write_unlock" },
	{ "write_lock_bh", "write_unlock_bh" },
	{ "_raw_write_lock", "_raw_write_unlock" },
	{ "rcu_read_lock", "rcu_read_unlock" },
	{ "rcu_read_lock_bh", "rcu_read_unlock_bh" },
	{ "rcu_read_lock_sched", "rcu_read_unlock_sched" },
	{ "console_lock", "console_unlock" },
};

static __always_inline const char *ebpfos_native_lock_acquire(const char *name)
{
	if (!strcmp(name, "mutex_lock_io") || !strcmp(name, "mutex_lock_nested") ||
	    !strcmp(name, "_mutex_lock"))
		name = "mutex_lock";
	for (size_t i = 0; i < ARRAY_SIZE(ebpfos_lock_pairs); i++)
		if (!strcmp(name, ebpfos_lock_pairs[i].acquire))
			return ebpfos_lock_pairs[i].acquire;
	return NULL;
}

static __always_inline const char *ebpfos_native_lock_release(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(ebpfos_lock_pairs); i++)
		if (!strcmp(name, ebpfos_lock_pairs[i].release))
			return ebpfos_lock_pairs[i].acquire;
	return NULL;
}

/* A release may match several producers, but only for the same object. */
static const struct ebpfos_ref_pair {
	const char *acquire;
	const char *release;
	bool holds_argument;
} ebpfos_ref_pairs[] = {
	{ "igrab", "iput" },
	{ "get_file", "fput" },
	{ "sock_hold", "sock_put", true },
	{ "dget", "dput" },
	{ "dget_parent", "dput" },
};

/* Call admission and reference tracking must recognize the same symbols. */
static __always_inline bool
ebpfos_native_ref_acquire(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(ebpfos_ref_pairs); i++)
		if (!strcmp(name, ebpfos_ref_pairs[i].acquire))
			return true;
	return false;
}

static __always_inline bool
ebpfos_native_ref_release(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(ebpfos_ref_pairs); i++)
		if (!strcmp(name, ebpfos_ref_pairs[i].release))
			return true;
	return false;
}

#endif /* _KERNEL_BPF_EBPFOS_POLICY_H */
