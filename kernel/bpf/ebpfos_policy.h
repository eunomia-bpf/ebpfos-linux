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

/* B2: core native lock pairs, recognized by exact kernel symbol name at
 * native/kfunc call sites. The acquire/release halves must pair in the same
 * function under the safe policy.
 */
static __always_inline bool
ebpfos_native_lock_acquire(const char *name)
{
	static const char *const acquire[] = {
		"spin_lock", "spin_lock_bh", "spin_lock_irq",
		"raw_spin_lock", "raw_spin_lock_bh", "raw_spin_lock_irq",
		"_raw_spin_lock", "_raw_spin_lock_bh", "_raw_spin_lock_irq",
		"mutex_lock", "mutex_lock_nested", "_mutex_lock",
		"read_lock", "read_lock_bh", "_raw_read_lock",
		"write_lock", "write_lock_bh", "_raw_write_lock",
		"rcu_read_lock", "rcu_read_lock_bh", "rcu_read_lock_sched",
		"console_lock",
		NULL,
	};
	for (size_t i = 0; acquire[i]; i++)
		if (!strcmp(name, acquire[i]))
			return true;
	return false;
}

static __always_inline bool
ebpfos_native_lock_release(const char *name)
{
	static const char *const release[] = {
		"spin_unlock", "spin_unlock_bh", "spin_unlock_irq",
		"raw_spin_unlock", "raw_spin_unlock_bh", "raw_spin_unlock_irq",
		"_raw_spin_unlock", "_raw_spin_unlock_bh", "_raw_spin_unlock_irq",
		"mutex_unlock", "_mutex_unlock",
		"read_unlock", "read_unlock_bh", "_raw_read_unlock",
		"write_unlock", "write_unlock_bh", "_raw_write_unlock",
		"rcu_read_unlock", "rcu_read_unlock_bh", "rcu_read_unlock_sched",
		"console_unlock",
		NULL,
	};
	for (size_t i = 0; release[i]; i++)
		if (!strcmp(name, release[i]))
			return true;
	return false;
}

/* B2: native lock pairs, recognized by exact kernel symbol name.
 * A lock's state is keyed by the acquire-name pointer from this one
 * table, so both halves of a pair resolve to the same pointer and
 * lock states compare by identity. A release whose symbol differs
 * from its acquire (console_unlock releases console_lock) resolves
 * through the pair entry.
 */
static const char *const ebpfos_lock_acquire_names[] = {
	"spin_lock", "spin_lock_bh", "spin_lock_irq",
	"raw_spin_lock", "raw_spin_lock_bh", "raw_spin_lock_irq",
	"_raw_spin_lock", "_raw_spin_lock_bh", "_raw_spin_lock_irq",
	"mutex_lock", "mutex_lock_nested", "_mutex_lock",
	"read_lock", "read_lock_bh", "_raw_read_lock",
	"write_lock", "write_lock_bh", "_raw_write_lock",
	"rcu_read_lock", "rcu_read_lock_bh", "rcu_read_lock_sched",
	"console_lock",
};
static const char *const ebpfos_lock_release_names[] = {
	"spin_unlock", "spin_unlock_bh", "spin_unlock_irq",
	"raw_spin_unlock", "raw_spin_unlock_bh", "raw_spin_unlock_irq",
	"_raw_spin_unlock", "_raw_spin_unlock_bh", "_raw_spin_unlock_irq",
	"mutex_unlock", "mutex_unlock", "mutex_unlock",
	"read_unlock", "read_unlock_bh", "_raw_read_unlock",
	"write_unlock", "write_unlock_bh", "_raw_write_unlock",
	"rcu_read_unlock", "rcu_read_unlock_bh", "rcu_read_unlock_sched",
	"console_unlock",
};

/* The acquire-name a release-name closes, or NULL. */
static __always_inline const char *
ebpfos_native_lock_pair(const char *release_name)
{
	for (size_t i = 0; i < ARRAY_SIZE(ebpfos_lock_acquire_names); i++)
		if (!strcmp(release_name, ebpfos_lock_release_names[i]))
			return ebpfos_lock_acquire_names[i];
	return NULL;
}

/* The table's own pointer for an acquire name, or NULL. */
static __always_inline const char *
ebpfos_native_lock_canonical(const char *acquire_name)
{
	for (size_t i = 0; i < ARRAY_SIZE(ebpfos_lock_acquire_names); i++)
		if (!strcmp(acquire_name, ebpfos_lock_acquire_names[i]))
			return ebpfos_lock_acquire_names[i];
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
