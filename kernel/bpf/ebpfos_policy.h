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

/* B1: a native function is sleepable when its kernel BTF FUNC carries the
 * compiler's "fn:sleepable" decl tag, computed on the whole-image LTO call
 * graph from might_sleep-class seeds. Registered kfuncs keep their stock
 * KF_SLEEPABLE route; this tag covers the unregistered native entries that
 * check_native_function_call() admits without a contract today.
 */
static __always_inline bool
ebpfos_fn_is_sleepable(const struct btf *btf, const struct btf_type *fn)
{
	const char *tag;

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
		NULL,
	};
	for (size_t i = 0; release[i]; i++)
		if (!strcmp(name, release[i]))
			return true;
	return false;
}

/* B2: core object refcount pairs, recognized by exact kernel symbol name.
 * Acquire adds a reference the function must release; release consumes one.
 */
static __always_inline bool
ebpfos_native_ref_acquire(const char *name)
{
	static const char *const acquire[] = {
		"igrab", "get_file", "sock_hold", "dget", "dget_parent", NULL,
	};
	for (size_t i = 0; acquire[i]; i++)
		if (!strcmp(name, acquire[i]))
			return true;
	return false;
}

static __always_inline bool
ebpfos_native_ref_release(const char *name)
{
	static const char *const release[] = {
		"iput", "fput", "sock_put", "dput", NULL,
	};
	for (size_t i = 0; release[i]; i++)
		if (!strcmp(name, release[i]))
			return true;
	return false;
}

#endif /* _KERNEL_BPF_EBPFOS_POLICY_H */
