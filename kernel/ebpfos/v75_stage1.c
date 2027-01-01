// SPDX-License-Identifier: GPL-2.0-only
/* eBPFOS contracts registered at init; verifier proof logic lands with the
 * dataflow port. */
#include <linux/init.h>
#include <linux/types.h>
#include <linux/ebpfos.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/filter.h>
#include <linux/bpf_aot.h>
#include <linux/bpf_verifier.h>
#include <linux/bpf_lsm.h>
#include <linux/bpf-cgroup.h>
#include <linux/btf_ids.h>
extern struct btf *btf_vmlinux;

static struct ebpfos_trace_contract *trace_contracts __ro_after_init;
static struct ebpfos_guarded_call *guarded_calls __ro_after_init;
static struct ebpfos_percpu_atomic *percpu_atomics __ro_after_init;
static struct ebpfos_percpu_borrow *percpu_borrows __ro_after_init;
static struct ebpfos_borrow *resident_borrows __ro_after_init;
static struct ebpfos_index_result *index_results __ro_after_init;

static const struct ebpfos_trace_contract *resident_trace(u32 id)
{
	const struct ebpfos_trace_contract *rule;

	for (rule = trace_contracts; rule; rule = rule->next)
		if (btf_id_set8_contains(rule->calls, id))
			return rule;
	return NULL;
}

static const struct ebpfos_guarded_call *resident_guarded_call(u32 id)
{
	const struct ebpfos_guarded_call *rule;

	for (rule = guarded_calls; rule; rule = rule->next)
		if (btf_id_set8_contains(rule->calls, id))
			return rule;
	return NULL;
}

static int resident_call_filter(const struct bpf_prog *prog, u32 id)
{
	const struct ebpfos_trace_contract *rule = resident_trace(id);
	const struct ebpfos_guarded_call *call = resident_guarded_call(id);
	const struct bpf_prog_aux *aux = prog->aux;

	if (!rule && !call)
		return 0;
	return aux->ebpfos_component && aux->safety_policy == BPF_POLICY_SAFE &&
	       prog->expected_attach_type == BPF_TRACE_REPLACE && !aux->trusted_kernel &&
	       !aux->dst_prog && aux->attach_btf == btf_vmlinux &&
	       aux->attach_btf_id == (rule ? rule->entry_id : call->entry_id) ? 0 : -EACCES;
}

int __init ebpfos_register_guarded_call(struct ebpfos_guarded_call *rule)
{
	const struct btf_kfunc_id_set set = {
		.set = rule->calls,
		.filter = resident_call_filter,
	};
	int err;

	if (!rule->calls || !rule->calls->cnt)
		return 0;
	if (!rule->entry_id || rule->calls->cnt != 1 ||
	    (rule->member && rule->cpu_call_grant) ||
	    (!rule->member && !rule->cpu_call_grant &&
	     (!rule->features || !rule->mask || !rule->active || !rule->enabled)) ||
	    resident_guarded_call(rule->calls->pairs[0].id) ||
	    resident_trace(rule->calls->pairs[0].id))
		return -EINVAL;
	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_TRACING, &set);
	if (!err) {
		rule->next = guarded_calls;
		guarded_calls = rule;
	}
	return err;
}

int __init ebpfos_register_trace_contract(struct ebpfos_trace_contract *rule)
{
	const struct btf_kfunc_id_set set = {
		.set = rule->calls,
		.filter = resident_call_filter,
	};
	int err;

	if (!rule->calls || !rule->calls->cnt)
		return 0;
	if (!rule->entry_id || rule->calls->cnt != 1 ||
	    resident_guarded_call(rule->calls->pairs[0].id) ||
	    resident_trace(rule->calls->pairs[0].id) ||
	    (rule->owner_id && (!*rule->owner_id || rule->flag_mask || rule->cpu_member)) ||
	    (rule->cpu_member && rule->flag_mask))
		return -EINVAL;
	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_TRACING, &set);
	if (!err) {
		rule->next = trace_contracts;
		trace_contracts = rule;
	}
	return err;
}

void __init ebpfos_register_percpu_atomic(struct ebpfos_percpu_atomic *rule)
{
	rule->next = percpu_atomics;
	percpu_atomics = rule;
}

const struct ebpfos_percpu_atomic *ebpfos_percpu_atomics(void)
{
	return percpu_atomics;
}

void __init ebpfos_register_percpu_borrow(struct ebpfos_percpu_borrow *rule)
{
	rule->next = percpu_borrows;
	percpu_borrows = rule;
}

const struct ebpfos_borrow *ebpfos_resident_borrows(void)
{
	return resident_borrows;
}

void __init ebpfos_register_borrows(struct ebpfos_borrow *rules, u32 count)
{
	while (count--) {
		if (!*rules[count].owner_id ||
		    (rules[count].target_id && !*rules[count].target_id))
			continue;
		rules[count].next = resident_borrows;
		resident_borrows = &rules[count];
	}
}

void __init ebpfos_register_index_result(struct ebpfos_index_result *rule)
{
	if (!rule->get || !rule->count || rule->count > S32_MAX)
		return;
	rule->next = index_results;
	index_results = rule;
}
