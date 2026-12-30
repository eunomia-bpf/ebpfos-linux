// SPDX-License-Identifier: GPL-2.0-only
/* Stage 1 placeholders while the verifier contracts are ported to 7.5. */
#include <linux/init.h>
#include <linux/types.h>
#include <linux/ebpfos.h>
#include <linux/bpf.h>
#include <linux/bpf_aot.h>

void __init ebpfos_register_index_result(struct ebpfos_index_result *rule) { }
int __init ebpfos_register_guarded_call(struct ebpfos_guarded_call *rule) { return 0; }
int __init ebpfos_register_trace_contract(struct ebpfos_trace_contract *rule) { return 0; }
void __init ebpfos_register_percpu_atomic(struct ebpfos_percpu_atomic *rule) { }
void __init ebpfos_register_percpu_borrow(struct ebpfos_percpu_borrow *rule) { }
void __init ebpfos_register_borrows(struct ebpfos_borrow *rules, u32 count) { }

int bpf_trampoline_detach_link(struct bpf_tramp_link *link,
			      struct bpf_trampoline *tr, struct bpf_prog *tgt_prog)
{
	return -EOPNOTSUPP;
}
int bpf_trampoline_update_link(struct bpf_tramp_link *link,
			      struct bpf_trampoline *tr,
			      struct bpf_prog *new_prog, struct bpf_prog *expected)
{
	return -EOPNOTSUPP;
}
int bpf_jit_aot(struct bpf_prog *prog, struct bpf_aot_request *request,
		void **object, u32 *size)
{
	return -EOPNOTSUPP;
}
