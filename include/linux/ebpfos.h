/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_EBPFOS_H
#define _LINUX_EBPFOS_H

#include <linux/bits.h>
#include <linux/types.h>
#include <asm/percpu.h>

#define EBPFOS_COMPONENT_CALL_ABI_ID 0x454243414c4c0001ULL
#define EBPFOS_COMPONENT_CALL_ABI_VERSION 1U
#define EBPFOS_COMPONENT_CALL_INPUT_SIZE 128U
#define EBPFOS_COMPONENT_CALL_OUTPUT_SIZE 128U
#define EBPFOS_CAP_KPROG_TERMINAL_ROOT BIT_ULL(4)
#define EBPFOS_EFFECT_KPROG_TERMINAL_WAIT BIT_ULL(7)

struct ebpfos_component_call_frame {
	u32 version;
	u32 flags;
	u64 method_id;
	u64 object_id;
	u64 epoch;
	u32 input_size;
	u32 output_capacity;
	u8 input[EBPFOS_COMPONENT_CALL_INPUT_SIZE];
	s32 status;
	u32 output_size;
	u8 output[EBPFOS_COMPONENT_CALL_OUTPUT_SIZE];
};

#define EBPFOS_COMPONENT_CALL_CONTEXT_SIZE \
	((u32)sizeof(struct ebpfos_component_call_frame))

/* A positive count covers this many live elements until the entry returns. */
struct ebpfos_counted_array {
	u32 count_off, limit, stride, word_off;
};

/* A resident int(void) result is either negative or an index below count. */
struct ebpfos_index_result {
	int (*get)(void);
	u32 count;
	struct ebpfos_index_result *next;
};

/* The resident entry and per-CPU word jointly authorize compare-exchange. */
struct ebpfos_percpu_atomic {
	const u64 __percpu *field;
	const char *grant;
	u32 entry_id;
	struct ebpfos_percpu_atomic *next;
};

/* A positive key pins the first word of each possible CPU's record. */
struct ebpfos_percpu_borrow {
	const void *enabled, *slot, *offsets;
	const u32 *target_id;
	u32 size;
	struct ebpfos_percpu_borrow *next;
};

/* A positive byte on the live owner guards a single call with its
 * CPU record and embedded member, both protected by the entry lock.
 */
struct ebpfos_guarded_member {
	const void __percpu *record;
	u32 guard_off;
	const char *grant;
};

/* An entry may forward a live pair, a locked member or its CPU index. */
struct ebpfos_guarded_call {
	struct btf_id_set8 *calls;
	u32 entry_id;
	const struct ebpfos_guarded_member *member;
	const char *cpu_call_grant;
	const void *features, *active, *enabled;
	u32 mask, cpu_off, task_cpu_off;
	struct ebpfos_guarded_call *next;
};

/* A resident trace wrapper owns its callback data and read-side lock. */
struct ebpfos_trace_contract {
	struct btf_id_set8 *calls;
	struct tracepoint *event;
	u32 entry_id;
	u32 flag_mask; /* nonzero for (borrow, cpu, flag) */
	const u32 *owner_id; /* single embedded member of an entry argument */
	const void __percpu *cpu_member; /* exact member on the owner's CPU */
	u32 member_off;
	u8 owner_arg;
	struct ebpfos_trace_contract *next;
};

/* A selected slot names an embedded member of a live object. */
struct ebpfos_member_read {
	const void __percpu *slot;
	const u32 *container;
	u32 member_off, word_off;
};

/* Exact scalar fields with independent operator grants. */
struct ebpfos_record_field {
	u32 offset, size;
	const char *grant;
	bool direct_only; /* only the entry's immediate private callee */
};

struct ebpfos_record_lock {
	const void __percpu *record;
	const u32 *type;
	u32 offset;
	unsigned long acquire, release;
	const struct ebpfos_record_field *clears, *updates;
};

/* A locked owner may clear a slot equal to its embedded member. */
struct ebpfos_percpu_clear {
	const void __percpu *slot;
	unsigned long entry;
	u32 member_off;
	const char *grant;
};

/* The entry owner keeps its embedded member live in this slot. */
struct ebpfos_member_slot {
	const void __percpu *slot;
	const char *grant;
};

/* The locked head and the queued member form a single list_move. */
struct ebpfos_list_move {
	const u32 *link_type;
	u32 guard_off, queued, node_off;
	const char *move_grant;
	const char *next_grant, *prev_grant, *first_grant;
};

/* Built-in owners register live fields before the end of kernel init.
 * A private pointer requires the resident function's namespace at entry.
 */
struct ebpfos_borrow {
	const u32 *owner_id, *target_id;
	u32 owner_size, offset;
	const char *entry_prefix;
	/* A built-in caller can guarantee a live argument at a specific slot. */
	bool (*live_arg)(unsigned long address, u32 index);
	const struct ebpfos_counted_array *array;
	const struct ebpfos_percpu_clear *clear;
	const struct ebpfos_record_lock *record_lock;
	const struct ebpfos_member_read *member_read;
	const struct ebpfos_record_field *entry_updates, *private_updates;
	const struct ebpfos_member_slot *selected_slot;
	const struct ebpfos_list_move *move;
	const struct ebpfos_trace_contract *trace;
	bool callback, percpu, cpu_index;
	struct ebpfos_borrow *next;
};

#define EBPFOS_BORROW_TYPE(type) BTF_ID_LIST_SINGLE(ebpfos_##type, struct, type)

#define EBPFOS_FIELD(type, member) \
	.owner_id = ebpfos_##type, .owner_size = sizeof(struct type), \
	.offset = offsetof(struct type, member)

struct bpf_kop;
#ifdef CONFIG_EBPFOS_KOPERATION
int ebpfos_preempt_delta(const struct bpf_kop *kop, u64 payload);
#else
static inline int ebpfos_preempt_delta(const struct bpf_kop *kop, u64 payload) { return 0; }
#endif

#ifdef CONFIG_EBPFOS
void ebpfos_register_index_result(struct ebpfos_index_result *rule);
int ebpfos_register_guarded_call(struct ebpfos_guarded_call *rule);
int ebpfos_register_trace_contract(struct ebpfos_trace_contract *rule);
void ebpfos_register_percpu_atomic(struct ebpfos_percpu_atomic *rule);
const struct ebpfos_percpu_atomic *ebpfos_percpu_atomics(void);
void ebpfos_register_percpu_borrow(struct ebpfos_percpu_borrow *rule);
void ebpfos_register_borrows(struct ebpfos_borrow *rules, u32 count);
const struct ebpfos_borrow *ebpfos_resident_borrows(void);
bool ebpfos_native_kfunc(u32 id);
#else
static inline bool ebpfos_native_kfunc(u32 id) { return false; }
static inline const struct ebpfos_percpu_atomic *ebpfos_percpu_atomics(void) { return NULL; }
static inline const struct ebpfos_borrow *ebpfos_resident_borrows(void)
{
	return NULL;
}
#endif

#endif /* _LINUX_EBPFOS_H */
