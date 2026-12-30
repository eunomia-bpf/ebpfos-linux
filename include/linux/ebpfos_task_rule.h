/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_EBPFOS_TASK_RULE_H
#define _LINUX_EBPFOS_TASK_RULE_H
#include <linux/types.h>
#include <linux/ebpfos_ptview.h>
struct cgroup;
struct task_struct;
struct ebpfos_rule_decision;
struct ebpfos_task_view_request;
struct bpf_kernel_rule_version;
struct bpf_operations_set;
#ifdef CONFIG_EBPFOS_PLT
struct ebpfos_task_rule;
struct ebpfos_task_rule_state { struct ebpfos_task_rule *binding; u32 version; };
struct ebpfos_task_rule *ebpfos_task_rule_request(u64 object, u64 request, u64 descriptor);
void ebpfos_task_rule_put(struct ebpfos_task_rule *);
struct ebpfos_task_rule_state ebpfos_task_rule_enter(struct ebpfos_task_rule *);
void ebpfos_task_rule_leave(struct ebpfos_task_rule_state);
struct ebpfos_function_binding;
typedef int (*ebpfos_rule_binding_visit)(const struct ebpfos_function_binding *, void *);
int ebpfos_rule_task_bindings(struct ebpfos_task_view_request *, ebpfos_rule_binding_visit, void *);
int ebpfos_rule_selected_bindings(struct ebpfos_rule_decision *, ebpfos_rule_binding_visit, void *);
void ebpfos_task_rule_started(struct task_struct *);
#endif
#ifdef CONFIG_EBPFOS_ENTRY_LINK
void ebpfos_rule_scope_offline(struct cgroup *scope);
bool ebpfos_rule_task_intersects(const struct ebpfos_task_view_request *a,
                                 const struct ebpfos_task_view_request *b);
void ebpfos_task_rule_claim(void);
void ebpfos_task_rule_unclaim(void);
void ebpfos_task_rule_mark(struct task_struct *);
void ebpfos_task_rules_changed(void);
void ebpfos_task_rule_resume(void);
void ebpfos_task_rule_fork(struct task_struct *);
void ebpfos_task_rule_free(struct task_struct *);
struct ebpfos_rule_decision *ebpfos_task_rule_decision(void);
struct ebpfos_task_view_request *ebpfos_rule_task_prepare(const struct bpf_kernel_rule_version *);
void ebpfos_rule_task_put(struct ebpfos_task_view_request *);
struct ebpfos_task_view_request *ebpfos_rule_task_get(struct ebpfos_task_view_request *);
int ebpfos_rule_task_visit_changes(struct ebpfos_task_view_request *, ebpfos_ptview_visit, void *);
void ebpfos_rule_task_copy(struct ebpfos_task_view_request *, void *);
bool ebpfos_rule_task_choices(struct ebpfos_rule_decision *);
void ebpfos_rule_task_table(struct ebpfos_rule_decision *, void *);
#else
static inline void ebpfos_rule_scope_offline(struct cgroup *scope) {}
static inline void ebpfos_task_rule_mark(struct task_struct *task) {}
static inline void ebpfos_task_rules_changed(void) {}
static inline void ebpfos_task_rule_resume(void) {}
static inline void ebpfos_task_rule_fork(struct task_struct *task) {}
static inline void ebpfos_task_rule_free(struct task_struct *task) {}
#endif
#endif
