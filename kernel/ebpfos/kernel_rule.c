// SPDX-License-Identifier: GPL-2.0-only
/* Rules run on resolution, never on the cached indirect-call path. */
#include <linux/bpf_kernel_rule.h>
#include <linux/bpf_kernel_rule_context.h>
#include <linux/bpf_operations.h>
#include <linux/btf.h>
#include <linux/cgroup.h>
#include <linux/ebpfos_operations.h>
#include <linux/ebpfos_rule_cache.h>
#include <linux/ebpfos_task_rule.h>
#include <linux/ebpfos_ptview.h>
#include <linux/filter.h>
#include <linux/hash.h>
#include <linux/mutex.h>
#include <linux/mm.h>
#include <linux/nsproxy.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <net/net_namespace.h>

struct rule_version {
 struct bpf_operations_set *operations;
 struct ebpfos_task_view_request *tasks;
#ifdef CONFIG_EBPFOS_AUTOBIND
 struct ebpfos_ptview *view;
#endif
};
struct rule_generation {
 refcount_t refs;
 struct bpf_prog *program;
 struct cgroup *scope;
 u32 count;
 bool has_tasks;
 struct rule_version versions[];
};
struct kernel_rule_link {
 struct bpf_link link;
 struct list_head node;
 struct rule_generation *generation;
 bool attached;
};
struct rule_choice { struct rule_generation *generation; u32 selection; };
struct ebpfos_rule_decision {
 refcount_t refs;
 u64 epoch;
 u32 count;
 struct rule_choice choices[];
};
static DEFINE_MUTEX(rule_mutex);
static DEFINE_RWLOCK(rule_lock);
static u32 rule_count;
static LIST_HEAD(rule_links);
static atomic64_t rule_epoch = ATOMIC64_INIT(1);

/* Rule programs use the ordinary BPF helper table. */
static bool rule_access(int off, int size, enum bpf_access_type type,
 const struct bpf_prog *prog, struct bpf_insn_access_aux *info)
{
 return true;
}
const struct bpf_verifier_ops bpf_kernel_rule_verifier_ops = {
 .get_func_proto = bpf_base_func_proto, .is_valid_access = rule_access,
};
const struct bpf_prog_ops bpf_kernel_rule_prog_ops = {};

static void generation_put(struct rule_generation *generation)
{
 u32 i;
 if (!generation || !refcount_dec_and_test(&generation->refs)) return;
 for (i = 0; i < generation->count; ++i) {
#ifdef CONFIG_EBPFOS_AUTOBIND
  ebpfos_ptview_put(generation->versions[i].view);
#endif
  bpf_operations_set_put(generation->versions[i].operations);ebpfos_rule_task_put(generation->versions[i].tasks);
 }
#ifdef CONFIG_CGROUPS
 if (generation->scope) cgroup_put(generation->scope);
#endif
 bpf_prog_put(generation->program);kfree(generation);
}
u64 ebpfos_rule_epoch(void) { return atomic64_read(&rule_epoch); }
EXPORT_SYMBOL_GPL(ebpfos_rule_epoch);
bool ebpfos_rule_active(void) { return READ_ONCE(rule_count) != 0; }
void ebpfos_rule_context(struct bpf_kernel_rule_ctx *ctx, u64 object, u64 binding)
{
 memset(ctx, 0, sizeof(*ctx));
#ifdef CONFIG_EBPFOS_PLT
 ctx->file_descriptor = ~0ULL;
#endif
 ctx->object = object;ctx->binding = binding;
 /* Object identities are supplied by their owner. The hash is stable across
  * epochs and independent of unrelated rule changes. */
 ctx->sample_hash = hash_64(object, 32);
 ctx->epoch = ebpfos_rule_epoch();
 if (in_task()) {
  ctx->task = task_pid_nr(current);
#ifdef CONFIG_EBPFOS_PLT
  ctx->process = task_tgid_nr(current);
#endif
  rcu_read_lock();
  ctx->process_subtree = task_tgid_nr(rcu_dereference(current->real_parent));
#ifdef CONFIG_CGROUPS
  ctx->cgroup = cgroup_id(task_dfl_cgroup(current));
#endif
  rcu_read_unlock();
  if (current->nsproxy && current->nsproxy->net_ns) ctx->netns = current->nsproxy->net_ns->ns.inum;
 }
}
EXPORT_SYMBOL_GPL(ebpfos_rule_context);

struct ebpfos_rule_decision *ebpfos_rule_resolve(const struct bpf_kernel_rule_ctx *context, gfp_t gfp)
{
 struct kernel_rule_link *link;
 struct ebpfos_rule_decision *decision;
 struct bpf_kernel_rule_ctx ctx = *context;
 u32 count = 0;
 unsigned long flags;
 /* Copy leases under the publication lock; run verified programs after
  * dropping it. GFP_ATOMIC supports an interrupt with no originating task. */
 for (;;) {
  count = READ_ONCE(rule_count);
  decision = kzalloc(struct_size(decision, choices, count), gfp);
  if (!decision) return ERR_PTR(-ENOMEM);
  read_lock_irqsave(&rule_lock, flags);
  if (rule_count > count) {
   read_unlock_irqrestore(&rule_lock, flags);kfree(decision);continue;
  }
  refcount_set(&decision->refs, 1);decision->epoch = ctx.epoch = ebpfos_rule_epoch();
  list_for_each_entry(link, &rule_links, node) {
   struct rule_generation *generation = link->generation;
   struct rule_choice *choice = &decision->choices[decision->count++];
   refcount_inc(&generation->refs);choice->generation = generation;
  }
  read_unlock_irqrestore(&rule_lock, flags);break;
 }
 for (count = 0; count < decision->count; ++count) {
  struct rule_choice *choice = &decision->choices[count];
  struct rule_generation *generation = choice->generation;
  if (!generation->scope ||
      bpf_kernel_rule_cgroup_under(&ctx, cgroup_id(generation->scope)))
   choice->selection = bpf_prog_run_pin_on_cpu(generation->program, &ctx);
 }
 return decision;
}
EXPORT_SYMBOL_GPL(ebpfos_rule_resolve);
struct ebpfos_rule_decision *ebpfos_rule_decision_get(struct ebpfos_rule_decision *decision)
{ if (decision) refcount_inc(&decision->refs);return decision; }
EXPORT_SYMBOL_GPL(ebpfos_rule_decision_get);
void ebpfos_rule_decision_put(struct ebpfos_rule_decision *decision)
{
 u32 i;
 if (!decision || !refcount_dec_and_test(&decision->refs)) return;
 for (i = 0; i < decision->count; ++i) generation_put(decision->choices[i].generation);
 kfree(decision);
}
EXPORT_SYMBOL_GPL(ebpfos_rule_decision_put);
struct ebpfos_operations *ebpfos_rule_operations(struct ebpfos_rule_decision *decision,
 const void *original, u32 type, size_t size)
{
 struct ebpfos_operations *operations;
 u32 i;
 for (i = 0; decision && i < decision->count; ++i) {
  struct rule_choice *choice = &decision->choices[i];
  u32 selected = choice->selection;
  if (!selected || selected > choice->generation->count) continue;
  operations = bpf_operations_find(choice->generation->versions[selected - 1].operations, original, type, size);
  if (operations) return operations;
 }
 return NULL;
}
EXPORT_SYMBOL_GPL(ebpfos_rule_operations);

#ifdef CONFIG_EBPFOS_AUTOBIND
struct binding_changes {
 struct ebpfos_ptview_change *changes;
 unsigned int count, capacity;
};

static int collect_change(unsigned long address, const void *bytes, size_t size, void *opaque)
{
 struct binding_changes *set = opaque;
 while (size) {
  size_t part = min_t(size_t, size, PAGE_SIZE - offset_in_page(address));
  if (set->count == set->capacity) {
   unsigned int capacity = set->capacity ? set->capacity * 2 : 16;
   void *next = krealloc_array(set->changes, capacity, sizeof(*set->changes), GFP_KERNEL);
   if (!next) return -ENOMEM;
   set->changes = next;set->capacity = capacity;
  }
  set->changes[set->count++] = (struct ebpfos_ptview_change){address, bytes, part};
  bytes += part;address += part;size -= part;
 }
 return 0;
}
static struct ebpfos_ptview *rule_prepare_view(struct bpf_operations_set *operations,
 struct ebpfos_task_view_request *tasks)
{
 struct binding_changes changes = {};
 struct ebpfos_ptview *view = NULL;
 int error = bpf_operations_visit_changes(operations, collect_change, &changes);
 if (!error) error = ebpfos_rule_task_visit_changes(tasks, collect_change, &changes);
 if (!error && changes.count)
  view = ebpfos_ptview_prepare(changes.changes, changes.count, NULL);
 kfree(changes.changes);
 return error ? ERR_PTR(error) : view;
}

static int rule_views(struct ebpfos_rule_decision *decision, struct ebpfos_ptview ***result)
{
 struct ebpfos_ptview **views = kcalloc(decision->count, sizeof(*views), GFP_KERNEL);
 u32 i, count = 0;
 if (decision->count && !views) return -ENOMEM;
 for (i = 0; decision && i < decision->count; ++i) {
  struct rule_choice *choice = &decision->choices[i];
  u32 selected = choice->selection;
  if (!selected || selected > choice->generation->count) continue;
  if (choice->generation->versions[selected - 1].view) views[count++] = choice->generation->versions[selected - 1].view;
 }
 *result = views;return count;
}
static void release_decision(void *decision) { ebpfos_rule_decision_put(decision); }

int ebpfos_rule_bind_view(struct ebpfos_rule_decision *decision)
{
 struct ebpfos_ptview **inputs, *view;
 int error, count = rule_views(decision, &inputs);
 if (count < 0) return count;
 view = ebpfos_ptview_compose(inputs, count);kfree(inputs);
 if (IS_ERR(view)) return PTR_ERR(view);
 error = ebpfos_ptview_bind(view);
 if (!error && view)
  ebpfos_ptview_mm_retain(current->mm, release_decision, ebpfos_rule_decision_get(decision));
 ebpfos_ptview_put(view);
 return error;
}

#endif

bool ebpfos_rule_task_choices(struct ebpfos_rule_decision *decision)
{
 u32 i;
 for (i = 0; decision && i < decision->count; ++i) {
  struct rule_choice *choice = &decision->choices[i];
  /* An empty task selection supplies no enclosing version. Object-only
   * policies must resolve again with the actual owner's identity. */
  if (choice->selection && choice->selection <= choice->generation->count &&
      choice->generation->has_tasks) return true;
 }
 return false;
}
#ifdef CONFIG_EBPFOS_PLT
int ebpfos_rule_selected_bindings(struct ebpfos_rule_decision *decision,
 ebpfos_rule_binding_visit visit, void *opaque)
{
 u32 i;
 int error;
 for (i = 0; decision && i < decision->count; ++i) {
  struct rule_choice *choice = &decision->choices[i];
  u32 selected = choice->selection;
  if (!selected || selected > choice->generation->count) continue;
  error = ebpfos_rule_task_bindings(choice->generation->versions[selected - 1].tasks, visit, opaque);
  if (error) return error;
 }
 return 0;
}
#endif
void ebpfos_rule_task_table(struct ebpfos_rule_decision *decision, void *table)
{
 u32 i;
 for (i = 0; decision && i < decision->count; ++i) {
  struct rule_choice *choice = &decision->choices[i];
  u32 selected = choice->selection;
  if (selected && selected <= choice->generation->count)
   ebpfos_rule_task_copy(choice->generation->versions[selected - 1].tasks, table);
 }
}

void ebpfos_rule_cache_init(struct ebpfos_rule_cache *cache, void **slot,
 const void *original, const void *resolver, u32 type, u32 size,
 const struct bpf_kernel_rule_ctx *context)
{
 memset(cache, 0, sizeof(*cache));
 cache->slot = slot;cache->original = original;cache->resolver = resolver;
 cache->type = type;cache->size = size;cache->context = *context;
 cache->member = U32_MAX;
 cache->epoch = ebpfos_rule_epoch();
 WRITE_ONCE(*slot, (void *)resolver);
}
EXPORT_SYMBOL_GPL(ebpfos_rule_cache_init);
void ebpfos_rule_cache_init_member(struct ebpfos_rule_cache *cache, void **slot,
 const void *original, const void *resolver, u32 type, u32 size, u32 member,
 const struct bpf_kernel_rule_ctx *context)
{
 ebpfos_rule_cache_init(cache, slot, original, resolver, type, size, context);
 cache->member = member;
}
EXPORT_SYMBOL_GPL(ebpfos_rule_cache_init_member);
int ebpfos_rule_cache_resolve(struct ebpfos_rule_cache *cache,
 struct ebpfos_rule_decision *inherited, gfp_t gfp)
{
 struct ebpfos_rule_decision *decision;
 struct ebpfos_operations *operations;
 const void *table;
 void *entry;
 decision = inherited ? ebpfos_rule_decision_get(inherited) : ebpfos_rule_resolve(&cache->context, gfp);
 if (IS_ERR(decision)) return PTR_ERR(decision);
 operations = ebpfos_rule_operations(decision, cache->original, cache->type, cache->size);
 table = operations ? ebpfos_operations_table(operations) : cache->original;
 if (cache->member == U32_MAX) entry = (void *)table;
 else memcpy(&entry, table + cache->member, sizeof(entry));
 WRITE_ONCE(*cache->slot, entry);
 ebpfos_operations_put(cache->operations);ebpfos_rule_decision_put(cache->decision);
 cache->decision = decision;cache->operations = operations;cache->epoch = decision->epoch;
 cache->inherited = inherited != NULL;
 return 0;
}
EXPORT_SYMBOL_GPL(ebpfos_rule_cache_resolve);
void ebpfos_rule_cache_quiescent(struct ebpfos_rule_cache *cache)
{
 if (!cache->inherited && cache->epoch == ebpfos_rule_epoch()) return;
 WRITE_ONCE(*cache->slot, (void *)cache->resolver);
 ebpfos_operations_put(cache->operations);cache->operations = NULL;
 ebpfos_rule_decision_put(cache->decision);cache->decision = NULL;
 cache->epoch = ebpfos_rule_epoch();
 cache->inherited = false;
}
EXPORT_SYMBOL_GPL(ebpfos_rule_cache_quiescent);
static bool rule_decision_same(const struct ebpfos_rule_decision *a,
 const struct ebpfos_rule_decision *b)
{
 u32 i;
 if (a == b) return true;
 if (!a || !b || a->count != b->count) return false;
 for (i = 0; i < a->count; ++i)
  if (a->choices[i].generation != b->choices[i].generation ||
      a->choices[i].selection != b->choices[i].selection) return false;
 return true;
}
#ifdef CONFIG_EBPFOS_PLT
u64 ebpfos_rule_decision_epoch(const struct ebpfos_rule_decision *decision)
{ return decision ? decision->epoch : 0; }
bool ebpfos_rule_decision_same(const struct ebpfos_rule_decision *a,
 const struct ebpfos_rule_decision *b) { return rule_decision_same(a, b); }
#endif
void ebpfos_rule_cache_quiescent_inherit(struct ebpfos_rule_cache *cache,
 struct ebpfos_rule_decision *inherited)
{
 if (!inherited) {ebpfos_rule_cache_quiescent(cache);return;}
 if (rule_decision_same(cache->decision, inherited)) {cache->inherited = true;return;}
 /* Inheritance only acquires existing leases and copies a prepared address.
  * It does not allocate or execute a program, including in interrupt context. */
 ebpfos_rule_cache_resolve(cache, inherited, GFP_ATOMIC);
}
EXPORT_SYMBOL_GPL(ebpfos_rule_cache_quiescent_inherit);
void ebpfos_rule_cache_destroy(struct ebpfos_rule_cache *cache)
{
 ebpfos_operations_put(cache->operations);ebpfos_rule_decision_put(cache->decision);
 cache->operations = NULL;cache->decision = NULL;
}
EXPORT_SYMBOL_GPL(ebpfos_rule_cache_destroy);

static bool rule_unlink(struct kernel_rule_link *link)
{
 unsigned long flags;

 lockdep_assert_held(&rule_mutex);
 if (!link->attached) return false;
 write_lock_irqsave(&rule_lock, flags);
 list_del(&link->node);
 --rule_count;
 link->attached = false;
 atomic64_inc(&rule_epoch);
 write_unlock_irqrestore(&rule_lock, flags);
 if (link->generation->has_tasks) ebpfos_task_rule_unclaim();
 return true;
}

#ifdef CONFIG_CGROUPS
void ebpfos_rule_scope_offline(struct cgroup *scope)
{
 struct kernel_rule_link *link, *next;
 bool changed = false;

 lockdep_assert_held(&cgroup_mutex);
 if (!ebpfos_rule_active()) return;
 mutex_lock(&rule_mutex);
 list_for_each_entry_safe(link, next, &rule_links, node)
  if (link->generation->scope == scope)
   changed |= rule_unlink(link);
 mutex_unlock(&rule_mutex);
 if (changed) ebpfos_task_rules_changed();
}
#endif

static int rule_detach(struct bpf_link *base)
{
 struct kernel_rule_link *link = container_of(base, struct kernel_rule_link, link);
 bool detached;

 mutex_lock(&rule_mutex);
 detached = rule_unlink(link);
 mutex_unlock(&rule_mutex);
 if (detached) ebpfos_task_rules_changed();
 return 0;
}
static void rule_release(struct bpf_link *base) { rule_detach(base); }
static void rule_dealloc(struct bpf_link *base)
{
 struct kernel_rule_link *link = container_of(base, struct kernel_rule_link, link);
 generation_put(link->generation);kfree(link);
}
static int rule_update(struct bpf_link *base, struct bpf_prog *program, struct bpf_prog *old)
{
 struct kernel_rule_link *link = container_of(base, struct kernel_rule_link, link);
 struct rule_generation *next, *before;
 u32 i;
 unsigned long flags;
 mutex_lock(&rule_mutex);
 before = link->generation;
 if (!link->attached) {mutex_unlock(&rule_mutex);return -ENOLINK;}
 if (old && old != before->program) {mutex_unlock(&rule_mutex);return -EPERM;}
 next = kzalloc(struct_size(next, versions, before->count), GFP_KERNEL);
 if (!next) {mutex_unlock(&rule_mutex);return -ENOMEM;}
 refcount_set(&next->refs, 1);
 
 
 next->program = program;next->count = before->count;
 next->scope = before->scope;
#ifdef CONFIG_CGROUPS
 if (next->scope) cgroup_get(next->scope);
#endif
 next->has_tasks = before->has_tasks;
 for (i = 0; i < next->count; ++i) {
  next->versions[i].operations = bpf_operations_set_get(before->versions[i].operations);
  next->versions[i].tasks = ebpfos_rule_task_get(before->versions[i].tasks);
#ifdef CONFIG_EBPFOS_AUTOBIND
  next->versions[i].view = ebpfos_ptview_get(before->versions[i].view);
#endif
 }
 write_lock_irqsave(&rule_lock, flags);
 link->generation = next;
 /* bpf_link owns its own program reference independently of decisions. */
 bpf_prog_inc(program);link->link.prog = program;atomic64_inc(&rule_epoch);
 write_unlock_irqrestore(&rule_lock, flags);
 mutex_unlock(&rule_mutex);
 bpf_prog_put(before->program);generation_put(before);ebpfos_task_rules_changed();return 0;
}
static int rule_info(const struct bpf_link *base, struct bpf_link_info *info)
{
 const struct kernel_rule_link *link = container_of(base, struct kernel_rule_link, link);
 mutex_lock(&rule_mutex);
 info->kernel_rule.epoch = ebpfos_rule_epoch();
 info->kernel_rule.versions = link->generation->count;
 info->kernel_rule.detached = !link->attached;
 mutex_unlock(&rule_mutex);return 0;
}
static void rule_fdinfo(const struct bpf_link *base, struct seq_file *seq)
{
 struct bpf_link_info info = {};
 rule_info(base, &info);
 seq_printf(seq, "epoch:\t%llu\nversions:\t%u\ndetached:\t%u\n",
  info.kernel_rule.epoch, info.kernel_rule.versions, info.kernel_rule.detached);
}
static const struct bpf_link_ops kernel_rule_link_ops = {
 .release = rule_release, .dealloc = rule_dealloc, .detach = rule_detach,
 .update_prog = rule_update, .fill_link_info = rule_info, .show_fdinfo = rule_fdinfo,
};

/* Alternatives within one link are mutually exclusive. Independent links
 * can select any pair of versions, even after a program replacement. */
static int rule_check_owner(const struct rule_generation *candidate)
{
 const struct kernel_rule_link *link;
 u32 i, j;

 lockdep_assert_held(&rule_mutex);
#ifdef CONFIG_CGROUPS
 if (candidate->scope && cgroup_is_dead(candidate->scope)) return -ENODEV;
#endif
 list_for_each_entry(link, &rule_links, node) {
  const struct rule_generation *owner = link->generation;

#ifdef CONFIG_CGROUPS
  if (candidate->scope && owner->scope &&
      !cgroup_is_descendant(candidate->scope, owner->scope) &&
      !cgroup_is_descendant(owner->scope, candidate->scope))
   continue;
#endif
  for (i = 0; i < candidate->count; ++i) {
   const struct rule_version *a = &candidate->versions[i];

   for (j = 0; j < owner->count; ++j) {
    const struct rule_version *b = &owner->versions[j];

    if (ebpfos_rule_task_intersects(a->tasks, b->tasks) ||
        bpf_operations_share_table(a->operations, b->operations))
     return -EBUSY;
   }
  }
 }
 return 0;
}

int bpf_kernel_rule_link_create(const union bpf_attr *attr)
{
 struct bpf_kernel_rule_version *versions;
 struct rule_generation *generation;
 struct kernel_rule_link *link;
 struct bpf_link_primer primer;
 struct bpf_prog *program;
 u32 i, count = attr->link_create.kernel_rule.count;
 unsigned long flags;
 int error;
 versions = memdup_array_user(u64_to_user_ptr(attr->link_create.kernel_rule.versions),
                             count, sizeof(*versions));
 if (IS_ERR(versions)) return PTR_ERR(versions);
 program = bpf_prog_get(attr->link_create.prog_fd);
 if (IS_ERR(program)) {error = PTR_ERR(program);kfree(versions);return error;}
 
 generation = kzalloc(struct_size(generation, versions, count), GFP_KERNEL);
 if (!generation) {bpf_prog_put(program);kfree(versions);return -ENOMEM;}
 refcount_set(&generation->refs, 1);generation->program = program;generation->count = count;
 if (attr->link_create.target_fd) {
#ifdef CONFIG_CGROUPS
  generation->scope = cgroup_get_from_fd(attr->link_create.target_fd);
  if (IS_ERR(generation->scope)) {
   error = PTR_ERR(generation->scope);generation->scope = NULL;goto fail;
  }
  
#else
  error = -EOPNOTSUPP;goto fail;
#endif
 }
 for (i = 0; i < count; ++i) {
  u32 *fds;
  
  if (versions[i].function_count) {
   generation->versions[i].tasks = ebpfos_rule_task_prepare(&versions[i]);
   if (IS_ERR(generation->versions[i].tasks)) {
    error = PTR_ERR(generation->versions[i].tasks);generation->versions[i].tasks = NULL;goto fail;
   }
   generation->has_tasks = true;
  }
  if (versions[i].operations_count) {
   fds = memdup_user(u64_to_user_ptr(versions[i].operations_fds), versions[i].operations_count * sizeof(u32));
   if (IS_ERR(fds)) {error = PTR_ERR(fds);goto fail;}
   generation->versions[i].operations = bpf_operations_prepare(fds, versions[i].operations_count);kfree(fds);
   if (IS_ERR(generation->versions[i].operations)) {
    error = PTR_ERR(generation->versions[i].operations);generation->versions[i].operations = NULL;goto fail;
   }
   if (IS_ENABLED(CONFIG_EBPFOS_AUTOBIND)) generation->has_tasks = true;
  }
#ifdef CONFIG_EBPFOS_AUTOBIND
  generation->versions[i].view = rule_prepare_view(generation->versions[i].operations, generation->versions[i].tasks);
  if (IS_ERR(generation->versions[i].view)) {
   error = PTR_ERR(generation->versions[i].view);generation->versions[i].view = NULL;goto fail;
  }
#endif
 }
 kfree(versions);versions = NULL;
 link = kzalloc(sizeof(*link), GFP_KERNEL);
 if (!link) {error = -ENOMEM;goto fail;}
 link->generation = generation;
 bpf_prog_inc(program);
 bpf_link_init(&link->link, BPF_LINK_TYPE_KERNEL_RULE, &kernel_rule_link_ops, program, BPF_KERNEL_RULE);
 /* Serialize the final scope check and insertion with directory removal. */
 if (generation->scope) cgroup_lock();
 mutex_lock(&rule_mutex);
 error = rule_check_owner(generation);
 if (!error) error = bpf_link_prime(&link->link, &primer);
 if (!error) {
  if (generation->has_tasks) ebpfos_task_rule_claim();
  write_lock_irqsave(&rule_lock, flags);
  list_add_tail(&link->node, &rule_links);
  ++rule_count;
  link->attached = true;
  atomic64_inc(&rule_epoch);
  write_unlock_irqrestore(&rule_lock, flags);
 }
 mutex_unlock(&rule_mutex);
 if (generation->scope) cgroup_unlock();
 if (error) {bpf_prog_put(program);kfree(link);goto fail;}
 ebpfos_task_rules_changed();
 return bpf_link_settle(&primer);
fail:
 generation_put(generation);kfree(versions);return error;
}
