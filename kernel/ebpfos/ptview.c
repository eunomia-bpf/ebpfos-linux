// SPDX-License-Identifier: GPL-2.0-only
/* Per-mm kernel mappings. Only changed leaves and their page-table paths are
 * private. Ordinary data, table addresses and direct callers stay shared. */
#include <linux/ebpfos_ptview.h>
#include <linux/export.h>
#include <linux/ftrace.h>
#include <linux/kallsyms.h>
#include <linux/mm.h>
#include <linux/memory.h>
#include <linux/module.h>
#include <linux/preempt.h>
#include <linux/irqflags.h>
#include <linux/uaccess.h>
#include <linux/refcount.h>
#include <linux/rculist.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/spinlock.h>
#include "function_native.h"
#include <asm/pgalloc.h>
#include <asm/mmu_context.h>
#include <asm/set_memory.h>
#include <asm/tlbflush.h>

struct ptview_page {
 unsigned long address;
 struct page *copy;
 DECLARE_BITMAP(changed, PAGE_SIZE);
};
struct ebpfos_ptview {
 struct list_head text;
 struct module *owner;
 refcount_t refs;
 unsigned int count;
 struct ptview_page pages[];
};
/* Normal patchers and snapshot preparation hold text_mutex. Final puts may
 * run during page-table teardown, so the list uses a short spin lock. KGDB
 * stops other CPUs and may interrupt its owner: publish complete nodes and
 * unlink before freeing. Its sequence detects interrupted cold copies. */
static LIST_HEAD(text_views);
static DEFINE_RAW_SPINLOCK(text_views_lock);
static unsigned long text_stop_sequence;

/* Selected cells cover complete instruction regions and retain their binding. */
static void notrace copy_text_view(struct ebpfos_ptview *view, unsigned long address,
 const void *bytes, size_t size, void (*write)(void *, const void *, size_t))
{
 unsigned int i;
 for (i = 0; i < view->count; ++i) {
  struct ptview_page *page = &view->pages[i];
  size_t at = 0, source = 0, start, end, run;
  if (address >= page->address) {
   at = address - page->address;
   if (at >= PAGE_SIZE) continue;
  } else {
   source = page->address - address;
   if (source >= size) continue;
  }
  start = at;end = at + min_t(size_t, size - source, PAGE_SIZE - at);
  while (at < end) {
   while (at < end && test_bit(at, page->changed)) ++at;
   run = at;
   while (at < end && !test_bit(at, page->changed)) ++at;
   if (run < at) write(page_address(page->copy) + run, bytes + source + run - start, at - run);
  }
 }
}

/* The source is the Native physical backing, including for memset patching.
 * Reuse each stock patching phase and its memcpy primitive. If KGDB interrupted
 * this copy, repeat from that backing rather than replaying an obsolete input. */
void notrace ebpfos_ptview_text_poke(unsigned long address, const void *bytes,
 size_t size, void (*write)(void *, const void *, size_t), bool stopped)
{
 struct list_head *node;
 unsigned long flags = 0, sequence;
 if (stopped) WRITE_ONCE(text_stop_sequence, text_stop_sequence + 1);
 else raw_spin_lock_irqsave(&text_views_lock, flags);
 do {
  sequence = READ_ONCE(text_stop_sequence);
  for (node = READ_ONCE(text_views.next); node != &text_views; node = READ_ONCE(node->next))
   copy_text_view(list_entry(node, struct ebpfos_ptview, text), address, bytes, size, write);
 } while (sequence != READ_ONCE(text_stop_sequence));
 if (!stopped) raw_spin_unlock_irqrestore(&text_views_lock, flags);
}

static void notrace copy_view_bytes(void *to, const void *from, size_t size)
{ memcpy(to, from, size); }

/* Called only after the complete node is published. A debugger interrupting
 * preparation before publication cannot otherwise see the new snapshot. */
static void refresh_text_view(struct ebpfos_ptview *view)
{
 unsigned long flags, sequence;
 unsigned int i;
 raw_spin_lock_irqsave(&text_views_lock, flags);
 do {
  sequence = READ_ONCE(text_stop_sequence);
  for (i = 0; i < view->count; ++i) {
   unsigned int level;
   unsigned long address = view->pages[i].address;
   pte_t *pte = lookup_address(address, &level);
   copy_text_view(view, address, page_address(pfn_to_page(pte_pfn(*pte))), PAGE_SIZE, copy_view_bytes);
  }
 } while (sequence != READ_ONCE(text_stop_sequence));
 raw_spin_unlock_irqrestore(&text_views_lock, flags);
}
struct ptview_slot {
 pgd_t original, selected;
 unsigned int index;
};
struct ptview_mm {
 struct ebpfos_ptview *view;
 struct list_head tables;
 void (*release)(void *);
 void *lease;
 unsigned int count;
 struct ptview_slot slots[];
};

unsigned long ebpfos_ptview_symbol(const char *name) { return kallsyms_lookup_name(name); }
EXPORT_SYMBOL_GPL(ebpfos_ptview_symbol);
unsigned long ebpfos_ptview_entry(unsigned long address) { return ebpfos_view_entry(address); }
EXPORT_SYMBOL_GPL(ebpfos_ptview_entry);

/* Pass the complete pointer update to the existing publication visitor. */
int ebpfos_ptview_pointer_change(unsigned long address, const void *bytes,
 ebpfos_ptview_visit visit, void *data)
{
 return visit(address, bytes, sizeof(void *), data);
}

void ebpfos_ptview_put(struct ebpfos_ptview *view)
{
 unsigned int i;
 unsigned long flags;
 if (!view || !refcount_dec_and_test(&view->refs)) return;
 raw_spin_lock_irqsave(&text_views_lock, flags);
 if (!list_empty(&view->text)) list_del_rcu(&view->text);
 raw_spin_unlock_irqrestore(&text_views_lock, flags);
 for (i = 0; i < view->count; ++i) __free_page(view->pages[i].copy);
 kvfree(view);
}
EXPORT_SYMBOL_GPL(ebpfos_ptview_put);

void ebpfos_ptview_mm_retain(struct mm_struct *mm, void (*release)(void *), void *lease)
{
 struct ptview_mm *binding = mm->context.ptview;
 if (binding->release) binding->release(binding->lease);
 binding->release = release;binding->lease = lease;
}
struct ebpfos_ptview *ebpfos_ptview_get(struct ebpfos_ptview *view)
{ if (view) refcount_inc(&view->refs);return view; }

struct ebpfos_ptview *ebpfos_ptview_prepare(const struct ebpfos_ptview_change *changes, unsigned int count, struct module *owner)
{
 struct ebpfos_ptview *view;
 unsigned int i, j;
 size_t capacity = 0;
 int error = -EINVAL;
 unsigned long flags, sequence;
 /* A change can span pages; reserve metadata for each touched page before
  * composing overlapping changes into the same private snapshot. */
 for (i = 0; i < count; ++i)
  capacity += DIV_ROUND_UP(offset_in_page(changes[i].address) + changes[i].size, PAGE_SIZE);
 view = kvzalloc(struct_size(view, pages, capacity), GFP_KERNEL);
 if (!view) return ERR_PTR(-ENOMEM);
 refcount_set(&view->refs, 1);view->owner = owner;INIT_LIST_HEAD(&view->text);
 mutex_lock(&text_mutex);
 sequence = READ_ONCE(text_stop_sequence);
 for (i = 0; i < count; ++i) {
  size_t consumed = 0;
  while (consumed < changes[i].size) {
   unsigned long at = changes[i].address + consumed, address = at & PAGE_MASK;
   size_t offset = offset_in_page(at);
   size_t bytes = min_t(size_t, changes[i].size - consumed, PAGE_SIZE - offset);
   unsigned int level;
   pte_t *pte;
   for (j = 0; j < view->count; ++j) if (view->pages[j].address == address) break;
   if (j == view->count) {
    /* Only the selected shared mapping needs to become nonglobal. */
    error = set_memory_4k(address, 1);
    if (error) goto fail;
    error = set_memory_nonglobal(address, 1);
    if (error) goto fail;
    pte = lookup_address(address, &level);
    view->pages[j].copy = alloc_page(GFP_KERNEL);
    if (!view->pages[j].copy) {error = -ENOMEM;goto fail;}
    view->pages[j].address = address;
    memcpy(page_address(view->pages[j].copy), page_address(pfn_to_page(pte_pfn(*pte))), PAGE_SIZE);
    ++view->count;
   }
   memcpy(page_address(view->pages[j].copy) + offset, changes[i].bytes + consumed, bytes);
   bitmap_set(view->pages[j].changed, offset, bytes);
   consumed += bytes;
  }
 }
 raw_spin_lock_irqsave(&text_views_lock, flags);
 list_add_tail_rcu(&view->text, &text_views);
 raw_spin_unlock_irqrestore(&text_views_lock, flags);
 if (sequence != READ_ONCE(text_stop_sequence)) refresh_text_view(view);
 mutex_unlock(&text_mutex);return view;
fail:
 mutex_unlock(&text_mutex);
 ebpfos_ptview_put(view);return ERR_PTR(error);
}
EXPORT_SYMBOL_GPL(ebpfos_ptview_prepare);

/* All inputs were prepared at link time. Compose only their changed bytes;
 * independent rules may share a physical page without replacing each other. */
struct ebpfos_ptview *ebpfos_ptview_compose(struct ebpfos_ptview **views, unsigned int count)
{
 struct ebpfos_ptview *result;
 unsigned int n, i, j, maximum = 0;
 unsigned long flags, sequence;
 for (n = 0; n < count; ++n) maximum += views[n]->count;
 if (!maximum) return NULL;
 if (count == 1) return ebpfos_ptview_get(views[0]);
 result = kvzalloc(struct_size(result, pages, maximum), GFP_KERNEL);
 if (!result) return ERR_PTR(-ENOMEM);
 refcount_set(&result->refs, 1);
 INIT_LIST_HEAD(&result->text);
 mutex_lock(&text_mutex);
 sequence = READ_ONCE(text_stop_sequence);
 for (n = 0; n < count; ++n) for (i = 0; i < views[n]->count; ++i) {
  struct ptview_page *page = &views[n]->pages[i], *target;
  unsigned long bit;
  for (j = 0; j < result->count; ++j)
   if (result->pages[j].address == page->address) break;
  target = &result->pages[j];
  if (j == result->count) {
   target->copy = alloc_page(GFP_KERNEL);
   if (!target->copy) {mutex_unlock(&text_mutex);ebpfos_ptview_put(result);return ERR_PTR(-ENOMEM);}
   target->address = page->address;
   memcpy(page_address(target->copy), page_address(page->copy), PAGE_SIZE);
   ++result->count;
  } else for_each_set_bit(bit, page->changed, PAGE_SIZE)
   ((u8 *)page_address(target->copy))[bit] = ((u8 *)page_address(page->copy))[bit];
  bitmap_or(target->changed, target->changed, page->changed, PAGE_SIZE);
 }
 raw_spin_lock_irqsave(&text_views_lock, flags);
 list_add_tail_rcu(&result->text, &text_views);
 raw_spin_unlock_irqrestore(&text_views_lock, flags);
 if (sequence != READ_ONCE(text_stop_sequence)) refresh_text_view(result);
 mutex_unlock(&text_mutex);return result;
}
static void free_mapping(struct ptview_mm *binding)
{
 struct page *table, *next;
 struct module *owner;
 if (!binding) return;
 list_for_each_entry_safe(table, next, &binding->tables, lru) {
  list_del(&table->lru);
  __free_page(table);
 }
 owner = binding->view->owner;
 ebpfos_ptview_put(binding->view);
 if (binding->release) binding->release(binding->lease);
 kfree(binding);module_put(owner);
}

static void *copy_table(struct ptview_mm *binding, void *source, bool ptes)
{
 struct page *table;
 unsigned long *entries;
 unsigned int i;
 /* Private copies are ordinary, non-LRU pages owned by this binding. */
 list_for_each_entry(table, &binding->tables, lru)
  if (page_address(table) == source) return source;
 table = alloc_page(GFP_KERNEL);
 if (!table) return NULL;
 entries = page_address(table);
 copy_page(entries, source);
 /* A later publication can clear GLOBAL in the shared tree, but cannot
  * update this snapshot. Never let a copied leaf refill a global TLB
  * entry over another mm's replacement. At upper levels only large
  * mappings are leaves. Leave shared child tables and nonpresent bits alone.
  */
 for (i = 0; i < PAGE_SIZE / sizeof(*entries); ++i)
  if ((entries[i] & _PAGE_PRESENT) && (ptes || (entries[i] & _PAGE_PSE)))
   entries[i] &= ~_PAGE_GLOBAL;
 list_add(&table->lru, &binding->tables);
 return page_address(table);
}

static struct ptview_slot *find_slot(struct ptview_mm *binding, unsigned int index)
{
 unsigned int i;
 if (binding)
  for (i = 0; i < binding->count; ++i)
   if (binding->slots[i].index == index) return &binding->slots[i];
 return NULL;
}

static int map_page(struct ptview_mm *binding, struct mm_struct *mm,
 const struct ptview_page *page)
{
 unsigned long address = page->address;
 unsigned int index = pgd_index(address);
 struct ptview_slot *slot = find_slot(binding, index);
 pud_t *pud;
 pmd_t *pmd;
 pte_t *pte;
 void *copy;
 /* Four levels, folded p4d. Upper permission bits stay exactly as before. */
 if (!slot) {
  struct ptview_slot *old = find_slot(mm->context.ptview, index);
  /* Never derive the next mapping from a previous private path. */
  slot = &binding->slots[binding->count++];
  slot->index = index;
  slot->original = old ? old->original : mm->pgd[index];
  copy = copy_table(binding, (void *)pgd_page_vaddr(slot->original), false);
  if (!copy) return -ENOMEM;
  slot->selected = __pgd(__pa(copy) | (pgd_val(slot->original) & ~PTE_PFN_MASK));
 } else {
  copy = (void *)pgd_page_vaddr(slot->selected);
 }
 pud = (pud_t *)copy + pud_index(address);
 copy = copy_table(binding, (void *)pud_pgtable(*pud), false);
 if (!copy) return -ENOMEM;
 set_pud(pud, __pud(__pa(copy) | (pud_val(*pud) & ~PTE_PFN_MASK)));
 pmd = (pmd_t *)copy + pmd_index(address);
 copy = copy_table(binding, (void *)pmd_page_vaddr(*pmd), true);
 if (!copy) return -ENOMEM;
 set_pmd(pmd, __pmd(__pa(copy) | (pmd_val(*pmd) & ~PTE_PFN_MASK)));
 pte = (pte_t *)copy + pte_index(address);
 set_pte(pte, pfn_pte(page_to_pfn(page->copy),
  __pgprot(pte_val(*pte) & ~(PTE_PFN_MASK | _PAGE_GLOBAL))));
 return 0;
}

bool ebpfos_ptview_mm(const struct mm_struct *mm)
{ return mm && READ_ONCE(mm->context.ptview); }

static void evict_lazy_borrower(void *opaque)
{
 struct mm_struct *mm = opaque;
 if (this_cpu_read(cpu_tlbstate.loaded_mm) == mm &&
     this_cpu_read(cpu_tlbstate_shared.is_lazy))
  switch_mm_irqs_off(mm, &init_mm, current);
}

static void install_slots(struct mm_struct *mm, struct ptview_mm *binding, bool restore)
{
 unsigned int i;
 if (!binding) return;
 for (i = 0; i < binding->count; ++i) {
  struct ptview_slot *slot = &binding->slots[i];
  set_pgd(mm->pgd + slot->index, restore ? slot->original : slot->selected);
 }
}

int ebpfos_ptview_bind(struct ebpfos_ptview *view)
{
 struct mm_struct *mm = current->mm;
 struct ptview_mm *old, *next = NULL;
 unsigned int i;
 int error = 0;
 
 mmap_write_lock(mm);
 old = mm->context.ptview;
 if ((old ? old->view : NULL) == view) goto out;
 if (view) {
  /* Each changed page contributes at most one distinct root slot. */
  unsigned int capacity = min_t(unsigned int, view->count, PTRS_PER_PGD);
  next = kzalloc(struct_size(next, slots, capacity), GFP_KERNEL);
  if (!next) {error = -ENOMEM;goto out;}
  INIT_LIST_HEAD(&next->tables);
  refcount_inc(&view->refs);__module_get(view->owner);next->view = view;
  for (i = 0; i < view->count; ++i) {
   error = map_page(next, mm, &view->pages[i]);if (error) {free_mapping(next);goto out;}
  }
 }
 /* A kernel thread may already have borrowed this formerly-global mm.
  * Mark it private before draining lazy CPUs so no new borrower can enter.
  * This is cold publication work, never an ordinary call-path test. */
 if (next && !old) {
  WRITE_ONCE(mm->context.ptview, next);
  on_each_cpu_mask(mm_cpumask(mm), evict_lazy_borrower, mm, true);
 }
 /* Only root slots for changed kernel paths are published. User mappings
  * and all unaffected leaves remain the very same mappings. */
 install_slots(mm, old, true);
 install_slots(mm, next, false);
 WRITE_ONCE(mm->context.ptview, next);
 flush_tlb_mm(mm);
 free_mapping(old);
out:
 mmap_write_unlock(mm);return error;
}
EXPORT_SYMBOL_GPL(ebpfos_ptview_bind);

void ebpfos_ptview_mm_free(struct mm_struct *mm)
{
 struct ptview_mm *old = mm->context.ptview;
 if (!old) return;
 install_slots(mm, old, true);
 mm->context.ptview = NULL;free_mapping(old);
}

/* IRQ and softirq work is non-scheduling and cannot access user memory.
 * Use the architecture's temporary-mm path so Linux's loaded-mm and TLB
 * generation bookkeeping continue to agree with the hardware CR3. */
unsigned long ebpfos_ptview_work_enter(struct mm_struct *target)
{
 struct mm_struct *loaded = this_cpu_read(cpu_tlbstate.loaded_mm);
 struct ptview_mm *a = loaded->context.ptview, *b = target->context.ptview;
 if ((a ? a->view : NULL) == (b ? b->view : NULL)) return 0;
 return (unsigned long)use_temporary_mm(target);
}
EXPORT_SYMBOL_GPL(ebpfos_ptview_work_enter);
unsigned long notrace ebpfos_ptview_global_enter(void)
{
 struct mm_struct *loaded = this_cpu_read(cpu_tlbstate.loaded_mm);
 if (!ebpfos_ptview_mm(loaded)) return 0;
 return (unsigned long)use_temporary_mm(&init_mm);
}
EXPORT_SYMBOL_GPL(ebpfos_ptview_global_enter);
void notrace ebpfos_ptview_global_exit(unsigned long token)
{ if (token) unuse_temporary_mm((struct mm_struct *)token); }
EXPORT_SYMBOL_GPL(ebpfos_ptview_global_exit);

/* Link-time source data must not come from an already selected replacement.
 * Allocate buffers before entering this short, non-scheduling copy. Linux's
 * temporary-mm path preserves loaded-mm, TLB and breakpoint bookkeeping.
 */
int ebpfos_ptview_read_native(void *to, const void *from, size_t size)
{
 unsigned long flags, token;
 int error;
 preempt_disable();local_irq_save(flags);
 token = ebpfos_ptview_global_enter();
 error = copy_from_kernel_nofault(to, from, size);
 ebpfos_ptview_global_exit(token);
 local_irq_restore(flags);preempt_enable();
 return error;
}
EXPORT_SYMBOL_GPL(ebpfos_ptview_read_native);

/* NMI may interrupt switch_mm's own bookkeeping. It changes only hardware
 * CR3 and restores it before returning; it neither schedules nor flushes
 * another task's mappings. */
void notrace ebpfos_ptview_nmi_enter(struct ebpfos_ptview_nmi_state *state)
{
 unsigned long cr3;
 pgd_t *root;
 unsigned int i;
 state->cr3 = 0;
 cr3 = __native_read_cr3();root = __va(cr3 & CR3_ADDR_MASK);
 if (root == init_mm.pgd) return;
 /* NMI can land between the CR3 write and loaded_mm publication. Inspect
  * the actual kernel half, ignoring hardware accessed bits. In this
  * four-level prototype all default mms share these upper page tables. */
 for (i = PTRS_PER_PGD / 2; i < PTRS_PER_PGD; ++i)
  if ((pgd_val(root[i]) ^ pgd_val(init_mm.pgd[i])) & PTE_PFN_MASK) break;
 if (i == PTRS_PER_PGD) return;
 state->cr3 = cr3;state->loaded = this_cpu_read(cpu_tlbstate.loaded_mm);
 /* Existing nmi_uaccess_okay must see the same unavailable-user-mm state
  * as during switch_mm itself, while the global root has no user half. */
 this_cpu_write(cpu_tlbstate.loaded_mm, LOADED_MM_SWITCHING);
 barrier();native_write_cr3(__pa(init_mm.pgd));
}
void notrace ebpfos_ptview_nmi_exit(const struct ebpfos_ptview_nmi_state *state)
{
 if (!state->cr3) return;
 native_write_cr3(state->cr3);barrier();
 this_cpu_write(cpu_tlbstate.loaded_mm, state->loaded);
}

u64 ebpfos_ptview_leaf(struct mm_struct *mm, unsigned long address)
{
 pgd_t *pgd = pgd_offset(mm ? mm : &init_mm, address);
 p4d_t *p4d = p4d_offset(pgd, address);
 pud_t *pud = pud_offset(p4d, address);
 pmd_t *pmd;
 if (pud_leaf(*pud)) return pud_val(*pud);
 pmd = pmd_offset(pud, address);
 if (pmd_leaf(*pmd)) return pmd_val(*pmd);
 return pte_val(*pte_offset_kernel(pmd, address));
}
EXPORT_SYMBOL_GPL(ebpfos_ptview_leaf);

struct ptview_irq_stack { unsigned int depth; unsigned long roots[16]; };
static DEFINE_PER_CPU(struct ptview_irq_stack, irq_stack);
void ebpfos_ptview_irq_enter(void)
{
 struct ptview_irq_stack *stack = this_cpu_ptr(&irq_stack);
 stack->roots[stack->depth++] = ebpfos_ptview_global_enter();
}
void ebpfos_ptview_irq_exit(void)
{
 struct ptview_irq_stack *stack = this_cpu_ptr(&irq_stack);
 ebpfos_ptview_global_exit(stack->roots[--stack->depth]);
}
