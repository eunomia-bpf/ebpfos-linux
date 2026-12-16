// SPDX-License-Identifier: GPL-2.0-only
/*
 * These are the scheduling policy related scheduler files, built
 * in a single compilation unit for build efficiency reasons.
 *
 * ( Incidentally, the size of the compilation unit is roughly
 *   comparable to core.c and fair.c, the other two big
 *   compilation units. This helps balance build time, while
 *   coalescing source files to amortize header inclusion
 *   cost. )
 *
 * core.c and fair.c are built separately.
 */

/* Headers: */
#include <linux/sched/clock.h>
#include <linux/sched/cputime.h>
#include <linux/sched/hotplug.h>
#include <linux/sched/isolation.h>
#include <linux/sched/posix-timers.h>
#include <linux/sched/rt.h>

#include <linux/cpuidle.h>
#include <linux/jiffies.h>
#include <linux/kobject.h>
#include <linux/livepatch.h>
#include <linux/pm.h>
#include <linux/psi.h>
#include <linux/rhashtable.h>
#include <linux/seq_buf.h>
#include <linux/seqlock_api.h>
#include <linux/slab.h>
#include <linux/suspend.h>
#include <linux/tsacct_kern.h>
#include <linux/vtime.h>
#include <linux/sysrq.h>
#include <linux/percpu-rwsem.h>

#include <uapi/linux/sched/types.h>

/* The policy and fair translation units both instantiate this wrapper.
 * Give the policy copy a stable identity for its resident contract.
 */
#if defined(CONFIG_EBPFOS) && defined(CONFIG_SMP) && defined(CONFIG_TRACEPOINTS) && \
    !defined(CONFIG_FAIR_GROUP_SCHED)
#define __do_trace_pelt_cfs_tp __do_trace_pelt_cfs_policy_tp
#endif
#include "sched.h"
#ifdef __do_trace_pelt_cfs_tp
static_assert(__same_type(__do_trace_pelt_cfs_policy_tp, void (struct cfs_rq *)));
#undef __do_trace_pelt_cfs_tp
#endif
#include "smp.h"

#include "autogroup.h"
#include "stats.h"
#include "pelt.h"

/* Source code modules: */

#include "idle.c"

#include "rt.c"
#include "cpudeadline.c"

#include "pelt.c"

#include "cputime.c"
#include "deadline.c"

#ifdef CONFIG_SCHED_CLASS_EXT
# include "ext_internal.h"
# include "ext.c"
# include "ext_idle.c"
#endif

#include "syscalls.c"
