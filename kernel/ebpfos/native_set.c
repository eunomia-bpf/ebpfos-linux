// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/bpf_native_abi.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/ebpfos.h>
#include <linux/init.h>
#include <linux/threads.h>
#include <asm/apicdef.h>

/* Carry configured scalar counts into the same BTF used for registration.
 * The resolver consumes these actual C values, rather than guessing a build
 * configuration or substituting a count from another image.
 */
enum ebpfos_native_scalar_counts {
	__native_count_none = 0,
#define NATIVE_FUNCTION(source, native, flags)
#define NATIVE_PROTOTYPE(source)
#define NATIVE_INLINE_FUNCTION(source, native, flags)
#define NATIVE_ALIAS(source, native)
#define NATIVE_ARG(native, index, tag)
#define NATIVE_ENUM_MAX(native, index, record, sentinel)
#define NATIVE_COUNT_MAX(native, index, count) __native_count_##native##_##index = (count),
#define NATIVE_POINTEE_TAG(native, index, tag)
#include <linux/ebpfos_native_set.def>
#undef NATIVE_FUNCTION
#undef NATIVE_PROTOTYPE
#undef NATIVE_INLINE_FUNCTION
#undef NATIVE_ALIAS
#undef NATIVE_ARG
#undef NATIVE_ENUM_MAX
#undef NATIVE_COUNT_MAX
#undef NATIVE_POINTEE_TAG
};
static enum ebpfos_native_scalar_counts __used native_scalar_count_btf;

BTF_KFUNCS_START_OPTIONAL(ebpfos_native_ids)
#define NATIVE_FUNCTION(source, native, flags) BTF_ID_FLAGS(func, native, flags)
#define NATIVE_PROTOTYPE(source)
#define NATIVE_INLINE_FUNCTION(source, native, flags) BTF_ID_FLAGS(func, native, flags)
#define NATIVE_ALIAS(source, native)
#define NATIVE_ARG(native, index, tag)
#define NATIVE_ENUM_MAX(native, index, record, sentinel)
#define NATIVE_COUNT_MAX(native, index, count)
#define NATIVE_POINTEE_TAG(native, index, tag)
#include <linux/ebpfos_native_set.def>
#undef NATIVE_FUNCTION
#undef NATIVE_PROTOTYPE
#undef NATIVE_INLINE_FUNCTION
#undef NATIVE_ALIAS
#undef NATIVE_ARG
#undef NATIVE_ENUM_MAX
#undef NATIVE_COUNT_MAX
#undef NATIVE_POINTEE_TAG
BTF_KFUNCS_END(ebpfos_native_ids)

bool ebpfos_native_kfunc(u32 id)
{
	return btf_id_set8_contains(&ebpfos_native_ids, id);
}

static const struct btf_kfunc_id_set ebpfos_native_set = {
	.set = &ebpfos_native_ids,
};

static int __init ebpfos_native_init(void)
{
	int ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &ebpfos_native_set);
	int tracing = ret ? ret :
		register_btf_kfunc_id_set(BPF_PROG_TYPE_TRACING, &ebpfos_native_set);

	pr_info("native kfunc set: count=%u registration=%d replacement=%d\n",
		ebpfos_native_ids.cnt, ret, tracing);
	return ret ? ret : tracing;
}
late_initcall(ebpfos_native_init);
