/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_BPF_RESIDENT_H
#define _LINUX_BPF_RESIDENT_H

/* Layout of an immutable count/pointer pair owned by a built-in subsystem. */
struct bpf_resident_array {
	unsigned int count_off;
	unsigned int pointer_off;
	unsigned int stride;
	unsigned int max_count;
};

extern const struct bpf_resident_array ext4_orphan_blocks;

#endif
