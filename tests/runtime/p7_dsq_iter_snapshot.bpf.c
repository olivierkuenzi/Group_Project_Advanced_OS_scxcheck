/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Project 7, invariant 1: the DSQ iterator returns a snapshot, each task at
 * most once.
 *
 * Every ops.dispatch() iterates the user DSQ and moves each returned task
 * back to the tail of the *same* DSQ (scx_bpf_dsq_move). The move gives the
 * task a new p->scx.dsq_seq, newer than the iterator's snapshot, so the
 * u32_before(cursor->priv, p->scx.dsq_seq) filter (ext.c:646) must skip it.
 * Without the snapshot the loop would meet every task again. A per-round map
 * of returned pids detects a second return.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define P7_DSQ 0x7001

UEI_DEFINE(uei);

u64 nr_rounds, nr_returned, nr_moved, nr_dups;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, s32);
	__type(value, u64);
} seen SEC(".maps");

s32 BPF_STRUCT_OPS_SLEEPABLE(p7it_init)
{
	return scx_bpf_create_dsq(P7_DSQ, -1);
}

void BPF_STRUCT_OPS(p7it_enqueue, struct task_struct *p, u64 enq_flags)
{
	scx_bpf_dsq_insert(p, P7_DSQ, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(p7it_dispatch, s32 cpu, struct task_struct *prev)
{
	u64 round = __sync_fetch_and_add(&nr_rounds, 1) + 1;
	struct task_struct *p;

	bpf_for_each(scx_dsq, p, P7_DSQ, 0) {
		s32 pid = p->pid;
		u64 *r = bpf_map_lookup_elem(&seen, &pid);

		if (r && *r == round) {
			__sync_fetch_and_add(&nr_dups, 1);
			scx_bpf_error("inv1: %s[%d] returned twice in one iteration", p->comm, pid);
			break;
		}
		bpf_map_update_elem(&seen, &pid, &round, BPF_ANY);
		__sync_fetch_and_add(&nr_returned, 1);

		if (scx_bpf_dsq_move(BPF_FOR_EACH_ITER, p, P7_DSQ, 0))
			__sync_fetch_and_add(&nr_moved, 1);
	}

	scx_bpf_dsq_move_to_local(P7_DSQ, 0);
}

void BPF_STRUCT_OPS(p7it_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SEC(".struct_ops.link")
struct sched_ext_ops p7it_ops = {
	.enqueue		= (void *)p7it_enqueue,
	.dispatch		= (void *)p7it_dispatch,
	.init			= (void *)p7it_init,
	.exit			= (void *)p7it_exit,
	.name			= "p7_iter",
};
