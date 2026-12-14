/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Project 7, invariant 2: a destroyed custom DSQ stays empty.
 *
 *   p7_inuse: destroys its DSQ while tasks are queued on it. destroy_dsq()
 *             sees dsq->nr != 0 under dsq->lock and refuses (ext.c:4661-4664).
 *   p7_gone:  destroys its (empty) DSQ in ops.init(), then inserts into it.
 *             The lookup reports "non-existent DSQ" and falls back to the
 *             global DSQ (find_dsq_for_dispatch, ext.c:1753-1760).
 *   p7_reuse: recreates an empty DSQ under the same ID and checks that the
 *             new queue holds the one test task before dispatch consumes it.
 *
 * The retained-pointer guard in dispatch_enqueue() (ext.c:1532) is covered
 * by static rules R5 and R6 and the Inv2 mutation tests.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define DSQ_INUSE 0x7101
#define DSQ_GONE 0x7102
#define DSQ_REUSE 0x7103

UEI_DEFINE(uei_inuse);
UEI_DEFINE(uei_gone);
UEI_DEFINE(uei_reuse);

u32 destroy_tried, destroy_done;
s32 nr_before_destroy = -1;

/* ---- p7_inuse ---- */

s32 BPF_STRUCT_OPS_SLEEPABLE(p7inuse_init)
{
	return scx_bpf_create_dsq(DSQ_INUSE, -1);
}

void BPF_STRUCT_OPS(p7inuse_enqueue, struct task_struct *p, u64 enq_flags)
{
	scx_bpf_dsq_insert(p, DSQ_INUSE, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(p7inuse_dispatch, s32 cpu, struct task_struct *prev)
{
	s32 nr;

	/*
	 * Nothing consumes from the DSQ before the destroy has returned, so
	 * the tasks seen here are still queued when destroy_dsq() checks nr.
	 * (A first version consumed concurrently and could destroy an
	 * already drained DSQ: a legal destroy, J47.)
	 */
	if (!destroy_done) {
		nr = scx_bpf_dsq_nr_queued(DSQ_INUSE);
		if (nr <= 0 || __sync_lock_test_and_set(&destroy_tried, 1))
			return;
		nr_before_destroy = nr;
		scx_bpf_destroy_dsq(DSQ_INUSE);
		destroy_done = 1;
	}
	scx_bpf_dsq_move_to_local(DSQ_INUSE, 0);
}

void BPF_STRUCT_OPS(p7inuse_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei_inuse, ei);
}

SEC(".struct_ops.link")
struct sched_ext_ops p7inuse_ops = {
	.enqueue		= (void *)p7inuse_enqueue,
	.dispatch		= (void *)p7inuse_dispatch,
	.init			= (void *)p7inuse_init,
	.exit			= (void *)p7inuse_exit,
	.name			= "p7_inuse",
};

/* ---- p7_gone ---- */

s32 BPF_STRUCT_OPS_SLEEPABLE(p7gone_init)
{
	s32 ret = scx_bpf_create_dsq(DSQ_GONE, -1);

	if (ret)
		return ret;
	scx_bpf_destroy_dsq(DSQ_GONE);
	return 0;
}

void BPF_STRUCT_OPS(p7gone_enqueue, struct task_struct *p, u64 enq_flags)
{
	scx_bpf_dsq_insert(p, DSQ_GONE, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(p7gone_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei_gone, ei);
}

SEC(".struct_ops.link")
struct sched_ext_ops p7gone_ops = {
	.enqueue		= (void *)p7gone_enqueue,
	.init			= (void *)p7gone_init,
	.exit			= (void *)p7gone_exit,
	.name			= "p7_gone",
};

/* ---- p7_reuse ---- */

s32 reuse_pid, reuse_cpu;
u32 reuse_insert_tried, reuse_moved;
s32 reuse_nr_before = -1;
s32 reuse_nr_before_move = -1;
s32 reuse_nr_after_move = -1;

s32 BPF_STRUCT_OPS_SLEEPABLE(p7reuse_init)
{
	s32 ret = scx_bpf_create_dsq(DSQ_REUSE, -1);

	if (ret)
		return ret;
	scx_bpf_destroy_dsq(DSQ_REUSE);
	ret = scx_bpf_create_dsq(DSQ_REUSE, -1);
	if (ret)
		return ret;
	reuse_nr_before = scx_bpf_dsq_nr_queued(DSQ_REUSE);
	return 0;
}

s32 BPF_STRUCT_OPS(p7reuse_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	/* Let ops.enqueue handle the test task's wakeup. */
	return prev_cpu;
}

void BPF_STRUCT_OPS(p7reuse_enqueue, struct task_struct *p, u64 enq_flags)
{
	if (p->pid == reuse_pid && (enq_flags & SCX_ENQ_WAKEUP) &&
	    !reuse_insert_tried) {
		/* Record that ops.enqueue saw the worker's wakeup. */
		reuse_insert_tried = 1;
		scx_bpf_dsq_insert(p, DSQ_REUSE, SCX_SLICE_DFL, enq_flags);
	} else {
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, enq_flags);
	}
}

void BPF_STRUCT_OPS(p7reuse_dispatch, s32 cpu, struct task_struct *prev)
{
	/* The worker's rq lock serializes this with its committed enqueue. */
	if (cpu != reuse_cpu || !reuse_insert_tried || reuse_moved)
		return;

	reuse_nr_before_move = scx_bpf_dsq_nr_queued(DSQ_REUSE);
	if (reuse_nr_before_move != 1) {
		scx_bpf_error("inv2: expected one task in the recreated DSQ, got %d", reuse_nr_before_move);
		return;
	}
	reuse_moved = scx_bpf_dsq_move_to_local(DSQ_REUSE, 0);
	if (reuse_moved)
		reuse_nr_after_move = scx_bpf_dsq_nr_queued(DSQ_REUSE);
}

void BPF_STRUCT_OPS(p7reuse_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei_reuse, ei);
}

SEC(".struct_ops.link")
struct sched_ext_ops p7reuse_ops = {
	.select_cpu		= (void *)p7reuse_select_cpu,
	.enqueue		= (void *)p7reuse_enqueue,
	.dispatch		= (void *)p7reuse_dispatch,
	.init			= (void *)p7reuse_init,
	.exit			= (void *)p7reuse_exit,
	.flags			= SCX_OPS_SWITCH_PARTIAL,
	.timeout_ms		= 3000,
	.name			= "p7_reuse",
};
