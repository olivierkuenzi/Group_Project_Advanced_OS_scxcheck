/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Project 7, invariant 3, rule 3.4 (runtime part): when a select_cpu kfunc
 * reports an idle CPU, that CPU is in p->cpus_ptr.
 *
 * ops.select_cpu() calls, in turn, the three select_cpu kfuncs:
 *   scx_bpf_select_cpu_dfl(), __scx_bpf_select_cpu_and() (through the
 *   compat.bpf.h wrapper) and the COMPAT scx_bpf_select_cpu_and() (no
 *   sub-scheduler is attached, so it takes the normal path).
 * Userspace keeps changing the workers' affinity while they wake up, which
 * is exactly the race p->pi_lock protects against.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei);

u64 nr_dfl, nr_and, nr_compat;
u64 nr_checked;
u64 nr_bad;

s32 BPF_STRUCT_OPS(p7aff_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	u32 which = bpf_get_prandom_u32() % 3;
	bool is_idle = false;
	s32 cpu;

	if (which == 0) {
		cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
	} else {
		if (which == 1)
			cpu = scx_bpf_select_cpu_and(p, prev_cpu, wake_flags, p->cpus_ptr, 0);
		else
			cpu = scx_bpf_select_cpu_and___compat(p, prev_cpu, wake_flags, p->cpus_ptr, 0);
		is_idle = cpu >= 0;
		if (!is_idle)
			cpu = prev_cpu;
	}
	if (which == 0)
		__sync_fetch_and_add(&nr_dfl, 1);
	else if (which == 1)
		__sync_fetch_and_add(&nr_and, 1);
	else
		__sync_fetch_and_add(&nr_compat, 1);

	if (is_idle) {
		__sync_fetch_and_add(&nr_checked, 1);
		if (!bpf_cpumask_test_cpu(cpu, p->cpus_ptr)) {
			__sync_fetch_and_add(&nr_bad, 1);
			scx_bpf_error("rule 3.4: idle CPU %d not in cpus_ptr of %s[%d] (kfunc %u)",
				      cpu, p->comm, p->pid, which);
		}
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, 0);
	}
	return cpu;
}

void BPF_STRUCT_OPS(p7aff_enqueue, struct task_struct *p, u64 enq_flags)
{
	scx_bpf_dsq_insert(p, SCX_DSQ_GLOBAL, SCX_SLICE_DFL, enq_flags);
}

void BPF_STRUCT_OPS(p7aff_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SEC(".struct_ops.link")
struct sched_ext_ops p7aff_ops = {
	.select_cpu		= (void *)p7aff_select_cpu,
	.enqueue		= (void *)p7aff_enqueue,
	.exit			= (void *)p7aff_exit,
	.name			= "p7_affinity",
};
