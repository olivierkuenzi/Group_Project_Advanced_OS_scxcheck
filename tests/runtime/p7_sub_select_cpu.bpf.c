/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Project 7, J31: runtime confirmation of the static finding.
 *
 * scx_bpf_select_cpu_and() (the COMPAT kfunc, ext_idle.c:1093-1112) calls
 * scx_task_sched(p) on its "sub-schedulers attached" error path before
 * anything takes p->pi_lock. scx_task_sched() is
 * rcu_dereference_protected(p->scx.sched, pi_lock held || rq lock held)
 * (ext_internal.h:1394-1397). From a SYSCALL program neither lock is held,
 * so with PROVE_RCU the kernel should report "suspicious
 * rcu_dereference_protected() usage".
 *
 * Setup: a root scheduler that accepts sub-schedulers, one sub-scheduler on
 * an empty cgroup (so root->children is not empty), and a SYSCALL program
 * that calls the COMPAT kfunc directly (the ___compat suffix skips the
 * inline wrapper of compat.bpf.h, which would pick __scx_bpf_select_cpu_and).
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

UEI_DEFINE(uei_root);
UEI_DEFINE(uei_sub);

int target_pid;
s32 result;
u32 called;

SEC("syscall")
int BPF_PROG(p7_call_select_cpu_and)
{
	struct task_struct *p;

	p = bpf_task_from_pid(target_pid);
	if (!p)
		return 1;
	/* p->cpus_ptr is an RCU pointer: the verifier wants an RCU read section */
	bpf_rcu_read_lock();
	result = scx_bpf_select_cpu_and___compat(p, 0, 0, p->cpus_ptr, 0);
	bpf_rcu_read_unlock();
	called = 1;
	bpf_task_release(p);
	return 0;
}

s32 BPF_STRUCT_OPS(p7_root_sub_attach, struct scx_sub_attach_args *args)
{
	return 0;
}

void BPF_STRUCT_OPS(p7_root_sub_detach, struct scx_sub_detach_args *args)
{
}

void BPF_STRUCT_OPS(p7_root_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei_root, ei);
}

void BPF_STRUCT_OPS(p7_sub_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei_sub, ei);
}

SEC(".struct_ops.link")
struct sched_ext_ops p7_root_ops = {
	.sub_attach		= (void *)p7_root_sub_attach,
	.sub_detach		= (void *)p7_root_sub_detach,
	.exit			= (void *)p7_root_exit,
	.name			= "p7_root",
};

SEC(".struct_ops.link")
struct sched_ext_ops p7_sub_ops = {
	.exit			= (void *)p7_sub_exit,
	.name			= "p7_sub",
};
