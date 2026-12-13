/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Project 7, J31. See p7_sub_select_cpu.bpf.c. The test passes when the
 * error path is reached (the kfunc returns -EINVAL and the root scheduler
 * is aborted with "__scx_bpf_select_cpu_and() must be used"). Whether the
 * RCU splat appeared is read from the kernel log by tests/runtime/run.sh.
 */
#include <bpf/bpf.h>
#include <errno.h>
#include <scx/common.h>
#include <sched.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "p7_sub_select_cpu.bpf.skel.h"
#include "scx_test.h"

#define CGROUP "/sys/fs/cgroup/p7_sub_test"

static enum scx_test_status setup(void **ctx)
{
	struct p7_sub_select_cpu *skel;
	struct stat st;

	if (mkdir(CGROUP, 0755) && errno != EEXIST) {
		SCX_ERR("mkdir %s: %s", CGROUP, strerror(errno));
		return SCX_TEST_FAIL;
	}
	SCX_FAIL_IF(stat(CGROUP, &st), "stat %s", CGROUP);

	skel = p7_sub_select_cpu__open();
	SCX_FAIL_IF(!skel, "Failed to open");
	SCX_ENUM_INIT(skel);
	skel->struct_ops.p7_sub_ops->sub_cgroup_id = st.st_ino;
	SCX_FAIL_IF(p7_sub_select_cpu__load(skel), "Failed to load skel");

	*ctx = skel;
	return SCX_TEST_PASS;
}

static bool wait_exit(volatile int *kind, int secs)
{
	time_t end = time(NULL) + secs;

	while (*kind == EXIT_KIND(SCX_EXIT_NONE) && time(NULL) < end)
		sched_yield();
	return *kind != EXIT_KIND(SCX_EXIT_NONE);
}

static enum scx_test_status run(void *ctx)
{
	struct p7_sub_select_cpu *skel = ctx;
	struct bpf_link *root, *sub;
	int prog_fd, err;

	LIBBPF_OPTS(bpf_test_run_opts, topts);

	root = bpf_map__attach_struct_ops(skel->maps.p7_root_ops);
	SCX_FAIL_IF(!root, "Failed to attach root scheduler");

	sub = bpf_map__attach_struct_ops(skel->maps.p7_sub_ops);
	if (!sub) {
		SCX_ERR("Failed to attach sub-scheduler on %s", CGROUP);
		bpf_link__destroy(root);
		return SCX_TEST_FAIL;
	}

	skel->bss->target_pid = getpid();
	prog_fd = bpf_program__fd(skel->progs.p7_call_select_cpu_and);
	err = bpf_prog_test_run_opts(prog_fd, &topts);

	fprintf(stderr, "P7 J31: test_run=%d retval=%u called=%u result=%d\n",
		err, topts.retval, skel->bss->called, skel->bss->result);

	wait_exit(&skel->data->uei_root.kind, 5);
	fprintf(stderr, "P7 J31: root exit kind=%d msg=\"%s\"\n",
		skel->data->uei_root.kind, skel->data->uei_root.msg);

	bpf_link__destroy(sub);
	bpf_link__destroy(root);

	SCX_EQ(err, 0);
	SCX_EQ(skel->bss->called, 1);
	SCX_EQ(skel->bss->result, -EINVAL);
	SCX_EQ(skel->data->uei_root.kind, EXIT_KIND(SCX_EXIT_ERROR));
	SCX_ASSERT(strstr(skel->data->uei_root.msg, "__scx_bpf_select_cpu_and() must be used"));
	return SCX_TEST_PASS;
}

static void cleanup(void *ctx)
{
	p7_sub_select_cpu__destroy(ctx);
	rmdir(CGROUP);
}

struct scx_test p7_sub_select_cpu = {
	.name = "p7_sub_select_cpu",
	.description = "P7 J31: scx_bpf_select_cpu_and() with a sub-scheduler attached, from SYSCALL",
	.setup = setup,
	.run = run,
	.cleanup = cleanup,
};
REGISTER_SCX_TEST(&p7_sub_select_cpu)
