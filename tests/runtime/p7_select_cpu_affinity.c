/* SPDX-License-Identifier: GPL-2.0 */
/* Project 7, invariant 3, rule 3.4. See p7_select_cpu_affinity.bpf.c. */
#include "p7_common.h"
#include <bpf/bpf.h>
#include <scx/common.h>
#include "p7_select_cpu_affinity.bpf.skel.h"
#include "scx_test.h"

static enum scx_test_status setup(void **ctx)
{
	struct p7_select_cpu_affinity *skel;

	skel = p7_select_cpu_affinity__open();
	SCX_FAIL_IF(!skel, "Failed to open");
	SCX_ENUM_INIT(skel);
	SCX_FAIL_IF(p7_select_cpu_affinity__load(skel), "Failed to load skel");
	*ctx = skel;
	return SCX_TEST_PASS;
}

static enum scx_test_status run(void *ctx)
{
	struct p7_select_cpu_affinity *skel = ctx;
	struct bpf_link *link;
	int ncpu = sysconf(_SC_NPROCESSORS_ONLN);

	link = bpf_map__attach_struct_ops(skel->maps.p7aff_ops);
	SCX_FAIL_IF(!link, "Failed to attach scheduler");

	p7_run_workers(4 * ncpu, 5, 1);

	fprintf(stderr, "P7 3.4: calls dfl=%lu and=%lu compat=%lu checked=%lu bad=%lu exit=%d \"%s\"\n",
		skel->bss->nr_dfl, skel->bss->nr_and, skel->bss->nr_compat,
		skel->bss->nr_checked, skel->bss->nr_bad,
		skel->data->uei.kind, skel->data->uei.msg);

	/* still running, i.e. no scx_bpf_error(): checked before detaching */
	SCX_EQ(skel->data->uei.kind, EXIT_KIND(SCX_EXIT_NONE));
	bpf_link__destroy(link);

	SCX_EQ(skel->bss->nr_bad, 0);
	SCX_GT(skel->bss->nr_checked, 1000);
	SCX_GT(skel->bss->nr_dfl, 0);
	SCX_GT(skel->bss->nr_and, 0);
	SCX_GT(skel->bss->nr_compat, 0);
	return SCX_TEST_PASS;
}

static void cleanup(void *ctx)
{
	p7_select_cpu_affinity__destroy(ctx);
}

struct scx_test p7_select_cpu_affinity = {
	.name = "p7_select_cpu_affinity",
	.description = "P7 rule 3.4: an idle CPU returned by a select_cpu kfunc is in p->cpus_ptr",
	.setup = setup,
	.run = run,
	.cleanup = cleanup,
};
REGISTER_SCX_TEST(&p7_select_cpu_affinity)
