/* SPDX-License-Identifier: GPL-2.0 */
/* Project 7, invariant 1. See p7_dsq_iter_snapshot.bpf.c. */
#include "p7_common.h"
#include <bpf/bpf.h>
#include <scx/common.h>
#include "p7_dsq_iter_snapshot.bpf.skel.h"
#include "scx_test.h"

static enum scx_test_status setup(void **ctx)
{
	struct p7_dsq_iter_snapshot *skel;

	skel = p7_dsq_iter_snapshot__open();
	SCX_FAIL_IF(!skel, "Failed to open");
	SCX_ENUM_INIT(skel);
	SCX_FAIL_IF(p7_dsq_iter_snapshot__load(skel), "Failed to load skel");
	*ctx = skel;
	return SCX_TEST_PASS;
}

static enum scx_test_status run(void *ctx)
{
	struct p7_dsq_iter_snapshot *skel = ctx;
	struct bpf_link *link;
	int ncpu = sysconf(_SC_NPROCESSORS_ONLN);

	link = bpf_map__attach_struct_ops(skel->maps.p7it_ops);
	SCX_FAIL_IF(!link, "Failed to attach scheduler");

	p7_run_workers(4 * ncpu, 5, 0);

	fprintf(stderr, "P7 inv1: rounds=%lu returned=%lu moved=%lu dups=%lu exit=%d \"%s\"\n",
		skel->bss->nr_rounds, skel->bss->nr_returned, skel->bss->nr_moved,
		skel->bss->nr_dups, skel->data->uei.kind, skel->data->uei.msg);

	/* still running, i.e. no scx_bpf_error(): checked before detaching */
	SCX_EQ(skel->data->uei.kind, EXIT_KIND(SCX_EXIT_NONE));
	bpf_link__destroy(link);

	SCX_EQ(skel->bss->nr_dups, 0);
	SCX_GT(skel->bss->nr_moved, 1000);
	return SCX_TEST_PASS;
}

static void cleanup(void *ctx)
{
	p7_dsq_iter_snapshot__destroy(ctx);
}

struct scx_test p7_dsq_iter_snapshot = {
	.name = "p7_dsq_iter_snapshot",
	.description = "P7 inv1: tasks moved back into the iterated DSQ are not returned again",
	.setup = setup,
	.run = run,
	.cleanup = cleanup,
};
REGISTER_SCX_TEST(&p7_dsq_iter_snapshot)
