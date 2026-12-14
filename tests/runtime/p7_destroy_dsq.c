/* SPDX-License-Identifier: GPL-2.0 */
/* Project 7, invariant 2. See p7_destroy_dsq.bpf.c. */
#include "p7_common.h"
#include <bpf/bpf.h>
#include <errno.h>
#include <linux/sched.h>
#include <scx/common.h>
#include <string.h>
#include "p7_destroy_dsq.bpf.skel.h"
#include "scx_test.h"

static enum scx_test_status setup(void **ctx)
{
	struct p7_destroy_dsq *skel;

	skel = p7_destroy_dsq__open();
	SCX_FAIL_IF(!skel, "Failed to open");
	SCX_ENUM_INIT(skel);
	SCX_FAIL_IF(p7_destroy_dsq__load(skel), "Failed to load skel");
	*ctx = skel;
	return SCX_TEST_PASS;
}

/* Generate wakeups until the expected error is published or the attempts run out. */
static int run_one(struct bpf_map *map, int *kind)
{
	struct bpf_link *link = bpf_map__attach_struct_ops(map);
	int none = EXIT_KIND(SCX_EXIT_NONE);
	int exit_kind, i;

	if (!link)
		return -1;
	for (i = 0; i < 10 && __atomic_load_n(kind, __ATOMIC_ACQUIRE) == none; i++)
		p7_run_workers(8, 1, 0);
	/* Detaching a still-running scheduler would publish an unregister exit. */
	exit_kind = __atomic_load_n(kind, __ATOMIC_ACQUIRE);
	bpf_link__destroy(link);
	return exit_kind;
}

static int reuse_worker(struct p7_destroy_dsq *skel)
{
	struct sched_param param = {};
	int cpu = sched_getcpu();
	cpu_set_t cpus;

	if (cpu < 0)
		return -1;
	if (cpu >= CPU_SETSIZE) {
		errno = EOVERFLOW;
		return -1;
	}
	CPU_ZERO(&cpus);
	CPU_SET(cpu, &cpus);
	if (sched_setaffinity(0, sizeof(cpus), &cpus))
		return -1;

	/* The inherited BPF data mapping is shared with the parent. */
	skel->bss->reuse_cpu = cpu;
	skel->bss->reuse_pid = getpid();
	if (sched_setscheduler(0, SCHED_EXT, &param))
		return -1;
	return usleep(20000);
}

static enum scx_test_status run_reuse(struct p7_destroy_dsq *skel)
{
	struct bpf_link *link;
	pid_t pid, waited = -1;
	int status = 0, kind;
	int nr_before, nr_before_move, nr_after_move;
	u32 tried, moved;

	link = bpf_map__attach_struct_ops(skel->maps.p7reuse_ops);
	SCX_FAIL_IF(!link, "Failed to attach p7_reuse");

	pid = fork();
	if (pid == 0) {
		if (reuse_worker(skel)) {
			perror("p7_reuse worker");
			_exit(EXIT_FAILURE);
		}
		_exit(EXIT_SUCCESS);
	}
	if (pid > 0) {
		do {
			waited = waitpid(pid, &status, 0);
		} while (waited < 0 && errno == EINTR);
	}

	tried = skel->bss->reuse_insert_tried;
	nr_before = skel->data->reuse_nr_before;
	nr_before_move = skel->data->reuse_nr_before_move;
	moved = skel->bss->reuse_moved;
	nr_after_move = skel->data->reuse_nr_after_move;
	kind = UEI_EXITED(skel, uei_reuse);
	fprintf(stderr,
		"P7 inv2 reuse: tried=%u nr_before=%d nr_before_move=%d moved=%u nr_after_move=%d exit=%d \"%s\"\n",
		tried, nr_before, nr_before_move, moved, nr_after_move, kind,
		kind == EXIT_KIND(SCX_EXIT_NONE) ? "" : skel->data->uei_reuse.msg);
	bpf_link__destroy(link);

	SCX_FAIL_IF(pid < 0 || waited != pid || !WIFEXITED(status) || WEXITSTATUS(status),
		    "Controlled SCHED_EXT worker failed");
	SCX_EQ(kind, EXIT_KIND(SCX_EXIT_NONE));
	SCX_EQ(tried, 1);
	SCX_EQ(nr_before, 0);
	SCX_EQ(nr_before_move, 1);
	SCX_EQ(moved, 1);
	SCX_EQ(nr_after_move, 0);
	return SCX_TEST_PASS;
}

static enum scx_test_status run(void *ctx)
{
	struct p7_destroy_dsq *skel = ctx;
	int inuse_kind, gone_kind;

	inuse_kind = run_one(skel->maps.p7inuse_ops, &skel->data->uei_inuse.kind);
	SCX_FAIL_IF(inuse_kind < 0, "Failed to attach p7_inuse");
	fprintf(stderr, "P7 inv2 in-use: tried=%u nr_before=%d exit=%d \"%s\"\n",
		skel->bss->destroy_tried, skel->data->nr_before_destroy,
		inuse_kind, skel->data->uei_inuse.msg);

	gone_kind = run_one(skel->maps.p7gone_ops, &skel->data->uei_gone.kind);
	SCX_FAIL_IF(gone_kind < 0, "Failed to attach p7_gone");
	fprintf(stderr, "P7 inv2 gone: exit=%d \"%s\"\n", gone_kind, skel->data->uei_gone.msg);

	SCX_EQ(skel->bss->destroy_tried, 1);
	SCX_GT(skel->data->nr_before_destroy, 0);
	SCX_EQ(inuse_kind, EXIT_KIND(SCX_EXIT_ERROR));
	SCX_ASSERT(strstr(skel->data->uei_inuse.msg,
			  "attempting to destroy in-use dsq 0x0000000000007101"));
	SCX_EQ(gone_kind, EXIT_KIND(SCX_EXIT_ERROR));
	SCX_ASSERT(strstr(skel->data->uei_gone.msg, "non-existent DSQ 0x7102"));
	return run_reuse(skel);
}

static void cleanup(void *ctx)
{
	p7_destroy_dsq__destroy(ctx);
}

struct scx_test p7_destroy_dsq = {
	.name = "p7_destroy_dsq",
	.description = "P7 inv2: reject nonempty destruction and removed IDs, accept enqueue after ID reuse",
	.setup = setup,
	.run = run,
	.cleanup = cleanup,
};
REGISTER_SCX_TEST(&p7_destroy_dsq)
