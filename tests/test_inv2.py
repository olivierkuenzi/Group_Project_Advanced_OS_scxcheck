from dataclasses import replace
from subprocess import CompletedProcess

import pytest

from scxcheck.invariants import inv2_destroy as inv2
from scxcheck.invariants import inv2_destruction, inv2_flow
from scxcheck.invariants.engine import Engine
from scxcheck.session import Session
from test_mutations import mutated_session


@pytest.fixture
def source_checkout(tmp_path, monkeypatch):
    tree = tmp_path / "linux"
    pre = tmp_path / "pre"
    bundled = tmp_path / "bundled"
    pre.mkdir()
    bundled.mkdir()
    (pre / "SOURCE_COMMIT").write_text(inv2.REVIEWED_REVISION + "\n")
    for snapshot, original in (
        ("ext.c", "kernel/sched/ext.c"),
        ("ext_internal.h", "kernel/sched/ext_internal.h"),
        ("include_linux_sched_ext.h", "include/linux/sched/ext.h"),
    ):
        path = tree / original
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(snapshot)
        (bundled / snapshot).write_text(snapshot)
    replies = {
        ("rev-parse", "--show-toplevel"): str(tree),
        ("rev-parse", "HEAD"): inv2.REVIEWED_REVISION,
        ("status", "--porcelain", "--untracked-files=no"): "",
    }

    def git(argv, **kwargs):
        assert argv[:4] == ["git", "--no-optional-locks", "-C", str(tree)]
        return CompletedProcess(argv, 0, replies[tuple(argv[4:])], "")

    monkeypatch.setattr(inv2, "run", git)
    return Session(src=bundled, pre=pre), tree, replies


def test_reviewed_kernel_source_scope(source_checkout):
    session, tree, _ = source_checkout
    assert inv2.verify_kernel_tree(session, tree) == tree
    audited = inv2.with_kernel_source(session, tree)
    changed = {original.id for original, replacement in zip(inv2.INV2.rules, audited.rules, strict=True)
               if original is not replacement}
    assert changed == {"R2", "R9"}


@pytest.mark.parametrize(("args", "reply", "diagnostic"), [
    (("rev-parse", "HEAD"), "0" * 40, "checkout must be at"),
    (("status", "--porcelain", "--untracked-files=no"), " M kernel/exit.c", "clean Linux checkout"),
])
def test_kernel_source_rejects_unreviewed_checkout(source_checkout, args, reply, diagnostic):
    session, tree, replies = source_checkout
    replies[args] = reply
    with pytest.raises(ValueError, match=diagnostic):
        inv2.verify_kernel_tree(session, tree)


def test_kernel_source_rejects_snapshot_mismatch(source_checkout):
    session, tree, _ = source_checkout
    (session.src / "ext.c").write_text("different snapshot")
    with pytest.raises(ValueError, match="ext.c differs"):
        inv2.verify_kernel_tree(session, tree)


@pytest.mark.parametrize(("already_queued", "verdict"), [("return;", "OK"), ("goto enqueue;", "FAIL")])
def test_fresh_enqueue_gate(tmp_path, already_queued, verdict):
    source = """
enum { SCX_TASK_QUEUED = 1 };
struct rq { int unused; };
struct task_struct { struct { unsigned flags; } scx; };
void do_enqueue_task(struct rq *, struct task_struct *, unsigned long, int);
void enqueue_task_scx(struct rq *rq, struct task_struct *p,
                      unsigned long enq_flags, int sticky_cpu)
{
    if (p->scx.flags & SCX_TASK_QUEUED)
        ON_ALREADY_QUEUED
    p->scx.flags |= SCX_TASK_QUEUED;
enqueue:
    do_enqueue_task(rq, p, enq_flags, sticky_cpu);
}
"""
    (tmp_path / "build_policy.i").write_text(source.replace("ON_ALREADY_QUEUED", already_queued))
    (tmp_path / "core.i").write_text("")
    result = inv2_destruction.fresh_enqueue_gate(Session(pre=tmp_path))
    assert {item.status for item in result} == {verdict}


@pytest.mark.parametrize(("detach_from_staging", "verdict"), [
    ("list_del_init(&p->scx.dsq_list.node);", "OK"),
    ("", "FAIL"),
])
def test_local_reenqueue_requires_unstage(tmp_path, detach_from_staging, verdict):
    source = """
enum { SCX_ENQ_REENQ = 1 };
struct list_head { int unused; };
struct rq { int unused; };
struct scx_sched { int unused; };
struct task_struct { struct { struct { struct list_head node; } dsq_list; } scx; };
void dispatch_dequeue(struct rq *, struct task_struct *);
void list_add_tail(struct list_head *, struct list_head *);
void list_del_init(struct list_head *);
void do_enqueue_task(struct rq *, struct task_struct *, unsigned long, int);
void reenq_local(struct scx_sched *sch, struct rq *rq, struct task_struct *p)
{
    struct list_head tasks;
    dispatch_dequeue(rq, p);
    list_add_tail(&p->scx.dsq_list.node, &tasks);
    DETACH_FROM_STAGING
    do_enqueue_task(rq, p, SCX_ENQ_REENQ, -1);
}
"""
    (tmp_path / "build_policy.i").write_text(source.replace("DETACH_FROM_STAGING", detach_from_staging))
    (tmp_path / "core.i").write_text("")
    result = inv2_destruction.local_reenqueue_handoff(Session(pre=tmp_path))
    if verdict == "OK":
        assert {item.status for item in result} == {"OK"}
    else:
        assert any(item.status == "FAIL" and "staging list" in item.what for item in result)


def test_registered_inv2_assumes_only_named_open_premises():
    accepted = inv2_flow.premise("R2", "A1", "counter", "the count bound is assumed")
    missing = inv2_flow.check("R9", "INCOMPLETE", "verifier", "source review missing")
    failed = replace(accepted, status="FAIL")
    justify = inv2.with_assumptions(lambda _: [accepted, missing, failed])

    assumed, remaining, violation = justify(None)
    assert assumed.status == "OK"
    assert assumed.justification == inv2.ASSUMPTIONS["A1"]
    assert remaining == missing
    assert violation == failed
    assert accepted.status == "INCOMPLETE"


@pytest.fixture(scope="module")
def kernel_inv2():
    session = Session()
    invariant = inv2.make(session)
    engine = Engine(session)
    return invariant, {name: engine.check(invariant, name) for name in session.inventory.kfuncs}


def test_inv2_verdicts(kernel_inv2):
    invariant, verdicts = kernel_inv2
    v = {}
    for name, verdict in verdicts.items():
        v.setdefault(verdict.verdict, set()).add(name)
    assert {status: len(kfuncs) for status, kfuncs in v.items()} == {"INCOMPLETE": 20, "N/A": 39}
    assert {"scx_bpf_create_dsq", "scx_bpf_dsq_nr_queued", "scx_bpf_dsq_peek"} <= v["INCOMPLETE"]
    assert {"scx_bpf_select_cpu_dfl", "scx_bpf_select_cpu_and", "__scx_bpf_select_cpu_and"} <= v["N/A"]
    destroy = verdicts["scx_bpf_destroy_dsq"]
    assert [rule.id for rule in invariant.rules] == [f"R{number}" for number in range(1, 10)]
    assert any(c.rule == "R3" and c.status == "OK" for c in destroy.checks)
    assert {c.reason_id for c in destroy.checks if c.status == "OK" and c.reason_id in inv2.ASSUMPTIONS} == {"A1", "A2", "A3", "A4"}
    assert any(c.rule == "R9" and c.status == "INCOMPLETE" and not c.reason_id for c in destroy.checks)


def test_active_inv2_covers_enqueue_and_reenqueue(kernel_inv2):
    _, verdicts = kernel_inv2
    insert = verdicts["scx_bpf_dsq_insert"]
    assert {c.rule for c in insert.checks if c.status == "OK"} >= {"R5", "R6", "R7"}
    assert {edge.consumer for edge in insert.consumer_edges} >= {"direct_dispatch", "flush_dispatch_buf"}

    reenqueue = verdicts["scx_bpf_dsq_reenq"]
    assert {edge.consumer for edge in reenqueue.consumer_edges} >= {
        "process_deferred_reenq_locals", "process_deferred_reenq_users",
    }
    assert any(c.rule == "R8" and c.status == "OK" and c.where.startswith("reenq_user ")
               for c in reenqueue.checks)
    assert any(c.rule == "R9" and c.status == "OK" and c.where.startswith("process_deferred_reenq_users ")
               for c in reenqueue.checks)


@pytest.mark.parametrize(("edit", "rule", "kfunc", "function"), [
    pytest.param((None, " if (dsq->nr) {", " if (0) {"),
                 "R3", "scx_bpf_destroy_dsq", "destroy_dsq", id="no-count-guard"),
    pytest.param((None, "if (__builtin_expect(!!(dsq->id == SCX_DSQ_INVALID), 0)) {",
                  "if (__builtin_expect(!!(0), 0)) {"),
                 "R5", "scx_bpf_dsq_insert", "dispatch_enqueue", id="no-invalid-check"),
    pytest.param((None, "   dsq = find_global_dsq(sch, task_cpu(p));", "   (void)dsq;"),
                 "R6", "scx_bpf_dsq_insert", "dispatch_enqueue", id="no-fallback"),
    pytest.param(("if (nldsq_cursor_lost_task(&cursor, task_rq, dsq, p))", None, "    (void)0;"),
                 "R8", "scx_bpf_dsq_reenq", "reenq_user", id="ignore-membership-recheck"),
])
def test_active_inv2_rejects_broken_transitions(tmp_path, edit, rule, kfunc, function):
    session = mutated_session(tmp_path, [edit])
    verdict = Engine(session).check(inv2.make(session), kfunc)
    assert verdict.static_status == "VIOLATED"
    assert any(c.rule == rule and c.status == "FAIL" and c.where.startswith(f"{function} ") and c.via
               for c in verdict.checks)


@pytest.mark.parametrize(("edit", "function"), [
    # A membership writer outside the modeled functions.
    pytest.param((None, "  dispatch_dequeue_locked(p, dsq);",
                  "  dispatch_dequeue_locked(p, dsq); list_add(&p->scx.dsq_list.node, &dsq->list);"),
                 "reenq_user", id="stray-writer"),
    # A second, unmatched link in the same statement as a modeled one.
    pytest.param((None, "   list_add_tail(&p->scx.dsq_list.node, &dsq->list);",
                  "   list_add_tail(&p->scx.dsq_list.node, &dsq->list), "
                  "list_add(&p->scx.dsq_list.node, &rq->scx.local_dsq.list);"),
                 "dispatch_enqueue", id="same-statement-writer"),
])
def test_r7_reports_unmodeled_membership_writer(tmp_path, edit, function):
    session = mutated_session(tmp_path, [edit])
    verdict = Engine(session).check(inv2.make(session), "scx_bpf_dsq_insert")
    assert verdict.verdict == "INCOMPLETE"
    assert any(c.rule == "R7" and c.status == "INCOMPLETE" and not c.reason_id
               and c.where.startswith(f"{function} ") and "list_add" in c.what
               for c in verdict.checks)
