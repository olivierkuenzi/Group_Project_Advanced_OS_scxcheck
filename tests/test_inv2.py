"""Invariant 2 on the bundled kernel: the control run for the mutations in test_mutations.py."""

import pytest

from scxcheck.invariants import inv2_destroy as inv2
from scxcheck.invariants.engine import Engine
from scxcheck.session import Session


@pytest.fixture(scope="module")
def verdicts():
    session = Session()
    engine = Engine(session)
    return {name: engine.check(inv2.INV2, name) for name in session.inventory.kfuncs}


def test_inv2_verdicts(verdicts):
    by_status = {}
    for name, verdict in verdicts.items():
        by_status.setdefault(verdict.verdict, set()).add(name)
    assert {status: len(kfuncs) for status, kfuncs in by_status.items()} == {"HOLDS": 20, "N/A": 39}
    assert {"scx_bpf_create_dsq", "scx_bpf_destroy_dsq", "scx_bpf_dsq_insert",
            "scx_bpf_dsq_reenq", "scx_bpf_dsq_nr_queued", "scx_bpf_dsq_peek"} <= by_status["HOLDS"]
    assert {"scx_bpf_select_cpu_dfl", "scx_bpf_select_cpu_and", "__scx_bpf_select_cpu_and"} <= by_status["N/A"]


def test_inv2_rules_use_the_tool_rule_kinds():
    assert [(rule.id, type(rule).__name__) for rule in inv2.INV2.rules] == [
        ("2.1", "LockAt"), ("2.2", "LockAt"), ("2.3", "LockAt"), ("2.4", "FlagAt"), ("2.5", "Structural"),
        ("2.6", "Structural"), ("2.7", "Structural"), ("2.8", "Structural"), ("2.9", "Structural"),
        ("2.10", "Structural"), ("2.11", "Lockdep"),
    ]


def test_inv2_no_open_or_failed_check(verdicts):
    for name, verdict in verdicts.items():
        assert {c.status for c in verdict.checks} <= {"OK", "EXEMPT"}, name


def test_inv2_destroy_evidence(verdicts):
    destroy = verdicts["scx_bpf_destroy_dsq"]
    assert {c.status for c in destroy.checks} <= {"OK", "EXEMPT"}
    assert {(c.status, c.where.split()[0]) for c in destroy.checks if c.rule == "2.1"} == {("OK", "destroy_dsq")}
    create = verdicts["scx_bpf_create_dsq"]
    assert {(c.status, c.where.split()[0]) for c in create.checks if c.rule == "2.1"} == {("EXEMPT", "init_dsq")}
    hold = [c for c in destroy.checks if c.rule == "2.4"]
    assert hold and all(c.status == "OK" and c.where == "destroy_dsq ext.c:4677" for c in hold)
    assert {c.ctx for c in hold} == set(destroy.contexts)
    assert all(dict(c.flags) == {"$mark:dsq_nr_tested": 1, "$mark:dsq_unhashed": 1} for c in hold)
    refusal = {c.what for c in destroy.checks if c.rule == "2.5" and c.status == "OK"}
    assert len(refusal) == 4 and any("dsq->nr == 0" in w for w in refusal)
    assert any("rhashtable_remove_fast() removed" in w for w in refusal)
    assert any(c.rule == "2.10" and c.status == "OK" and c.where.startswith("free_dsq_irq_workfn ")
               for c in destroy.checks)


def test_inv2_rules_name_their_assumptions(verdicts):
    checks = verdicts["scx_bpf_destroy_dsq"].checks
    used = {}
    for c in checks:
        if c.reason_id:
            assert c.status == "OK" and c.justification == inv2.ASSUMPTIONS[c.reason_id]
            used.setdefault(c.rule, set()).add(c.reason_id)
    assert used == {"2.6": {"A4"}, "2.7": {"A2"}, "2.8": {"A1", "A2", "A4"}, "2.9": {"A4"}, "2.10": {"A3"}}


def test_inv2_covers_enqueue_and_reenqueue(verdicts):
    insert = verdicts["scx_bpf_dsq_insert"]
    locked = {c.what.split()[1] for c in insert.checks if c.rule == "2.2" and c.status == "OK"}
    assert locked == {"dsq_inc_nr", "scx_dispatch_q.list", "scx_dispatch_q.priq", "scx_dispatch_q.first_task"}
    assert any(c.rule == "2.11" and c.status == "OK" for c in insert.checks)
    unlinked = {c.where.split()[0] for c in verdicts["scx_bpf_dsq_move"].checks if c.rule == "2.3" and c.status == "OK"}
    assert {"dispatch_dequeue", "move_task_between_dsqs"} <= unlinked
    assert {edge.consumer for edge in insert.consumer_edges} >= {"direct_dispatch", "flush_dispatch_buf"}
    reenqueue = verdicts["scx_bpf_dsq_reenq"]
    assert {edge.consumer for edge in reenqueue.consumer_edges} >= {
        "process_deferred_reenq_locals", "process_deferred_reenq_users",
    }
    assert {c.where.split()[0] for c in reenqueue.checks if c.rule == "2.8" and "re-checks" in c.what} == {
        "reenq_user", "scx_dsq_move",
    }


def test_inv2_links_and_counts(verdicts):
    checks = verdicts["scx_bpf_dsq_reenq"].checks
    linkers = {c.where.split()[0] for c in checks if c.rule == "2.8" and "links a real task" in c.what}
    assert linkers == {"dispatch_enqueue", "move_local_task_to_local_dsq"}
    assert any(c.rule == "2.8" and "local_dsq" in c.what and c.status == "OK" for c in checks)
    assert any(c.rule == "2.8" and "every path to dsq_inc_nr() first links" in c.what for c in checks)
