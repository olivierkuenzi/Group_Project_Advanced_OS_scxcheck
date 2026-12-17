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


def test_inv2_rules_are_inv1_style():
    assert [(rule.id, type(rule).__name__) for rule in inv2.INV2.rules] == [
        ("2.1", "LockAt"), ("2.2", "Structural"), ("2.3", "Structural"),
        ("2.4", "Structural"), ("2.5", "Structural"), ("2.6", "Structural"),
    ]


def test_inv2_destroy_evidence(verdicts):
    destroy = verdicts["scx_bpf_destroy_dsq"]
    assert {c.status for c in destroy.checks} <= {"OK", "EXEMPT"}
    assert {(c.status, c.where.split()[0]) for c in destroy.checks if c.rule == "2.1"} == {("OK", "destroy_dsq")}
    create = verdicts["scx_bpf_create_dsq"]
    assert {(c.status, c.where.split()[0]) for c in create.checks if c.rule == "2.1"} == {("EXEMPT", "init_dsq")}
    assert any(c.rule == "2.2" and c.status == "OK" and c.where == "destroy_dsq ext.c:4677" for c in destroy.checks)
    assert any(c.rule == "2.6" and c.status == "OK" and c.where.startswith("free_dsq_irq_workfn ")
               for c in destroy.checks)


def test_inv2_rules_name_their_assumptions(verdicts):
    checks = verdicts["scx_bpf_destroy_dsq"].checks
    used = {}
    for c in checks:
        if c.reason_id:
            assert c.status == "OK" and c.justification == inv2.ASSUMPTIONS[c.reason_id]
            used.setdefault(c.rule, set()).add(c.reason_id)
    assert used == {"2.3": {"A4"}, "2.4": {"A2"}, "2.5": {"A1", "A2", "A4"}, "2.6": {"A3"}}


def test_inv2_covers_enqueue_and_reenqueue(verdicts):
    insert = verdicts["scx_bpf_dsq_insert"]
    assert {edge.consumer for edge in insert.consumer_edges} >= {"direct_dispatch", "flush_dispatch_buf"}
    reenqueue = verdicts["scx_bpf_dsq_reenq"]
    assert {edge.consumer for edge in reenqueue.consumer_edges} >= {
        "process_deferred_reenq_locals", "process_deferred_reenq_users",
    }
