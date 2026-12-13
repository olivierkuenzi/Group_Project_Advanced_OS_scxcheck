"""Deferred effects: field-mediated edges and consumer contexts."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from scxcheck.dataflow import LocksetAnalysis, check_asserts
from scxcheck.deferred import Deferred
from scxcheck.facts import FactExtractor
from scxcheck.program import Program
from scxcheck.session import Session

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def edge_set(edges):
    return {(e.field, e.consumer, e.kind) for e in edges}


# ---------------------------------------------------------------- idioms ---

@pytest.fixture(scope="module")
def fd():
    prog = Program(FIXTURES, ("deferred.c",))
    fx = FactExtractor(prog)
    return Deferred(SimpleNamespace(program=prog, facts=fx, locksets=LocksetAnalysis(prog, fx)))


def test_fixture_parses_cleanly():
    from scxcheck.frontend import TU

    assert TU(FIXTURES / "deferred.c").errors == []


def test_request_and_error_edges(fd):
    assert edge_set(fd.edges("kf_insert")) == {
        ("buf.slot", "consume", "request"),
        ("buf.cursor", "consume", "request"),
        ("sched.aborting", "check_abort", "error"),  # written only inside scx_exit()
    }


def test_reaching_skips_error_edges_by_default(fd):
    assert {e.consumer for e in fd.reaching("kf_insert", "enqueue")} == {"consume"}
    assert {e.consumer for e in fd.reaching("kf_insert", "enqueue", include_error=True)} == {"consume", "check_abort"}


def test_consumer_context_inferred_from_assertion(fd):
    cc = fd.consumer_context("consume")
    assert cc.complete
    assert cc.held == ("rq.__lock",)
    assert cc.evidence["rq.__lock"] == ["consume -> enqueue (deferred_idioms.c:36)"]  # the line marker numbers the next line 1
    assert cc.entry_chains == [("kernel_entry", "consume")]
    assert all(c.ok for c in check_asserts(fd.s.locksets, "consume", cc.result))


def test_inference_round_limit_keeps_result_consistent_and_allows_retry(fd):
    deferred = Deferred(fd.s)
    incomplete = deferred.consumer_context("consume", max_rounds=1)
    assert not incomplete.complete
    assert incomplete.held == incomplete.context.held == incomplete.result.contexts["via:consume"].held == ()
    assert incomplete.evidence == {}
    assert any(d.required == ("rq.__lock",) for d in incomplete.diagnostics)

    complete = deferred.consumer_context("consume", max_rounds=2)
    assert complete.complete
    assert complete.held == complete.result.contexts["via:consume"].held == ("rq.__lock",)
    assert deferred.consumer_context("consume", max_rounds=1) is complete


def test_truncated_inference_is_not_cached(fd, monkeypatch):
    deferred = Deferred(fd.s)
    run = fd.s.locksets.run

    def capped(*args, **kwargs):
        result = run(*args, **kwargs)
        result.capped.add("consume fixture")
        return result

    monkeypatch.setattr(fd.s.locksets, "run", capped)
    incomplete = deferred.consumer_context("consume")
    assert not incomplete.complete
    assert incomplete.capped == {"consume fixture"}
    monkeypatch.setattr(fd.s.locksets, "run", run)
    assert deferred.consumer_context("consume").complete


def test_inference_with_missing_result_context_is_not_cached(fd, monkeypatch):
    deferred = Deferred(fd.s)
    run = fd.s.locksets.run

    def missing_context(*args, **kwargs):
        result = run(*args, **kwargs)
        result.contexts.clear()
        return result

    monkeypatch.setattr(fd.s.locksets, "run", missing_context)
    incomplete = deferred.consumer_context("consume")
    assert not incomplete.complete
    assert incomplete.diagnostics[0].message == "Lock inference result lacks the expected entry context"
    monkeypatch.setattr(fd.s.locksets, "run", run)
    assert deferred.consumer_context("consume").complete


@pytest.mark.parametrize("consumer, message", [
    ("consume_either_lock", "Unresolved lockdep requirement"),
    ("consume_bad_unlock", "release of dsq.lock which is not held"),
    ("consume_recursive", "Recursive call was approximated during lock inference"),
    ("missing_consumer", "Consumer definition is missing"),
])
def test_inference_exposes_unresolved_requirements(fd, consumer, message):
    deferred = Deferred(fd.s)
    incomplete = deferred.consumer_context(consumer)
    assert not incomplete.complete
    assert message in {d.message for d in incomplete.diagnostics}
    assert deferred.consumer_context(consumer) is not incomplete


# ---------------------------------------------------------------- kernel ---

@pytest.fixture(scope="module")
def d():
    return Session().deferred


def test_insert_reaches_its_two_channels(d):
    edges = {(e.field, e.consumer): e for e in d.edges("scx_bpf_dsq_insert")}
    buf = edges[("scx_dsp_ctx.buf", "flush_dispatch_buf")]
    assert [(w.fn, w.loc) for w in buf.writes] == [("scx_dsq_insert_commit", "ext.c:8143")]
    assert [r.loc for r in buf.reads] == ["ext.c:2755"]
    ddsp = edges[("sched_ext_entity.ddsp_dsq_id", "direct_dispatch")]
    assert [(w.fn, w.loc) for w in ddsp.writes] == [("mark_direct_dispatch", "ext.c:1793")]
    assert [r.loc for r in ddsp.reads] == ["ext.c:1823"]


def test_insert_consumers_reach_dispatch_enqueue(d):
    consumers = {e.consumer for e in d.reaching("scx_bpf_dsq_insert", "dispatch_enqueue")}
    assert {"flush_dispatch_buf", "direct_dispatch", "process_ddsp_deferred_locals"} <= consumers


def test_error_path_edges_are_marked(d):
    aborting = [e for e in d.edges("scx_bpf_dsq_insert") if e.field == "scx_sched.aborting"]
    assert aborting and all(e.kind == "error" for e in aborting)


def test_inv2_link_destroy_to_dispatch_enqueue(d):
    """destroy_dsq writes dsq->id, dispatch_enqueue reads it: the two sides of Invariant 2."""
    e = [e for e in d.edges("scx_bpf_destroy_dsq") if e.consumer == "dispatch_enqueue" and e.field == "scx_dispatch_q.id"]
    assert len(e) == 1
    assert ("destroy_dsq", "ext.c:4677") in {(w.fn, w.loc) for w in e[0].writes}


@pytest.mark.parametrize("consumer", ["flush_dispatch_buf", "direct_dispatch", "process_ddsp_deferred_locals"])
def test_consumers_run_under_rq_lock(d, consumer):
    cc = d.consumer_context(consumer)
    assert cc.held == ("rq.__lock",)
    assert cc.evidence["rq.__lock"]
    checks = check_asserts(d.s.locksets, consumer, cc.result)
    assert {c.verdict for c in checks} <= {"OK", "JUSTIFIED"}
    assert cc.result.anomalies == []


def test_direct_dispatch_entry_points(d):
    chains = d.consumer_context("direct_dispatch").entry_chains
    assert ("enqueue_task_scx", "do_enqueue_task", "direct_dispatch") in chains
