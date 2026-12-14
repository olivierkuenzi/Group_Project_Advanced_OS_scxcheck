"""Checker framework: rule semantics and engine verdicts on the deferred fixture."""

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from scxcheck import dataflow, invariants, session
from scxcheck.cli import main
from scxcheck.contexts import ALL
from scxcheck.dataflow import Anomaly
from scxcheck.invariants.base import Analysis, Check, Invariant, LockAt, Lockdep, Structural, static_verdict_of
from scxcheck.invariants.engine import Engine
from scxcheck.program import Program
from scxcheck.session import Session

FIXTURES = Path(__file__).resolve().parent / "fixtures"

# ---------------------------------------------------------- inv1 (kernel) ---

@pytest.fixture(scope="module")
def inv1_verdicts():
    s = Session()
    eng = Engine(s)
    inv1 = {i.id: i for i in invariants.all_invariants(s)}["inv1"]
    return {k: eng.check(inv1, k) for k in s.inventory.kfuncs}


def test_inv1_holds_everywhere(inv1_verdicts):
    by = {}
    for k, v in inv1_verdicts.items():
        by.setdefault(v.verdict, set()).add(k)
    assert set(by) == {"HOLDS", "N/A"}
    assert {"bpf_iter_scx_dsq_new", "bpf_iter_scx_dsq_next", "scx_bpf_dsq_insert"} <= by["HOLDS"]


def test_inv1_iterator_step_is_checked(inv1_verdicts):
    v = inv1_verdicts["bpf_iter_scx_dsq_next"]
    ok = {c.rule for c in v.checks if c.status == "OK"}
    assert {"1.2", "1.3", "1.4", "1.5", "1.6", "1.7"} <= ok


def test_inv1_value_rules_cover_both_comparisons_and_both_moves(inv1_verdicts):
    v = inv1_verdicts["bpf_iter_scx_dsq_next"]
    where = {(c.rule, c.where.split()[0]) for c in v.checks if c.status == "OK"}
    assert {("1.5", "nldsq_cursor_next_task"), ("1.5", "nldsq_cursor_lost_task")} <= where
    assert len([c for c in v.checks if c.rule == "1.6" and c.status == "OK"]) == 3
    assert {c.where.split()[0] for c in v.checks if c.rule == "1.7"} == {"dispatch_enqueue"}


def test_inv1_lost_task_comparison_is_under_dsq_lock(inv1_verdicts):
    v = inv1_verdicts["scx_bpf_dsq_move"]
    lost = [c for c in v.checks if c.rule == "1.2" and c.where.startswith("nldsq_cursor_lost_task")]
    assert lost and all(c.status == "OK" for c in lost)


# ---------------------------------------------------------------- engine ---

# A path rule on the deferred fixture: enqueue() writes dsq.nr under dsq.lock.
RULE = LockAt("t", "nr is written under the DSQ lock", fields=frozenset({"dsq.nr"}),
              any_of=("dsq.lock",), fns=frozenset({"enqueue"}))


def proof_runs(s, monkeypatch) -> set[str]:
    """Consumers whose context is resolved: their next lockset run is the engine's proof run."""
    resolved = set()
    consumer_context = s.deferred.consumer_context

    def resolve(name, **kwargs):
        result = consumer_context(name, **kwargs)
        resolved.add(name)
        return result

    monkeypatch.setattr(s.deferred, "consumer_context", resolve)
    return resolved


def test_check_rejects_unknown_invariant(capsys):
    with pytest.raises(SystemExit) as failure:
        main(["check", "--inv", "inv22"])
    assert failure.value.code == 2
    assert "invalid choice: 'inv22'" in capsys.readouterr().err


def test_lockdep_keeps_distinct_assertions_and_groups_their_alternatives():
    s = Session()
    s.program = Program(FIXTURES, ("deferred.c",))
    fn = "consume_two_lock_choices"
    result = s.locksets.run(fn, [ALL["unlocked"]])
    checks = Lockdep("t", "check the DSQ lock", lock="dsq.lock").evaluate(Analysis(fn, "kfunc", result, s.locksets))
    assert len(checks) == 2
    assert len({c.site for c in checks}) == 2
    assert len({c.where for c in checks}) == 1
    assert {c.requirements for c in checks} == {("dsq.lock", "rq.__lock")}
    assert {c.status for c in checks} == {"FAIL"}


def test_incomplete_evidence_takes_priority_over_positive_evidence():
    checks = [Check("t", "OK", "enqueue", "Effect covered"),
              Check("t", "INCOMPLETE", "consume", "Consumer coverage unavailable")]
    assert static_verdict_of(checks, True, []) == "INCOMPLETE"
    checks.append(Check("t", "FAIL", "enqueue", "Lock released prematurely"))
    assert static_verdict_of(checks, True, []) == "VIOLATED"


def test_missing_observation_is_incomplete_but_structural_evidence_can_hold():
    s = Session()
    s.program = Program(FIXTURES, ("deferred.c",))
    s.contexts_of = lambda _: {"unlocked": []}
    kfunc = "kf_insert"
    expected = frozenset({kfunc})
    inv = Invariant("test", "Test invariant", "Expected entry point", frozenset(), [],
                    scope_roots=expected)
    assert Engine(s).check(inv, kfunc).static_status == "INCOMPLETE"
    assert Engine(s).check(replace(inv, scope_roots=frozenset()), kfunc).static_status == "N/A"
    rule = Structural("t", "inspect the AST", check=lambda _: [Check("t", "OK", kfunc, "Verified structurally")])
    verdict = Engine(s).check(replace(inv, rules=[rule]), kfunc)
    assert verdict.static_status == "HOLDS"
    assert verdict.checks[0].origin_kind == "structural"


def test_inference_failure_cannot_be_a_positive_verdict():
    s = Session()
    s.program = Program(FIXTURES, ("deferred.c",))
    s.contexts_of = lambda _: {"unlocked": []}
    inv = Invariant("test", "Test invariant", "Deferred fixture", frozenset({("write", "dsq.nr")}),
                    [RULE])
    consumer_context = s.deferred.consumer_context
    s.deferred.consumer_context = lambda name: consumer_context(name, max_rounds=1)
    v = Engine(s).check(inv, "kf_insert")
    assert v.static_status == "INCOMPLETE"
    assert {e.consumer for e in v.consumer_edges} == {"consume"}
    assert any(c.status == "INCOMPLETE" and c.consumer == "consume" and c.requirements == ("rq.__lock",)
               for c in v.checks)


def test_missing_analysis_context_cannot_be_hidden_by_structural_evidence():
    s = Session()
    s.program = Program(FIXTURES, ("deferred.c",))
    s.contexts_of = lambda _: {"unlocked": [], "rq_locked": []}
    s.analyze = lambda kfunc: s.locksets.run(kfunc, [ALL["unlocked"]])
    rule = Structural("t", "inspect the AST", check=lambda _: [Check("t", "OK", "kf_insert", "Verified")])
    inv = Invariant("test", "Test invariant", "Expected root", frozenset(), [rule],
                    scope_roots=frozenset({"kf_insert"}))
    verdict = Engine(s).check(inv, "kf_insert")
    assert verdict.static_status == "INCOMPLETE"
    assert any(c.status == "INCOMPLETE" and c.ctx == "rq_locked" and c.origin_kind == "direct"
               for c in verdict.checks)


@pytest.mark.parametrize("failed_root", ["kf_insert", "consume"])
def test_proof_run_with_anomaly_is_incomplete_and_can_be_retried(failed_root, monkeypatch):
    s = Session()
    s.program = Program(FIXTURES, ("deferred.c",))
    s.contexts_of = lambda _: {"unlocked": []}
    structural = Structural("s", "verify the AST", check=lambda _: [Check("s", "OK", "enqueue", "Verified")])
    inv = Invariant("test", "Test invariant", "Test rerun", frozenset({("write", "dsq.nr")}),
                    [structural, RULE])
    run = s.locksets.run
    resolved = proof_runs(s, monkeypatch)

    def with_anomaly(root, contexts, *rest):
        result = run(root, contexts, *rest)
        if root == failed_root and (root == "kf_insert" or root in resolved):
            result.anomalies.append(Anomaly(root, "deferred fixture", "Test proof anomaly", contexts[0].name))
        return result

    monkeypatch.setattr(s.locksets, "run", with_anomaly)
    engine = Engine(s)
    verdict = engine.check(inv, "kf_insert")
    assert verdict.static_status == "INCOMPLETE"
    assert any(c.status == "INCOMPLETE" and c.what == "Test proof anomaly"
               and c.consumer == ("consume" if failed_root == "consume" else "") for c in verdict.checks)
    monkeypatch.setattr(s.locksets, "run", run)
    assert engine.check(inv, "kf_insert").static_status == "HOLDS"


@pytest.mark.parametrize("stages, existing", [
    ((), False),
    (("direct",), False),
    (("consumer",), True),
    (("direct", "consumer"), False),
    (("inference",), False),
])
def test_report_rejects_lossy_state_cap(stages, existing, tmp_path, monkeypatch, capsys):
    s = Session()
    s.program = Program(FIXTURES, ("deferred.c",))
    s.inventory = SimpleNamespace(kfuncs=["kf_insert"])
    s.contexts_of = lambda _: {"unlocked": []}
    inv = Invariant("test", "Test invariant", "Test scope", frozenset({("write", "dsq.nr")}),
                    [RULE])
    monkeypatch.setattr(session, "Session", lambda *_: s)
    monkeypatch.setattr(invariants, "all_invariants", lambda _, **kwargs: [inv])
    monkeypatch.setattr(dataflow, "MAX_ELEMS", 1234)

    locations = {
        "direct": "kf_insert deferred_idioms.c:26",
        "consumer": "enqueue deferred_idioms.c:38",
        "inference": "consume deferred_idioms.c:45",
    }
    run = s.locksets.run
    resolved = proof_runs(s, monkeypatch)

    def simulate_cap(root, contexts, *rest):
        result = run(root, contexts, *rest)
        if root == "kf_insert" and "direct" in stages:
            result.capped.add(locations["direct"])
        if root == "consume" and root in resolved and "consumer" in stages:
            result.capped.add(locations["consumer"])
        if root == "consume" and not contexts[0].held and "inference" in stages:
            result.capped.add(locations["inference"])
        return result

    monkeypatch.setattr(s.locksets, "run", simulate_cap)
    out = tmp_path / "report.md"
    if existing:
        out.write_text("previous report\n")
    status = main(["report", "--out", str(out)])
    output = capsys.readouterr()

    if stages:
        assert status == 1
        assert output.out == ""
        assert "MAX_ELEMS=1,234" in output.err
        assert "Increase MAX_ELEMS in scxcheck/dataflow.py and rerun scxcheck report" in output.err
        assert [line.strip() for line in output.err.splitlines() if line.startswith("  ")] == sorted(
            locations[stage] for stage in stages
        )
        if existing:
            assert out.read_text() == "previous report\n"
        else:
            assert not out.exists()
    else:
        assert status == 0
        assert output.err == ""
        assert out.read_text().startswith("# scxcheck — Invariant report\n")


# ---------------------------------------------------------- inv3 (kernel) ---

@pytest.fixture(scope="module")
def inv3_verdicts():
    s = Session()
    eng = Engine(s)
    inv3 = {i.id: i for i in invariants.all_invariants(s)}["inv3"]
    return {k: eng.check(inv3, k) for k in s.inventory.kfuncs}


def test_inv3_only_select_cpu_and_violates(inv3_verdicts):
    bad = {k for k, v in inv3_verdicts.items() if v.verdict.startswith("VIOLATED")}
    assert bad == {"scx_bpf_select_cpu_and"}
    fails = {(c.rule, c.where, c.ctx) for c in inv3_verdicts["scx_bpf_select_cpu_and"].checks if c.status == "FAIL"}
    assert fails == {
        ("3.3", "scx_task_sched ext_internal.h:1396", "unlocked"),
        ("3.3", "scx_task_sched ext_internal.h:1396", "syscall"),
    }


def test_inv3_instance_checks(inv3_verdicts):
    v = inv3_verdicts["scx_bpf_select_cpu_dfl"]
    ok = {c.ctx for c in v.checks if c.rule == "3.2" and c.status == "OK"}
    assert ok == {"select_cpu", "rq_locked"}
    assert any(c.rule == "3.2" and "call scx_select_cpu_dfl" in c.what for c in v.checks)
    assert v.verdict == "HOLDS + RUNTIME"


def test_inv3_tightened_rules_hold_on_dfl(inv3_verdicts):
    v = inv3_verdicts["scx_bpf_select_cpu_dfl"]
    ok_rules = {c.rule for c in v.checks if c.status == "OK"}
    assert {"3.1", "3.2", "3.3", "3.5", "3.6", "3.7"} <= ok_rules
    assert not [c for c in v.checks if c.status == "FAIL"]
    assert len([c for c in v.checks if c.rule == "3.7" and c.status == "OK"]) == 6
