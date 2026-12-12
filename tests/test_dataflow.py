"""Lockset dataflow: locksets on small C idioms and on the real kernel.

The tests of the CFG, the contexts and the self-check are added with those parts."""

from pathlib import Path

import pytest

from scxcheck.contexts import ALL
from scxcheck.dataflow import LocksetAnalysis, check_asserts, check_balance
from scxcheck.facts import FactExtractor
from scxcheck.program import Program
from scxcheck.session import Session

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def locksets(la, result, fn, kind, target):
    """{(ctx, frozenset of held classes)} at the facts of `fn` matching kind/target."""
    out = set()
    for idx, f in enumerate(la.model(fn).facts):
        if f.kind == kind and f.target == target:
            out |= {(c, frozenset(x for x, _ in h)) for c, h in result.states_at(fn, idx)}
    return out


# ---------------------------------------------------------------- idioms ---

@pytest.fixture(scope="module")
def la():
    prog = Program(FIXTURES, ("dataflow.c",))
    return LocksetAnalysis(prog, FactExtractor(prog))


def run(la, fn, *ctxs):
    return la.run(fn, [ALL[c] for c in (ctxs or ("unlocked",))])


def test_fixture_parses_cleanly():
    from scxcheck.frontend import TU

    assert TU(FIXTURES / "dataflow.c").errors == []


def test_correlated_branches(la):
    r = run(la, "branch_lock")
    # both possibilities at the write, but never an unlock without a lock
    assert locksets(la, r, "branch_lock", "write", "dsq.nr") == {
        ("unlocked", frozenset()),
        ("unlocked", frozenset({"dsq.lock"})),
    }
    assert r.anomalies == [] and check_balance(r) == []


def test_trylock_in_condition(la):
    r = run(la, "trylock_cond")
    assert locksets(la, r, "trylock_cond", "write", "dsq.nr") == {("unlocked", frozenset({"dsq.lock"}))}
    assert locksets(la, r, "trylock_cond", "write", "dsq.seq") == {("unlocked", frozenset())}


def test_trylock_through_local_and_return_value(la):
    r = run(la, "trylock_ret")
    assert locksets(la, r, "trylock_ret", "write", "dsq.nr") == {("unlocked", frozenset({"dsq.lock"}))}
    assert r.anomalies == [] and check_balance(r) == []


def test_goto(la):
    r = run(la, "goto_out")
    assert locksets(la, r, "goto_out", "write", "dsq.nr") == {("unlocked", frozenset({"dsq.lock"}))}
    assert locksets(la, r, "goto_out", "write", "dsq.seq") == {("unlocked", frozenset())}


def test_or_assertion_is_one_group(la):
    r = run(la, "or_assert_caller")
    checks = check_asserts(la, "or_assert_caller", r)
    assert checks and all(c.any_of == ("dsq.lock", "task.pi_lock") and c.ok for c in checks)


def test_pointer_equality_with_locked_rq_parameter(la):
    r = run(la, "eq_caller", "unlocked", "rq_locked")
    # unlocked: scx_locked_rq() is NULL, so rq == locked_rq is false
    assert locksets(la, r, "eq_callee", "write", "rq.val") == {("rq_locked", frozenset({"rq.__lock"}))}


def test_lock_class_through_parameter(la):
    r = run(la, "param_lock")
    assert locksets(la, r, "param_lock", "write", "dsq.nr") == {("unlocked", frozenset({"dsq.lock"}))}


def test_switch_fallthrough_and_unbalanced_exit(la):
    r = run(la, "switch_lock")
    assert locksets(la, r, "switch_lock", "write", "dsq.nr") == {
        ("unlocked", frozenset()),
        ("unlocked", frozenset({"dsq.lock"})),
    }
    assert check_balance(r) == [("unlocked", (("dsq.lock", 1),))]  # case 0 returns with the lock


# ---------------------------------------------------------------- kernel ---

@pytest.fixture(scope="module")
def s():
    return Session()


def test_inv1_seq_stamp_under_dsq_lock_or_local(s):
    r = s.analyze("scx_bpf_dsq_move_to_local")
    got = locksets(s.locksets, r, "dispatch_enqueue", "write", "sched_ext_entity.dsq_seq")
    # non-local DSQ: dsq->lock; local DSQ: protected by the rq lock only
    assert {"scx_dispatch_q.lock" in h for _, h in got} == {True, False}
    assert all("rq.__lock" in h for _, h in got)


def test_inv1_iterator_reads_under_dsq_lock(s):
    r = s.analyze("bpf_iter_scx_dsq_next")
    for field in ("scx_dsq_list_node.priv", "sched_ext_entity.dsq_seq"):
        got = locksets(s.locksets, r, "nldsq_cursor_next_task", "read", field)
        assert got and all("scx_dispatch_q.lock" in h for _, h in got)


# ---------------------------------------------------------- example paths ---

@pytest.fixture(scope="module")
def la_paths():
    prog = Program(FIXTURES, ("dataflow.c",))
    return LocksetAnalysis(prog, FactExtractor(prog), record_paths=True)


def paths_at(la, result, fn, kind, target):
    """{frozenset of held classes: [(step kind, function, line, label)]} at one fact of fn."""
    out = {}
    for idx, f in enumerate(la.model(fn).facts):
        if f.kind == kind and f.target == target:
            for c, h in result.states_at(fn, idx):
                steps = [(k, x, loc.line if loc else None, *rest) for k, x, loc, *rest in result.path(fn, idx, c, h)]
                out[frozenset(x for x, _ in h)] = steps
    return out


def test_example_path_shows_the_branch_that_decides_the_lockset(la_paths):
    r = la_paths.run("branch_lock", [ALL["unlocked"]])
    p = paths_at(la_paths, r, "branch_lock", "write", "dsq.nr")
    assert p[frozenset({"dsq.lock"})] == [("branch", "branch_lock", 35, "true")]
    assert p[frozenset()] == [("branch", "branch_lock", 35, "false")]


def test_example_path_enters_the_callee(la_paths):
    r = la_paths.run("eq_caller", [ALL["rq_locked"]])
    (steps,) = paths_at(la_paths, r, "eq_callee", "write", "rq.val").values()
    assert steps[0][:2] == ("call", "eq_callee")
    assert steps[1][0] == "branch" and steps[1][1] == "eq_callee" and steps[1][3] == "true"


def test_example_path_through_a_switch(la_paths):
    r = la_paths.run("switch_lock", [ALL["unlocked"]])
    p = paths_at(la_paths, r, "switch_lock", "write", "dsq.nr")
    assert {s[3] for s in p[frozenset({"dsq.lock"})]} == {"case"}


def test_example_paths_are_off_by_default(la):
    r = la.run("branch_lock", [ALL["unlocked"]])
    idx = next(i for i, f in enumerate(la.model("branch_lock").facts) if f.kind == "write")
    assert all(r.path("branch_lock", idx, c, h) == [] for c, h in r.states_at("branch_lock", idx))
