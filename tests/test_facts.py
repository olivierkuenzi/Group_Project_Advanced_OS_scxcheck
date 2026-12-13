"""
Tests for facts.: fact extraction, first on small hand-written patterns, then on the
real kernel.

The pattern tests use tests/fixtures/idioms.c, where each function copies one kernel macro after 
expansion, so we know the exact facts we should get. The kernel tests then check the same 
rules on functions we analyzed by hand, like destroy_dsq (Invariant 2) and dispatch_enqueue (Invariant 1).
"""

from pathlib import Path

import pytest

from scxcheck.facts import FactExtractor
from scxcheck.program import Program

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"
SRC = ROOT / "kernel" / "src"


def kinds(facts, *wanted):
    return [(f.kind, f.target) + ((f.op,) if f.kind == "write" else ()) for f in facts if f.kind in wanted]


############################################## idioms 

@pytest.fixture(scope="module")
def idioms():
    prog = Program(FIXTURES, ("idioms.c",))
    fx = FactExtractor(prog)

    def facts_of(name):
        f = prog.get(name)
        assert f is not None, f"no function {name!r} in idioms.c"
        return fx.facts(f)
    return facts_of 



def test_fixture_parses_cleanly():
    from scxcheck.frontend import TU

    assert TU(FIXTURES / "idioms.c").errors == []


def test_plain_read_write(idioms):
    assert kinds(idioms("plain"), "read", "write") == [
        ("write", "dsq.nr", "="),
        ("write", "entity.dsq_seq", "="),  # p->scx.dsq_seq: field of struct entity
        ("read", "dsq.seq"),
    ]


def test_write_once_ignores_sizeof_and_is_marked_once(idioms):
    f = idioms("write_once")
    assert kinds(f, "read", "write") == [("write", "dsq.seq", "="), ("read", "dsq.seq")]
    assert [x.once for x in f if x.kind == "write"] == [True]


def test_read_once(idioms):
    f = idioms("read_once")
    assert kinds(f, "read", "write", "addr") == [("read", "dsq.nr")]
    assert f[0].once


def test_increment_compound_and_array(idioms):
    assert kinds(idioms("modify"), "write") == [
        ("write", "dsq.nr", "++"),
        ("write", "dsq.seq", "+="),
        ("write", "dsq.arr", "="),
    ]


def test_address_escape(idioms):
    assert kinds(idioms("escape"), "addr") == [("addr", "task.scx"), ("addr", "dsq.next")]


def test_lock_unlock_and_no_addr_noise(idioms):
    f = idioms("locked")
    assert kinds(f, "lock", "unlock", "addr") == [("lock", "dsq.lock"), ("unlock", "dsq.lock")]


def test_assert_held(idioms):
    assert kinds(idioms("asserted"), "assert_held", "addr") == [("assert_held", "task.pi_lock")]

def test_assert_held_v71_has_no_addr(idioms):
    # v7.1 adds (void)(&l) after the check: a cast to void discards the value,
    # so it is no access to the lock at all.
    assert kinds(idioms("asserted_v71"), "assert_held", "addr") == [("assert_held", "task.pi_lock")]

def test_lock_through_local_global_and_rcu(idioms):
    assert kinds(idioms("indirect_lock"), "lock", "unlock") == [
        ("lock", "rcu"),
        ("lock", "dsq.lock"),
        ("unlock", "dsq.lock"),
        ("lock", "global:global_lock"),
        ("unlock", "global:global_lock"),
        ("unlock", "rcu"),
    ]


def test_lock_through_helper_return(idioms):
    assert kinds(idioms("helper_lock"), "lock") == [("lock", "dsq.lock")]


def test_guard_scope(idioms):
    f = idioms("guarded")
    guards = [x for x in f if x.kind == "guard"]
    assert len(guards) == 1  # the empty *_cleanup_ctx variable is ignored
    g = guards[0]
    assert g.target == "dsq.lock" and g.extra["destructor"] == "class_raw_spinlock_destructor"
    inside = [x for x in f if x.kind == "write" and x.target == "dsq.seq"][0]
    after = [x for x in f if x.kind == "write" and x.target == "dsq.nr"][0]
    assert g.offset < inside.offset < g.extra["scope_end_offset"] < after.offset


def test_indirect_call(idioms):
    assert kinds(idioms("icall"), "icall") == [("icall", "o -> enqueue")]


############################################## kernel

@pytest.fixture(scope="module")
def kernel():
    prog = Program(ROOT / "kernel" / "preprocessed")
    return prog, FactExtractor(prog)

def facts_of(kernel, name):
    prog, fx = kernel
    f = prog.get(name)
    assert f is not None, f"no function {name!r} in the .i files"
    return fx.facts(f)

def src_line(fname: str, needle: str) -> int:
    for n, line in enumerate((SRC / fname).read_text().splitlines(), 1):
        if needle in line:
            return n
    raise AssertionError(needle)


def test_dispatch_enqueue_seq_stamp(kernel):
    prog, fx = kernel
    f = fx.facts(prog.get("dispatch_enqueue"))
    line = src_line("ext.c", "WRITE_ONCE(dsq->seq, dsq->seq + 1);")
    at = [(x.kind, x.target, x.once) for x in f if x.loc.line == line]
    assert at == [("write", "scx_dispatch_q.seq", True), ("read", "scx_dispatch_q.seq", False)]
    stamp = src_line("ext.c", "p->scx.dsq_seq = dsq->seq;")
    assert ("write", "sched_ext_entity.dsq_seq") in [(x.kind, x.target) for x in f if x.loc.line == stamp]


def test_destroy_dsq_order(kernel):
    prog, fx = kernel
    f = fx.facts(prog.get("destroy_dsq"))
    seq = [(x.kind, x.target) for x in f if x.kind in ("lock", "unlock") or x.target in ("scx_dispatch_q.nr", "scx_dispatch_q.id")]
    i_lock = seq.index(("lock", "scx_dispatch_q.lock"))
    i_nr = seq.index(("read", "scx_dispatch_q.nr"))
    i_id = seq.index(("write", "scx_dispatch_q.id"))
    i_unlock = seq.index(("unlock", "scx_dispatch_q.lock"))
    assert seq[0] == ("lock", "rcu") and seq[-1] == ("unlock", "rcu")
    assert i_lock < i_nr < i_id < i_unlock


def test_iter_next_guard(kernel):
    prog, fx = kernel
    f = fx.facts(prog.get("bpf_iter_scx_dsq_next"))
    (g,) = [x for x in f if x.kind == "guard"]
    assert g.target == "scx_dispatch_q.lock" and g.op == "raw_spinlock_irqsave"


def test_select_cpu_locks(kernel):
    prog, fx = kernel
    f = fx.facts(prog.get("select_cpu_from_kfunc"))
    k = kinds(f, "lock", "unlock", "assert_held")
    assert ("assert_held", "task_struct.pi_lock") in k
    assert ("lock", "task_struct.pi_lock") in k and ("unlock", "task_struct.pi_lock") in k


def test_rq_lock_class_through_rq_lockp(kernel):
    prog, fx = kernel
    assert ("lock", "rq.__lock") in kinds(fx.facts(prog.get("raw_spin_rq_lock_nested")), "lock")
    assert kinds(fx.facts(prog.get("lockdep_assert_rq_held")), "assert_held") == [("assert_held", "rq.__lock")]


def test_no_function_local_fields(kernel):
    prog, fx = kernel
    for name in ("dispatch_enqueue", "nldsq_cursor_next_task", "destroy_dsq"):
        for x in fx.facts(prog.get(name)):
            if x.kind in ("read", "write", "addr"):
                assert not x.target.startswith(name + "."), x

def test_no_addr_at_lockdep_asserts(kernel):
    # Every lockdep_assert_held() in v7.1 ends with (void)(&l); it must not show up as addr.
    for name in ("nldsq_cursor_lost_task", "select_cpu_from_kfunc"):
        f = facts_of(kernel, name)
        asserts = {(x.loc.file, x.loc.line) for x in f if x.kind == "assert_held"}
        assert asserts, name
        assert [str(x) for x in f if x.kind == "addr" and (x.loc.file, x.loc.line) in asserts] == []