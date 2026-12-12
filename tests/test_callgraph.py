"""
test for callgraph.py on kernel files

Every kfunc must get a graph. For a few kfuncs from our manual analysis we check that the graph reaches the functions we 
know do the work, and that the walk stops where it should: at lock primitives, at preemption points, and 
before dispatch_enqueue for scx_bpf_dsq_insert, which only records a request that the kernel carries out later.
"""
from pathlib import Path

import pytest

from scxcheck.callgraph import build_callgraph
from scxcheck.facts import FactExtractor
from scxcheck.inventory import build_inventory
from scxcheck.program import Program

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def env():
    prog = Program(ROOT / "kernel" / "preprocessed")
    return prog, FactExtractor(prog)


def test_every_kfunc_has_a_graph(env):
    prog, fx = env
    inv = build_inventory(ROOT / "kernel" / "src", ROOT / "kernel" / "preprocessed" / "kernel.config")
    for name in inv.kfuncs:
        g = build_callgraph(prog, fx, name)
        assert g.root == name and name in g.depth


def test_destroy_reaches_destroy_dsq(env):
    g = build_callgraph(*env, "scx_bpf_destroy_dsq") # pyright: ignore[reportCallIssue]
    assert "destroy_dsq" in g.functions and "find_user_dsq" in g.functions


def test_insert_is_deferred(env):
    # scx_bpf_dsq_insert only records the insertion; dispatch_enqueue runs later
    # from the kernel (flush_dispatch_buf / direct_dispatch), not from the kfunc.
    g = build_callgraph(*env, "scx_bpf_dsq_insert") # pyright: ignore[reportCallIssue]
    assert "scx_dsq_insert_commit" in g.functions
    assert "dispatch_enqueue" not in g.functions


def test_iter_next_path(env):
    g = build_callgraph(*env, "bpf_iter_scx_dsq_next") # pyright: ignore[reportCallIssue]
    assert {"nldsq_cursor_next_task", "nldsq_next_task", "u32_before"} <= set(g.functions)


def test_primitives_and_preemption_are_not_followed(env):
    g = build_callgraph(*env, "scx_bpf_select_cpu_dfl") # pyright: ignore[reportCallIssue]
    assert "_raw_spin_lock_irqsave" not in g.functions
    assert "__schedule" not in g.functions
    kinds = {(e.callee, e.kind) for e in g.edges}
    assert ("_raw_spin_lock_irqsave", "primitive") in kinds


def test_functions_from_core_c_are_found(env):
    g = build_callgraph(*env, "scx_bpf_select_cpu_dfl") # pyright: ignore[reportCallIssue]
    assert "scx_select_cpu_dfl" in g.functions
    prog, _ = env
    assert prog.get("_task_rq_lock").loc.file == "kernel/sched/core.c"