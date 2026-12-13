"""Standalone tests for Step 3: CFG construction (cfg.py) and execution contexts (contexts.py)."""

from pathlib import Path

import pytest

from scxcheck.cfg import CFG
from scxcheck.contexts import ALL, kfunc_contexts, parse_op_sites
from scxcheck.inventory import build_inventory, sched_ext_ops
from scxcheck.program import Program

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "kernel" / "src"
PRE = ROOT / "kernel" / "preprocessed"


@pytest.fixture(scope="module")
def inv_and_sites():
    inv = build_inventory(SRC, PRE / "kernel.config")
    ops = sched_ext_ops((SRC / "ext_internal.h").read_text())
    sites = parse_op_sites(SRC)
    return inv, ops, sites


@pytest.fixture(scope="module")
def prog():
    return Program(PRE)


def test_op_sites(inv_and_sites):
    _, _, sites = inv_and_sites
    assert sum(len(v) for v in sites.sites.values()) == 48
    assert sites.context_names("sub_detach") == {"unlocked"}  # SCX_CALL_OP(parent, ...), ext.c:5894
    assert sites.context_names("select_cpu") == {"select_cpu"}
    assert sites.context_names("enqueue") == {"rq_locked"}
    assert sites.context_names("cpu_online") == {"unlocked"}
    assert sites.context_names("init") == {"unlocked"}  # call spans two lines (ext.c:6903)
    assert sites.context_names("exit_task") == {"rq_locked"}  # locked_rq = task_rq(p)


def test_every_op_has_a_call_site(inv_and_sites):
    _, ops, sites = inv_and_sites
    assert set(ops) <= set(sites.sites)


def test_kfunc_contexts(inv_and_sites):
    inv, ops, sites = inv_and_sites
    assert set(kfunc_contexts(inv.kfuncs["scx_bpf_select_cpu_dfl"], sites, ops)) == {
        "select_cpu",
        "rq_locked",
        "unlocked",
        "syscall",
    }
    assert set(kfunc_contexts(inv.kfuncs["scx_bpf_destroy_dsq"], sites, ops)) == set(ALL)
    assert set(kfunc_contexts(inv.kfuncs["scx_bpf_create_dsq"], sites, ops)) == {"unlocked", "syscall"}
    assert set(kfunc_contexts(inv.kfuncs["scx_bpf_dsq_insert"], sites, ops)) == {"select_cpu", "rq_locked"}


def test_cfg_builds_for_key_kernel_functions(prog):
    for name in ("select_cpu_from_kfunc", "destroy_dsq", "dispatch_enqueue", "bpf_iter_scx_dsq_next"):
        fn = prog.get(name)
        assert fn is not None
        cfg = CFG(fn.cursor)
        assert cfg.unsupported == []
        reachable = cfg.reachable()
        assert cfg.entry in reachable and cfg.exit in reachable
        assert any(n.kind == "cond" for n in reachable)
