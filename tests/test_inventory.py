"""
Tests for the kfunc inventory.

The most important test counts the BTF_ID_FLAGS(func lines in the source with a simple text search and compares that with 
what the inventory found, so no kfunc can be silently skipped. The others check kfuncs whose rules we know 
from the manual analysis: the iterator, the DSQ lifetime kfuncs, insert, and select_cpu.
"""

from pathlib import Path

import pytest

from scxcheck.inventory import FILTER_RULES, build_inventory, check_filter_rules

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "kernel" / "src"
CFG = ROOT / "kernel" / "preprocessed" / "kernel.config"


@pytest.fixture(scope="module")
def inv():
    return build_inventory(SRC, CFG)


def test_counts_match_source(inv):
    # Every BTF_ID_FLAGS(func, ...) line in ext.c / ext_idle.c is an entry.
    raw = sum(
        sum(1 for l in (SRC / f).read_text().splitlines() if l.strip().startswith("BTF_ID_FLAGS(func"))
        for f in ("ext.c", "ext_idle.c")
    )
    entries = sum(len(v) for v in inv.sets.values()) + len(inv.disabled)
    assert entries == raw == 66
    assert len(inv.kfuncs) == 59
    assert len(inv.sets) == 7


def test_iterator_kfuncs(inv):
    new = inv.kfuncs["bpf_iter_scx_dsq_new"]
    assert {"KF_ITER_NEW", "KF_RCU_PROTECTED"} <= set(new.flags)
    assert "KF_ITER_NEXT" in inv.kfuncs["bpf_iter_scx_dsq_next"].flags
    assert "KF_ITER_DESTROY" in inv.kfuncs["bpf_iter_scx_dsq_destroy"].flags
    assert new.struct_ops_ops == "all"


def test_dsq_lifetime_kfuncs(inv):
    create = inv.kfuncs["scx_bpf_create_dsq"]
    assert "KF_SLEEPABLE" in create.flags
    assert create.sets == ["scx_kfunc_ids_unlocked"]
    assert "enqueue" not in create.struct_ops_ops and "init" in create.struct_ops_ops
    assert inv.kfuncs["scx_bpf_destroy_dsq"].struct_ops_ops == "all"


def test_insert_only_in_enqueue_dispatch_ops(inv):
    assert inv.kfuncs["scx_bpf_dsq_insert"].struct_ops_ops == ["select_cpu", "enqueue", "dispatch"]


def test_select_cpu_kfuncs_are_not_tracing(inv):
    for name in ("scx_bpf_select_cpu_dfl", "scx_bpf_select_cpu_and", "__scx_bpf_select_cpu_and"):
        k = inv.kfuncs[name]
        assert set(k.sets) == {"scx_kfunc_ids_select_cpu", "scx_kfunc_ids_unlocked"}
        assert "BPF_PROG_TYPE_TRACING" not in k.prog_types
        assert {"select_cpu", "enqueue", "init"} <= set(k.struct_ops_ops)
        assert "dispatch" not in k.struct_ops_ops


def test_config_dependent_kfunc(inv):
    k = inv.kfuncs["scx_bpf_task_cgroup"]
    assert k.config_condition == "#ifdef CONFIG_CGROUP_SCHED"


def test_filter_rule_guard_detects_kernel_change():
    text = (SRC / "ext.c").read_text()
    check_filter_rules(text)
    broken = text.replace(FILTER_RULES["syscall"], "/* removed */")
    with pytest.raises(ValueError, match="syscall"):
        check_filter_rules(broken)