"""
Tests for the kfunc inventory.

The most important test counts the BTF_ID_FLAGS(func lines in the source with a simple text search and compares that with 
what the inventory found, so no kfunc can be silently skipped. The others check kfuncs whose rules we know 
from the manual analysis: the iterator, the DSQ lifetime kfuncs, insert, and select_cpu.
"""

from pathlib import Path

import pytest

from scxcheck.inventory import FILTER_RULES, build_inventory, check_filter_rules, parse_filter, parse_kfunc_sets
from scxcheck.kconfig import KConfig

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

######## elif case checks

# A small copy of the kernel's scx_kf_allow_flags[] with every kind of #if branch.
# The real table only has one #ifdef ... #endif, so a new #elif in a later kernel
# must not be skipped without a word.
FILTER_TABLE = """
static const u32 scx_kf_allow_flags[] = {
	[SCX_OP_IDX(enqueue)]	= SCX_KF_ALLOW_ENQUEUE,
#if defined(CONFIG_A)
	[SCX_OP_IDX(op_a)]	= SCX_KF_ALLOW_UNLOCKED,
#elif defined(CONFIG_B)
	[SCX_OP_IDX(op_b)]	= SCX_KF_ALLOW_UNLOCKED,
#else
	[SCX_OP_IDX(op_c)]	= SCX_KF_ALLOW_UNLOCKED,
#endif
	[SCX_OP_IDX(exit)]	= SCX_KF_ALLOW_UNLOCKED
};

int scx_kfunc_context_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	return 0;
}
"""


@pytest.mark.parametrize(
    "values, branch",
    [({}, "op_c"), ({"CONFIG_A": "y"}, "op_a"), ({"CONFIG_B": "y"}, "op_b"), ({"CONFIG_A": "y", "CONFIG_B": "y"}, "op_a")],
)
def test_filter_table_takes_exactly_one_branch(values, branch):
    _, _, op_groups = parse_filter(FILTER_TABLE, KConfig(values))
    # exit has no comma after it (C allows that for the last entry), it must still be read
    assert set(op_groups) == {"enqueue", branch, "exit"}


def test_filter_table_rejects_lines_it_cannot_read():
    broken = FILTER_TABLE.replace("[SCX_OP_IDX(op_c)]", "SCX_OP_IDX(op_c)")
    with pytest.raises(ValueError, match="op_c"):
        parse_filter(broken, KConfig({}))


def test_kfunc_set_with_elif(tmp_path):
    src = tmp_path / "set.c"
    src.write_text(
        "BTF_KFUNCS_START(set_x)\n"
        "BTF_ID_FLAGS(func, always)\n"
        "#ifdef CONFIG_A\n"
        "BTF_ID_FLAGS(func, only_a)\n"
        "#elif defined(CONFIG_B)\n"
        "BTF_ID_FLAGS(func, only_b)\n"
        "#else\n"
        "BTF_ID_FLAGS(func, neither)\n"
        "#endif\n"
        "BTF_KFUNCS_END(set_x)\n"
    )
    enabled, disabled = parse_kfunc_sets(src, KConfig({"CONFIG_B": "y"}))
    assert [e.name for e in enabled] == ["always", "only_b"]
    assert [e.name for e in disabled] == ["only_a", "neither"]
    only_b = enabled[1]
    assert only_b.config_condition == "!(#ifdef CONFIG_A) && #elif defined(CONFIG_B)"