""" 
Tests for kconfig.py: reading the real .config file and evaluating #ifdef #if lines.
Conditions we don't understand must raise error and never be guessed.
"""
from pathlib import Path

import pytest

from scxcheck.kconfig import KConfig

ROOT = Path(__file__).resolve().parent.parent
CFG = ROOT / "kernel" / "preprocessed" / "kernel.config"


def test_kconfig_conditions():
    cfg = KConfig({"CONFIG_A": "y", "CONFIG_B": "m"})
    assert cfg.eval_condition("#ifdef CONFIG_A")
    assert not cfg.eval_condition("#ifndef CONFIG_B")
    assert cfg.eval_condition("#if defined(CONFIG_A) && IS_ENABLED(CONFIG_B)")
    assert not cfg.eval_condition("#if !defined(CONFIG_A) || defined(CONFIG_C)")
    with pytest.raises(ValueError):
        cfg.eval_condition("#if CONFIG_NR_CPUS > 4")


def test_real_config_is_our_lockdep_kernel():
    # The .i files and the inventory depend on these options!
    cfg = KConfig.load(CFG)
    for sym in ("CONFIG_SCHED_CLASS_EXT", "CONFIG_PROVE_LOCKING", "CONFIG_PROVE_RCU", "CONFIG_CC_IS_CLANG"):
        assert cfg.enabled(sym), sym
    assert not cfg.enabled("CONFIG_DEBUG_LOCKDEP")