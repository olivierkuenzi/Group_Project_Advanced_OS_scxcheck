"""
Tests for program.py: functions from both .i files are found, each with the right file and 
line, and when a function is in both files we keep the one from build_policy.i.
"""

from pathlib import Path

import pytest

from scxcheck.program import Program

ROOT = Path(__file__).resolve().parent.parent
PRE = ROOT / "kernel" / "preprocessed"


@pytest.fixture(scope="module")
def prog():
    return Program(PRE)


def test_sched_ext_function_comes_from_build_policy(prog):
    f = prog.get("destroy_dsq")
    assert f.tu.path.name == "build_policy.i"
    assert f.loc.file == "kernel/sched/ext.c"


def test_core_helper_comes_from_core(prog):
    # sched_ext calls _task_rq_lock(), but its body is only in core.c.
    assert "_task_rq_lock" not in prog.tus[0].functions
    f = prog.get("_task_rq_lock")
    assert f.tu.path.name == "core.i"
    assert f.loc.file == "kernel/sched/core.c"


def test_first_tu_wins(prog):
    # Functions defined in both files (static inline helpers from headers).
    both = set(prog.tus[0].functions) & set(prog.tus[1].functions)
    assert both, "expected some helpers to be defined in both .i files"
    for name in both:
        assert prog.get(name).tu is prog.tus[0]


def test_unknown_function_is_none(prog):
    assert prog.get("no_such_function") is None