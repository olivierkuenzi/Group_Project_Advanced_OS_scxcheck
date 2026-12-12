""" Tests for the front end: the .i files parse cleanly, and every location maps back to the right line of the original source.

We check the line mapping against the real kernel sources in kernel/src/: for a few functions, we find the line where the function 
is defined in ext.c / ext_idle.c and compare it with what the TU reports.
"""
from pathlib import Path

import pytest

from scxcheck.frontend import TU

ROOT = Path(__file__).resolve().parent.parent
PRE = ROOT / "kernel" / "preprocessed"
SRC = ROOT / "kernel" / "src"


@pytest.fixture(scope="module")
def tu():
    return TU(PRE / "build_policy.i")


def _def_line(fname: str, signature: str) -> int:
    for n, line in enumerate((SRC / fname).read_text().splitlines(), 1):
        if line.startswith(signature):
            return n
    raise AssertionError(signature)


def test_no_errors_in_sched_code(tu):
    assert tu.blocking_errors == []


@pytest.mark.parametrize(
    "func, fname, signature",
    [
        ("dispatch_enqueue", "ext.c", "static void dispatch_enqueue("),
        ("destroy_dsq", "ext.c", "static void destroy_dsq("),
        ("bpf_iter_scx_dsq_new", "ext.c", "__bpf_kfunc int bpf_iter_scx_dsq_new("),
        ("select_cpu_from_kfunc", "ext_idle.c", "static s32 select_cpu_from_kfunc("),
    ],
)
def test_locations_map_back_to_original_source(tu, func, fname, signature):
    loc = tu.cursor_loc(tu.functions[func])
    assert loc.file == f"kernel/sched/{fname}"
    assert loc.line == _def_line(fname, signature)