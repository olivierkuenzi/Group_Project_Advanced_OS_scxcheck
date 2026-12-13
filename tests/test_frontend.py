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

####################### testing to find libclang

import scxcheck.frontend as fe


def test_candidates_cover_ubuntu_and_intel_mac():
    # Ubuntu's libclang1-<v> package installs libclang-<v>.so.1, not libclang.so.1;
    # Homebrew on an Intel Mac lives under /usr/local, not /opt/homebrew.
    assert "/usr/lib/llvm-20/lib/libclang-20.so.1" in fe.LIBCLANG_CANDIDATES
    assert "/usr/local/opt/llvm/lib/libclang.dylib" in fe.LIBCLANG_CANDIDATES


def test_probe_accepts_kernel_syntax():
    fe.configure_libclang()
    assert fe.probe_errors() == []


def test_probe_reports_errors():
    fe.configure_libclang()
    assert fe.probe_errors("int x = ;") != []


def test_old_libclang_gives_one_clear_error(monkeypatch):
    # Simulate a libclang that failed the probe (like clang 18, which does not
    # know __typeof_unqual__): we want one clear message, not ~1900 parse errors.
    fe.configure_libclang()
    monkeypatch.setattr(fe, "_probe_error", "expected function body after function declarator")
    with pytest.raises(fe.LibclangError, match="LIBCLANG"):
        TU(PRE / "build_policy.i")