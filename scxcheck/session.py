"""One object that loads everything once: inventory, program, facts, lockset analysis.

Used by the command line and by the tests, so that both run exactly the same
pipeline.
"""

from __future__ import annotations

from functools import cached_property
from pathlib import Path

from .contexts import ALL as CONTEXTS
from .contexts import Context, OpSites, kfunc_contexts, parse_op_sites

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SRC = ROOT / "kernel" / "src"
DEFAULT_PRE = ROOT / "kernel" / "preprocessed"


class Session:
    def __init__(self, src: str | Path = DEFAULT_SRC, pre: str | Path = DEFAULT_PRE):
        self.src = Path(src)
        self.pre = Path(pre)

    @cached_property
    def inventory(self):
        from .inventory import build_inventory

        return build_inventory(self.src, self.pre / "kernel.config")

    @cached_property
    def ops(self) -> list[str]:
        from .inventory import sched_ext_ops

        return sched_ext_ops((self.src / "ext_internal.h").read_text())

    @cached_property
    def op_sites(self) -> OpSites:
        return parse_op_sites(self.src)

    @cached_property
    def program(self):
        from .frontend import configure_libclang
        from .program import Program

        configure_libclang()
        return Program(self.pre)

    @cached_property
    def facts(self):
        from .facts import FactExtractor

        return FactExtractor(self.program)

    @cached_property
    def locksets(self):
        from .dataflow import LocksetAnalysis

        return LocksetAnalysis(self.program, self.facts)

    @cached_property
    def deferred(self):
        from .deferred import Deferred

        return Deferred(self)

    def contexts_of(self, kfunc: str) -> dict[str, list[str]]:
        """Context name -> the ops / program types that lead there."""
        return kfunc_contexts(self.inventory.kfuncs[kfunc], self.op_sites, self.ops)

    def analyze(self, kfunc: str, contexts: list[str] | None = None, watches=()):
        names = contexts if contexts is not None else sorted(self.contexts_of(kfunc))
        ctxs: list[Context] = [CONTEXTS[n] for n in names]
        return self.locksets.run(kfunc, ctxs, watches)
