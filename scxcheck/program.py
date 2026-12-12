"""
Load both translation units for the two .i files and create a single set of functions. This is our entire program.

The sched_ext code (ext.c, ext_idle.c) is in build_policy.i, but some helpers it calls, like _task_rq_lock(), 
are defined in core.c, so their body is only in core.i. A Program loads both TUs and gives us one place to look up any
function by name, wherever its body is.

If a function has a body in both files (usually a static inline helper from a header, which is the same code in both), 
we keep the one from the first file, build_policy.i.

The rest of the modules will always use this program to search for functions.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import clang.cindex as ci

from .frontend import TU, SrcLoc

DEFAULT_TUS = ("build_policy.i", "core.i")


@dataclass
class Function:
    """A function with a body, and the TU it was found in."""

    name: str
    cursor: ci.Cursor # where the function is on the libclang ast, as a line in an .i file
    tu: TU # which .i file the function is coming from

    @property
    def loc(self) -> SrcLoc:
        return self.tu.cursor_loc(self.cursor)


class Program:
    def __init__(self, pre_dir: str | Path, tu_files: tuple[str, ...] = DEFAULT_TUS):
        self.tus = [TU(Path(pre_dir) / f) for f in tu_files]
        self.functions: dict[str, Function] = {}
        # First TU wins: build_policy.i wins since it comes first in DEFAULT_TUS
        for tu in self.tus:
            for name, cur in tu.functions.items():
                self.functions.setdefault(name, Function(name, cur, tu))

    def get(self, name: str) -> Function | None:
        return self.functions.get(name)

