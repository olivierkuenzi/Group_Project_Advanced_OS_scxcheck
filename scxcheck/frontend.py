"""
Read (parse) the preprocessed kernel files with libclang, turning the kernel source to a syntax tree.

Our input is the preprocessed version of the kernel code (the .i files), made in the VM with `make LLVM=1 kernel/sched/<file>.i`.
We use it because the preprocessor has already expanded every macro: different ways of taking a lock all end up as the same
few function calls, which makes them easy to find.

libclang parses each .i file into a tree. If clang reports an error inside the scheduler code, we stop,
because a broken function body could make us miss a lock or a write without noticing.

The # line markers in the .i files let us map every result back to the original file and line, for example kernel/sched/ext.c:1609.
"""

from __future__ import annotations

import bisect
import os
import re
from dataclasses import dataclass
from pathlib import Path

import clang.cindex as ci

# newest candidate first
LIBCLANG_CANDIDATES = [
    "/opt/homebrew/opt/llvm/lib/libclang.dylib",
    "/Library/Developer/CommandLineTools/usr/lib/libclang.dylib",
    "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/libclang.dylib",
    *[f"/usr/lib/llvm-{v}/lib/libclang.so.1" for v in range(22, 18, -1)],
]

PARSE_ARGS = ["-x", "c", "-std=gnu11", "--target=aarch64-linux-gnu", "-ferror-limit=0", "-w"]

# filea whose parse errors invalidate the analysis. this way if there are errors in unimportant headers we continue.
ANALYZED_FILES = re.compile(r"(^|/)kernel/sched/[^/]+$|(^|/)include/linux/sched/ext\.h$")

_configured = False

def configure_libclang() -> str:
    """ Pick the libclang version to use, $LIBCLANG overrides.
    """
    global _configured
    path = os.environ.get("LIBCLANG") or next(
        (p for p in LIBCLANG_CANDIDATES if Path(p).exists()), None
    )
    if not _configured:
        if path:
            ci.Config.set_library_file(path)
        _configured = True
    return path or "<python libclang wheel>"

class LineMap:
    """ Map .i files' line numbers to a tuple of (original file, original line) using the # markers.
    """
    def __init__(self, i_path: Path):
        self.default = Path(i_path).name  # files without markers (tests) map to themselves
        self.i_lines: list[int] = []
        self.targets: list[tuple[str, int]] = []
        with open(i_path, errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if line.startswith("# "):
                    m = re.match(r'# (\d+) "([^"]+)"', line)
                    if m:
                        f = m.group(2)
                        self.i_lines.append(n)
                        self.targets.append((f[2:] if f.startswith("./") else f, int(m.group(1))))

    def map(self, i_line: int) -> tuple[str, int]:
        k = bisect.bisect_right(self.i_lines, i_line) - 1
        if k < 0:
            return (self.default, i_line)
        f, ln = self.targets[k]
        return f, ln + (i_line - self.i_lines[k] - 1)

@dataclass
class SrcLoc:
    file: str
    line: int

    def __str__(self) -> str:
        return f"{self.file}:{self.line}"

    @property
    def short(self) -> str:
        return f"{Path(self.file).name}:{self.line}"


class ParseError(RuntimeError):
    pass

class TU:
    """ The translation unit. One TU represents one parsed .i file. 
    Creating a TU parses the corresponding .ifile with libclang, stops with ParseError if there is an error inside the scheduler
    code, and collects every function that has a body, so we can look them up by name (tu.functions["destroy_dsq"]).
    """
    def __init__(self, i_path: str | Path, strict: bool = True):
        self.path = Path(i_path)
        self.lib = configure_libclang()
        self.linemap = LineMap(self.path)
        self.tu = ci.Index.create().parse(str(self.path), args=PARSE_ARGS)
        self.errors = [
            (self.loc(d.location), d.spelling)
            for d in self.tu.diagnostics
            if d.severity >= ci.Diagnostic.Error
        ]
        self.blocking_errors = [(l, s) for l, s in self.errors if ANALYZED_FILES.search(l.file)]
        if strict and self.blocking_errors:
            lines = "\n".join(f"  {l}: {s}" for l, s in self.blocking_errors[:20])
            raise ParseError(
                f"{len(self.blocking_errors)} parse error(s) in analyzed files "
                f"(libclang: {self.lib}):\n{lines}"
            )
        self.functions: dict[str, ci.Cursor] = {}
        for c in self.tu.cursor.get_children():
            # note: pylance type checking error for ci since the ci classes get created at runtime, to be ignored
            if c.kind == ci.CursorKind.FUNCTION_DECL and c.is_definition(): # pyright: ignore[reportAttributeAccessIssue]
                self.functions.setdefault(c.spelling, c)

    def loc(self, location: ci.SourceLocation) -> SrcLoc:
        f, ln = self.linemap.map(location.line)
        return SrcLoc(f, ln)

    def cursor_loc(self, c: ci.Cursor) -> SrcLoc:
        return self.loc(c.location)