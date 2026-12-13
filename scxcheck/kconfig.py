"""Read the kernel .config and decide whether #ifdef / #if conditions are true.

The kfunc inventory reads ext.c as plain text, not the .i file, so nobody has evaluated the #ifdef CONFIG_... lines for
us. This module reads the .config of the kernel we built in the VM and answers "is this block compiled
in?".

We only support the simple conditions that appear in the code we read. For anything else we raise ValueError instead
of guessing, so a new kind of condition can't silently give a wrong kfunc list.
"""

from __future__ import annotations

import re
from pathlib import Path


class KConfig:
    def __init__(self, values: dict[str, str]):
        self.values = values

    @classmethod
    def load(cls, path: str | Path) -> "KConfig":
        values: dict[str, str] = {}
        for line in Path(path).read_text().splitlines():
            m = re.match(r"(CONFIG_\w+)=(.*)", line)
            if m:
                values[m.group(1)] = m.group(2).strip('"')
        return cls(values)

    def enabled(self, sym: str) -> bool:
        return self.values.get(sym) in ("y", "m")

    def eval_condition(self, directive: str) -> bool:
        """Evaluate one preprocessor condition line such as '#ifdef CONFIG_X'.

        Supports #ifdef, #ifndef, and #if / #elif with defined(), IS_ENABLED()
        and IS_BUILTIN() joined by && / || / !. Anything else raises ValueError.
        """
        d = directive.strip()
        m = re.match(r"#\s*ifdef\s+(\w+)", d)
        if m:
            return self.enabled(m.group(1))
        m = re.match(r"#\s*ifndef\s+(\w+)", d)
        if m:
            return not self.enabled(m.group(1))
        m = re.match(r"#\s*(?:el)?if\s+(.*)", d)
        if m:
            expr = re.sub(r"/\*.*?\*/", "", m.group(1))
            expr = re.sub(
                r"(?:defined|IS_ENABLED|IS_BUILTIN)\s*\(\s*(\w+)\s*\)|defined\s+(\w+)",
                lambda mm: str(self.enabled(mm.group(1) or mm.group(2))),
                expr,
            )
            expr = expr.replace("&&", " and ").replace("||", " or ")
            expr = re.sub(r"!(?!=)", " not ", expr)
            if not re.fullmatch(r"[\sA-Za-z()]*", expr) or re.search(
                r"\b(?!True\b|False\b|and\b|or\b|not\b)\w+", expr
            ):
                raise ValueError(f"unsupported preprocessor condition: {directive!r}")
            return bool(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307 - sanitized above
        raise ValueError(f"unsupported preprocessor condition: {directive!r}")

class CondStack:
    """
    Follow the #if / #elif / #else / #endif blocks around the lines we read.

    We feed every line to feed(). It eats the preprocessor lines and keeps a stack with
    one frame per open #if. A frame remembers the directives of the branches seen so
    far, so that at most one branch of an #if ... #elif ... #else is taken.
    """

    def __init__(self, cfg: KConfig):
        self.cfg = cfg
        # one frame per open #if: [directives so far, a branch was taken, this branch is on]
        self.frames: list[tuple[list[str], bool, bool]] = []

    def feed(self, line: str) -> bool:
        """Handle line if it is a preprocessor line and return True, else return False."""
        m = re.match(r"#\s*(\w*)", line)
        if not m:
            return False
        word = m.group(1)
        if word in ("if", "ifdef", "ifndef"):
            v = self.cfg.eval_condition(line)
            self.frames.append(([line], v, v))
        elif word in ("elif", "else", "endif"):
            if not self.frames:
                raise ValueError(f"{line!r} without #if")
            seen, taken, _ = self.frames.pop()
            if word == "elif":
                v = not taken and self.cfg.eval_condition(line)
                self.frames.append((seen + [line], taken or v, v))
            elif word == "else":
                self.frames.append((seen + [line], True, not taken))
        else:
            raise ValueError(f"unsupported preprocessor line: {line!r}")
        return True

    @property
    def active(self) -> bool:
        """True if the current line is compiled in with our .config."""
        return all(on for _, _, on in self.frames)

    @property
    def condition(self) -> str | None:
        """The condition of the current line as text, e.g. '!(#ifdef CONFIG_A) && #elif defined(CONFIG_B)'."""
        parts = []
        for seen, _, _ in self.frames:
            *earlier, last = seen
            parts += [f"!({d})" for d in earlier]
            if not last.lstrip("# ").startswith("else"):
                parts.append(last)
        return " && ".join(parts) or None