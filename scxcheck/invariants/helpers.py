"""Small AST queries used by structural rules."""

from __future__ import annotations

from pathlib import Path

import clang.cindex as ci

from ..facts import binary_op, children, field_id, strip
from .base import Check

K = ci.CursorKind


def source_line(session, loc) -> str:
    """The original source line of a SrcLoc (kernel/src holds ext.c, ext_idle.c ...)."""
    path = Path(session.src) / Path(loc.file).name
    if not path.exists():
        return ""
    lines = path.read_text().splitlines()
    return lines[loc.line - 1] if 0 < loc.line <= len(lines) else ""


def assigned_from(session, fn: str, fld: str) -> list[tuple[str, str]]:
    """[(callee or '?', loc)] for every `x->fld = <rhs>` in fn; callee if rhs is a call."""
    f = session.program.get(fn)
    out = []
    for c in f.cursor.walk_preorder():
        if c.kind == K.BINARY_OPERATOR and binary_op(c) == "=":
            kids = children(c)
            if len(kids) == 2 and strip(kids[0]).kind == K.MEMBER_REF_EXPR and field_id(strip(kids[0])) == fld:
                rhs = strip(kids[1])
                while rhs.kind in (K.CSTYLE_CAST_EXPR, K.UNEXPOSED_EXPR) and children(rhs):
                    rhs = strip(children(rhs)[-1])
                name = rhs.referenced.spelling if rhs.kind == K.CALL_EXPR and rhs.referenced is not None else "?"
                out.append((name, f.tu.cursor_loc(c).short))
    return out


def facts_of(session, fn: str, kind: str | None = None, target: str | None = None):
    f = session.program.get(fn)
    return [x for x in session.facts.facts(f) if (kind is None or x.kind == kind) and (target is None or x.target == target)]


def writers(session, fld: str) -> list[tuple[str, str]]:
    from ..callgraph import SCHED_FILES

    out = []
    for f in session.program.functions.values():
        if SCHED_FILES.match(f.loc.file):
            out += [(f.name, x.loc.short) for x in session.facts.facts(f) if x.kind == "write" and x.target == fld]
    return sorted(out)


def structural(rule_id: str, ok: bool, where: str, what: str) -> Check:
    return Check(rule_id, "OK" if ok else "FAIL", where, what, origin="structural")
