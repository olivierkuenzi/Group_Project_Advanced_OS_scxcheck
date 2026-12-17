"""Small AST and control-flow queries used by structural rules."""

from __future__ import annotations

from collections import deque
from pathlib import Path

import clang.cindex as ci

from ..callgraph import SCHED_FILES, build_callgraph
from ..cfg import CFG, Node
from ..facts import binary_op, children, field_id, strip, unary_op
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


def sched_functions(session):
    """The functions of the scheduler sources (kernel/sched/, include/linux/sched/)."""
    return [f for f in session.program.functions.values() if SCHED_FILES.match(f.loc.file)]


def writers(session, fld: str) -> list[tuple[str, str]]:
    out = []
    for f in sched_functions(session):
        out += [(f.name, x.loc.short) for x in session.facts.facts(f) if x.kind == "write" and x.target == fld]
    return sorted(out)


def structural(rule_id: str, ok: bool, where: str, what: str) -> Check:
    return Check(rule_id, "OK" if ok else "FAIL", where, what, origin="structural")


class Missing(Exception):
    """A function or code pattern a structural rule relies on is not in the program."""


def function(session, name: str):
    fn = session.program.get(name)
    if fn is None:
        raise Missing(f"no definition of {name}")
    return fn


def incomplete_when_missing(rule_id: str, check):
    """Wrap a structural check: a missing function or pattern gives INCOMPLETE, not a crash."""
    def run(session):
        try:
            return check(session)
        except Missing as error:
            return [Check(rule_id, "INCOMPLETE", "scheduler", str(error), origin="structural")]
    return run


# ------------------------------------------------------------------ expressions

def peel(c: ci.Cursor) -> ci.Cursor:
    """Skip parentheses, implicit and explicit casts."""
    while True:
        c = strip(c)
        if c.kind == K.CSTYLE_CAST_EXPR and children(c):
            c = children(c)[-1]
            continue
        return c


def member(c: ci.Cursor) -> tuple[str | None, str]:
    """(field, base) of `b->f`, `&b->f` or `*(volatile T *)&(b->f)` (READ/WRITE_ONCE); else (None, "")."""
    c = peel(c)
    while c.kind == K.UNARY_OPERATOR and unary_op(c)[0] in ("*", "&") and children(c):
        c = peel(children(c)[0])
    if c.kind == K.MEMBER_REF_EXPR and children(c):
        return field_id(c), "".join(t.spelling for t in children(c)[0].get_tokens())
    return None, ""


def bool_core(c: ci.Cursor) -> tuple[ci.Cursor, bool]:
    """Strip what does not change a truth value: parentheses, casts, __builtin_expect(x, c)
    (likely/unlikely) and `!!`. Returns (core, negated): a single `!` sets negated."""
    neg = False
    while True:
        c = peel(c)
        if c.kind == K.CALL_EXPR and c.referenced is not None and c.referenced.spelling == "__builtin_expect":
            args = list(c.get_arguments())
            if args:
                c = args[0]
                continue
        if c.kind == K.UNARY_OPERATOR and unary_op(c)[0] == "!" and children(c):
            neg = not neg
            c = children(c)[0]
            continue
        return c, neg


def assignments(fn_cursor: ci.Cursor, fld: str) -> list[tuple[ci.Cursor, ci.Cursor, str]]:
    """(assignment, rhs, base of the lhs) for every `b->fld = rhs`, also through WRITE_ONCE."""
    out = []
    for c in fn_cursor.walk_preorder():
        if c.kind == K.BINARY_OPERATOR and binary_op(c) == "=" and len(children(c)) == 2:
            lhs, rhs = children(c)
            f, base = member(lhs)
            if f == fld:
                out.append((c, peel(rhs), base))
    return out


def fields_in(c: ci.Cursor) -> set[str]:
    """Every field named by a member access inside c."""
    return {field_id(x) for x in c.walk_preorder() if x.kind == K.MEMBER_REF_EXPR}


def unlocks(session, fn: str, lock: str) -> bool:
    """Does fn, or a function it calls (call graph), release `lock`?"""
    if session.program.get(fn) is None:
        return False
    graph = build_callgraph(session.program, session.facts, fn)
    return any(x.kind == "unlock" and x.target == lock
               for name in graph.functions for x in session.facts.facts(session.program.get(name)))


# ------------------------------------------------------------------ control flow

class Paths:
    """Path questions on one function's control-flow graph (cfg.py).

    Nodes are found from facts (by their offset), so a rule names the events it
    cares about the same way LockAt does: a lock, a call, a write of a field.
    """

    def __init__(self, session, name: str):
        self.name = name
        self.fn = function(session, name)
        self.cfg = CFG(self.fn.cursor)
        self.facts = session.facts.facts(self.fn)

    def node(self, fact) -> Node:
        return self.cfg.owner(fact.offset)

    def nodes(self, kind: str, target: str | None = None, text: str = "") -> list[Node]:
        out = []
        for x in self.facts:
            if x.kind == kind and (target is None or x.target == target) and text in x.text:
                n = self.node(x)
                if n is not None and n not in out:
                    out.append(n)
        return out

    def where(self, node: Node | None) -> str:
        if node is None or node.cursor is None:
            return f"{self.name} {self.fn.loc.short}"
        return f"{self.name} {self.fn.tu.cursor_loc(node.cursor).short}"

    def reaches(self, src: Node, dst: Node, avoid_nodes=(), avoid_edges=()) -> bool:
        """Is there a path from the end of src to dst that enters no node of avoid_nodes
        and takes no edge (node, label) of avoid_edges?"""
        blocked = {n.id for n in avoid_nodes}
        cut = {(n.id, label) for n, label in avoid_edges}
        seen, work = set(), deque([src])
        while work:
            n = work.popleft()
            for d, label in n.succ:
                if (n.id, label) in cut or d.id in blocked or d.id in seen:
                    continue
                if d is dst:
                    return True
                seen.add(d.id)
                work.append(d)
        return False

    def conds(self, test) -> list[tuple[Node, str, str]]:
        """(node, edge where test holds, other edge) for each if/loop condition that `test` recognizes.

        test(core) returns True when the core expression being true means the
        property holds, False when it means the opposite, None if it is not a
        condition about the property. A `!` around the core flips the edges."""
        out = []
        for n in self.cfg.nodes:
            if n.kind != "cond" or n.cursor is None:
                continue
            core, neg = bool_core(n.cursor)
            sense = test(core)
            if sense is None:
                continue
            yes = "true" if sense != neg else "false"
            out.append((n, yes, "false" if yes == "true" else "true"))
        return out
