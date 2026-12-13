"""Control-flow graph (CFG) of one function, built from the libclang AST.

A CFG is a graph whose nodes are pieces of straight-line code and whose edges
are the possible jumps between them: `if` (two edges), loops (back edges),
`goto`, `break`, `continue`, `return`, `switch` (one edge per case).

Nodes are *statements*, not expressions: an expression statement, a
declaration, the condition of an `if`/loop/`switch`, or a `return`. Control
flow *inside* an expression (`a && b`, `c ? x : y`, GNU statement expressions
`({ ... })`) is not split: all events inside one statement are applied in
order. That is enough for locks, which the kernel never takes inside `&&`.

Scoped locks: when an edge leaves the scope of a cleanup variable (a guard),
the compiler runs its destructor. We do not need special edges for that: every
node knows its start/end offset in the file, and the dataflow pass compares
which guards are in scope at the source and at the destination of each edge
(see `Guard.active_at`). This covers falling off the end of a block, `return`,
`break`, `continue`, `goto` and loop back edges with one rule, exactly as C
defines it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import clang.cindex as ci

from .facts import children, strip, tokens

K = ci.CursorKind
INF = float("inf")


@dataclass(eq=False)
class Node:
    id: int
    kind: str  # entry, exit, stmt, cond, join
    start: float  # offsets in the .i file; used for event membership and guard scopes
    end: float
    cursor: ci.Cursor | None = None  # the statement / condition expression
    succ: list[tuple["Node", str]] = field(default_factory=list)  # (dst, label)
    label: str = ""  # human description

    def __repr__(self) -> str:
        return f"<{self.id} {self.kind} {self.label}>"


class CFG:
    def __init__(self, fn: ci.Cursor):
        self.fn = fn
        self.nodes: list[Node] = []
        body = next((c for c in children(fn) if c.kind == K.COMPOUND_STMT), None)
        self.entry = self._new("entry", fn.extent.start.offset, fn.extent.start.offset, label="entry")
        self.exit = self._new("exit", INF, INF, label="exit")
        self.labels: dict[str, Node] = {}
        self.unsupported: list[str] = []
        first = self._visit(body, self.exit, None, None, None) if body is not None else self.exit
        self._edge(self.entry, first)

    # -- construction -------------------------------------------------------
    def _new(self, kind: str, start, end, cursor=None, label="") -> Node:
        n = Node(len(self.nodes), kind, start, end, cursor, label=label)
        self.nodes.append(n)
        return n

    @staticmethod
    def _edge(a: Node, b: Node, label: str = "") -> None:
        a.succ.append((b, label))

    def _simple(self, c: ci.Cursor, nxt: Node, kind: str = "stmt") -> Node:
        n = self._new(kind, c.extent.start.offset, c.extent.end.offset, c, label=c.kind.name)
        self._edge(n, nxt)
        return n

    def _label_node(self, name: str, start=None) -> Node:
        n = self.labels.get(name)
        if n is None:
            n = self.labels[name] = self._new("join", start if start is not None else 0, start or 0, label=f"label {name}")
        elif start is not None:
            n.start = n.end = start
        return n

    def _visit(self, c: ci.Cursor | None, nxt: Node, brk: Node | None, cont: Node | None, sw: list | None) -> Node:
        """Return the first node of statement c; control continues to nxt."""
        if c is None:
            return nxt
        k = c.kind
        kids = children(c)

        if k == K.COMPOUND_STMT:
            for s in reversed(kids):
                nxt = self._visit(s, nxt, brk, cont, sw)
            return nxt

        if k == K.IF_STMT:
            cond, then = kids[0], kids[1]
            els = kids[2] if len(kids) > 2 else None
            n = self._new("cond", cond.extent.start.offset, cond.extent.end.offset, cond, label="if")
            self._edge(n, self._visit(then, nxt, brk, cont, sw), "true")
            self._edge(n, self._visit(els, nxt, brk, cont, sw), "false")
            return n

        if k == K.WHILE_STMT:
            cond, body = kids[0], kids[-1]
            n = self._new("cond", cond.extent.start.offset, cond.extent.end.offset, cond, label="while")
            if not _is_const(cond, 0):
                self._edge(n, self._visit(body, n, nxt, n, sw), "true")
            if not _is_const(cond, None, nonzero=True):
                self._edge(n, nxt, "false")
            return n

        if k == K.DO_STMT:
            body, cond = kids[0], kids[-1]
            n = self._new("cond", cond.extent.start.offset, cond.extent.end.offset, cond, label="do-while")
            first = self._visit(body, n, nxt, n, sw)
            if not _is_const(cond, 0):  # do { } while (0): no back edge
                self._edge(n, first, "true")
            self._edge(n, nxt, "false")
            return first

        if k == K.FOR_STMT:
            init, cond, inc, body = _for_parts(c)
            head = self._new(
                "cond" if cond is not None else "join",
                (cond or body).extent.start.offset,
                (cond.extent.end.offset if cond is not None else (body).extent.start.offset),
                cond,
                label="for",
            )
            inc_first = self._simple(inc, head) if inc is not None else head
            self._edge(head, self._visit(body, inc_first, nxt, inc_first, sw), "true")
            if cond is not None and not _is_const(cond, None, nonzero=True):
                self._edge(head, nxt, "false")
            return self._simple(init, head) if init is not None else head

        if k == K.SWITCH_STMT:
            cond, body = kids[0], kids[-1]
            n = self._new("cond", cond.extent.start.offset, cond.extent.end.offset, cond, label="switch")
            cases: list[tuple[Node, bool]] = []
            first = self._visit(body, nxt, nxt, cont, cases)
            has_default = False
            for case_node, is_default in cases:
                self._edge(n, case_node, "case")
                has_default |= is_default
            if not has_default:
                self._edge(n, nxt, "false")
            if not cases:
                self._edge(n, first, "case")
            return n

        if k in (K.CASE_STMT, K.DEFAULT_STMT):
            j = self._new("join", c.extent.start.offset, c.extent.start.offset, label=k.name.lower())
            if sw is not None:
                sw.append((j, k == K.DEFAULT_STMT))
            self._edge(j, self._visit(kids[-1] if kids else None, nxt, brk, cont, sw))
            return j

        if k == K.LABEL_STMT:
            j = self._label_node(c.spelling, c.extent.start.offset)
            self._edge(j, self._visit(kids[0] if kids else None, nxt, brk, cont, sw))
            return j

        if k == K.GOTO_STMT:
            toks = tokens(c)
            name = toks[1].spelling if len(toks) > 1 else "?"
            n = self._new("stmt", c.extent.start.offset, c.extent.end.offset, c, label=f"goto {name}")
            self._edge(n, self._label_node(name))
            return n

        if k == K.RETURN_STMT:
            n = self._new("stmt", c.extent.start.offset, c.extent.end.offset, c, label="return")
            self._edge(n, self.exit)
            return n

        if k == K.BREAK_STMT:
            n = self._new("stmt", c.extent.start.offset, c.extent.end.offset, c, label="break")
            self._edge(n, brk or nxt)
            return n

        if k == K.CONTINUE_STMT:
            n = self._new("stmt", c.extent.start.offset, c.extent.end.offset, c, label="continue")
            self._edge(n, cont or nxt)
            return n

        if k == K.NULL_STMT:
            return nxt

        if k == K.INDIRECT_GOTO_STMT:
            self.unsupported.append("indirect goto")
            return self._simple(c, nxt)

        # expression statements, declarations, asm, attributed statements ...
        return self._simple(c, nxt)

    # -- queries --------------------------------------------------------------
    def preds(self) -> dict[int, list[Node]]:
        p: dict[int, list[Node]] = {n.id: [] for n in self.nodes}
        for n in self.nodes:
            for d, _ in n.succ:
                p[d.id].append(n)
        return p

    def reachable(self) -> list[Node]:
        seen, stack = {self.entry.id: self.entry}, [self.entry]
        while stack:
            n = stack.pop()
            for d, _ in n.succ:
                if d.id not in seen:
                    seen[d.id] = d
                    stack.append(d)
        return list(seen.values())

    def owner(self, offset: int) -> Node | None:
        """The statement node whose extent contains an offset (innermost)."""
        best = None
        for n in self.nodes:
            if n.kind in ("stmt", "cond") and n.start <= offset < n.end:
                if best is None or (n.end - n.start) < (best.end - best.start):
                    best = n
        return best


def _is_const(c: ci.Cursor, value: int | None, nonzero: bool = False) -> bool:
    """Is the condition the integer literal `value` (or any non-zero literal)?"""
    e = strip(c)
    if e.kind != K.INTEGER_LITERAL:
        return False
    toks = [t.spelling for t in tokens(e)]
    if len(toks) != 1:
        return False
    try:
        v = int(toks[0].rstrip("uUlL"), 0)
    except ValueError:
        return False
    return v != 0 if nonzero else v == value


def _for_parts(c: ci.Cursor):
    """Split the children of a FOR_STMT into (init, cond, inc, body).

    libclang omits missing parts (e.g. `for (;;)`), so we place each child by
    comparing its offset with the two `;` and the `)` of the for header.
    """
    toks = tokens(c)
    depth_p = depth_b = 0
    semis: list[int] = []
    close = None
    for t in toks[1:]:
        s = t.spelling
        if s == "(":
            depth_p += 1
        elif s == ")":
            depth_p -= 1
            if depth_p == 0:
                close = t.extent.start.offset
                break
        elif s == "{":
            depth_b += 1
        elif s == "}":
            depth_b -= 1
        elif s == ";" and depth_p == 1 and depth_b == 0:
            semis.append(t.extent.start.offset)
    init = cond = inc = None
    body = None
    for k in children(c):
        o = k.extent.start.offset
        if len(semis) == 2 and close is not None:
            if o < semis[0]:
                init = k
            elif o < semis[1]:
                cond = k
            elif o < close:
                inc = k
            else:
                body = k
        else:
            body = k
    return init, cond, inc, body
