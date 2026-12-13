"""
Create a callgraph (which functions can reach which) recursively.

A kfunc is usually a basic entry point: scx_bpf_destroy_dsq() takes RCU and calls destroy_dsq(), where the actual work 
happens. To see what a kfunc does to shared state, we need the facts of every function it can reach.

We start from the kfunc and follow its direct calls, then their calls, and so on. We only go into functions
that belong to the scheduler and whose body we have. A call stops the walk (we call it a boundary) when:

- it is a lock primitive (spin_lock, rcu_read_lock, lockdep assertion, ...): those are already facts, how they work inside is not our focus
- it is outside the scheduler (list_add, cpumask_test_cpu, printk, ...):  generic kernel library code that doesn't touch scheduler state on its own
- it is a preemption point (preempt_schedule, __schedule, ...): following it would add the whole core scheduler to every graph
- we have no body for it

The scheduler is kernel/sched/** and include/linux/sched/**. One exception: the class_<name>_constructor / _destructor 
helpers that guard() expands to. They are in other headers, but we go into them to see which lock they take.

Indirect calls (function pointers) can't be followed statically: we don't know which function will run. In sched_ext, they are mostly the BPF
scheduler's own callbacks (sch->ops.enqueue, ...), which are BPF code, not kernel code. We keep them as "indirect" edges so the report can mention them.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field

from .facts import PRIMITIVES, FactExtractor
from .program import Program

SCHED_FILES = re.compile(r"^(kernel/sched/|include/linux/sched/)")

# preempt_enable() expands to `if (should_resched) preempt_schedule()`; following
# that call would pull the whole core scheduler (__schedule and everything it
# calls) into every graph. It is a preemption point, not logic of the kfunc, so
# the walk stops there (recorded as a boundary edge).
PREEMPTION_POINTS = {
    "preempt_schedule", "preempt_schedule_notrace", "preempt_schedule_irq",
    "__schedule", "schedule", "__cond_resched",
}
GUARD_HELPER = re.compile(r"^class_\w+_(constructor|destructor)$")


def descend_into(program: Program, name: str) -> bool:
    """
    should the walk go into this function?
    """
    if name in PRIMITIVES or name in PREEMPTION_POINTS:
        return False
    f = program.get(name)
    if f is None:
        return False
    return bool(SCHED_FILES.match(f.loc.file) or GUARD_HELPER.match(name))

@dataclass
class Edge:
    """
    one call site: caller calls callee at loc
    """

    caller: str
    callee: str
    loc: str
    kind: str  # "call" (followed), "boundary", "primitive", "indirect"


@dataclass
class CallGraph:
    root: str
    depth: dict[str, int] = field(default_factory=dict)  # function -> BFS depth
    edges: list[Edge] = field(default_factory=list)

    @property
    def functions(self) -> list[str]:
        return list(self.depth)

    def callees(self, fn: str) -> list[Edge]:
        return [e for e in self.edges if e.caller == fn]

    def tree(self, max_depth: int = 99, show_boundary: bool = False) -> str:
        lines, seen = [], set()

        def rec(fn: str, d: int, prefix: str) -> None:
            for e in self.callees(fn):
                if e.kind == "call":
                    again = e.callee in seen
                    lines.append(f"{prefix}{e.callee}  ({e.loc}){'  ...' if again else ''}")
                    if not again and d + 1 < max_depth:
                        seen.add(e.callee)
                        rec(e.callee, d + 1, prefix + "  ")
                elif show_boundary or e.kind in ("primitive", "indirect"):
                    lines.append(f"{prefix}[{e.kind}] {e.callee}  ({e.loc})")

        seen.add(self.root)
        lines.append(self.root)
        rec(self.root, 0, "  ")
        return "\n".join(lines)

    def dot(self, notes: dict[str, list[str]] | None = None) -> str:
            """The graph in Graphviz format. With notes, each function's box also lists its notes"""
            out = ["digraph callgraph {", '  rankdir=TB; node [shape=box, fontname="monospace"];']
            for fn, lines in (notes or {}).items():
                if lines:
                    # \\l ends a left-aligned line in a Graphviz label
                    label = "\\l".join([fn] + [f"  {l}" for l in lines]) + "\\l"
                    out.append(f'  "{fn}" [label="{label}"];')
            for e in self.edges:
                if e.kind == "call":
                    out.append(f'  "{e.caller}" -> "{e.callee}";')
                elif e.kind == "primitive":
                    out.append(f'  "{e.callee}" [shape=ellipse, style=dashed];')
                    out.append(f'  "{e.caller}" -> "{e.callee}" [style=dashed];')
            out.append("}")
            return "\n".join(dict.fromkeys(out))

# The facts we show on a node: the locks a function takes and the fields it writes.
# Reads are left out because almost every function has many of them, and the box gets too big.
NOTE_KINDS = {"lock": "locks", "trylock": "trylocks", "guard": "locks", "write": "writes"}
MAX_NOTES = 6


def fact_notes(graph: CallGraph, program: Program, facts: FactExtractor) -> dict[str, list[str]]:
    """For each function in the graph: what it locks and writes, each once, in source order."""
    notes = {}
    for name in graph.functions:
        fn = program.get(name)
        assert fn is not None  # every function in the graph has a body
        lines = list(dict.fromkeys(
            f"{NOTE_KINDS[f.kind]} {f.target}" for f in facts.facts(fn) if f.kind in NOTE_KINDS
        ))
        if len(lines) > MAX_NOTES:
            lines = lines[:MAX_NOTES] + [f"+{len(lines) - MAX_NOTES} more"]
        notes[name] = lines
    return notes

def build_callgraph(program: Program, facts: FactExtractor, root: str) -> CallGraph:
    """
    Breadth-first walk from root over the calls we decide to follow
    """
    if program.get(root) is None:
        raise KeyError(f"no definition for {root}")
    g = CallGraph(root)
    g.depth[root] = 0
    work = deque([root])
    seen_edges: set[tuple[str, str, str]] = set()
    while work:
        name = work.popleft()
        fn = program.get(name)
        assert fn is not None  # root was checked above, every other name passed descend_into()
        for f in facts.facts(fn):
            if f.kind in ("call", "icall"):
                key = (name, f.target, f.loc.short)
                if key in seen_edges:
                    continue  # one macro can expand to several calls on the same line
                seen_edges.add(key)
            if f.kind == "icall":
                g.edges.append(Edge(name, f.target, f.loc.short, "indirect"))
            elif f.kind == "call":
                callee = f.target
                if callee in PRIMITIVES:
                    kind = "primitive"
                elif descend_into(program, callee):
                    kind = "call"
                    if callee not in g.depth:
                        g.depth[callee] = g.depth[name] + 1
                        work.append(callee)
                else:
                    kind = "boundary"
                g.edges.append(Edge(name, callee, f.loc.short, kind))
    return g

