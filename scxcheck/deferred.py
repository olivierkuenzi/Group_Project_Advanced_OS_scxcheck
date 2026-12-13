"""Deferred effects: what a kfunc asks the kernel to do *later*.

Basics
------
Some kfuncs do not perform their effect themselves. `scx_bpf_dsq_insert()`
only *records* the request:

* in the per-CPU dispatch buffer, `dspc->buf[dspc->cursor++] = {...}`
  (scx_dsq_insert_commit, ext.c:8143), when called from ops.dispatch();
* or in the task, `p->scx.ddsp_dsq_id = dsq_id` (mark_direct_dispatch,
  ext.c:1793), when called from ops.select_cpu()/ops.enqueue().

The kernel performs the insertion after the BPF op returns, in
flush_dispatch_buf() or direct_dispatch(), which call dispatch_enqueue(). No
call path leads from the kfunc to dispatch_enqueue(), so the call graph alone
misses where the DSQ is modified (journal J20).

Field-mediated edges
--------------------
The link is a *field*: the kfunc writes it, and another function reads it (or
takes its address). We add an edge

    kfunc  ==F==>  consumer     (F written at file:line, read at file:line)

for every field F written anywhere in the kfunc's call graph and read in a
scheduler function outside it. Each edge carries its evidence, so a reader can
check it, and the invariant checkers only follow edges whose consumer reaches
the state they care about (`reaching`).

Consumer context
----------------
A consumer is not a kfunc, so no op table tells which locks its callers hold.
We infer it from the kernel's own lockdep assertions ("precondition
inference"):

1. analyze the consumer with nothing held;
2. every single-lock assertion that then fails somewhere in its call graph
   (and is not a justified infeasible path) names a lock its callers must hold;
3. add those locks to the entry and re-run, until nothing changes.

The assertions are checked by lockdep at run time (our lockdep kernel ran the
selftests clean), so an inferred lock is backed by the kernel itself. The
direct callers are listed as well, as evidence of where the consumer runs.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from functools import cached_property

from .callgraph import SCHED_FILES, build_callgraph
from .contexts import Context
from .dataflow import Result, check_asserts

HANDOFF_KINDS = ("read", "addr")

# The error/exit machinery: scx_error() is a macro for scx_exit(), which calls
# scx_vexit() (ext.c:201-219). Writes done there (sch->aborting, exit_info ...)
# are "abort the scheduler", not the kfunc's request: their edges get kind
# "error" and are shown apart.
ERROR_ROOTS = ("scx_exit", "scx_vexit")
# The error path scx_claim_exit -> scx_disable(..., SCX_EXIT_PARENT) ->
# scx_claim_exit cannot propagate again: SCX_EXIT_PARENT skips propagation.
# Lockset analysis does not track this enum argument. The error path queues
# disable work, with the DSQ teardown audited separately.
ERROR_RECURSION = {"scx_claim_exit"}


@dataclass(frozen=True)
class Access:
    fn: str
    loc: str
    index: int | None = None  # index in the consumer/producer function's AST facts


@dataclass
class DeferredEdge:
    kfunc: str
    field: str
    writes: list[Access]  # in the kfunc's call graph
    consumer: str
    reads: list[Access]  # in the consumer
    kind: str = "request"  # "request", or "error" if all writes are in the error machinery

    def __str__(self) -> str:
        w = ", ".join(f"{a.fn} {a.loc}" for a in self.writes)
        r = ", ".join(a.loc for a in self.reads)
        tag = " [error path]" if self.kind == "error" else ""
        return f"{self.kfunc} ==[{self.field}]==> {self.consumer}{tag}   written: {w}   read: {r}"


@dataclass(frozen=True)
class InferenceDiagnostic:
    where: str
    message: str
    required: tuple[str, ...] = ()
    held: tuple[str, ...] = ()
    via: tuple[str, ...] = ()
    ctx: str = ""
    anomaly: bool = False


@dataclass
class ConsumerContext:
    consumer: str
    held: tuple[str, ...]
    evidence: dict[str, list[str]] = field(default_factory=dict)  # lock -> "chain -> assertion loc"
    callers: list[str] = field(default_factory=list)
    entry_chains: list[tuple[str, ...]] = field(default_factory=list)  # entry point -> ... -> consumer
    result: Result | None = None
    capped: set[str] = field(default_factory=set)  # first lossy inference pass, if any
    diagnostics: tuple[InferenceDiagnostic, ...] = ()

    @property
    def complete(self) -> bool:
        return (self.result is not None and not self.capped and not self.diagnostics and
                self.result.contexts == {self.context.name: self.context})

    @property
    def context(self) -> Context:
        return Context(f"via:{self.consumer}", self.held, (), "inferred from lockdep assertions")


class Deferred:
    def __init__(self, session):
        self.s = session
        self._edges: dict[str, list] = {}
        self._reach: dict[tuple[str, str], bool] = {}
        self._ctx: dict[str, "ConsumerContext"] = {}

    # ---------------------------------------------------------- field index
    @cached_property
    def _index(self):
        readers: dict[str, dict[str, list[Access]]] = defaultdict(lambda: defaultdict(list))
        callers: dict[str, set[str]] = defaultdict(set)
        p, fx = self.s.program, self.s.facts
        for f in p.functions.values():
            if not SCHED_FILES.match(f.loc.file):
                continue
            for index, x in enumerate(fx.facts(f)):
                if x.kind in HANDOFF_KINDS:
                    readers[x.target][f.name].append(Access(f.name, x.loc.short, index))
                elif x.kind == "call":
                    callers[x.target].add(f.name)
        return readers, callers

    @cached_property
    def error_functions(self) -> set[str]:
        p, fx = self.s.program, self.s.facts
        out: set[str] = set()
        for root in ERROR_ROOTS:
            if p.get(root) is not None:
                out |= set(build_callgraph(p, fx, root).functions)
        return out

    def readers(self, fld: str) -> dict[str, list[str]]:
        return {fn: [access.loc for access in accesses] for fn, accesses in self._index[0].get(fld, {}).items()}

    def callers(self, fn: str) -> list[str]:
        return sorted(self._index[1].get(fn, ()))

    # ---------------------------------------------------------------- edges
    def edges(self, kfunc: str) -> list[DeferredEdge]:
        if kfunc not in self._edges:
            self._edges[kfunc] = self._compute_edges(kfunc)
        return self._edges[kfunc]

    def _compute_edges(self, kfunc: str) -> list[DeferredEdge]:
        p, fx = self.s.program, self.s.facts
        g = build_callgraph(p, fx, kfunc)
        closure = set(g.functions)
        writes: dict[str, list[Access]] = defaultdict(list)
        for fn in sorted(closure):
            for index, x in enumerate(fx.facts(p.get(fn))):
                if x.kind == "write":
                    writes[x.target].append(Access(fn, x.loc.short, index))
        out = []
        for fld, ws in sorted(writes.items()):
            for consumer, reads in sorted(self._index[0].get(fld, {}).items()):
                if consumer in closure:
                    continue
                kind = "error" if all(w.fn in self.error_functions for w in ws) else "request"
                out.append(
                    DeferredEdge(kfunc, fld, _dedup(ws), consumer, _dedup(reads), kind)
                )
        return out

    def reaches(self, fn: str, target: str) -> bool:
        if (fn, target) not in self._reach:
            self._reach[(fn, target)] = target in build_callgraph(self.s.program, self.s.facts, fn).functions
        return self._reach[(fn, target)]

    def reaching(self, kfunc: str, target: str, include_error: bool = False) -> list[DeferredEdge]:
        """Deferred edges whose consumer reaches `target` (e.g. dispatch_enqueue)."""
        return [
            e
            for e in self.edges(kfunc)
            if (include_error or e.kind == "request") and self.reaches(e.consumer, target)
        ]

    # -------------------------------------------------- consumer contexts
    def analysis_diagnostics(self, root: str, result: Result, phase: str) -> tuple[InferenceDiagnostic, ...]:
        """Report evidence gaps common to inference and later proof runs."""
        functions = {root} | {fn for fn, _ in result.seen_full}
        diagnostics = [
            InferenceDiagnostic(fn, f"Unsupported control flow during {phase}: {', '.join(unsupported)}")
            for fn in sorted(functions) if (unsupported := self.s.locksets.model(fn).cfg.unsupported)
        ]
        diagnostics.extend(InferenceDiagnostic(f"{a.fn} {a.loc}", a.what, ctx=a.ctx, anomaly=True)
                           for a in result.anomalies)
        if result.imprecise:
            exempt_recursion = self.error_functions & ERROR_RECURSION
            diagnostics.extend(
                InferenceDiagnostic(fn, f"Recursive call was approximated during {phase}")
                for fn in sorted(result.imprecise - exempt_recursion)
            )
        return tuple(dict.fromkeys(diagnostics))

    def consumer_context(self, consumer: str, max_rounds: int = 4) -> ConsumerContext:
        if max_rounds < 1:
            raise ValueError("consumer-context inference requires at least one round")
        cached = self._ctx.get(consumer)
        if cached is not None:
            return cached
        context = self._infer(consumer, max_rounds)
        if context.complete:
            self._ctx[consumer] = context
        return context

    def _infer(self, consumer: str, max_rounds: int) -> ConsumerContext:
        la = self.s.locksets
        held: list[str] = []
        evidence: dict[str, list[str]] = {}
        callers, entry_chains = self.callers(consumer), self.entry_chains(consumer)
        if self.s.program.get(consumer) is None:
            return ConsumerContext(consumer, (), callers=callers, entry_chains=entry_chains,
                                   diagnostics=(InferenceDiagnostic(consumer, "Consumer definition is missing"),))
        diagnostics = []
        for run in range(max_rounds):
            ctx = Context(f"via:{consumer}", tuple(held), (), "inferred from lockdep assertions")
            result = la.run(consumer, [ctx])
            if result.capped:
                break
            if result.contexts != {ctx.name: ctx}:
                diagnostics.append(InferenceDiagnostic(
                    consumer, "Lock inference result lacks the expected entry context", held=tuple(held),
                ))
                break
            unresolved = [
                c for c in check_asserts(la, consumer, result) if not c.ok and not c.justification
            ]
            new: dict[str, set[str]] = defaultdict(set)
            for c in unresolved:
                if len(c.any_of) == 1 and c.any_of[0] not in held:
                    new[c.any_of[0]].add(" -> ".join(c.via) + f" ({c.loc})")
            if not new or run + 1 == max_rounds:
                if new:
                    diagnostics.append(InferenceDiagnostic(
                        consumer, f"Lock inference did not converge within {max_rounds} rounds",
                        tuple(sorted(new)), tuple(held),
                    ))
                diagnostics.extend(
                    InferenceDiagnostic(f"{c.fn} {c.loc}", "Unresolved lockdep requirement",
                                        c.any_of, c.held, c.via)
                    for c in unresolved
                )
                diagnostics.extend(self.analysis_diagnostics(consumer, result, "lock inference"))
                break
            for k, v in sorted(new.items()):
                held.append(k)
                evidence[k] = sorted(v)
        return ConsumerContext(
            consumer, tuple(held), evidence, callers, entry_chains, result, result.capped,
            tuple(dict.fromkeys(diagnostics)),
        )

    def entry_chains(self, fn: str, max_depth: int = 8, limit: int = 6) -> list[tuple[str, ...]]:
        """Shortest caller chains from functions nobody calls directly (entry points,
        e.g. sched_class methods called through a function pointer) down to fn."""
        out, frontier = [], [(fn,)]
        for _ in range(max_depth):
            nxt = []
            for chain in frontier:
                cs = [c for c in self.callers(chain[0]) if SCHED_FILES.match(self.s.program.get(c).loc.file)]
                if not cs:
                    if len(chain) > 1:
                        out.append(chain)
                    continue
                for c in cs:
                    if c not in chain:
                        nxt.append((c,) + chain)
            frontier = nxt
            if len(out) >= limit or not frontier:
                break
        return out[:limit]


def _dedup(items) -> list:
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out
