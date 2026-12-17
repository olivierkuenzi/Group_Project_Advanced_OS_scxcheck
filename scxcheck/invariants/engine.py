"""Apply an invariant to a kfunc.

1. Scope: does the kfunc touch the invariant's state? We look at every
   function in its call graph (05-callgraph) and at the consumers of its
   deferred requests (07-deferred) that touch the state.
2. Analyses: one lockset run of the kfunc in all its contexts (06-dataflow),
   plus one run of each such consumer in its inferred context, with the
   invariant's watches (ordering marks, dataflow.Watch). Their
   diagnostics also gate structural evidence: an unresolved route or context
   is INCOMPLETE, never a positive verdict.
3. Rules: every rule is evaluated on every analysis; structural rules once.
4. Verdict: see base.static_verdict_of.
"""

from __future__ import annotations

import re
from dataclasses import replace

from ..callgraph import build_callgraph
from ..contexts import ALL as CONTEXTS
from ..deferred import DeferredEdge
from .base import Analysis, Check, Invariant, Runtime, Structural, Verdict, static_verdict_of


class Engine:
    def __init__(self, session):
        self.s = session
        self.capped: set[str] = set()
        self._structural: dict[str, tuple[tuple[Structural, ...], list[Check]]] = {}
        self._consumer_scope: dict[tuple[frozenset[tuple[str, str]], str], bool] = {}
        # Lockset runs depend only on the root, its contexts and the invariant's watches,
        # so all invariants with the same watches (usually none) share them.
        self._direct_runs: dict[tuple, object] = {}
        self._consumer_runs: dict[tuple, Analysis] = {}
        self._reach: dict[str, frozenset[str]] = {}

    # ------------------------------------------------------------ scope
    def _functions(self, root: str) -> frozenset[str]:
        if root not in self._reach:
            self._reach[root] = frozenset(build_callgraph(self.s.program, self.s.facts, root).functions)
        return self._reach[root]

    def _touches(self, inv: Invariant, root: str) -> bool:
        p, fx = self.s.program, self.s.facts
        return any((fact.kind, fact.target) in inv.state
                   for fn in self._functions(root) for fact in fx.facts(p.get(fn)))

    def consumers(self, inv: Invariant, kfunc: str) -> dict[str, list[DeferredEdge]]:
        """Deferred request edges grouped by applicable consumer."""
        d = self.s.deferred
        if not inv.follow_deferred:
            return {}
        expected = inv.expected_consumers.get(kfunc, ())
        out: dict[str, list[DeferredEdge]] = {name: [] for name in expected}
        for e in d.edges(kfunc):
            if e.kind != "request":
                continue
            if inv.request_fields is not None and e.field not in inv.request_fields:
                continue
            if e.consumer in expected:
                out[e.consumer].append(e)
                continue
            if inv.consumers_reach and not any(d.reaches(e.consumer, t) for t in inv.consumers_reach):
                continue
            if not self._consumer_touches(inv, e.consumer):
                continue
            out.setdefault(e.consumer, []).append(e)
        return out

    def _consumer_touches(self, inv, consumer) -> bool:
        key = (inv.state, consumer)
        if key not in self._consumer_scope:
            self._consumer_scope[key] = self._touches(inv, consumer)
        return self._consumer_scope[key]

    # --------------------------------------------------------- analyses
    def _consumer_analysis(self, consumer: str, watches=()) -> Analysis:
        cached = self._consumer_runs.get((consumer, watches))
        if cached is not None:
            return cached
        cc = self.s.deferred.consumer_context(consumer)
        origin = f"deferred -> {consumer}"
        cap_checks = _cap_checks(cc.capped, origin_kind="deferred", consumer=consumer)
        self.capped.update(cc.capped)
        if not cc.complete:
            diagnostics = _flow_checks(cc.diagnostics, origin_kind="deferred", consumer=consumer, entry_locks=cc.held)
            diagnostics += cap_checks
            if not diagnostics:
                diagnostics = (Check(
                    "", "INCOMPLETE", consumer, "Consumer context inference produced no consistent result",
                    ctx=cc.context.name, origin=origin, origin_kind="deferred", consumer=consumer,
                    entry_locks=cc.held,
                ),)
            return Analysis(consumer, origin, None, self.s.locksets, consumer, cc.held, diagnostics)
        result = self.s.locksets.run(consumer, [cc.context], watches)
        self.capped.update(result.capped)
        diagnostics = _cap_checks(result.capped, origin_kind="deferred", consumer=consumer)
        diagnostics += _context_checks(result, {cc.context.name: cc.context}, consumer, origin_kind="deferred",
                                       consumer=consumer, entry_locks=cc.held)
        health = self.s.deferred.analysis_diagnostics(consumer, result, "path analysis")
        diagnostics += _flow_checks(health, origin_kind="deferred", consumer=consumer, entry_locks=cc.held)
        analysis = Analysis(consumer, origin, result, self.s.locksets, consumer, cc.held, diagnostics)
        if not diagnostics:
            self._consumer_runs[(consumer, watches)] = analysis
        return analysis

    def _direct(self, kfunc: str, watches=()):
        result = self._direct_runs.get((kfunc, watches))
        if result is None:
            result = self.s.analyze(kfunc, watches=watches) if watches else self.s.analyze(kfunc)
            if not result.anomalies and not result.capped:
                self._direct_runs[(kfunc, watches)] = result
        return result

    def structural(self, inv: Invariant) -> list[Check]:
        rules = tuple(r for r in inv.rules if isinstance(r, Structural))
        cached = self._structural.get(inv.id)
        if cached is None or cached[0] != rules:
            checks = [c if c.origin_kind else replace(c, origin_kind="structural")
                      for r in rules for c in r.check(self.s)]
            self._structural[inv.id] = rules, checks
            return checks
        return cached[1]

    def _structural_for(self, inv: Invariant, rule_id: str, kfunc: str, consumers) -> list[Check]:
        """Shared structural checks, marked where the kfunc or its consumers reach the site.

        The mark only decides where the report displays the evidence.
        """
        checks = [c for c in self.structural(inv) if c.rule == rule_id]
        if not inv.per_kfunc_structural:
            return checks
        reached = self._functions(kfunc).union(*(self._functions(c) for c in consumers))
        return [replace(c, kfunc_specific=True) if _site_function(c) in reached else c for c in checks]

    # ----------------------------------------------------------- verdict
    def check(self, inv: Invariant, kfunc: str) -> Verdict:
        contexts = sorted(self.s.contexts_of(kfunc))
        if self.s.program.get(kfunc) is None:
            check = Check("", "INCOMPLETE", kfunc, "Kfunc definition is missing", origin_kind="coverage")
            return Verdict(kfunc, inv.id, "INCOMPLETE", contexts, [check], [])
        consumers = self.consumers(inv, kfunc)
        in_scope = kfunc in inv.scope_roots or bool(consumers) or self._touches(inv, kfunc)
        checks = []
        runtime = []
        edges = tuple(e for _, es in sorted(consumers.items()) for e in es)
        if in_scope:
            rules = [rule for rule in inv.rules if _applies(rule, self.s, kfunc)]
            dynamic = [rule for rule in rules if not isinstance(rule, (Structural, Runtime))]
            analyses = []
            if contexts:
                result = self._direct(kfunc, inv.watches)
                self.capped.update(result.capped)
                diagnostics = _cap_checks(result.capped, origin_kind="direct")
                expected = {name: CONTEXTS.get(name) for name in contexts}
                diagnostics += _context_checks(result, expected, kfunc, origin_kind="direct")
                health = self.s.deferred.analysis_diagnostics(kfunc, result, "path analysis") if dynamic else ()
                an = Analysis(kfunc, "kfunc", result, self.s.locksets,
                              diagnostics=diagnostics + _flow_checks(health, origin_kind="direct"))
                analyses.append(an)
                if not diagnostics and health and all(d.anomaly for d in health):
                    # A release anomaly blocks a proof of safety. Preserve
                    # observed rule failures, such as a read with the removed lock.
                    checks.extend(c for rule in dynamic for c in rule.evaluate(an) if c.status == "FAIL")
            elif dynamic:
                checks.append(Check(
                    "", "INCOMPLETE", kfunc, "Kfunc has no recognized execution context", origin_kind="coverage",
                ))
            analyses += [self._consumer_analysis(c, inv.watches) for c in sorted(consumers)]
            for an in analyses:
                checks.extend(an.diagnostics)
                if not an.diagnostics:
                    for rule in dynamic:
                        checks += rule.evaluate(an)
            for rule in rules:
                if isinstance(rule, Structural):
                    checks += self._structural_for(inv, rule.id, kfunc, consumers)
                if isinstance(rule, Runtime):
                    runtime.append(rule)
            if not checks and not runtime:
                checks.append(Check(
                    "", "INCOMPLETE", kfunc, "In-scope effect has no check evidence", origin_kind="coverage",
                ))
        status = static_verdict_of(checks, in_scope, runtime)
        return Verdict(kfunc, inv.id, status, contexts, checks, runtime, edges)


def _cap_checks(locations, *, origin_kind: str, consumer: str = "") -> tuple[Check, ...]:
    return tuple(
        Check("", "INCOMPLETE", loc, "State cap discarded path information", origin_kind=origin_kind,
              consumer=consumer)
        for loc in sorted(locations)
    )


def _flow_checks(diagnostics, *, origin_kind, consumer="", entry_locks=()) -> tuple[Check, ...]:
    return tuple(
        Check("", "INCOMPLETE", d.where, d.message, ctx=d.ctx or (f"via:{consumer}" if consumer else ""),
              requirements=d.required, held=d.held, via=d.via, origin_kind=origin_kind, consumer=consumer,
              entry_locks=entry_locks, witness_kind="representative" if d.via else "")
        for d in diagnostics
    )


def _context_checks(result, expected, where, *, origin_kind, consumer="", entry_locks=()) -> tuple[Check, ...]:
    observed = result.contexts
    mismatched = {name for name in expected.keys() & observed.keys()
                  if expected[name] is not None and expected[name] != observed[name]}
    return tuple(
        Check("", "INCOMPLETE", where, "Analysis did not use the expected entry context",
              ctx=context, origin_kind=origin_kind, consumer=consumer, entry_locks=entry_locks)
        for context in sorted((expected.keys() ^ observed.keys()) | mismatched)
    )


def _site_function(check: Check) -> str:
    """The function a site such as "fn file:line" names, if any."""
    match = re.match(r"([A-Za-z_]\w*)(?: |$)", check.where)
    return match.group(1) if match else ""


def _applies(rule, session, kfunc: str) -> bool:
    f = getattr(rule, "applies", None)
    return True if f is None else f(session, kfunc)
