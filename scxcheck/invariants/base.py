"""The rule language of the invariant checkers, and how verdicts are computed.

An invariant is a list of *rules*. Each rule is one checkable statement about
the kernel, of one of these kinds:

LockAt      at every matching fact (e.g. every write of scx_dispatch_q.id), at
            least one lock of `any_of` is held, on every path and in every
            context.
FlagAt      at every matching fact, in the listed contexts, a path fact holds
            (e.g. "the task-identity check returned true"): a flag of the
            dataflow, such as $ret:scx_kf_arg_task_ok or $eq:locked_rq, or an
            ordering mark $mark:<name> of one of the invariant's watches
            ("event A happened since the lock was last taken").
Lockdep     every lockdep assertion that names `lock`, reached from the kfunc,
            is satisfied (the self-check of 06-dataflow, restricted).
Structural  a fact about the code that is not a lockset (e.g. "the iterator
            only accepts user DSQs"); checked once, shown for every kfunc.
Runtime     a part of the invariant that static analysis cannot decide; it
            names the runtime test that checks it.

Rules are plain Python objects, so changing an invariant means editing one
small file in scxcheck/invariants/ (see 08-checkers.md).

A rule produces Checks: OK, FAIL, EXEMPT or INCOMPLETE. The verdict
of a (kfunc, invariant) pair:

N/A         the kfunc never touches the invariant's state, directly or through
            a deferred effect (07-deferred)
VIOLATED    some check FAILs
INCOMPLETE  an applicable obligation lacks enough evidence
HOLDS       the applicable static checks pass or have explicit exemptions
            (a check resting on a named proof assumption, or on a manual
            infeasible-path justification, counts as passed and keeps its reason)
(+ RUNTIME  appended when a runtime rule applies)
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Callable

from ..dataflow import held_classes
from ..facts import Fact, K, binary_op

if TYPE_CHECKING:
    from ..dataflow import LocksetAnalysis, Result
    from ..deferred import DeferredEdge


# ------------------------------------------------------------------ checks

@dataclass
class Check:
    rule: str
    status: str  # OK FAIL EXEMPT INCOMPLETE
    where: str  # "fn file:line"
    what: str  # human explanation
    ctx: str = ""
    held: tuple[str, ...] = ()
    via: tuple[str, ...] = ()  # call chain from the analyzed root
    origin: str = ""  # "kfunc" or "deferred: <field> -> <consumer>"
    justification: str = ""
    requirements: tuple[str, ...] = ()
    reason_id: str = ""
    origin_kind: str = ""  # direct, deferred, structural, coverage
    consumer: str = ""
    entry_locks: tuple[str, ...] = ()
    site: tuple[str, int] | None = None  # (function, fact index)
    flags: tuple[tuple[str, object], ...] = ()
    witness_kind: str = ""  # "representative" for the class-based analyzer
    # Display only: shared structural evidence whose site this kfunc reaches.
    kfunc_specific: bool = False

    def evidence_key(self) -> tuple:
        return (
            self.rule, self.status, self.site, self.where, self.requirements,
            self.what, self.reason_id, self.justification, self.origin_kind,
            self.origin, self.consumer, self.entry_locks, self.ctx, self.held,
            self.flags, self.via, self.witness_kind,
        )


@dataclass
class Analysis:
    """One dataflow run whose results the rules are evaluated on."""

    root: str  # the kfunc, or a deferred consumer
    origin: str  # "kfunc" or "deferred: F -> consumer"
    result: Result | None
    la: LocksetAnalysis
    consumer: str = ""
    entry_locks: tuple[str, ...] = ()
    diagnostics: tuple[Check, ...] = ()

    @property
    def origin_kind(self) -> str:
        return "deferred" if self.consumer else "direct"


# ------------------------------------------------------------------- rules

def _match(fact: Fact, kinds, fields, fns, fn: str) -> bool:
    return (
        fact.kind in kinds
        and (fields is None or fact.target in fields)
        and (fns is None or fn in fns)
    )


def _sites(an: Analysis, kinds, fields, fns):
    """(fn, fact, states) for every observed fact matching the filter."""
    for (fn, idx), states in sorted(an.result.seen_full.items(), key=lambda kv: (kv[0][0], kv[0][1])):
        f = an.la.model(fn).facts[idx]
        if _match(f, kinds, fields, fns, fn):
            yield fn, idx, f, states


def _held(h) -> tuple[str, ...]:
    return tuple(sorted(held_classes(h)))


@dataclass
class Rule:
    id: str
    text: str  # one sentence, shown in the report
    applies: Callable | None = None  # (session, kfunc) -> bool; None = every kfunc in scope

    def evaluate(self, an: Analysis) -> list[Check]:
        return []

    def _check(self, an, fn, idx, f, ctx, h, ok, what, *, requirements=(), flags=()) -> Check:
        via = an.result.witness.get((fn, idx, ctx, h), ())
        return Check(
            self.id, "OK" if ok else "FAIL", f"{fn} {f.loc.short}", what, ctx, _held(h), via, an.origin,
            requirements=requirements,
            origin_kind=an.origin_kind, consumer=an.consumer, entry_locks=an.entry_locks,
            site=(fn, idx), flags=flags, witness_kind="representative" if via else "",
        )


@dataclass
class LockAt(Rule):
    kinds: tuple[str, ...] = ("write",)
    fields: frozenset[str] | None = None
    any_of: tuple[str, ...] = ()
    fns: frozenset[str] | None = None  # only in these functions
    exempt: dict[str, str] = field(default_factory=dict)  # function -> reason (not checked)
    # On paths where a local variable of the kernel code is 1, other locks are
    # enough: {(function, variable): (locks, reason)}. Example: dispatch_enqueue's
    # `is_local` (ext.c:1522): a local DSQ is protected by its rq lock.
    alt: dict[tuple[str, str], tuple[tuple[str, ...], str]] = field(default_factory=dict)

    def evaluate(self, an):
        out = []
        for fn, idx, f, states in _sites(an, self.kinds, self.fields, self.fns):
            for ctx, h, fl in sorted(states, key=repr):
                need, why = self.any_of, ""
                evidence_flags = ()
                for (afn, var), (locks, reason) in self.alt.items():
                    if afn == fn and dict(fl).get(var) == 1:
                        need, why = locks, f" ({var}: {reason})"
                        evidence_flags = ((var, 1),)
                if fn in self.exempt:
                    check = self._check(an, fn, idx, f, ctx, h, True,
                                        f"{f.kind} {f.target}", requirements=need)
                    check.status, check.justification = "EXEMPT", self.exempt[fn]
                    check.reason_id = f"{self.id}:exempt:{fn}"
                    out.append(check)
                    continue
                ok = bool(held_classes(h) & set(need))
                out.append(self._check(
                    an, fn, idx, f, ctx, h, ok, f"{f.kind} {f.target} needs {' or '.join(need)}{why}",
                    requirements=need, flags=evidence_flags,
                ))
        return out


@dataclass
class FlagAt(Rule):
    kinds: tuple[str, ...] = ("read",)
    fields: frozenset[str] | None = None
    fns: frozenset[str] | None = None
    # context -> flag that must be 1, or a tuple of flags that must all be 1
    # ("*": every context without its own entry)
    require: dict[str, str | tuple[str, ...]] = field(default_factory=dict)
    meaning: dict[str, str] = field(default_factory=dict)  # flag -> human text

    def evaluate(self, an):
        out = []
        for fn, idx, f, states in _sites(an, self.kinds, self.fields, self.fns):
            for ctx, h, fl in sorted(states, key=repr):
                keys = self.require.get(ctx, self.require.get("*"))
                if keys is None:
                    continue
                keys = (keys,) if isinstance(keys, str) else tuple(keys)
                values = dict(fl)
                out.append(self._check(
                    an, fn, idx, f, ctx, h, all(values.get(k) == 1 for k in keys),
                    f"{f.kind} {f.target} after " + " and ".join(self.meaning.get(k, k) for k in keys),
                    requirements=keys, flags=tuple((k, values.get(k)) for k in keys),
                ))
        return out


@dataclass
class Lockdep(Rule):
    lock: str = ""

    def evaluate(self, an):
        from ..dataflow import check_asserts

        out = {}
        sites = {}
        for (fn, idx), states in sorted(an.result.seen.items()):
            model = an.la.model(fn)
            if model.facts[idx].kind != "assert_held":
                continue
            if fn not in sites:
                sites[fn] = _lockdep_sites(model)
            # Reuse disjunction and justification handling at each physical site.
            view = replace(an.result, seen={(fn, idx): states})
            for c in check_asserts(an.la, an.root, view):
                if self.lock not in c.any_of:
                    continue
                # A manually justified infeasible path counts as passed; its reason is kept.
                status = "OK" if c.ok or c.justification else "FAIL"
                caller = c.via[-2] if len(c.via) >= 2 else ""
                check = Check(
                    self.id, status, f"{c.fn} {c.loc}", f"lockdep requires {' or '.join(c.any_of)}",
                    c.ctx, c.held, c.via, an.origin, c.justification or "",
                    requirements=c.any_of,
                    reason_id=(f"lockdep:{c.fn}:{c.loc}:{caller}" if c.justification else
                               f"lockdep:{c.fn}:{c.loc}" if not c.ok else ""),
                    origin_kind=an.origin_kind, consumer=an.consumer, entry_locks=an.entry_locks,
                    site=(fn, sites[fn].get(idx, idx)), witness_kind="representative" if c.via else "",
                )
                out.setdefault(check.evidence_key(), check)
        return list(out.values())


def _lockdep_sites(model):
    """Give the alternatives of one lockdep OR-expression a shared site."""
    if not model.assert_any_of:
        return {}
    spans = [(c.extent.start.offset, c.extent.end.offset) for c in model.cfg.fn.walk_preorder()
             if c.kind == K.BINARY_OPERATOR and binary_op(c) == "||"]
    sites, canonical = {}, {}
    for idx in sorted(model.assert_any_of):
        offset = model.facts[idx].offset
        enclosing = [span for span in spans if span[0] <= offset < span[1]]
        if enclosing:
            outer = max(enclosing, key=lambda span: span[1] - span[0])
            sites[idx] = canonical.setdefault(outer, idx)
    return sites


@dataclass
class Structural(Rule):
    check: Callable = None  # (session) -> list[Check]


@dataclass
class Runtime(Rule):
    test: str = ""  # the runtime test that checks it


# --------------------------------------------------------------- invariant

# Fields through which a kfunc asks the kernel to insert a task into a DSQ later
# (07-deferred): direct dispatch, the dispatch buffer, and re-enqueue requests.
INSERT_REQUESTS = frozenset({
    "sched_ext_entity.ddsp_dsq_id", "sched_ext_entity.ddsp_enq_flags",  # direct dispatch (ext.c:1793-1794)
    "scx_dsp_ctx.buf", "scx_dsp_ctx.cursor",  # dispatch buffer (ext.c:8143), flushed by flush_dispatch_buf
    "scx_deferred_reenq_local.flags", "scx_deferred_reenq_user.flags",  # deferred re-enqueue requests
})


@dataclass(frozen=True)
class FormalStatement:
    statement: str
    formula: str
    notation: str
    scope: str


@dataclass
class Invariant:
    id: str
    title: str
    summary: str  # what the invariant says, in two lines
    state: frozenset[tuple[str, str]]  # (fact kind, target) pairs used to find scope
    rules: list[Rule]
    consumers_reach: tuple[str, ...] = ()  # deferred consumers must reach one of these
    follow_deferred: bool = True  # also check the consumers of the kfunc's deferred requests
    # only deferred edges through these fields (None = any field): the fields
    # that carry the kind of request the invariant is about
    request_fields: frozenset[str] | None = None
    scope_roots: frozenset[str] = frozenset()  # expected entry points even when an effect is missing
    formal: FormalStatement | None = None
    # Named consumers stay in scope when a changed program loses the handoff or effect.
    expected_consumers: dict[str, tuple[str, ...]] = field(default_factory=dict)
    assumptions: dict[str, str] = field(default_factory=dict)
    # Show structural evidence in each kfunc whose call graph reaches its site.
    per_kfunc_structural: bool = False
    # Ordering marks the lockset analysis tracks for this invariant: each Watch adds
    # the path flag $mark:<name>, which FlagAt rules can require.
    watches: tuple = ()


@dataclass
class Verdict:
    kfunc: str
    invariant: str
    static_status: str
    contexts: list[str]
    checks: list[Check]
    runtime: list[Runtime]
    consumer_edges: tuple[DeferredEdge, ...] = ()

    @property
    def verdict(self) -> str:
        return self.static_status + (" + RUNTIME" if self.runtime else "")

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for c in self.checks:
            out[c.status] = out.get(c.status, 0) + 1
        return out


def static_verdict_of(checks: list[Check], in_scope: bool, runtime: list) -> str:
    if not in_scope:
        return "N/A"
    statuses = {c.status for c in checks}
    if "FAIL" in statuses:
        return "VIOLATED"
    if "INCOMPLETE" in statuses or (not checks and not runtime):
        return "INCOMPLETE"
    return "HOLDS"
