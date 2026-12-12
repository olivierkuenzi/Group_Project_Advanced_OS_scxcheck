"""Lockset dataflow: which locks are held at every fact, on every path.

Basics
------
A *lockset* is the multiset of lock classes held at a program point, e.g.
{rcu, scx_dispatch_q.lock}. Code changes it with lock/unlock calls, guards, and
calls to helpers that lock or unlock (rq_lock(), task_rq_lock() ...).

For every fact of every function reached from a kfunc, we compute the *set* of
locksets that can be held just before it -- one per kind of path, not their
intersection. That keeps the "or" in statements such as "pi_lock OR the rq lock
is held" (Invariant 3).

Abstract state
--------------
A state is a set of elements (ctx, held, flags):
  ctx    the execution context the kfunc was entered in (contexts.py)
  held   the lockset, a sorted tuple of (class, count)
  flags  what we know about some local variables and parameters ("flags"):
         0/1, a constant, or an unresolved context predicate
Joining two paths = union of the sets.

How it runs
-----------
* Per function, a worklist algorithm over the CFG (cfg.py): apply each node's
  events in execution order, propagate along edges, repeat until nothing
  changes. Loops converge because counts are capped (MAX_COUNT) and the number
  of elements per node is capped (MAX_ELEMS: drop flags, then intersect).
* Events: lock, unlock, guard, call, flag assignment, `return x` (records the
  return value), and observed facts (read, write, addr, assert_held, icall),
  for which the current state is recorded together with the call chain.
* Edges: first release the guards whose scope the edge leaves (C runs their
  destructors), then keep only the elements compatible with the branch taken.
  A branch condition is parsed into a boolean tree (&&, ||, !) over atoms:
    trylock(l)        true: l is now held          (`if (raw_spin_trylock(l))`)
    flag x            a tracked local/parameter    (`if (need_lock)`)
    ret f             value returned by callee f   (`if (!raw_spin_rq_trylock(rq))`)
    pred p            fixed by the context         (`if (this_rq()->scx.in_select_cpu)`)
    eq x y            pointer equality             (`if (rq == locked_rq)`)
  An unknown flag takes the value of the branch it goes through, so that two
  tests of the same variable are correlated (`if (x) lock; ...; if (x) unlock`).
  A trylock stored in a variable splits the state in two: (held, 1) / (not, 0).
* Context predicates (contexts.py) and what they imply (PRED_IMPLIES):
  scx_locked_rq() is non-NULL only while an rq lock is held, and
  SCX_RQ_IN_BALANCE is only set under the rq lock; so when such a test is
  true in a context where it is unknown (tracing), the rq lock is held.
* Calls are interprocedural: the callee is analyzed with the caller's
  (ctx, held) and the values of its tracked parameters, memoized on all of
  that plus the lock classes bound to its `param:` locks. The callee's exit
  elements, with its return value, continue in the caller. Recursion is cut
  (assume no lock change, reported as imprecise). Calls the call graph does not
  follow (library code, primitives, indirect calls) do not change the lockset.
* Example paths: the first time an element reaches a CFG node, the analysis
  remembers where it came from (node, edge label, element there). From any
  observed fact, these back pointers lead to the function's entry, and the
  call site that started the analysis leads on into the caller. Result.path()
  rebuilds that chain: the branch decisions of one concrete path to the fact.

Limits (see docs/06-dataflow.md): lock *classes*, not instances; no value
analysis beyond the tracked flags; paths that need more are justified by hand
(justifications.py) and reported as such.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

import clang.cindex as ci

from .callgraph import GUARD_HELPER, descend_into
from .cfg import CFG, INF, Node
from .contexts import ALL as CONTEXTS
from .contexts import P_IN_BALANCE, P_IN_SELECT_CPU, P_LOCKED_RQ, RQ_LOCK, Context
from .facts import PRIMITIVES, TRYLOCK, Fact, FactExtractor, binary_op, children, field_id, strip, tokens, unary_op
from .program import Program

try:
    from .justifications import justify
except ImportError:  # justifications.py is added at step 5 (self-check); until then nothing is justified
    def justify(fn, loc, via):
        return None

K = ci.CursorKind

MAX_COUNT = 3  # a class held more than this many times is counted as 3
MAX_ELEMS = 4096  # per CFG node: 64 lost the locked_rq correlation in reenq_user (J38); 4096 is the
# smallest power of two at which no node of the v7.1 kernel is capped (J51)

# Run-time tests whose value is fixed by the execution context.
FIELD_PREDICATES = {"scx_rq.in_select_cpu": P_IN_SELECT_CPU}  # this_rq()->scx.in_select_cpu
CALL_PREDICATES = {"scx_locked_rq": P_LOCKED_RQ}
BIT_PREDICATES = {("scx_rq.flags", "SCX_RQ_IN_BALANCE"): P_IN_BALANCE}  # x->scx.flags & SCX_RQ_IN_BALANCE
# What a predicate being true tells us about the locks held. scx_locked_rq() is
# only non-NULL while its rq is locked: update_locked_rq() asserts it (ext.c:465).
# SCX_RQ_IN_BALANCE is only set inside balance_one(), under the rq lock.
PRED_IMPLIES = {P_LOCKED_RQ: RQ_LOCK, P_IN_BALANCE: RQ_LOCK}

Held = tuple  # tuple[tuple[str, int], ...], sorted
Elem = tuple  # (ctx: str, held: Held, flags: frozenset[tuple[str, int | None]])


def held_add(h: Held, cls: str) -> Held:
    d = dict(h)
    d[cls] = min(d.get(cls, 0) + 1, MAX_COUNT)
    return tuple(sorted(d.items()))


def held_remove(h: Held, cls: str) -> tuple[Held, bool]:
    d = dict(h)
    if d.get(cls, 0) == 0:
        return h, False
    d[cls] -= 1
    if d[cls] == 0:
        del d[cls]
    return tuple(sorted(d.items())), True


def held_classes(h: Held) -> set[str]:
    return {c for c, n in h if n > 0}


def held_from(classes) -> Held:
    h: Held = ()
    for c in classes:
        h = held_add(h, c)
    return h


@dataclass
class Event:
    time: int
    kind: str  # lock unlock guard call flag observe
    fact: Fact | None = None
    cls: str = ""
    var: str = ""
    value: int | None = None


# A branch condition is a small boolean expression tree:
#   ("and", a, b)  ("or", a, b)  ("not", a)
#   ("flag", var)        a local variable tracked by the analysis
#   ("ret", callee)      the value returned by the last call to an analyzed function
#   ("pred", name)       a run-time test fixed by the execution context
#   ("trylock", class)   a trylock call: true means the lock was taken
#   ("eq", x, y)         pointer equality between two operands (x, y are leaf trees)
#   ("?",)               anything else: unknown, both branches possible
Cond = tuple
RETVAL = "$retval"  # pseudo-variable: the value a function returns


def ret_key(callee: str) -> str:
    return "$ret:" + callee


@dataclass(frozen=True)
class Watch:
    """Track "has event A happened (since the last acquisition of `reset`)?".

    A is any observed fact or call in function `fn` for which `match(fact)` is
    true. The answer is kept per path as the flag `$mark:<name>` (1/0), and is
    visible in Result.seen_full at every later fact of `fn`. Used by the
    invariant checkers for ordering rules ("the id check precedes the nr
    increment under the same lock").
    """

    name: str
    fn: str
    match: object  # Callable[[Fact], bool]
    reset: str | None = None  # lock class whose acquisition clears the mark

    @property
    def key(self) -> str:
        return "$mark:" + self.name


@dataclass
class Anomaly:
    fn: str
    loc: str
    what: str
    ctx: str


@dataclass
class FunctionModel:
    """Everything about one function that does not depend on the entry state."""

    name: str
    cfg: CFG
    events: dict[int, list[Event]]  # node id -> events in execution order
    conds: dict[int, Cond]  # cond node id -> condition tree (only if not fully unknown)
    guards: list[dict]  # resolved guards: decl_end, scope_end, cls / destructor
    params: list[str]
    param_lock_names: set[str]
    facts: list[Fact]
    param_flags: set[str] = field(default_factory=set)  # parameters whose value callers pass in
    # assert_held fact index -> the classes of its `||` group (any one is enough)
    assert_any_of: dict[int, tuple[str, ...]] = field(default_factory=dict)
    # cond node id -> source location of the condition (for example paths)
    cond_locs: dict[int, object] = field(default_factory=dict)


@dataclass
class Result:
    """Observations of one analysis run (one kfunc, all its contexts)."""

    # (function, fact index) -> set of (ctx, held)
    seen: dict[tuple[str, int], set] = field(default_factory=lambda: defaultdict(set))
    # (function, fact index) -> set of (ctx, held, flags), also for call facts;
    # flags include watch marks ($mark:...) and instance checks ($eq:...)
    seen_full: dict[tuple[str, int], set] = field(default_factory=lambda: defaultdict(set))
    # (function, fact index, ctx, held) -> the call chain that first reached it
    witness: dict[tuple, tuple[str, ...]] = field(default_factory=dict)
    anomalies: list[Anomaly] = field(default_factory=list)
    imprecise: set[str] = field(default_factory=set)
    # "function file:line" where MAX_ELEMS forced dropping flags: precision lost
    capped: set[str] = field(default_factory=set)
    exits: dict[str, set] = field(default_factory=dict)  # kfunc context -> exit (ctx, held)
    contexts: dict[str, Context] = field(default_factory=dict)  # the contexts of this run, by name
    # Example paths (see the module docstring). An analysis is identified by its
    # memo key (function, entry state, lock parameters).
    back: dict[tuple, dict] = field(default_factory=dict)  # key -> {(node, elem): (src node, label, src elem)}
    path_at: dict[tuple, tuple] = field(default_factory=dict)  # (fn, fact index, ctx, held) -> (key, node, elem)
    callsite: dict[tuple, tuple] = field(default_factory=dict)  # callee key -> ((key, node, elem) of the caller, call loc)
    cond_locs: dict[str, dict] = field(default_factory=dict)  # fn -> {cond node id: SrcLoc}
    entry_node: dict[str, int] = field(default_factory=dict)  # fn -> id of its CFG entry node

    def states_at(self, fn: str, idx: int) -> set:
        return self.seen.get((fn, idx), set())

    def path(self, fn: str, idx: int, ctx: str, held) -> list[tuple]:
        """One concrete path from the kfunc's entry to fact `idx` of `fn`, in context
        `ctx` with lockset `held`, as a list of steps:

          ("branch", function, SrcLoc of the condition, edge label)   true / false / case
          ("call",   callee, SrcLoc of the call)                      entering a callee
          ("gap",    function, None)                                  part of the path is unknown (state cap)

        It is the first path the analysis found to that state; other paths may
        exist. Empty if the fact was never observed in that state, or if the
        analysis ran without record_paths.
        """
        at = self.path_at.get((fn, idx, ctx, held))
        return self._path_to(at, set()) if at is not None else []

    def _path_to(self, at: tuple, done: set) -> list[tuple]:
        key, node, elem = at
        if key in done:  # defensive: a call chain never repeats a key (recursion is cut)
            return []
        fn = key[0]
        back = self.back.get(key, {})
        locs = self.cond_locs.get(fn, {})
        steps = []
        seen = set()
        while (node, elem) in back and (node, elem) not in seen:
            seen.add((node, elem))
            src, label, elem = back[(node, elem)]
            if label and src in locs:
                steps.append(("branch", fn, locs[src], label))
            node = src
        if node != self.entry_node.get(fn):
            steps.append(("gap", fn, None))  # an element merged by the state cap: path not complete
        steps.reverse()
        site = self.callsite.get(key)
        if site is None:
            return steps
        caller_at, call_loc = site
        return self._path_to(caller_at, done | {key}) + [("call", fn, call_loc)] + steps


class LocksetAnalysis:
    def __init__(self, program: Program, facts: FactExtractor, record_paths: bool = False):
        self.program = program
        self.fx = facts
        self._models: dict[str, FunctionModel] = {}
        self._memo: dict[tuple, frozenset] = {}
        self._stack: list[str] = []
        self.contexts: dict[str, Context] = dict(CONTEXTS)
        self.watches: tuple[Watch, ...] = ()
        self.result = Result()
        # Example paths cost about 80% more time on a full check, so they are only
        # recorded on request (`locks --path`, Result.path()).
        self.record_paths = record_paths

    # ------------------------------------------------------------------ API
    def run(self, kfunc: str, contexts: list[Context], watches: tuple[Watch, ...] = ()) -> Result:
        self.result = Result()
        self._memo.clear()
        self.watches = tuple(watches)
        for ctx in contexts:
            self.contexts[ctx.name] = ctx  # also custom contexts (e.g. inferred for a consumer)
            self.result.contexts[ctx.name] = ctx
            entry = frozenset({(ctx.name, held_from(ctx.held), frozenset())})
            out = self._analyze(kfunc, entry, ())
            self.result.exits[ctx.name] = {(c, h) for c, h, _ in out}
        return self.result

    def _pred(self, ctx: str, name: str):
        c = self.contexts.get(ctx)
        return c.pred(name) if c is not None else None

    def model(self, name: str) -> FunctionModel:
        if name not in self._models:
            self._models[name] = self._build_model(name)
        return self._models[name]

    # --------------------------------------------------------- model building
    def _build_model(self, name: str) -> FunctionModel:
        f = self.program.get(name)
        facts = self.fx.facts(f)
        cfg = CFG(f.cursor)
        params = [a.spelling for a in f.cursor.get_arguments()]

        guards = []
        guard_spans = []
        for fact in facts:
            if fact.kind == "guard":
                resolved = not (fact.target.startswith("via ") or fact.target.startswith("unknown"))
                guards.append(
                    {
                        "decl_end": fact.end,
                        "scope_end": fact.extra["scope_end_offset"],
                        "cls": fact.target if resolved else None,
                        "destructor": fact.extra["destructor"],
                        "fact": fact,
                    }
                )
                if resolved:
                    guard_spans.append((fact.offset, fact.end))

        events: dict[int, list[Event]] = defaultdict(list)
        for idx, fact in enumerate(facts):
            node = cfg.owner(fact.offset)
            if node is None:
                continue
            ev = self._event_for(fact, idx, guard_spans)
            if ev is not None:
                events[node.id].append(ev)

        # Branch conditions; the local variables they test become tracked "flags".
        flag_vars = set()
        conds: dict[int, Cond] = {}
        for n in cfg.nodes:
            if n.kind == "cond" and n.cursor is not None:
                tree = self._cond_tree(n.cursor)
                atoms = list(_atoms(tree))
                if any(a[0] != "?" for a in atoms):
                    conds[n.id] = tree
                    flag_vars |= {a[1] for a in atoms if a[0] == "flag"}
                flag_vars |= {x[1] for a in atoms if a[0] == "eq" for x in a[1:] if x[0] == "flag"}
        # `return x;` -> $retval, so callers can branch on what we return
        for n in cfg.nodes:
            if n.label == "return" and n.cursor is not None:
                kids = children(n.cursor)
                if kids:
                    v = self._value_of(kids[0])
                    if isinstance(v, tuple) and v[0] == "var":
                        flag_vars.add(v[1])
                    events[n.id].append(Event(n.cursor.extent.end.offset + 0.5, "flag", var=RETVAL, value=v))
        if flag_vars:
            for n in cfg.nodes:
                if n.cursor is not None and n.kind in ("stmt", "cond"):
                    events[n.id].extend(self._flag_events(n.cursor, flag_vars))

        for evs in events.values():
            evs.sort(key=lambda e: e.time)

        param_lock_names = {
            f.target.split(":", 1)[1] for f in facts if f.kind in ("lock", "unlock") and f.target.startswith("param:")
        }
        model = FunctionModel(name, cfg, events, conds, guards, params, param_lock_names, facts)
        model.param_flags = flag_vars & set(params)
        model.assert_any_of = _assert_groups(f.cursor, facts)
        model.cond_locs = {n.id: f.tu.cursor_loc(n.cursor) for n in cfg.nodes if n.kind == "cond" and n.cursor is not None}
        return model

    def _event_for(self, fact: Fact, idx: int, guard_spans) -> Event | None:
        if fact.kind in ("lock", "unlock"):
            return Event(fact.time, fact.kind, fact, cls=fact.target)
        if fact.kind == "trylock":
            return None  # handled on the true/false edge of its condition
        if fact.kind == "guard":
            if fact.target.startswith("via ") or fact.target.startswith("unknown"):
                return None  # the constructor call (a normal call event) takes the lock
            return Event(fact.time, "guard", fact, cls=fact.target)
        if fact.kind == "call":
            if fact.target in PRIMITIVES:
                return None
            if GUARD_HELPER.match(fact.target) and any(a <= fact.offset < b for a, b in guard_spans):
                return None  # constructor of a resolved guard: the guard event covers it
            if not descend_into(self.program, fact.target):
                return None
            return Event(fact.time, "call", fact, value=idx)
        if fact.kind in ("read", "write", "addr", "assert_held", "icall"):
            return Event(fact.time, "observe", fact, value=idx)
        return None

    # ------------------------------------------------- conditions and flags
    @staticmethod
    def _unwrap(c: ci.Cursor) -> tuple[ci.Cursor, bool]:
        """Strip parentheses, casts, __builtin_expect(x, c) and `!`; return (core, negated)."""
        neg = False
        while True:
            c = strip(c)
            if c.kind == K.CSTYLE_CAST_EXPR:
                c = children(c)[-1]
                continue
            if c.kind == K.UNARY_OPERATOR and unary_op(c)[0] == "!":
                neg = not neg
                c = children(c)[0]
                continue
            if c.kind == K.CALL_EXPR and c.referenced is not None and c.referenced.spelling == "__builtin_expect":
                args = list(c.get_arguments())
                if args:
                    c = args[0]
                    continue
            if c.kind == K.BINARY_OPERATOR and binary_op(c) in ("!=", "==") and len(children(c)) == 2:
                a, b = children(c)
                if _is_zero(b):  # x != 0  /  x == 0
                    neg ^= binary_op(c) == "=="
                    c = a
                    continue
            return c, neg

    def _cond_tree(self, c: ci.Cursor) -> Cond:
        core, neg = self._unwrap(c)
        tree = self._cond_core(core)
        return ("not", tree) if neg else tree

    def _cond_core(self, core: ci.Cursor) -> Cond:
        if core.kind == K.BINARY_OPERATOR and binary_op(core) in ("&&", "||") and len(children(core)) == 2:
            a, b = children(core)
            return ("and" if binary_op(core) == "&&" else "or", self._cond_tree(a), self._cond_tree(b))
        if core.kind == K.BINARY_OPERATOR and binary_op(core) in ("==", "!=") and len(children(core)) == 2:
            x, y = (self._cond_core(self._unwrap(k)[0]) for k in children(core))
            if any(t[0] in ("flag", "pred") for t in (x, y)):
                eq = ("eq", x, y)
                return eq if binary_op(core) == "==" else ("not", eq)
            return ("?",)
        if core.kind == K.BINARY_OPERATOR and binary_op(core) == "&" and len(children(core)) == 2:
            x, y = (strip(k) for k in children(core))
            if x.kind == K.MEMBER_REF_EXPR and y.kind == K.DECL_REF_EXPR:
                pred = BIT_PREDICATES.get((field_id(x), y.spelling))
                if pred:
                    return ("pred", pred)
        if core.kind == K.CALL_EXPR and core.referenced is not None:
            name = core.referenced.spelling
            if name in TRYLOCK:
                args = list(core.get_arguments())
                return ("trylock", self.fx.locks.resolve(args[0], core) if args else "unknown")
            if name in CALL_PREDICATES:
                return ("pred", CALL_PREDICATES[name])
            if name not in PRIMITIVES and descend_into(self.program, name):
                return ("ret", name)
        if core.kind == K.MEMBER_REF_EXPR:
            fid = field_id(core)
            if fid in FIELD_PREDICATES:
                return ("pred", FIELD_PREDICATES[fid])
        if core.kind == K.DECL_REF_EXPR and core.referenced is not None and core.referenced.kind in (K.VAR_DECL, K.PARM_DECL):
            d = core.referenced
            if d.semantic_parent is not None and d.semantic_parent.kind == K.FUNCTION_DECL:
                return ("flag", d.spelling)  # a local variable or a parameter
        return ("?",)

    def _value_of(self, expr: ci.Cursor):
        """Abstract value stored into a flag (or returned):

        int                     a constant
        ("pred", name, neg)     a context predicate, e.g. scx_locked_rq()
        ("trylock", cls, neg)   the result of a trylock: splits the state
        ("ret", callee, neg)    the value returned by an analyzed callee
        ("var", name, neg)      another tracked local
        None                    unknown
        """
        v = _const_value(expr)
        if v is not None:
            return v
        core, neg = self._unwrap(expr)
        t = self._cond_core(core)
        if t[0] in ("pred", "trylock", "ret"):
            return (t[0], t[1], neg)
        if t[0] == "flag":
            return ("var", t[1], neg)
        return None

    def _flag_events(self, stmt: ci.Cursor, flag_vars: set[str]) -> list[Event]:
        out = []
        for c in stmt.walk_preorder():
            if c.kind == K.BINARY_OPERATOR and binary_op(c) == "=":
                kids = children(c)
                if len(kids) == 2:
                    lhs = strip(kids[0])
                    if lhs.kind == K.DECL_REF_EXPR and lhs.spelling in flag_vars:
                        out.append(Event(c.extent.end.offset, "flag", var=lhs.spelling, value=self._value_of(kids[1])))
            elif c.kind == K.VAR_DECL and c.spelling in flag_vars:
                init = [k for k in children(c) if k.kind not in (K.TYPE_REF, K.UNEXPOSED_ATTR)]
                if init and "=" in [t.spelling for t in tokens(c)]:
                    out.append(Event(c.extent.end.offset, "flag", var=c.spelling, value=self._value_of(init[-1])))
        return out

    # --------------------------------------------------------- the analysis
    def _analyze(self, name: str, entry: frozenset, param_map: tuple) -> frozenset:
        key = (name, entry, param_map)
        if key in self._memo:
            return self._memo[key]
        if name in self._stack:
            self.result.imprecise.add(name)
            return entry  # recursion: assume no lock change
        self._stack.append(name)
        try:
            out = self._analyze_body(name, entry, dict(param_map), key)
        finally:
            self._stack.pop()
        self._memo[key] = out
        return out

    def _analyze_body(self, name: str, entry: frozenset, pmap: dict, key: tuple) -> frozenset:
        m = self.model(name)
        cfg = m.cfg
        state: dict[int, set] = defaultdict(set)
        state[cfg.entry.id] = set(entry)
        work = deque([cfg.entry])
        in_work = {cfg.entry.id}
        exit_state: set = set()
        back = self.result.back.setdefault(key, {}) if self.record_paths else {}  # first arrival of each (node, elem)
        if self.record_paths:
            self.result.cond_locs.setdefault(name, m.cond_locs)
            self.result.entry_node.setdefault(name, cfg.entry.id)

        paths = self.record_paths
        while work:
            n = work.popleft()
            in_work.discard(n.id)
            if paths:
                # Events are applied element by element, so that each resulting
                # element knows the element it came from at the start of the node.
                after: set = set()
                origin: dict = {}
                for e in state[n.id]:
                    for x in self._apply_events(m, n, {e}, pmap, (key, n.id, e)):
                        after.add(x)
                        origin.setdefault(x, e)
            else:
                after = self._apply_events(m, n, set(state[n.id]), pmap)
            if n is cfg.exit:
                exit_state |= after
                continue
            for dst, label in n.succ:
                if paths:
                    out = set()
                    for x in after:
                        for y in self._edge(m, n, dst, label, {x}, pmap):
                            out.add(y)
                            if (dst.id, y) not in back:
                                back[(dst.id, y)] = (n.id, label, origin[x])
                else:
                    out = self._edge(m, n, dst, label, after, pmap)
                if not out:
                    continue
                before = state[dst.id]
                union = before | out
                merged = _cap(union)
                if len(merged) < len(union):
                    self.result.capped.add(self._node_loc(m, dst))
                if merged != before:
                    state[dst.id] = merged
                    if dst.id not in in_work:
                        work.append(dst)
                        in_work.add(dst.id)
        return frozenset({(c, h, frozenset({(RETVAL, dict(fl).get(RETVAL))})) for c, h, fl in exit_state})

    def _apply_events(self, m: FunctionModel, n: Node, cur: set, pmap: dict, at: tuple | None = None) -> set:
        """Run the events of node n on the elements `cur`. `at` = (analysis key, n, element
        at the start of n) is where example paths to the observed facts start."""
        for ev in m.events.get(n.id, []):
            if ev.kind == "observe":
                self.result.seen[(m.name, ev.value)] |= {(c, h) for c, h, _ in cur}
                self.result.seen_full[(m.name, ev.value)] |= cur
                for c, h, _ in cur:
                    self.result.witness.setdefault((m.name, ev.value, c, h), tuple(self._stack))
                    if at is not None:
                        self.result.path_at.setdefault((m.name, ev.value, c, h), at)
                cur = self._mark(m, ev.fact, cur)
            elif ev.kind in ("lock", "guard"):
                cls = _subst(ev.cls, pmap)
                cur = {(c, held_add(h, cls), fl) for c, h, fl in cur}
                for w in self.watches:
                    if w.fn == m.name and w.reset == cls:
                        cur = {(c, h, _set_flag(fl, w.key, 0)) for c, h, fl in cur}
            elif ev.kind == "unlock":
                cls = _subst(ev.cls, pmap)
                nxt = set()
                for c, h, fl in cur:
                    h2, ok = held_remove(h, cls)
                    if not ok:
                        self._anomaly(m, ev.fact, f"release of {cls} which is not held", c)
                    nxt.add((c, h2, fl))
                cur = nxt
            elif ev.kind == "flag":
                nxt = set()
                for c, h, fl in cur:
                    for h2, v in self._eval_value(ev.value, c, h, fl, pmap):
                        nxt.add((c, h2, _set_flag(fl, ev.var, v)))
                cur = nxt
            elif ev.kind == "call":
                self.result.seen_full[(m.name, ev.value)] |= cur  # state just before the call
                for c, h, _ in cur:
                    self.result.witness.setdefault((m.name, ev.value, c, h), tuple(self._stack))
                    if at is not None:
                        self.result.path_at.setdefault((m.name, ev.value, c, h), at)
                cur = self._call(m, ev.fact, cur, pmap, at)
                cur = self._mark(m, ev.fact, cur)
        return cur

    def _node_loc(self, m: FunctionModel, n: Node) -> str:
        if n.cursor is None:
            return f"{m.name} ({n.kind})"
        return f"{m.name} {self.program.get(m.name).tu.cursor_loc(n.cursor).short}"

    def _mark(self, m: FunctionModel, fact: Fact, cur: set) -> set:
        for w in self.watches:
            if w.fn == m.name and w.match(fact):
                cur = {(c, h, _set_flag(fl, w.key, 1)) for c, h, fl in cur}
        return cur

    def _call(self, m: FunctionModel, fact: Fact, cur: set, pmap: dict, at: tuple | None = None) -> set:
        callee = fact.target
        cm = self.model(callee)
        cmap = ()
        if cm.param_lock_names:
            args = list(fact.node.get_arguments())
            mp = {}
            for i, pname in enumerate(cm.params):
                if pname in cm.param_lock_names and i < len(args):
                    mp[pname] = _subst(self.fx.locks.resolve(args[i], self.program.get(m.name).cursor), pmap)
            cmap = tuple(sorted(mp.items()))
        out = set()
        args = list(fact.node.get_arguments()) if cm.param_flags else []
        arg_values = {
            pname: self._value_of(args[i])
            for i, pname in enumerate(cm.params)
            if pname in cm.param_flags and i < len(args)
        }
        by_entry: dict[tuple, list] = defaultdict(list)
        for c, h, fl in cur:
            entry_flags = frozenset(
                (pname, _first_value(self._eval_value(v, c, h, fl, pmap))) for pname, v in arg_values.items()
            )
            by_entry[(c, h, entry_flags)].append(fl)
        for (c, h, entry_flags), flag_list in by_entry.items():
            entry = frozenset({(c, h, entry_flags)})
            if at is not None:
                self.result.callsite.setdefault((callee, entry, cmap), (at, fact.loc))
            exits = self._analyze(callee, entry, cmap)
            for c2, h2, fl2 in exits:
                rv = dict(fl2).get(RETVAL)
                for fl in flag_list:
                    out.add((c2, h2, _set_flag(fl, ret_key(callee), rv)))
        return out

    def _eval_value(self, value, ctx: str, h: Held, fl: frozenset, pmap: dict) -> list[tuple[Held, object]]:
        """Possible (lockset, value) pairs after storing `value` (see _value_of)."""
        if not isinstance(value, tuple):
            return [(h, value)]
        kind, key, neg = value
        if kind == "trylock":  # two outcomes: taken (1) or not (0)
            taken = (held_add(h, _subst(key, pmap)), 1)
            return [taken, (h, 0)] if not neg else [(taken[0], 0), (h, 1)]
        if kind == "pred":
            v = self._pred(ctx, key)
            if v is None:
                return [(h, ("pred", key, neg))]  # unknown here, but we remember where it came from
        elif kind == "ret":
            v = dict(fl).get(ret_key(key))
        else:  # var
            v = dict(fl).get(key)
        return [(h, _negate(v) if neg else v)]

    def _edge(self, m: FunctionModel, src: Node, dst: Node, label: str, st: set, pmap: dict) -> set:
        # 1. leaving guard scopes runs their destructors (innermost first)
        src_pt = src.end if src.end != INF else INF
        dst_pt = dst.start
        left = [g for g in m.guards if g["decl_end"] <= src_pt < g["scope_end"] and not (g["decl_end"] <= dst_pt < g["scope_end"])]
        for g in sorted(left, key=lambda g: -g["decl_end"]):
            if g["cls"] is not None:
                cls = _subst(g["cls"], pmap)
                nxt = set()
                for c, h, fl in st:
                    h2, ok = held_remove(h, cls)
                    if not ok:
                        self._anomaly(m, g["fact"], f"guard release of {cls} which is not held", c)
                    nxt.add((c, h2, fl))
                st = nxt
            elif descend_into(self.program, g["destructor"]):
                st = self._call_plain(g["destructor"], st)
        # 2. known branch conditions
        cond = m.conds.get(src.id)
        if cond is not None and label in ("true", "false"):
            want = label == "true"
            nxt = set()
            for e in st:
                nxt |= self._assume(cond, want, e, pmap)
            st = nxt
        return st

    def _assume(self, t: Cond, want: bool, e: Elem, pmap: dict) -> set:
        """The elements of e that can take this branch (t == want), refined.

        Short-circuit evaluation: for `a || b` to be true, either a is true, or
        a is false and then b is true; `b` is only evaluated in the second case,
        which matters when b is a trylock.
        """
        c, h, fl = e
        kind = t[0]
        if kind == "not":
            return self._assume(t[1], not want, e, pmap)
        if kind in ("and", "or"):
            a, b = t[1], t[2]
            short = kind == "or"  # the value of `a` that decides alone
            out = set()
            if want == short:
                out |= self._assume(a, short, e, pmap)
                for e2 in self._assume(a, not short, e, pmap):
                    out |= self._assume(b, short, e2, pmap)
            else:
                for e2 in self._assume(a, not short, e, pmap):
                    out |= self._assume(b, not short, e2, pmap)
            return out
        if kind == "trylock":
            return {(c, held_add(h, _subst(t[1], pmap)), fl)} if want else {e}
        if kind == "pred":
            v = self._pred(c, t[1])
            if v is None:
                return {(c, self._implied(t[1], want, h), fl)}
            return {e} if v == want else set()
        if kind in ("flag", "ret"):
            key = t[1] if kind == "flag" else ret_key(t[1])
            v = dict(fl).get(key)
            if v is None:  # unknown: follow the branch and remember which one
                return {(c, h, _set_flag(fl, key, int(want)))}
            if isinstance(v, tuple):  # unresolved predicate: refine, and use what it implies
                truth = want != v[2]
                h2 = self._implied(v[1], truth, h)
                return {(c, h2, _set_flag(fl, key, int(want)))}
            return {e} if (v != 0) == want else set()
        if kind == "eq":
            # Pointer equality `x == y`. Assumption (documented): the pointers
            # compared with scx_locked_rq() are never NULL. So if one side is
            # known NULL the test is false; if one side is scx_locked_rq() and
            # the test is true, that rq is locked (PRED_IMPLIES).
            # When true, we also record that *this* pointer was checked to be
            # the predicate's object ($eq:<pred>): an instance-level fact that
            # lock classes alone cannot express (e.g. task_rq(p) == scx_locked_rq()).
            h2, fl2 = h, fl
            for side in t[1:]:
                v = self._leaf_value(side, c, fl)
                if v == 0 and want:
                    return set()
                if want and isinstance(v, tuple):
                    h2 = self._implied(v[1], not v[2], h2)
                    fl2 = _set_flag(fl2, "$eq:" + v[1], 1)
                elif want and side[0] == "pred":
                    if v is None:
                        h2 = self._implied(side[1], True, h2)
                    fl2 = _set_flag(fl2, "$eq:" + side[1], 1)
            return {(c, h2, fl2)}
        return {e}

    def _leaf_value(self, t: Cond, ctx: str, fl: frozenset):
        if t[0] == "flag":
            return dict(fl).get(t[1])
        if t[0] == "pred":
            v = self._pred(ctx, t[1])
            return None if v is None else int(v)
        return None

    @staticmethod
    def _implied(pred: str, truth: bool, h: Held) -> Held:
        lock = PRED_IMPLIES.get(pred)
        if truth and lock is not None and lock not in held_classes(h):
            return held_add(h, lock)
        return h

    def _call_plain(self, callee: str, cur: set) -> set:
        out = set()
        for c, h, fl in cur:
            for c2, h2, _ in self._analyze(callee, frozenset({(c, h, frozenset())}), ()):  # retval ignored
                out.add((c2, h2, fl))
        return out

    def _anomaly(self, m: FunctionModel, fact: Fact | None, what: str, ctx: str) -> None:
        loc = fact.loc.short if fact is not None else m.name
        a = Anomaly(m.name, loc, what, ctx)
        if a not in self.result.anomalies:
            self.result.anomalies.append(a)


# ------------------------------------------------------------- self-check

@dataclass
class AssertCheck:
    kfunc: str
    fn: str
    loc: str
    any_of: tuple[str, ...]
    ctx: str
    held: tuple[str, ...]
    ok: bool
    via: tuple[str, ...] = ()  # call chain from the kfunc to fn
    justification: str | None = None  # see justifications.py

    @property
    def verdict(self) -> str:
        return "OK" if self.ok else ("JUSTIFIED" if self.justification else "UNEXPLAINED")


def check_asserts(la: LocksetAnalysis, kfunc: str, result: Result) -> list[AssertCheck]:
    """Compare every lockdep assertion reached from a kfunc with the computed locksets.

    lockdep_assert_held() is the kernel's own statement of which lock must be
    held at a point. If the analysis says the lock is not held there, either the
    kernel has a bug or (far more likely) the analysis lost precision. This is
    our main self-test: it is ground truth written by the kernel developers.
    """
    out = []
    for (fn, idx), states in sorted(result.seen.items()):
        m = la.model(fn)
        f = m.facts[idx]
        if f.kind != "assert_held":
            continue
        any_of = m.assert_any_of.get(idx, (f.target,))
        for ctx, h in sorted(states):
            classes = held_classes(h)
            via = result.witness.get((fn, idx, ctx, h), ())
            ok = bool(classes & set(any_of))
            just = None if ok else justify(fn, f.loc.short, via)
            out.append(AssertCheck(kfunc, fn, f.loc.short, any_of, ctx, tuple(sorted(classes)), ok, via, just))
    return out


def check_balance(result: Result) -> list[tuple[str, tuple]]:
    """Locks held when the kfunc returns that were not held when it was called.

    A kfunc must release what it takes. In a context where a predicate is
    unknown (tracing), the analysis may add the lock the predicate implies
    (PRED_IMPLIES); that lock was taken by the interrupted code, not by the
    kfunc, so it is not counted.
    """
    out = []
    for ctx, exits in result.exits.items():
        c = result.contexts.get(ctx) or CONTEXTS[ctx]
        expected = dict(held_from(c.held))
        implied = {PRED_IMPLIES[p] for p in (P_IN_BALANCE, P_LOCKED_RQ, P_IN_SELECT_CPU) if c.pred(p) is None and p in PRED_IMPLIES}
        for _, h in exits:
            d = dict(h)
            extra = {k for k in set(d) | set(expected) if d.get(k, 0) != expected.get(k, 0)}
            if extra - implied:
                out.append((ctx, h))
    return out


# ----------------------------------------------------------------- helpers

def _assert_groups(fn: ci.Cursor, facts: list[Fact]) -> dict[int, tuple[str, ...]]:
    """lockdep_assert(lockdep_is_held(a) || lockdep_is_held(b)): a and b form one group."""
    asserts = [(i, f) for i, f in enumerate(facts) if f.kind == "assert_held"]
    if len(asserts) < 2:
        return {}
    ors = [
        (c.extent.start.offset, c.extent.end.offset)
        for c in fn.walk_preorder()
        if c.kind == K.BINARY_OPERATOR and binary_op(c) == "||"
    ]
    out = {}
    for i, f in asserts:
        spans = [(a, b) for a, b in ors if a <= f.offset < b]
        if not spans:
            continue
        a, b = min(spans, key=lambda s: s[0] - s[1])  # outermost
        members = tuple(sorted({g.target for _, g in asserts if a <= g.offset < b}))
        if len(members) > 1:
            out[i] = members
    return out


def _subst(cls: str, pmap: dict) -> str:
    if cls.startswith("param:"):
        return pmap.get(cls.split(":", 1)[1], cls)
    return cls


def _negate(v):
    if v is None:
        return None
    if isinstance(v, tuple):
        return (v[0], v[1], not v[2])
    return int(v == 0)


def _first_value(pairs):
    """Value passed to a parameter: a trylock split is not followed across calls."""
    vals = {v for _, v in pairs}
    return vals.pop() if len(vals) == 1 else None


def _atoms(t: Cond):
    if t[0] in ("and", "or"):
        yield from _atoms(t[1])
        yield from _atoms(t[2])
    elif t[0] == "not":
        yield from _atoms(t[1])
    else:
        yield t


def _set_flag(flags: frozenset, var: str, value) -> frozenset:
    d = dict(flags)
    d[var] = value
    return frozenset(d.items())


def _is_zero(c: ci.Cursor) -> bool:
    return _const_value(c) == 0


def _const_value(c: ci.Cursor) -> int | None:
    """Value of an integer constant expression we can read directly, else None."""
    c = strip(c)
    while c.kind in (K.CSTYLE_CAST_EXPR, K.PAREN_EXPR) and children(c):
        c = strip(children(c)[-1])
    if c.kind == K.INTEGER_LITERAL:
        t = [x.spelling for x in tokens(c)]
        try:
            return int(t[0].rstrip("uUlL"), 0) if len(t) == 1 else None
        except ValueError:
            return None
    if c.kind == K.CXX_BOOL_LITERAL_EXPR:
        return 1 if [x.spelling for x in tokens(c)] == ["true"] else 0
    if c.kind == K.DECL_REF_EXPR and c.referenced is not None and c.referenced.kind == K.ENUM_CONSTANT_DECL:
        return c.referenced.enum_value
    return None


def _cap(s: set) -> set:
    if len(s) <= MAX_ELEMS:
        return s
    s = {(c, h, frozenset()) for c, h, _ in s}  # drop flags
    if len(s) <= MAX_ELEMS:
        return s
    by_ctx: dict[str, list] = defaultdict(list)
    for c, h, _ in s:
        by_ctx[c].append(dict(h))
    out = set()
    for c, hs in by_ctx.items():
        common = {k: min(d.get(k, 0) for d in hs) for k in set().union(*hs)}
        out.add((c, tuple(sorted((k, v) for k, v in common.items() if v > 0)), frozenset()))
    return out
