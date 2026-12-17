"""Invariant 2: a destroyed custom DSQ stays empty until it is freed.

From the moment destroy_dsq() marks a custom DSQ invalid until its memory is
freed, its ID stays SCX_DSQ_INVALID, its count stays 0 and no real task is
linked into it, even when another CPU still holds a pointer to it.

Mechanism, as the rules below check it:
* destroy_dsq takes dsq->lock, refuses a queue that still has tasks (dsq->nr),
  removes it from the hash and writes dsq->id = SCX_DSQ_INVALID, all in one
  lock hold (ext.c:4659-4682; 2.1, 2.4, 2.5);
* only init_dsq (a fresh queue) and destroy_dsq write the ID, and destroy_dsq
  only writes SCX_DSQ_INVALID (2.6);
* an enqueue tests for SCX_DSQ_INVALID under dsq->lock before it links the
  task, and replaces a destroyed queue by the locked global DSQ
  (ext.c:1522-1538; 2.2, 2.7). Runqueue-local DSQs (is_local) skip that lock
  and are never INVALID;
* the count is never below the number of linked tasks: init_dsq zeroes the
  queue, every link is followed by a +1, the count only changes by one, and
  every -1 follows an unlink, under the queue's lock (2.2, 2.3, 2.8). So a
  count of 0 means no linked task;
* the memory is freed only after an RCU grace period (ext.c:4629-4646; 2.9),
  and lockdep's assertions on dsq->lock hold (2.10).

2.1-2.4 and 2.10 run on the lockset dataflow; 2.4 uses two ordering marks
(dataflow.Watch): at the INVALID write, the count was read and the queue
removed from the hash since dsq->lock was last taken. 2.5 and 2.7 are path
properties of one function's control-flow graph (helpers.Paths): which branch
was taken, and whether a called function releases the lock. The result rests
on four stated assumptions (A1-A4); the rules that use one name it.

On another kernel, a function or code pattern a structural rule needs that is
missing gives INCOMPLETE, not FAIL; so does a count changed by a variable step
(dsq_mod_nr(dsq, delta) in older kernels). 2.2 names dsq_inc_nr(): where the
count goes through another function, 2.2 only checks the links.
"""

from __future__ import annotations

import clang.cindex as ci

from ..dataflow import Watch
from ..facts import binary_op, children
from .base import INSERT_REQUESTS, Check, FlagAt, Invariant, LockAt, Lockdep, Structural
from .helpers import (
    Missing, Paths, args, assignments, bool_core, comparison, fields_in, function, incomplete_when_missing,
    member, peel, sched_functions, structural, unlocks, variable_writes, writers,
)

K = ci.CursorKind

Q = "scx_dispatch_q."
TASK = "sched_ext_entity."
DSQ_LOCK = Q + "lock"
RQ_LOCK = "rq.__lock"
ID = Q + "id"
NR = Q + "nr"

DESTROY_FN = "destroy_dsq"
INIT_FN = "init_dsq"
ENQUEUE_FN = "dispatch_enqueue"
GLOBAL_FN = "find_global_dsq"
UNLINK_FN = "task_unlink_from_dsq"

# Membership of a task in a DSQ: the queue's list and rbtree heads, and the task's
# own nodes in them. An iterator cursor is a scx_dsq_list_node outside a task.
DSQ_HEADS = frozenset({Q + "list", Q + "priq"})
TASK_NODES = frozenset({TASK + "dsq_list", TASK + "dsq_priq"})
CURSOR = "scx_dsq_list_node.node"
# List and rbtree primitives that insert their first argument into the list or tree
# given as second argument, and those that remove their first argument.
INSERTERS = frozenset({
    "list_add", "list_add_tail", "list_move", "list_move_tail", "list_add_rcu", "list_add_tail_rcu",
    "list_splice", "list_splice_init", "list_splice_tail", "list_splice_tail_init",
    "rb_add", "rb_add_cached", "rb_find_add", "rb_find_add_cached", "rb_link_node",
})
UNLINKERS = frozenset({"list_del_init", "list_del", "list_del_rcu", "rb_erase", "rb_erase_cached"})
FREES = frozenset({"kfree", "kvfree", "kfree_sensitive", "kvfree_sensitive", "kmem_cache_free", "vfree"})
ZEROERS = frozenset({"memset", "__memset"})

ASSUMPTIONS = {
    "A1": "Each custom DSQ has fewer than 2^32 simultaneously linked real tasks.",
    "A2": "Insertion receives a detached task. Removal receives a task linked into the same locked "
          "allocation. The task-rq ownership protocol preserves those preconditions through transfers.",
    "A3": "Each pointer kept across invalidation refers to the same live allocation through its last use. "
          "Deferred re-enqueue still has an open obligation to establish this premise.",
    "A4": "Effects outside the typed scheduler model, such as writes through untyped pointers or "
          "assembly, do not bypass the checked writes or corrupt the relevant fields or links.",
}

# In scope: code that writes or links into a DSQ (ID, count, list, rbtree, a task's or
# cursor's place in them), and code that looks up a custom DSQ in the hash.
STATE = frozenset(
    (kind, f) for kind in ("write", "addr")
    for f in (ID, NR, Q + "list", Q + "priq", TASK + "dsq_priq", CURSOR)
) | {("addr", "scx_sched.dsq_hash")}


# Ordering marks for the lockset analysis: on each path through destroy_dsq, has the
# count been read / the queue's hash node been used since dsq->lock was last taken?
# rhashtable_remove_fast() is library code the dataflow does not enter, so the second
# mark is set on its argument &dsq->hash_node.
COUNT_READ = Watch("dsq_nr_tested", DESTROY_FN, lambda f: f.kind == "read" and f.target == NR, reset=DSQ_LOCK)
UNHASHED = Watch("dsq_unhashed", DESTROY_FN, lambda f: f.kind == "addr" and f.target == Q + "hash_node",
                 reset=DSQ_LOCK)


# ------------------------------------------------------------------ helpers

def _assumed(rule: str, identifier: str, where: str) -> Check:
    """A check that rests on a stated assumption: it passes and names the assumption."""
    return Check(rule, "OK", where, f"assumption {identifier}", origin="structural",
                 reason_id=identifier, justification=ASSUMPTIONS[identifier])


def _at(s, name: str) -> str:
    fn = s.program.get(name)
    return f"{name} {fn.loc.short}" if fn is not None else name


def _one(items: list, what: str):
    if len(items) != 1:
        raise Missing(f"expected exactly one {what}, found {len(items)}")
    return items[0]


def _literal(c: ci.Cursor) -> int | None:
    c = peel(c)
    if c.kind != K.INTEGER_LITERAL:
        return None
    try:
        return int("".join(t.spelling for t in c.get_tokens()).rstrip("uUlL"), 0)
    except ValueError:
        return None


def _named(c: ci.Cursor, name: str) -> bool:
    c = peel(c)
    return c.kind == K.DECL_REF_EXPR and c.spelling == name


def _calls(c: ci.Cursor, name: str) -> bool:
    c = peel(c)
    return c.kind == K.CALL_EXPR and c.referenced is not None and c.referenced.spelling == name


def _arg(fact, index: int) -> ci.Cursor | None:
    a = args(fact.node)
    return a[index] if index < len(a) else None


def _base(c: ci.Cursor | None) -> str:
    """The variable a DSQ argument names: `dsq` for &dsq->lock, dsq->list, dsq ..."""
    if c is None:
        return ""
    f, base = member(c)
    if f is not None:
        return base
    c = peel(c)
    return c.spelling if c.kind == K.DECL_REF_EXPR else ""


def _dsq_typed(c: ci.Cursor | None) -> bool:
    return c is not None and "scx_dispatch_q" in peel(c).type.spelling


def _addresses(s, rule: str, fld: str) -> list[Check]:
    """FAIL wherever the address of fld is taken: a write through it bypasses the checked writers."""
    return [structural(rule, False, f"{f.name} {x.loc.short}", f"address of {fld} taken: a write through it "
                       "bypasses the checked writers")
            for f in sched_functions(s) for x in s.facts.facts(f) if x.kind == "addr" and x.target == fld]


def _inserts(s):
    """(function, fact, where) for each insertion of something other than an iterator cursor into a
    list or rbtree: where = "dsq" (into a DSQ), "other" (a field of another structure or a local
    list object) or "unknown" (a task's DSQ node into a list the checker cannot identify)."""
    out = []
    for f in sched_functions(s):
        for x in s.facts.facts(f):
            a = args(x.node) if x.kind == "call" and x.target in INSERTERS else []
            if len(a) < 2:
                continue
            moved, into = fields_in(a[0]), fields_in(a[1])
            if CURSOR in moved and not moved & TASK_NODES:
                continue
            if into & (DSQ_HEADS | TASK_NODES | {CURSOR}):  # the queue, or next to an entry in it
                out.append((f.name, x, "dsq"))
            elif moved & TASK_NODES:
                target = peel(a[1])
                if target.kind == K.UNARY_OPERATOR and children(target):
                    target = peel(children(target)[0])
                local_list = target.kind == K.DECL_REF_EXPR and target.type.spelling == "struct list_head"
                out.append((f.name, x, "other" if into or local_list else "unknown"))
    return out


def _counters(s):
    """Every write of dsq->nr: ({function: +1/-1} for `x->nr = x->nr ± 1`, wrong writes, unclear writes).
    A variable step (`x->nr + delta`) or a compound assignment is unclear, anything else is wrong."""
    steps, wrong, unclear = {}, [], []
    for f in sched_functions(s):
        facts = [x for x in s.facts.facts(f) if x.kind == "write" and x.target == NR]
        if not facts:
            continue
        found = assignments(f.cursor, NR)
        if len(found) != len(facts):
            unclear.append(f"{f.name} {facts[0].loc.short}")
        for a, rhs, base in found:
            where = f"{f.name} {f.tu.cursor_loc(a).short}"
            kids = children(rhs)
            if (rhs.kind != K.BINARY_OPERATOR or binary_op(rhs) not in ("+", "-") or len(kids) != 2
                    or member(kids[0]) != (NR, base)):
                wrong.append(where)
            elif _literal(kids[1]) is None:
                unclear.append(where)
            elif _literal(kids[1]) != 1 or steps.setdefault(f.name, binary_op(rhs)) != binary_op(rhs):
                wrong.append(where)
    return steps, wrong, unclear


def _count_sites(s, steps: dict, sign: str) -> dict[str, list]:
    """function -> its count changes of this sign: calls of a counter function, or the counter's own
    write when no scheduler function calls it."""
    counters = {fn for fn, op in steps.items() if op == sign}
    called = {x.target for f in sched_functions(s) for x in s.facts.facts(f) if x.kind == "call"}
    out = {}
    for f in sched_functions(s):
        for x in s.facts.facts(f):
            own = x.kind == "write" and x.target == NR and f.name in counters and f.name not in called
            if own or (x.kind == "call" and x.target in counters):
                out.setdefault(f.name, []).append(x)
    return out


def _has_tasks(var: str):
    """Condition test: true when the core being true means var->nr != 0."""
    def test(core):
        if member(core) == (NR, var):
            return True
        op = comparison(core, lambda c: member(c) == (NR, var), lambda c: _literal(c) == 0)
        return {"!=": True, ">": True, "==": False, "<=": False}.get(op)
    return test


def _is_invalid(core: ci.Cursor):
    """True when the core being true means x->id == SCX_DSQ_INVALID, for some queue x."""
    op = comparison(core, lambda c: member(c)[0] == ID, lambda c: _named(c, "SCX_DSQ_INVALID"))
    return {"==": True, "!=": False}.get(op)


def _is_local(core: ci.Cursor):
    return True if _named(core, "is_local") else None


# ------------------------------------------------------------------ rules

def _destroy_refuses_busy_queue(s):
    """2.5: on the control-flow graph of destroy_dsq, every path from taking the queue's lock to the
    INVALID write takes the branch where its count is 0, and the lock is not released on the way,
    neither directly nor in a called function."""
    p = Paths(s, DESTROY_FN)
    mark = _one(p.find("write", ID), "dsq->id write in destroy_dsq")
    var = _base(mark.node)
    locks = [x for x in p.find("lock", DSQ_LOCK) if _base(_arg(x, 0)) == var]
    empty = [(n, no) for n, _, no in p.conds(_has_tasks(var))]
    released = p.find("unlock", DSQ_LOCK) + [x for x in p.find("call") if unlocks(s, x.target, DSQ_LOCK)]
    dropped = [x for x in released if any(p.reaches(lock, x) for lock in locks) and p.reaches(x, mark)]
    return [
        structural("2.5", bool(empty) and any(p.reaches(lock, mark) for lock in locks)
                   and not any(p.reaches(lock, mark, cut=empty) for lock in locks), p.where(mark),
                   f"every path from taking {var}->lock to the INVALID write takes the branch where "
                   f"{var}->nr == 0: a queue that still has tasks is never marked"),
        structural("2.5", not dropped, p.where(dropped[0] if dropped else mark),
                   f"{var}->lock is not released between taking it and the INVALID write "
                   "(directly or in a called function)"),
    ]


def _stays_invalid(s):
    """2.6: only init_dsq (fresh allocation) and destroy_dsq write dsq->id, destroy_dsq only writes
    SCX_DSQ_INVALID, and no code takes the address of dsq->id."""
    allowed = {INIT_FN, DESTROY_FN}
    out = [structural("2.6", fn in allowed, f"{fn} {loc}",
                      f"write of dsq->id in {fn}" + ("" if fn in allowed else ": not init_dsq or destroy_dsq"))
           for fn, loc in writers(s, ID)]
    destroy = function(s, DESTROY_FN)
    writes = [x for x in s.facts.facts(destroy) if x.kind == "write" and x.target == ID]
    values = [rhs for _, rhs, _ in assignments(destroy.cursor, ID)]
    out.append(structural(
        "2.6", bool(writes) and len(values) == len(writes) and all(_named(v, "SCX_DSQ_INVALID") for v in values),
        f"{DESTROY_FN} {writes[0].loc.short if writes else destroy.loc.short}",
        "every write of dsq->id in destroy_dsq is `= SCX_DSQ_INVALID`"))
    out += _addresses(s, "2.6", ID)
    out.append(_assumed("2.6", "A4", f"{DESTROY_FN} {destroy.loc.short}"))
    return out


def _enqueue_refuses_invalid(s):
    """2.7: dispatch_enqueue tests SCX_DSQ_INVALID with the queue's lock taken, every path that links or
    counts the task passes that test (unless the queue is runqueue-local), and on the INVALID branch the
    queue is replaced by find_global_dsq() and locked before any link."""
    p = Paths(s, ENQUEUE_FN)
    tests = p.conds(_is_invalid)
    if not tests:
        return [structural("2.7", False, p.where(), "dispatch_enqueue has no `dsq->id == SCX_DSQ_INVALID` "
                           "test: a destroyed queue is not refused")]
    test, _, valid = _one(tests, "SCX_DSQ_INVALID test in dispatch_enqueue")
    core, _ = bool_core(test.cursor)
    var = next((_base(c) for c in children(core) if member(c)[0] == ID), "")
    tested = next(c for c in test.cursor.walk_preorder() if member(c)[0] == ID)
    locks = [x for x in p.find("lock", DSQ_LOCK) if _base(_arg(x, 0)) == var]
    steps, _, _ = _counters(s)
    links = ([x for fn, x, kind in _inserts(s) if fn == ENQUEUE_FN and kind == "dsq"]
             + _count_sites(s, steps, "+").get(ENQUEUE_FN, []) + p.find("write", NR))
    local = [(n, yes) for n, yes, _ in p.conds(_is_local)]
    redirects = [w for w in variable_writes(p.fn.cursor, var) if children(w) and _calls(children(w)[-1], GLOBAL_FN)]
    return [
        structural("2.7", p.always_through(p.entry, tested, locks), p.where(test),
                   f"the SCX_DSQ_INVALID test of {var} runs with {var}->lock taken"),
        structural("2.7", bool(links) and not any(p.reaches(p.entry, x, avoid=[test], cut=local) for x in links),
                   p.where(test), "every path that links or counts the task passes the SCX_DSQ_INVALID test, "
                   "unless the queue is runqueue-local (is_local)"),
        structural("2.7", bool(redirects)
                   and not any(p.reaches(test, x, avoid=redirects, cut=[(test, valid)]) for x in links)
                   and not any(p.reaches(w, x, avoid=locks) for w in redirects for x in links),
                   p.where(redirects[0] if redirects else test),
                   f"after the test finds SCX_DSQ_INVALID, every path to a link sets {var} = {GLOBAL_FN}() "
                   "and locks it"),
        _assumed("2.7", "A2", p.where()),
    ]


def _count_covers_links(s):
    """2.8: the count is never below the number of linked tasks. A real task is linked into a DSQ only
    in dispatch_enqueue (2.7) or into a runqueue's own local DSQ, and every link is followed by a +1;
    the count only changes by one, and every -1 follows an unlink; init_dsq zeroes the queue."""
    steps, wrong, unclear = _counters(s)
    out = [structural("2.8", False, w, "write of dsq->nr that is not `x->nr = x->nr ± 1`") for w in wrong]
    out += [Check("2.8", "INCOMPLETE", w, "write of dsq->nr by a step the checker cannot read", origin="structural")
            for w in unclear]
    out += _addresses(s, "2.8", NR)
    if not {"+", "-"} <= set(steps.values()):
        out.append(structural("2.8", False, "scheduler", "no `x->nr = x->nr + 1` and `x->nr = x->nr - 1` found"))
    incs, decs = _count_sites(s, steps, "+"), _count_sites(s, steps, "-")

    inserts = _inserts(s)
    links = [(fn, x) for fn, x, kind in inserts if kind == "dsq"]
    out += [Check("2.8", "INCOMPLETE", f"{fn} {x.loc.short}",
                  f"{x.target}() inserts a task's DSQ node into a list the checker cannot identify", origin="structural")
            for fn, x, kind in inserts if kind == "unknown"]
    if not links:
        out.append(structural("2.8", False, "scheduler", "no link of a real task into a DSQ found"))
    for fn in sorted({fn for fn, _ in links}):
        p = Paths(s, fn)
        mine = [x for f, x in links if f == fn]
        counts = incs.get(fn, [])
        out += [structural("2.8", p.always_through(x, p.exit, counts), p.where(x),
                           f"{x.target}() links a task into a DSQ in {fn}; every path after it counts it (+1)")
                for x in mine]
        if fn != ENQUEUE_FN:
            out.append(_into_local_dsq(p, mine, counts))
    for fn, sites in sorted(decs.items()):
        p = Paths(s, fn)
        unlinks = [x for x in p.find("call") if x.target in UNLINKERS
                   and _arg(x, 0) is not None and fields_in(_arg(x, 0)) & TASK_NODES]
        out += [structural("2.8", p.always_through(p.entry, x, unlinks), p.where(x),
                           f"in {fn}, every path to the count decrement first unlinks the task") for x in sites]

    init = Paths(s, INIT_FN)
    zeroes = [x for x in init.find("call") if x.target in ZEROERS and _dsq_typed(_arg(x, 0)) and _literal(_arg(x, 1)) == 0]
    setup = init.find("write", ID)
    out.append(structural("2.8", bool(setup) and init.always_through(init.entry, setup[0], zeroes),
                          init.where(zeroes[0] if zeroes else None),
                          "init_dsq zeroes the whole queue before setting it up: the count starts at 0, no links"))
    out += [_assumed("2.8", "A1", _at(s, ENQUEUE_FN)), _assumed("2.8", "A2", _at(s, UNLINK_FN)),
            _assumed("2.8", "A4", _at(s, INIT_FN))]
    return out


def _into_local_dsq(p, links, counts) -> Check:
    """Outside dispatch_enqueue, the queue linked into and counted is one variable, only ever set to a
    runqueue's own local DSQ (&rq->scx.local_dsq), which is never INVALID."""
    queues = {_base(_arg(x, 1)) for x in links} | {_base(_arg(c, 0)) for c in counts if c.kind == "call"}
    var = next(iter(queues)) if len(queues) == 1 else ""
    sets = [children(c)[-1] for c in p.fn.cursor.walk_preorder()
            if c.kind == K.VAR_DECL and c.spelling == var and children(c)]
    sets += [children(w)[-1] for w in variable_writes(p.fn.cursor, var)]
    ok = bool(var) and bool(sets) and all((member(v)[0] or "").endswith(".local_dsq") for v in sets)
    return structural("2.8", ok, p.where(links[0] if links else None),
                      f"{p.name} links and counts only into `{var or '?'}`, which is always a runqueue's "
                      "local DSQ (…->scx.local_dsq)")


def _freed_after_grace_period(s):
    """2.9: a DSQ is freed only in an RCU callback (passed to call_rcu with a DSQ), or by the function
    that initialized it (failed creation, before publication); an RCU callback is never called directly."""
    calls = [(f.name, x) for f in sched_functions(s) for x in s.facts.facts(f) if x.kind == "call"]
    callbacks = set()
    for _, x in calls:  # call_rcu(&dsq->rcu, callback)
        cb = _arg(x, 1) if x.target == "call_rcu" and Q + "rcu" in fields_in(_arg(x, 0)) else None
        if cb is not None and peel(cb).referenced is not None:
            callbacks.add(peel(cb).referenced.spelling)
    initializers = {fn for fn, x in calls if x.target == INIT_FN}
    out = []
    for fn, x in calls:
        if x.target in FREES and _dsq_typed(_arg(x, 0)):
            ok = fn in callbacks | initializers
            out.append(structural("2.9", ok, f"{fn} {x.loc.short}", f"{x.target}() of a DSQ in {fn}" + (
                "" if ok else ": not an RCU callback (call_rcu) or the function that initialized it")))
    direct = [f"{fn} {x.loc.short}" for fn, x in calls if x.target in callbacks]
    out.append(structural("2.9", not direct, direct[0] if direct else _at(s, DESTROY_FN),
                          f"the RCU callbacks ({', '.join(sorted(callbacks)) or 'none'}) are only run by RCU, "
                          "never called directly"))
    out.append(_assumed("2.9", "A3", _at(s, DESTROY_FN)))
    return out


def _structural(rule_id: str, text: str, check) -> Structural:
    return Structural(rule_id, text, check=incomplete_when_missing(rule_id, check))


INV2 = Invariant(
    id="inv2",
    title="Destroyed custom DSQs stay empty",
    summary="From invalidation until free, the same custom allocation has INVALID ID, zero count and no linked real tasks.",
    state=STATE,
    request_fields=INSERT_REQUESTS,
    assumptions=ASSUMPTIONS,
    per_kfunc_structural=True,
    watches=(COUNT_READ, UNHASHED),
    rules=[
        LockAt(
            "2.1",
            "Every write of the DSQ ID is done under dsq->lock.",
            kinds=("write",),
            fields=frozenset({ID}),
            any_of=(DSQ_LOCK,),
            exempt={INIT_FN: "fresh allocation, not yet published in the hash"},
        ),
        LockAt(
            "2.2",
            "Enqueue links and counts the task under dsq->lock; on a runqueue-local DSQ, under its rq lock.",
            kinds=("call", "addr"),
            fields=frozenset({"dsq_inc_nr", Q + "list", Q + "priq"}),
            fns=frozenset({ENQUEUE_FN}),
            any_of=(DSQ_LOCK,),
            alt={(ENQUEUE_FN, "is_local"): ((RQ_LOCK,), "local DSQ, protected by its rq lock")},
        ),
        LockAt(
            "2.3",
            "A task is unlinked from a DSQ under dsq->lock; from a runqueue-local DSQ, under its rq lock.",
            kinds=("call",),
            fields=frozenset({UNLINK_FN}),
            any_of=(DSQ_LOCK,),
            alt={("dispatch_dequeue", "is_local"): ((RQ_LOCK,), "local DSQ, protected by its rq lock")},
        ),
        FlagAt(
            "2.4",
            "Destroy reads the count and removes the queue from the hash in the same dsq->lock hold "
            "as the INVALID write.",
            kinds=("write",),
            fields=frozenset({ID}),
            fns=frozenset({DESTROY_FN}),
            require={"*": (COUNT_READ.key, UNHASHED.key)},
            meaning={COUNT_READ.key: "a read of dsq->nr",
                     UNHASHED.key: "a use of &dsq->hash_node (its removal from the hash)"},
        ),
        _structural("2.5", "Destroy marks the queue only on the branch where its count is 0, without "
                    "releasing the lock on the way.", _destroy_refuses_busy_queue),
        _structural("2.6", "The ID stays INVALID: only init_dsq and destroy_dsq write it, destroy only INVALID.",
                    _stays_invalid),
        _structural("2.7", "Enqueue tests the queue for INVALID under its lock and redirects to the locked "
                    "global DSQ.", _enqueue_refuses_invalid),
        _structural("2.8", "The count covers every linked task: links are counted, the count changes by one, "
                    "decrements follow an unlink, and it starts at 0.", _count_covers_links),
        _structural("2.9", "The memory is freed only after an RCU grace period.", _freed_after_grace_period),
        Lockdep("2.10", "Every lockdep assertion on dsq->lock reached from the kfunc holds.", lock=DSQ_LOCK),
    ],
)
