"""Invariant 2: a destroyed custom DSQ stays empty until it is freed.

From the moment destroy_dsq() marks a custom DSQ invalid until its memory is
freed, its ID stays SCX_DSQ_INVALID, its count stays 0 and no real task is
linked into it, even when another CPU still holds a pointer to it.

Mechanism, as the rules below check it:
* destroy_dsq takes dsq->lock, refuses a queue that still has tasks
  (dsq->nr), unlinks it from the hash and writes dsq->id = SCX_DSQ_INVALID,
  all in one lock hold (ext.c:4659-4682; 2.1, 2.3, 2.4);
* nothing writes the ID back (2.5), and nothing writes the ID, the count or
  the links around the checked writers (2.8);
* an enqueue checks for SCX_DSQ_INVALID under dsq->lock before it links the
  task; a destroyed queue is replaced by the global DSQ (ext.c:1522-1538;
  2.2, 2.6). Runqueue-local DSQs skip that lock, and they are never INVALID;
* every link of a real task into a DSQ happens in dispatch_enqueue() or
  move_local_task_to_local_dsq(), and is counted; every count decrement
  follows an unlink (2.7). So a count of 0 means no linked task;
* the memory is freed only through call_rcu(), after an RCU grace period
  (ext.c:4629-4679; 2.9), and lockdep's assertions on dsq->lock hold (2.10).

How: 2.1, 2.2 and 2.10 run on the lockset dataflow. 2.3 too, with two
ordering marks (dataflow.Watch): at the INVALID write, the count was tested and
the queue removed from the hash since dsq->lock was last taken. The other
orderings (2.4, 2.6, 2.7, 2.9) are path properties of the function's
control-flow graph (cfg.py), "every path from A to B goes through C", for
what a mark cannot express: which branch was taken, or a lock released inside
a called function. The result rests on four stated assumptions (A1-A4); the
rules that use one name it.
"""

from __future__ import annotations

import clang.cindex as ci

from ..dataflow import Watch
from ..facts import children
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
CREATE_FN = "scx_bpf_create_dsq"
INIT_FN = "init_dsq"
ENQUEUE_FN = "dispatch_enqueue"
GLOBAL_FN = "find_global_dsq"
FREE_WORK_FN = "free_dsq_irq_workfn"
UNLINK_FN = "task_unlink_from_dsq"
LOST_FN = "nldsq_cursor_lost_task"

# Membership of a task in a DSQ: the queue's list and rbtree heads, and the
# task's own node in them. An iterator cursor is a scx_dsq_list_node outside a task.
DSQ_HEADS = frozenset({Q + "list", Q + "priq"})
TASK_NODES = frozenset({TASK + "dsq_list", TASK + "dsq_priq"})
CURSOR = "scx_dsq_list_node.node"
# List and rbtree primitives that insert their first argument into the list or tree
# given as second argument (list_bulk_move_tail: the head comes first).
INSERTERS = frozenset({
    "list_add", "list_add_tail", "list_move", "list_move_tail", "__list_add", "list_add_rcu",
    "list_add_tail_rcu", "list_splice", "list_splice_init", "list_splice_tail", "list_splice_tail_init",
    "list_bulk_move_tail", "rb_add", "rb_add_cached", "rb_find_add", "rb_find_add_cached", "rb_find_add_rcu",
    "rb_link_node", "rb_insert_color",
})
HEAD_FIRST = frozenset({"list_bulk_move_tail"})
UNLINKERS = frozenset({"list_del_init", "list_del", "list_del_rcu", "rb_erase", "rb_erase_cached"})
# Where a real task may be linked into a DSQ (2.8). Every function but dispatch_enqueue
# may only link into a runqueue's own local DSQ, which is never INVALID.
LINKERS = frozenset({ENQUEUE_FN, "move_local_task_to_local_dsq"})
COUNTERS = {"dsq_inc_nr": "+", "dsq_dec_nr": "-"}
REMOVERS = ("dispatch_dequeue_locked", UNLINK_FN, "move_task_between_dsqs")
WHOLE_WRITES = ("memset", "memcpy", "memmove", "__memset", "__memcpy", "__builtin_memset", "__builtin_memcpy",
                "__builtin_memmove")
ZEROERS = ("memset", "__memset", "__builtin_memset")
FREES = ("kfree", "kvfree", "kfree_sensitive", "kvfree_sensitive", "kmem_cache_free", "vfree")
# Ways to free an object only after an RCU grace period, from the IRQ work.
RCU_FREES = ("call_rcu", "kvfree_call_rcu")

ASSUMPTIONS = {
    "A1": "Each custom DSQ has fewer than 2^32 simultaneously linked real tasks.",
    "A2": "Insertion receives a detached task. Removal receives a task linked into the same locked "
          "allocation. The task-rq ownership protocol preserves those preconditions through transfers.",
    "A3": "Each pointer kept across invalidation refers to the same live allocation through its last use. "
          "Deferred re-enqueue still has an open obligation to establish this premise.",
    "A4": "Effects outside the typed scheduler model, such as writes through untyped pointers or "
          "assembly, do not bypass the checked writes or corrupt the relevant fields or links.",
}

# ------------------------------------------------------------------ watches

def _reads_count(fact) -> bool:
    return fact.kind == "read" and fact.target == NR


def _removes_from_hash(fact) -> bool:
    # rhashtable_remove_fast() is library code the dataflow does not enter, so the
    # mark is set on its argument &dsq->hash_node (the only use of it in destroy_dsq, 2.9).
    return fact.kind == "addr" and fact.target == Q + "hash_node"


# Ordering marks for the lockset analysis (dataflow.Watch): on each path through
# destroy_dsq, has the count been read / the queue's hash node been used since
# dsq->lock was last taken? Rule 2.4 requires both at the INVALID write; 2.5 checks
# on the CFG that the read is the nr == 0 test and the use a successful removal.
COUNT_TESTED = Watch("dsq_nr_tested", DESTROY_FN, _reads_count, reset=DSQ_LOCK)
UNHASHED = Watch("dsq_unhashed", DESTROY_FN, _removes_from_hash, reset=DSQ_LOCK)

# ------------------------------------------------------------------ scope

INSERT_KFUNCS = ("__scx_bpf_dsq_insert_vtime", "scx_bpf_dsq_insert", "scx_bpf_dsq_insert___v2",
                 "scx_bpf_dsq_insert_vtime")

# Deferred consumers that stay in scope even if a changed program loses the handoff.
EXPECTED_CONSUMERS = {
    **dict.fromkeys(INSERT_KFUNCS, ("direct_dispatch", "flush_dispatch_buf", "process_ddsp_deferred_locals")),
    "scx_bpf_dsq_reenq": ("process_deferred_reenq_locals", "process_deferred_reenq_users"),
    "scx_bpf_reenqueue_local___v2": ("process_deferred_reenq_locals",),
    "scx_bpf_dispatch_cancel": ("flush_dispatch_buf",),
}

SCOPE_ROOTS = frozenset({
    "bpf_iter_scx_dsq_destroy",
    "bpf_iter_scx_dsq_new",
    "bpf_iter_scx_dsq_next",
    "scx_bpf_create_dsq",
    "scx_bpf_destroy_dsq",
    "scx_bpf_dsq_move",
    "scx_bpf_dsq_move_to_local",
    "scx_bpf_dsq_move_to_local___v2",
    "scx_bpf_dsq_move_vtime",
    "scx_bpf_dsq_nr_queued",
    "scx_bpf_dsq_peek",
    "scx_bpf_reenqueue_local",
    "scx_bpf_sub_dispatch",
    *EXPECTED_CONSUMERS,
})

FIELDS = {Q + "list", Q + "priq", TASK + "dsq_priq", "scx_dsq_list_node.node", NR, ID, TASK + "dsq",
          TASK + "dsq_flags", "scx_sched.dsq_hash", Q + "hash_node"}

# Count reads on an arbitrary DSQ type also match built-in runqueue-local queues.
# The named custom DSQ readers stay in scope through their entry points.
STATE = frozenset({
    ("addr", Q + "free_node"),
    ("addr", Q + "rcu"),
    ("read", Q + "first_task"),
    ("read", ID),
    ("write", Q + "first_task"),
}) | frozenset((kind, f) for kind in ("write", "addr") for f in FIELDS)


# ------------------------------------------------------------------ helpers

def _assumed(rule: str, identifier: str, where: str) -> Check:
    """A check that rests on a stated assumption: it passes and names the assumption."""
    return Check(rule, "OK", where, f"assumption {identifier}", origin="structural",
                 reason_id=identifier, justification=ASSUMPTIONS[identifier])


def _at(s, name: str) -> str:
    """Where an assumption is attached: the function if this kernel has it."""
    fn = s.program.get(name)
    return f"{name} {fn.loc.short}" if fn is not None else name


def _one(items: list, what: str):
    if len(items) != 1:
        raise Missing(f"expected exactly one {what}, found {len(items)}")
    return items[0]


def _is_zero(c: ci.Cursor) -> bool:
    c = peel(c)
    return c.kind == K.INTEGER_LITERAL and "".join(t.spelling for t in c.get_tokens()).rstrip("uUlL") in ("0", "0x0")


def _named(c: ci.Cursor, name: str) -> bool:
    c = peel(c)
    return c.kind == K.DECL_REF_EXPR and c.spelling == name


def _field(fld: str, var: str):
    """Matches `var->fld` (also through READ_ONCE), but not through a narrowing cast."""
    return lambda c: member(c, keep_narrowing=True) == (fld, var)


def _calls(c: ci.Cursor, name: str) -> bool:
    c = peel(c)
    return c.kind == K.CALL_EXPR and c.referenced is not None and c.referenced.spelling == name


def _base(c: ci.Cursor | None) -> str:
    """The variable a DSQ argument names: `dsq` for &dsq->lock, dsq->list, dsq ..."""
    if c is None:
        return ""
    f, base = member(c)
    if f is not None:
        return base
    c = peel(c)
    return c.spelling if c.kind == K.DECL_REF_EXPR else ""


def _arg(fact, index: int) -> ci.Cursor | None:
    a = args(fact.node)
    return a[index] if index < len(a) else None


def _dsq_typed(c: ci.Cursor | None) -> bool:
    return c is not None and "scx_dispatch_q" in peel(c).type.spelling


def _has_tasks(var: str):
    """Condition test: true when the core being true means var->nr != 0."""
    def test(core):
        if _field(NR, var)(core):
            return True
        op = comparison(core, _field(NR, var), _is_zero)
        return {"!=": True, ">": True, "==": False, "<=": False}.get(op)
    return test


def _unhash_failed(core: ci.Cursor):
    """rhashtable_remove_fast() returns 0 on success: true when the core means it failed."""
    if _calls(core, "rhashtable_remove_fast"):
        return True
    op = comparison(core, lambda c: _calls(c, "rhashtable_remove_fast"), _is_zero)
    return {"!=": True, "<": True, "==": False}.get(op)


def _is_invalid(core: ci.Cursor):
    """True when the core being true means x->id == SCX_DSQ_INVALID, for some queue x."""
    op = comparison(core, lambda c: member(c, keep_narrowing=True)[0] == ID, lambda c: _named(c, "SCX_DSQ_INVALID"))
    return {"==": True, "!=": False}.get(op)


def _tested_queue(test_node) -> str:
    core, _ = bool_core(test_node.cursor, keep_narrowing=True)
    return next((_base(c) for c in children(core) if member(c)[0] == ID), "")


def _is_local(core: ci.Cursor):
    return True if _named(core, "is_local") else None


def _lost(core: ci.Cursor):
    """True when the core being true means the task left the queue."""
    return True if _calls(core, LOST_FN) else None


def _inserts(s):
    """(function, fact, where) for each insertion of something other than an iterator cursor
    into a list or rbtree, where = "dsq" (into a DSQ), "other" (a recognized non-DSQ list:
    a field of another structure, or a local list object) or "unknown"."""
    out = []
    for f in sched_functions(s):
        for x in s.facts.facts(f):
            if x.kind != "call" or x.target not in INSERTERS:
                continue
            a = args(x.node)
            if len(a) < 2:
                continue
            item, head = (a[1], a[0]) if x.target in HEAD_FIRST else (a[0], a[1])
            moved = fields_in(item)
            if CURSOR in moved and not moved & TASK_NODES:
                continue
            into = fields_in(head)
            if into & (DSQ_HEADS | TASK_NODES | {CURSOR}):  # the queue, or next to an entry in it
                out.append((f.name, x, "dsq"))
            elif moved & TASK_NODES:
                target = peel(head)
                if target.kind == K.UNARY_OPERATOR and children(target):
                    target = peel(children(target)[0])
                local_list = target.kind == K.DECL_REF_EXPR and target.type.spelling == "struct list_head"
                out.append((f.name, x, "other" if into or local_list else "unknown"))
    return out


# ------------------------------------------------------------------ rules

def _destroy_marks_empty_queue(s):
    """2.5: what the marks of 2.4 cannot see. On the control-flow graph of destroy_dsq:
    the lock, the tests, the removal and the write are about the same queue variable; every
    path from the lock to the INVALID write takes the dsq->nr == 0 branch and the branch where
    rhashtable_remove_fast() succeeded; no function called on the way releases the lock."""
    p = Paths(s, DESTROY_FN)
    mark = _one(p.find("write", ID), "dsq->id write in destroy_dsq")
    var = _base(mark.node)
    lock = _one([x for x in p.find("lock", DSQ_LOCK) if _base(_arg(x, 0)) == var], f"lock of {var}->lock")
    empty = p.conds(_has_tasks(var))
    unhashed = p.conds(_unhash_failed)
    removal = [x for x in p.find("call", "rhashtable_remove_fast") if _base(_arg(x, 1)) == var]
    moves = [w for w in variable_writes(p.fn.cursor, var) if p.reaches(lock, w) and p.reaches(w, mark)]
    early = [x for x in p.facts if x.kind == "call" and unlocks(s, x.target, DSQ_LOCK)
             and p.reaches(lock, x) and p.reaches(x, mark)]
    return [
        structural("2.5", not moves, p.where(moves[0] if moves else mark),
                   f"`{var}` is not reassigned between taking {var}->lock and the INVALID write"),
        structural("2.5", bool(empty) and p.reaches(lock, mark)
                   and not p.reaches(lock, mark, cut=[(n, none) for n, _, none in empty]),
                   p.where(mark), f"every path to the INVALID write takes the branch where {var}->nr == 0: "
                   "a queue that still has tasks is never marked"),
        structural("2.5", bool(removal) and bool(unhashed)
                   and not p.reaches(lock, mark, cut=[(n, removed) for n, _, removed in unhashed]),
                   p.where(removal[0] if removal else mark),
                   f"every path to the INVALID write takes the branch where rhashtable_remove_fast() removed "
                   f"{var} from the hash: a queue that was not unlinked is never marked (or freed again)"),
        structural("2.5", not early, p.where(early[0] if early else mark),
                   "no function called between taking the lock and writing INVALID releases it"),
    ]


def _stays_invalid(s):
    """2.6: only init_dsq (fresh allocation) and destroy_dsq write dsq->id, and destroy_dsq
    only ever writes SCX_DSQ_INVALID with a plain assignment."""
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
    out.append(_assumed("2.6", "A4", f"{DESTROY_FN} {destroy.loc.short}"))
    return out


def _enqueue_refuses(s):
    """2.7: dispatch_enqueue tests SCX_DSQ_INVALID after taking the queue's lock, and no path links
    the task into an INVALID queue: it switches to the global DSQ and locks it first."""
    p = Paths(s, ENQUEUE_FN)
    tests = p.conds(_is_invalid)
    if not tests:
        return [structural("2.7", False, p.where(), "dispatch_enqueue has no `dsq->id == SCX_DSQ_INVALID` "
                           "test: a destroyed queue is not refused")]
    test, invalid, valid = _one(tests, "SCX_DSQ_INVALID test in dispatch_enqueue")
    var = _tested_queue(test)
    tested = next(c for c in test.cursor.walk_preorder() if member(c)[0] == ID)
    locks = [x for x in p.find("lock", DSQ_LOCK) if _base(_arg(x, 0)) == var]
    links = [x for fn, x, kind in _inserts(s) if fn == ENQUEUE_FN and kind == "dsq"] + p.find("call", "dsq_inc_nr")
    # A link next to another task of the queue (list_add after `prev`) names that task, not the queue.
    wrong = [x for x in links if (x.target == "dsq_inc_nr" or fields_in(_arg(x, 1)) & DSQ_HEADS)
             and _base(_arg(x, 0 if x.target == "dsq_inc_nr" else 1)) != var]
    local = [(n, yes) for n, yes, _ in p.conds(_is_local)]
    redirects = [w for w in variable_writes(p.fn.cursor, var)
                 if children(w) and _calls(children(w)[-1], GLOBAL_FN)]
    others = [w for w in variable_writes(p.fn.cursor, var) if w not in redirects
              and any(p.reaches(test, w) and p.reaches(w, x) for x in links)]
    return [
        structural("2.7", p.always_through(p.entry, tested, locks), p.where(test),
                   f"the SCX_DSQ_INVALID test of {var} runs with {var}->lock already taken"),
        structural("2.7", bool(links) and not wrong, p.where(wrong[0] if wrong else test),
                   f"every link and count of the task in dispatch_enqueue is on the tested queue `{var}`"),
        structural("2.7", bool(links) and not any(p.reaches(p.entry, x, avoid=[test], cut=local) for x in links),
                   p.where(test), "every path that links the task passes the SCX_DSQ_INVALID test, "
                   "unless the queue is runqueue-local (is_local)"),
        structural("2.7", bool(redirects) and not any(p.reaches(test, x, avoid=redirects, cut=[(test, valid)])
                                                      for x in links)
                   and not any(p.reaches(w, x, avoid=locks) for w in redirects for x in links),
                   p.where(redirects[0] if redirects else test),
                   f"after the test finds SCX_DSQ_INVALID, every path to a link sets {var} = find_global_dsq() "
                   f"and locks it"),
        structural("2.7", not others, p.where(others[0] if others else test),
                   f"`{var}` is not reassigned otherwise between the test and the links"),
        *_local_is_not_invalid(p, var),
        *_global_is_builtin(s),
        _assumed("2.7", "A2", p.where()),
    ]


def _local_is_not_invalid(p, var):
    """is_local is exactly `var->id == SCX_DSQ_LOCAL`: a destroyed queue is never treated as local."""
    inits = [children(c)[-1] for c in p.fn.cursor.walk_preorder()
             if c.kind == K.VAR_DECL and c.spelling == "is_local" and children(c)]
    core, neg = bool_core(inits[0], keep_narrowing=True) if len(inits) == 1 else (None, True)
    ok = (core is not None and not neg
          and comparison(core, _field(ID, var), lambda c: _named(c, "SCX_DSQ_LOCAL")) == "=="
          and not variable_writes(p.fn.cursor, "is_local"))
    return [structural("2.7", ok, p.where(), f"is_local is exactly `{var}->id == SCX_DSQ_LOCAL` and never "
                       "changed: an INVALID queue never skips the lock and the test")]


def _global_is_builtin(s):
    fn = function(s, GLOBAL_FN)
    returns = [children(c)[0] for c in fn.cursor.walk_preorder() if c.kind == K.RETURN_STMT and children(c)]
    ok = bool(returns) and all((member(r)[0] or "").endswith(".global_dsq") for r in returns)
    return [structural("2.7", ok, f"{GLOBAL_FN} {fn.loc.short}",
                       "find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one")]


def _links_are_counted(s):
    """2.8: a real task is linked into a DSQ only in dispatch_enqueue, or into a runqueue's
    own local DSQ; every link is counted and every count follows a link; nr only changes
    in dsq_inc_nr / dsq_dec_nr, by one; a decrement follows an unlink; and a task is removed
    after dropped locks only once it is re-checked to still be in the queue."""
    out = []
    inserts = _inserts(s)
    links = [(fn, x) for fn, x, kind in inserts if kind == "dsq"]
    for fn, x in links:
        out.append(structural("2.8", fn in LINKERS, f"{fn} {x.loc.short}",
                              f"{x.target}() links a real task into a DSQ in {fn}"
                              + ("" if fn in LINKERS else ": not one of " + ", ".join(sorted(LINKERS)))))
    for fn, x, kind in inserts:
        if kind == "unknown":
            out.append(Check("2.8", "INCOMPLETE", f"{fn} {x.loc.short}",
                             f"{x.target}() inserts a task's DSQ node into a list the checker cannot identify",
                             origin="structural"))
    if not links:
        out.append(structural("2.8", False, "scheduler", "no link of a real task into a DSQ found"))
    counted = sorted({f.name for f in sched_functions(s) for x in s.facts.facts(f)
                      if x.kind == "call" and x.target == "dsq_inc_nr"})
    for fn in sorted(set(counted) | ({fn for fn, _ in links} & LINKERS)):
        p = Paths(s, fn)
        count = p.find("call", "dsq_inc_nr")
        mine = [x for f, x in links if f == fn]
        out.append(structural("2.8", fn in LINKERS, p.where(count[0] if count else None),
                              f"{fn} changes DSQ counts" + ("" if fn in LINKERS else ": not a linker")))
        for x in mine:
            out.append(structural("2.8", p.always_through(x, p.exit, count), p.where(x),
                                  f"every path after {x.target}() calls dsq_inc_nr()"))
        for c in count:
            out.append(structural("2.8", p.always_through(p.entry, c, mine), p.where(c),
                                  f"in {fn}, every path to dsq_inc_nr() first links the task"))
        if fn != ENQUEUE_FN:
            out += _into_local_dsq(p, mine, count)
    for fn, loc in writers(s, NR):
        out.append(structural("2.8", fn in COUNTERS, f"{fn} {loc}",
                              f"write of dsq->nr in {fn}" + ("" if fn in COUNTERS else ": not dsq_inc_nr or dsq_dec_nr")))
    for counter, sign in COUNTERS.items():
        values = ["".join(t.spelling for t in rhs.get_tokens()) for _, rhs, _ in assignments(function(s, counter).cursor, NR)]
        out.append(structural("2.8", values == [f"dsq->nr{sign}1"], f"{counter} {function(s, counter).loc.short}",
                              f"{counter} only writes dsq->nr {sign} 1"))
    for f in sched_functions(s):
        if not any(x.kind == "call" and x.target == "dsq_dec_nr" for x in s.facts.facts(f)):
            continue
        p = Paths(s, f.name)
        unlinks = [x for x in p.find("call") if x.target in UNLINKERS
                   and _arg(x, 0) is not None and fields_in(_arg(x, 0)) & TASK_NODES]
        for dec in p.find("call", "dsq_dec_nr"):
            out.append(structural("2.8", p.always_through(p.entry, dec, unlinks), p.where(dec),
                                  f"in {f.name}, every path to dsq_dec_nr() first unlinks the task"))
    out += _rechecked_before_removal(s)
    out += [
        _assumed("2.8", "A1", _at(s, "dsq_inc_nr")),
        _assumed("2.8", "A2", _at(s, UNLINK_FN)),
        _assumed("2.8", "A4", _at(s, ENQUEUE_FN)),
    ]
    return out


def _into_local_dsq(p, links, counts):
    """Outside dispatch_enqueue, the queue linked into and counted is one variable, only ever
    set to a runqueue's own local DSQ (&rq->scx.local_dsq), which is never INVALID."""
    queues = {_base(_arg(x, 1)) for x in links} | {_base(_arg(c, 0)) for c in counts}
    var = next(iter(queues)) if len(queues) == 1 else ""
    sets = [children(c)[-1] for c in p.fn.cursor.walk_preorder()
            if c.kind == K.VAR_DECL and c.spelling == var and children(c)]
    sets += [children(w)[-1] for w in variable_writes(p.fn.cursor, var)]
    ok = bool(var) and bool(sets) and all((member(v)[0] or "").endswith(".local_dsq") for v in sets)
    return [structural("2.8", ok, p.where(links[0] if links else None),
                       f"{p.name} links and counts only into `{var or '?'}`, which is always a runqueue's "
                       "local DSQ (…->scx.local_dsq)")]


def _rechecked_before_removal(s):
    """A task taken from a DSQ is removed only while it is still a member: after any lock was
    dropped, every path to the removal passes the "not lost" edge of nldsq_cursor_lost_task(),
    unless the task was fetched again under the lock (nldsq_cursor_next_task())."""
    out = []
    for f in sched_functions(s):
        if not any(x.kind == "call" and x.target == LOST_FN for x in s.facts.facts(f)):
            continue
        p = Paths(s, f.name)
        removals = [x for name in REMOVERS for x in p.find("call", name)]
        tests = p.conds(_lost)
        fresh = p.find("call", "nldsq_cursor_next_task")
        released = p.find("unlock") + [x for x in p.find("call")
                                       if unlocks(s, x.target, DSQ_LOCK) or unlocks(s, x.target, RQ_LOCK)]
        kept = [(n, no) for n, _, no in tests]
        for rem in removals:
            bad = [src for src in [p.entry, *released] if p.reaches(src, rem, avoid=fresh, cut=kept)]
            out.append(structural("2.8", bool(tests) and not bad, p.where(bad[0] if bad and bad[0] is not p.entry else rem),
                                  f"in {f.name}, every path to the removal of the task, after a lock was dropped, "
                                  "re-checks with nldsq_cursor_lost_task() that it is still in the queue"))
    return out


def _no_hidden_writes(s):
    """2.9: no code takes the address of dsq->id or dsq->nr, writes a DSQ's list or rbtree head
    directly, or overwrites a whole DSQ, except init_dsq, which zeroes it first; a new DSQ is
    published in the hash only after init_dsq."""
    out = []
    for f in sched_functions(s):
        for x in s.facts.facts(f):
            if x.kind == "addr" and x.target in (ID, NR):
                out.append(structural("2.9", False, f"{f.name} {x.loc.short}",
                                      f"address of {x.target} taken: a write through it bypasses the checked writers"))
            elif x.kind == "write" and x.node is not None and x.target.split(".")[0] in ("list_head", "rb_root", "rb_root_cached") \
                    and fields_in(x.node) & DSQ_HEADS:
                out.append(structural("2.9", False, f"{f.name} {x.loc.short}",
                                      f"direct write of {x.target} in a DSQ's list or rbtree head"))
            elif x.kind == "call" and x.target in WHOLE_WRITES and _dsq_typed(_arg(x, 0)):
                ok = f.name == INIT_FN
                out.append(structural("2.9", ok, f"{f.name} {x.loc.short}",
                                      f"{x.target}() over a whole DSQ in {f.name}" + ("" if ok else ": not init_dsq")))
    init = Paths(s, INIT_FN)
    zeroes = [x for x in init.find("call") if x.target in ZEROERS and _dsq_typed(_arg(x, 0)) and _is_zero(_arg(x, 1))]
    setup = init.find("write", ID)
    out.append(structural("2.9", bool(setup) and init.always_through(init.entry, setup[0], zeroes),
                          init.where(zeroes[0] if zeroes else None),
                          "init_dsq zeroes the whole queue (memset 0) before setting it up: nr starts at 0, no links"))
    p = Paths(s, CREATE_FN)
    publish = _one(p.find("call", "rhashtable_lookup_insert_fast"), "hash insertion in scx_bpf_create_dsq")
    out.append(structural("2.9", p.always_through(p.entry, publish, p.find("call", INIT_FN)), p.where(publish),
                          "scx_bpf_create_dsq: every path to the hash insertion passes init_dsq(): "
                          "only a zeroed, initialized queue is published"))
    users = sorted({f.name for f in sched_functions(s) for x in s.facts.facts(f)
                    if x.kind == "addr" and x.target == Q + "hash_node"})
    out.append(structural("2.9", set(users) <= {CREATE_FN, DESTROY_FN}, p.where(publish),
                          "only scx_bpf_create_dsq (insert) and destroy_dsq (remove) use dsq->hash_node; "
                          f"found: {', '.join(users) or 'none'}"))
    out.append(_assumed("2.9", "A4", p.where()))
    return out


def _freed_after_grace_period(s):
    """2.10: destroy_dsq marks the queue under rcu_read_lock() and hands it to the free list on
    every path; the IRQ work only passes each queue on to an RCU-deferred free, whose callback is
    never called directly; only that callback (or scx_bpf_create_dsq before publication) frees a DSQ."""
    p = Paths(s, DESTROY_FN)
    mark = _one(p.find("write", ID), "dsq->id write in destroy_dsq")
    var = _base(mark.node)
    handoff = [x for x in p.find("call", "llist_add") if _base(_arg(x, 0)) == var]
    work = function(s, FREE_WORK_FN)
    calls = [x for x in s.facts.facts(work) if x.kind == "call"]
    deferred = [x for x in calls if x.target in RCU_FREES]
    callbacks = sorted({peel(_arg(x, 1)).referenced.spelling for x in deferred
                        if x.target == "call_rcu" and _arg(x, 1) is not None and peel(_arg(x, 1)).referenced is not None})
    direct = sorted({f"{f.name} {x.loc.short}" for f in sched_functions(s) for x in s.facts.facts(f)
                     if x.kind == "call" and x.target in callbacks})
    frees = sorted({f"{f.name} {x.loc.short}" for f in sched_functions(s) for x in s.facts.facts(f)
                    if x.kind == "call" and x.target in FREES and _dsq_typed(_arg(x, 0))
                    and f.name not in (*callbacks, CREATE_FN)})
    return [
        structural("2.10", p.always_through(p.entry, mark, p.find("lock", "rcu")), p.where(mark),
                   "destroy_dsq looks up and marks the queue inside rcu_read_lock()"),
        structural("2.10", p.always_through(mark, p.exit, handoff), p.where(mark),
                   f"after the INVALID write, every path puts {var} on the free list (llist_add)"),
        structural("2.10", bool(deferred) and {x.target for x in calls} <= {"llist_del_all", *RCU_FREES},
                   f"{FREE_WORK_FN} {work.loc.short}",
                   "the IRQ work only hands each queue to an RCU-deferred free (call_rcu / kfree_rcu); calls: "
                   + ", ".join(sorted({x.target for x in calls}))),
        structural("2.10", not direct, direct[0] if direct else f"{FREE_WORK_FN} {work.loc.short}",
                   f"the RCU callback ({', '.join(callbacks) or 'none'}) is only run by RCU, never called directly"),
        structural("2.10", not frees, frees[0] if frees else f"{FREE_WORK_FN} {work.loc.short}",
                   "a DSQ is freed only by the RCU callback (or by scx_bpf_create_dsq before publication)"
                   + (f"; also freed in {', '.join(frees)}" if frees else "")),
        _assumed("2.10", "A3", _at(s, "process_deferred_reenq_users")),
    ]


def _structural(rule_id: str, text: str, check) -> Structural:
    return Structural(rule_id, text, check=incomplete_when_missing(rule_id, check))


INV2 = Invariant(
    id="inv2",
    title="Destroyed custom DSQs stay empty",
    summary="From invalidation until free, the same custom allocation has INVALID ID, zero count and no linked real tasks.",
    state=STATE,
    consumers_reach=("dispatch_enqueue", "destroy_dsq", "task_unlink_from_dsq", "move_local_task_to_local_dsq"),
    request_fields=INSERT_REQUESTS,
    scope_roots=SCOPE_ROOTS,
    expected_consumers=EXPECTED_CONSUMERS,
    assumptions=ASSUMPTIONS,
    per_kfunc_structural=True,
    watches=(COUNT_TESTED, UNHASHED),
    rules=[
        LockAt(
            "2.1",
            "Every write of the DSQ ID is done under dsq->lock.",
            kinds=("write",),
            fields=frozenset({ID}),
            any_of=(DSQ_LOCK,),
            exempt={INIT_FN: "fresh allocation, not yet published in the hash (2.9)"},
        ),
        LockAt(
            "2.2",
            "Enqueue links and counts the task under dsq->lock; on a runqueue-local DSQ, under its rq lock.",
            kinds=("call", "addr", "write"),
            fields=frozenset({"dsq_inc_nr", Q + "list", Q + "priq", Q + "first_task"}),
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
            require={"*": (COUNT_TESTED.key, UNHASHED.key)},
            meaning={COUNT_TESTED.key: "a read of dsq->nr",
                     UNHASHED.key: "a use of &dsq->hash_node (its removal from the hash)"},
        ),
        _structural("2.5", "Destroy marks the same queue it locked, only if its count is 0 and its removal "
                    "from the hash succeeded, and nothing it calls drops the lock.", _destroy_marks_empty_queue),
        _structural("2.6", "The ID stays INVALID: only init_dsq and destroy_dsq write it, destroy only INVALID.",
                    _stays_invalid),
        _structural("2.7", "Enqueue tests the queue for INVALID under its lock and redirects to the locked "
                    "global DSQ.", _enqueue_refuses),
        _structural("2.8", "Every link of a real task into a DSQ is counted and every count follows a link; "
                    "decrements follow an unlink; removals re-check membership.", _links_are_counted),
        _structural("2.9", "Nothing writes a DSQ's ID, count or links around the checked writers; "
                    "a DSQ is published only after init.", _no_hidden_writes),
        _structural("2.10", "The memory is freed only after an RCU grace period.", _freed_after_grace_period),
        Lockdep("2.11", "Every lockdep assertion on dsq->lock reached from the kfunc holds.", lock=DSQ_LOCK),
    ],
)
