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
from ..facts import binary_op, children
from .base import INSERT_REQUESTS, Check, FlagAt, Invariant, LockAt, Lockdep, Structural
from .helpers import (
    Missing, Paths, assignments, bool_core, fields_in, function, incomplete_when_missing, member, peel,
    sched_functions, structural, unlocks, writers,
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
LOCAL_MOVE_FN = "move_local_task_to_local_dsq"
GLOBAL_FN = "find_global_dsq"
FREE_WORK_FN = "free_dsq_irq_workfn"
FREE_RCU_FN = "free_dsq_rcufn"

# The fields that make a task a member of a DSQ: the queue's list and rbtree
# heads, and the task's own node in them.
DSQ_LINKS = frozenset({Q + "list", Q + "priq", "scx_dsq_list_node.node", TASK + "dsq_priq"})
TASK_NODES = frozenset({TASK + "dsq_list", TASK + "dsq_priq"})
INSERTERS = frozenset({
    "list_add", "list_add_tail", "list_move", "list_move_tail", "__list_add", "list_add_rcu",
    "list_add_tail_rcu", "list_splice", "list_splice_init", "list_splice_tail", "list_splice_tail_init",
    "list_replace", "list_replace_init", "rb_add", "rb_add_cached", "rb_link_node", "rb_insert_color",
})
UNLINKERS = frozenset({"list_del_init", "list_del", "rb_erase"})
LINK_CALLS = frozenset({"list_add", "list_add_tail", "rb_add", "dsq_inc_nr"})
# Where a real task may be linked into a DSQ; every such link is counted (2.6).
LINKERS = frozenset({ENQUEUE_FN, LOCAL_MOVE_FN})
COUNTERS = {"dsq_inc_nr": "+", "dsq_dec_nr": "-"}
LOST_FN = "nldsq_cursor_lost_task"
REMOVERS = ("dispatch_dequeue_locked", "task_unlink_from_dsq", "move_task_between_dsqs")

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
    # mark is set on its argument &dsq->hash_node (the only use of it in destroy_dsq, 2.8).
    return fact.kind == "addr" and fact.target == Q + "hash_node"


# Ordering marks for the lockset analysis (dataflow.Watch): on each path through
# destroy_dsq, has the count been tested / the queue removed from the hash since
# dsq->lock was last taken? Rule 2.3 requires both at the INVALID write.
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


def _compares(core: ci.Cursor, fld: str, other) -> str | None:
    """The operator of `x->fld OP other` / `other OP x->fld`, if core is such a comparison."""
    if core.kind != K.BINARY_OPERATOR or len(children(core)) != 2:
        return None
    a, b = children(core)
    if (member(a)[0] == fld and other(b)) or (member(b)[0] == fld and other(a)):
        return binary_op(core)
    return None


def _has_tasks(core: ci.Cursor):
    """True when the core being true means dsq->nr != 0."""
    if member(core)[0] == NR:
        return True
    op = _compares(core, NR, _is_zero)
    return {"!=": True, ">": True, "==": False}.get(op) if op else None


def _is_invalid(core: ci.Cursor):
    """True when the core being true means dsq->id == SCX_DSQ_INVALID."""
    op = _compares(core, ID, lambda c: _named(c, "SCX_DSQ_INVALID"))
    return {"==": True, "!=": False}.get(op) if op else None


def _is_local(core: ci.Cursor):
    return True if _named(core, "is_local") else None


def _offset_of(node_cursor: ci.Cursor, fld: str) -> int | None:
    for c in node_cursor.walk_preorder():
        if c.kind == K.MEMBER_REF_EXPR and member(c)[0] == fld:
            return c.extent.start.offset
    return None


def _arg_fields(fact, index: int) -> set[str]:
    args = list(fact.node.get_arguments()) if fact.node is not None else []
    return fields_in(args[index]) if index < len(args) else set()


def _real_task_links(s):
    """(function, fact) for every call that inserts a task's own node into a DSQ list or rbtree."""
    out = []
    for f in sched_functions(s):
        for x in s.facts.facts(f):
            if x.kind == "call" and x.target in INSERTERS and x.node is not None:
                if _arg_fields(x, 0) & TASK_NODES and _arg_fields(x, 1) & DSQ_LINKS:
                    out.append((f.name, x))
    return out


def _dsq_typed(c: ci.Cursor) -> bool:
    return "scx_dispatch_q" in peel(c).type.spelling


# ------------------------------------------------------------------ rules

def _refusal_and_hold(s):
    """2.4: what the watches of 2.3 cannot see. On the control-flow graph of destroy_dsq,
    every path from taking dsq->lock to the INVALID write takes the branch where
    dsq->nr == 0, and no function called on the way releases dsq->lock."""
    p = Paths(s, DESTROY_FN)
    lock = _one(p.nodes("lock", DSQ_LOCK), "dsq->lock acquisition in destroy_dsq")
    mark = _one(p.nodes("write", ID), "dsq->id write in destroy_dsq")
    tests = p.conds(_has_tasks)
    calls = [p.node(x) for x in p.facts if x.kind == "call" and unlocks(s, x.target, DSQ_LOCK)]
    early = [n for n in calls if p.reaches(lock, n) and p.reaches(n, mark)]
    return [
        structural("2.4", bool(tests) and not p.reaches(lock, mark, avoid_edges=[(n, no) for n, _, no in tests]),
                   p.where(mark), "every path to the INVALID write takes the branch where dsq->nr == 0: "
                   "a queue that still has tasks is never marked"),
        structural("2.4", not early, p.where(early[0] if early else mark),
                   "no function called between taking dsq->lock and writing INVALID releases it"),
    ]


def _stays_invalid(s):
    """2.5: only init_dsq (fresh allocation) and destroy_dsq write dsq->id, and destroy_dsq
    only ever writes SCX_DSQ_INVALID with a plain assignment."""
    allowed = {INIT_FN, DESTROY_FN}
    out = [structural("2.5", fn in allowed, f"{fn} {loc}",
                      f"write of dsq->id in {fn}" + ("" if fn in allowed else ": not init_dsq or destroy_dsq"))
           for fn, loc in writers(s, ID)]
    destroy = function(s, DESTROY_FN)
    writes = [x for x in s.facts.facts(destroy) if x.kind == "write" and x.target == ID]
    values = [rhs for _, rhs, _ in assignments(destroy.cursor, ID)]
    out.append(structural(
        "2.5", bool(writes) and len(values) == len(writes) and all(_named(v, "SCX_DSQ_INVALID") for v in values),
        f"{DESTROY_FN} {writes[0].loc.short if writes else destroy.loc.short}",
        "every write of dsq->id in destroy_dsq is `= SCX_DSQ_INVALID`"))
    out.append(_assumed("2.5", "A4", f"{DESTROY_FN} {destroy.loc.short}"))
    return out


def _enqueue_refuses(s):
    """2.6: dispatch_enqueue tests SCX_DSQ_INVALID after taking dsq->lock, and no path links the
    task into an INVALID queue; it switches to the global DSQ instead."""
    p = Paths(s, ENQUEUE_FN)
    links = [n for name in LINK_CALLS for n in p.nodes("call", name)]
    tests = p.conds(_is_invalid)
    if not tests:
        return [structural("2.6", False, p.where(None), "dispatch_enqueue has no `dsq->id == SCX_DSQ_INVALID` "
                           "test: a destroyed queue is not refused")]
    test, invalid, valid = _one(tests, "SCX_DSQ_INVALID test in dispatch_enqueue")
    local_edges = [(n, yes) for n, yes, _ in p.conds(_is_local)]
    redirect = p.nodes("call", GLOBAL_FN)
    locks = [n for n in p.nodes("lock", DSQ_LOCK) if n is not test]
    inside = [x.offset for x in p.facts if x.kind == "lock" and x.target == DSQ_LOCK and p.node(x) is test]
    tested_at = _offset_of(test.cursor, ID)
    locked_first = (all(o < tested_at for o in inside) if inside
                    else bool(locks) and not p.reaches(p.cfg.entry, test, avoid_nodes=locks))
    return [
        structural("2.6", locked_first, p.where(test), "the SCX_DSQ_INVALID test runs with dsq->lock already taken"),
        structural("2.6", bool(links) and not any(p.reaches(p.cfg.entry, n, avoid_nodes=[test], avoid_edges=local_edges)
                                                  for n in links),
                   p.where(test), "every path that links the task passes the SCX_DSQ_INVALID test, "
                   "unless the queue is runqueue-local (is_local)"),
        structural("2.6", bool(redirect) and not any(p.reaches(test, n, avoid_nodes=redirect, avoid_edges=[(test, valid)])
                                                     for n in links),
                   p.where(test), "after the test finds SCX_DSQ_INVALID, every path to a link first switches "
                   "to find_global_dsq()"),
        *_local_is_not_invalid(s, p),
        *_global_is_builtin(s),
        _assumed("2.6", "A2", p.where(None)),
    ]


def _local_is_not_invalid(s, p):
    """is_local is exactly `dsq->id == SCX_DSQ_LOCAL`: a destroyed queue is never treated as local."""
    inits = [children(c)[-1] for c in p.fn.cursor.walk_preorder()
             if c.kind == K.VAR_DECL and c.spelling == "is_local" and children(c)]
    ok = len(inits) == 1 and _compares(bool_core(inits[0])[0], ID, lambda c: _named(c, "SCX_DSQ_LOCAL")) == "==" \
        and not bool_core(inits[0])[1]
    return [structural("2.6", ok, p.where(None), "is_local is exactly `dsq->id == SCX_DSQ_LOCAL`: "
                       "an INVALID queue never skips the lock and the test")]


def _global_is_builtin(s):
    fn = function(s, GLOBAL_FN)
    returns = [children(c)[0] for c in fn.cursor.walk_preorder() if c.kind == K.RETURN_STMT and children(c)]
    ok = bool(returns) and all((member(r)[0] or "").endswith(".global_dsq") for r in returns)
    return [structural("2.6", ok, f"{GLOBAL_FN} {fn.loc.short}",
                       "find_global_dsq() only returns a built-in global DSQ (…->global_dsq), never a custom one")]


def _links_are_counted(s):
    """2.7: real tasks are linked into a DSQ only in dispatch_enqueue and
    move_local_task_to_local_dsq, and every link is counted; nr only changes in
    dsq_inc_nr / dsq_dec_nr, by one, and a decrement always follows an unlink."""
    out = []
    links = _real_task_links(s)
    for fn, x in links:
        out.append(structural("2.7", fn in LINKERS, f"{fn} {x.loc.short}",
                              f"{x.target}() links a real task into a DSQ in {fn}"
                              + ("" if fn in LINKERS else ": not dispatch_enqueue or move_local_task_to_local_dsq")))
    for fn in sorted({fn for fn, _ in links} & LINKERS):
        p = Paths(s, fn)
        count = p.nodes("call", "dsq_inc_nr")
        for _, x in (l for l in links if l[0] == fn):
            n = p.node(x)
            out.append(structural("2.7", bool(count) and not p.reaches(n, p.cfg.exit, avoid_nodes=count),
                                  f"{fn} {x.loc.short}", f"every path after {x.target}() calls dsq_inc_nr()"))
    if not links:
        out.append(structural("2.7", False, "scheduler", "no link of a real task into a DSQ found"))
    for fn, loc in writers(s, NR):
        out.append(structural("2.7", fn in COUNTERS, f"{fn} {loc}",
                              f"write of dsq->nr in {fn}" + ("" if fn in COUNTERS else ": not dsq_inc_nr or dsq_dec_nr")))
    for counter, sign in COUNTERS.items():
        values = ["".join(t.spelling for t in rhs.get_tokens()) for _, rhs, _ in assignments(function(s, counter).cursor, NR)]
        out.append(structural("2.7", values == [f"dsq->nr{sign}1"], f"{counter} {function(s, counter).loc.short}",
                              f"{counter} only writes dsq->nr {sign} 1"))
    for f in sched_functions(s):
        if not any(x.kind == "call" and x.target == "dsq_dec_nr" for x in s.facts.facts(f)):
            continue
        p = Paths(s, f.name)
        unlinks = [p.node(x) for x in p.facts if x.kind == "call" and x.target in UNLINKERS and _arg_fields(x, 0) & TASK_NODES]
        for dec in p.nodes("call", "dsq_dec_nr"):
            out.append(structural("2.7", bool(unlinks) and not p.reaches(p.cfg.entry, dec, avoid_nodes=unlinks),
                                  p.where(dec), f"in {f.name}, every path to dsq_dec_nr() first unlinks the task"))
    out += _rechecked_before_removal(s)
    out += [
        _assumed("2.7", "A1", f"dsq_inc_nr {function(s, 'dsq_inc_nr').loc.short}"),
        _assumed("2.7", "A2", f"task_unlink_from_dsq {function(s, 'task_unlink_from_dsq').loc.short}"),
        _assumed("2.7", "A4", f"{ENQUEUE_FN} {function(s, ENQUEUE_FN).loc.short}"),
    ]
    return out


def _lost(core: ci.Cursor):
    """True when the core being true means the task left the queue (nldsq_cursor_lost_task())."""
    return True if core.kind == K.CALL_EXPR and core.spelling == LOST_FN else None


def _rechecked_before_removal(s):
    """A task taken from a DSQ is removed only while it is still a member: after any lock was
    dropped, every path to the removal passes the "not lost" edge of nldsq_cursor_lost_task(),
    unless the task was fetched again under the lock (nldsq_cursor_next_task())."""
    out = []
    for f in sched_functions(s):
        if not any(x.kind == "call" and x.target == LOST_FN for x in s.facts.facts(f)):
            continue
        p = Paths(s, f.name)
        removals = [n for name in REMOVERS for n in p.nodes("call", name)]
        tests = p.conds(_lost)
        fresh = p.nodes("call", "nldsq_cursor_next_task")
        released = p.nodes("unlock") + [
            p.node(x) for x in p.facts
            if x.kind == "call" and (unlocks(s, x.target, DSQ_LOCK) or unlocks(s, x.target, RQ_LOCK))
        ]
        kept = [(n, no) for n, _, no in tests]
        for rem in removals:
            bad = [src for src in [p.cfg.entry, *released]
                   if p.reaches(src, rem, avoid_nodes=fresh, avoid_edges=kept)]
            out.append(structural("2.7", bool(tests) and not bad, p.where(bad[0] if bad else rem),
                                  f"in {f.name}, every path to the removal of the task, after a lock was dropped, "
                                  "re-checks with nldsq_cursor_lost_task() that it is still in the queue"))
    return out


def _no_hidden_writes(s):
    """2.8: no code takes the address of dsq->id or dsq->nr or overwrites a whole DSQ
    (memset/memcpy) except init_dsq; a new DSQ is published in the hash only after init_dsq."""
    out = []
    for f in sched_functions(s):
        for x in s.facts.facts(f):
            if x.kind == "addr" and x.target in (ID, NR):
                out.append(structural("2.8", False, f"{f.name} {x.loc.short}",
                                      f"address of {x.target} taken: a write through it bypasses the checked writers"))
            if x.kind == "call" and x.target in ("memset", "memcpy", "memmove", "__memset", "__memcpy") \
                    and x.node is not None:
                args = list(x.node.get_arguments())
                if args and _dsq_typed(args[0]):
                    ok = f.name == INIT_FN
                    out.append(structural("2.8", ok, f"{f.name} {x.loc.short}",
                                          f"{x.target}() over a whole DSQ in {f.name}" + ("" if ok else ": not init_dsq")))
    init = Paths(s, INIT_FN)
    zeroes = [init.node(x) for x in init.facts if x.kind == "call" and x.target == "memset" and x.node is not None
              and len(list(x.node.get_arguments())) == 3 and _dsq_typed(list(x.node.get_arguments())[0])
              and _is_zero(list(x.node.get_arguments())[1])]
    first_write = init.nodes("write", ID)
    out.append(structural("2.8", bool(zeroes) and bool(first_write)
                          and not init.reaches(init.cfg.entry, first_write[0], avoid_nodes=zeroes),
                          init.where(zeroes[0] if zeroes else None),
                          "init_dsq zeroes the whole queue (memset 0) before setting it up: nr starts at 0, no links"))
    p = Paths(s, CREATE_FN)
    alloc = _one(p.nodes("call", "kmalloc_node_noprof"), "allocation in scx_bpf_create_dsq")
    init = p.nodes("call", INIT_FN)
    publish = _one(p.nodes("call", "rhashtable_lookup_insert_fast"), "hash insertion in scx_bpf_create_dsq")
    out.append(structural("2.8", p.reaches(alloc, publish) and bool(init) and not p.reaches(alloc, publish, avoid_nodes=init),
                          p.where(publish), "scx_bpf_create_dsq: every path from the allocation to the hash "
                          "insertion passes init_dsq(): only a zeroed, initialized queue is published"))
    publishers = sorted({f.name for f in sched_functions(s) for x in s.facts.facts(f)
                         if x.kind == "addr" and x.target == Q + "hash_node"})
    out.append(structural("2.8", set(publishers) <= {CREATE_FN, DESTROY_FN}, p.where(publish),
                          "only scx_bpf_create_dsq (insert) and destroy_dsq (remove) use dsq->hash_node; "
                          f"found: {', '.join(publishers) or 'none'}"))
    out.append(_assumed("2.8", "A4", p.where(None)))
    return out


def _freed_after_grace_period(s):
    """2.9: destroy_dsq marks the queue under rcu_read_lock() and hands it to the free list on every
    path; the IRQ work only passes each queue to call_rcu(), and only the RCU callback frees it."""
    p = Paths(s, DESTROY_FN)
    rcu = p.nodes("lock", "rcu")
    mark = _one(p.nodes("write", ID), "dsq->id write in destroy_dsq")
    handoff = p.nodes("call", "llist_add", "free_node")
    work = function(s, FREE_WORK_FN)
    calls = sorted({x.target for x in s.facts.facts(work) if x.kind == "call"})
    rcu_calls = [x for x in s.facts.facts(work) if x.kind == "call" and x.target == "call_rcu"]
    frees = sorted({f"{f.name} {x.loc.short}" for f in sched_functions(s) for x in s.facts.facts(f)
                    if x.kind == "call" and x.target in ("kfree", "kvfree", "kfree_rcu") and x.node is not None
                    and list(x.node.get_arguments()) and _dsq_typed(list(x.node.get_arguments())[0])
                    and f.name not in (FREE_RCU_FN, CREATE_FN)})
    return [
        structural("2.9", bool(rcu) and not p.reaches(p.cfg.entry, mark, avoid_nodes=rcu), p.where(mark),
                   "destroy_dsq looks up and marks the queue inside rcu_read_lock()"),
        structural("2.9", bool(handoff) and not p.reaches(mark, p.cfg.exit, avoid_nodes=handoff), p.where(mark),
                   "after the INVALID write, every path puts the queue on the free list (llist_add)"),
        structural("2.9", bool(rcu_calls) and set(calls) <= {"llist_del_all", "call_rcu"}
                   and all(FREE_RCU_FN in x.text for x in rcu_calls),
                   f"{FREE_WORK_FN} {work.loc.short}",
                   f"the IRQ work only hands each queue to call_rcu(…, {FREE_RCU_FN}); calls: {', '.join(calls)}"),
        structural("2.9", not frees, frees[0] if frees else f"{FREE_RCU_FN} {function(s, FREE_RCU_FN).loc.short}",
                   "a DSQ is freed only by the RCU callback (or by scx_bpf_create_dsq before publication)"
                   + (f"; also freed in {', '.join(frees)}" if frees else "")),
        _assumed("2.9", "A3", f"process_deferred_reenq_users {function(s, 'process_deferred_reenq_users').loc.short}"),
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
            exempt={INIT_FN: "fresh allocation, not yet published in the hash (2.8)"},
        ),
        LockAt(
            "2.2",
            "Enqueue links and counts the task under dsq->lock; on a runqueue-local DSQ, under its rq lock.",
            kinds=("call", "addr", "write"),
            fields=LINK_CALLS | {Q + "list", Q + "priq", Q + "first_task"},
            fns=frozenset({ENQUEUE_FN}),
            any_of=(DSQ_LOCK,),
            alt={(ENQUEUE_FN, "is_local"): ((RQ_LOCK,), "local DSQ, protected by its rq lock (ext.c:1522)")},
        ),
        FlagAt(
            "2.3",
            "Destroy tests the count and removes the queue from the hash in the same dsq->lock hold "
            "as the INVALID write.",
            kinds=("write",),
            fields=frozenset({ID}),
            fns=frozenset({DESTROY_FN}),
            require={"*": (COUNT_TESTED.key, UNHASHED.key)},
            meaning={COUNT_TESTED.key: "testing dsq->nr",
                     UNHASHED.key: "passing &dsq->hash_node to rhashtable_remove_fast()"},
        ),
        _structural("2.4", "Destroy marks only a queue whose count is 0, and nothing it calls drops the lock.",
                    _refusal_and_hold),
        _structural("2.5", "The ID stays INVALID: only init_dsq and destroy_dsq write it, destroy only INVALID.",
                    _stays_invalid),
        _structural("2.6", "Enqueue tests for INVALID under the lock and redirects to the global DSQ.",
                    _enqueue_refuses),
        _structural("2.7", "Every link of a real task into a DSQ is counted, every decrement follows an unlink, "
                    "and a task is removed only after re-checking it is still in the queue.",
                    _links_are_counted),
        _structural("2.8", "Nothing writes a DSQ's ID or count around the checked writers; "
                    "a DSQ is published only after init.", _no_hidden_writes),
        _structural("2.9", "The memory is freed only after an RCU grace period.", _freed_after_grace_period),
        Lockdep("2.10", "Every lockdep assertion on dsq->lock reached from the kfunc holds.", lock=DSQ_LOCK),
    ],
)
