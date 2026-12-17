"""Invariant 2: a destroyed custom DSQ stays empty until it is freed.

From the moment destroy_dsq() marks a custom DSQ invalid until its memory is
freed, its ID stays SCX_DSQ_INVALID, its count stays 0 and no task is linked
into it, even when another CPU still holds a pointer to it.

Mechanism, as the rules below check it:
* destroy_dsq takes dsq->lock, refuses a queue that still has tasks
  (dsq->nr), unlinks it from the hash and writes dsq->id = SCX_DSQ_INVALID,
  all in one lock hold, then unlocks (ext.c:4659-4682; 2.1, 2.2);
* nothing writes the ID back: its only writers are init_dsq, on a fresh
  allocation, and destroy_dsq, which writes SCX_DSQ_INVALID (2.3);
* an enqueue takes dsq->lock and checks for SCX_DSQ_INVALID before it links
  the task; a destroyed queue is replaced by the global DSQ
  (ext.c:1529-1538; 2.4);
* the count starts at 0 and only changes in the functions that link or
  unlink a task (2.5);
* the memory is freed only after an RCU grace period, through IRQ work and
  call_rcu, so a pointer another CPU kept stays valid (ext.c:4637-4679; 2.6).

The result rests on four stated assumptions (A1-A4). The rules that use one
name it, and the report lists them with the rules.
"""

from __future__ import annotations

import clang.cindex as ci

from .base import INSERT_REQUESTS, Check, Invariant, LockAt, Structural
from .helpers import facts_of, structural, writers

K = ci.CursorKind

Q = "scx_dispatch_q."
TASK = "sched_ext_entity."
DSQ_LOCK = Q + "lock"
ID = Q + "id"
NR = Q + "nr"

DESTROY_FN = "destroy_dsq"
INIT_FN = "init_dsq"
ENQUEUE_FN = "dispatch_enqueue"
UNLINK_FN = "task_unlink_from_dsq"
FREE_FN = "free_dsq_irq_workfn"
COUNTERS = {"dsq_inc_nr": {"list_add", "list_add_tail", "rb_add"}, "dsq_dec_nr": {"list_del_init"}}

ASSUMPTIONS = {
    "A1": "Each custom DSQ has fewer than 2^32 simultaneously linked real tasks.",
    "A2": "Insertion receives a detached task. Removal receives a task linked into the same locked "
          "allocation. The task-rq ownership protocol preserves those preconditions through transfers.",
    "A3": "Each pointer kept across invalidation refers to the same live allocation through its last use. "
          "Deferred re-enqueue still has an open obligation to establish this premise.",
    "A4": "Effects outside the typed scheduler model do not bypass the checked writes or corrupt the "
          "relevant fields or links.",
}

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

LINKS = {Q + "list", Q + "priq", TASK + "dsq_priq", "scx_dsq_list_node.node"}
FIELDS = LINKS | {NR, ID, TASK + "dsq", TASK + "dsq_flags", "scx_sched.dsq_hash", Q + "hash_node"}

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

def _assumed(rule: str, identifier: str, where: str, what: str) -> Check:
    """A check that rests on a stated assumption: it passes and names the assumption."""
    return Check(rule, "OK", where, what, origin="structural",
                 reason_id=identifier, justification=ASSUMPTIONS[identifier])


def _where(s, fn: str, fact=None) -> str:
    return f"{fn} {(fact.loc if fact is not None else s.program.get(fn).loc).short}"


def _first(facts, kind: str, target: str, text: str = "", after=None):
    """The first fact of this kind and target (whose text contains `text`), after `after` if given."""
    return next((x for x in facts if x.kind == kind and x.target == target and text in x.text
                 and (after is None or x.offset > after.offset)), None)


def _in_order(*facts) -> bool:
    return None not in facts and all(a.offset < b.offset for a, b in zip(facts, facts[1:]))


def _tokens(c: ci.Cursor) -> list[str]:
    return [t.spelling for t in c.get_tokens()]


def _ifs(s, fn: str) -> list[tuple[list[str], list[str]]]:
    """(condition tokens, then-branch tokens) of every if statement in fn."""
    out = []
    for c in s.program.get(fn).cursor.walk_preorder():
        if c.kind == K.IF_STMT:
            kids = list(c.get_children())
            out.append((_tokens(kids[0]), _tokens(kids[1]) if len(kids) > 1 else []))
    return out


def _callers(s, callee: str) -> list[str]:
    return sorted(f.name for f in s.program.functions.values()
                  if any(x.kind == "call" and x.target == callee for x in s.facts.facts(f)))


# ------------------------------------------------------------------ rules

def _one_hold(s):
    """2.2: lock -> check nr -> unlink from the hash -> write INVALID -> unlock, in one lock hold."""
    fx = facts_of(s, DESTROY_FN)
    lock = _first(fx, "lock", DSQ_LOCK)
    check_nr = _first(fx, "read", NR, after=lock)
    unlink = _first(fx, "call", "rhashtable_remove_fast", after=check_nr)
    mark = _first(fx, "write", ID, after=unlink)
    unlock = _first(fx, "unlock", DSQ_LOCK, after=mark)
    out = [structural("2.2", _in_order(lock, check_nr, unlink, mark, unlock), _where(s, DESTROY_FN, mark),
                      "destroy_dsq: lock -> check dsq->nr -> rhashtable_remove_fast -> id = INVALID -> unlock")]
    if lock is not None and mark is not None:
        early = [x for x in fx if x.kind == "unlock" and x.target == DSQ_LOCK and lock.offset < x.offset < mark.offset]
        out.append(structural("2.2", not early, _where(s, DESTROY_FN, early[0] if early else mark),
                              "no unlock of dsq->lock between taking it and writing INVALID: one lock hold"))
    refused = any(cond == ["dsq", "->", "nr"] and "goto" in then for cond, then in _ifs(s, DESTROY_FN))
    out.append(structural("2.2", refused, _where(s, DESTROY_FN, check_nr),
                          "a queue that still has tasks (dsq->nr != 0) jumps past the INVALID write"))
    return out


def _stays_invalid(s):
    """2.3: only init_dsq (fresh allocation) and destroy_dsq (SCX_DSQ_INVALID) write dsq->id."""
    allowed = {INIT_FN, DESTROY_FN}
    out = [structural("2.3", fn in allowed, f"{fn} {loc}",
                      f"write of dsq->id in {fn}" + ("" if fn in allowed else ": not one of init_dsq, destroy_dsq"))
           for fn, loc in writers(s, ID)]
    marks = [_tokens(c)[4:] for c in s.program.get(DESTROY_FN).cursor.walk_preorder()
             if c.kind == K.BINARY_OPERATOR and _tokens(c)[:4] == ["dsq", "->", "id", "="]]
    out.append(structural("2.3", marks == [["SCX_DSQ_INVALID"]],
                          _where(s, DESTROY_FN, _first(facts_of(s, DESTROY_FN), "write", ID)),
                          "destroy_dsq writes dsq->id only once, and only SCX_DSQ_INVALID"))
    out.append(_assumed("2.3", "A4", "typed scheduler model",
                        "no write outside the parsed scheduler code changes dsq->id"))
    return out


def _enqueue_refuses(s):
    """2.4: enqueue locks, checks INVALID and redirects to the global DSQ before it links the task."""
    fx = facts_of(s, ENQUEUE_FN)
    lock = _first(fx, "lock", DSQ_LOCK)
    test = _first(fx, "read", ID, after=lock)
    redirect = any("SCX_DSQ_INVALID" in cond and "find_global_dsq" in then and "_raw_spin_lock" in then
                   for cond, then in _ifs(s, ENQUEUE_FN))
    links = [x for x in fx if x.kind == "call" and x.target in COUNTERS["dsq_inc_nr"] | {"dsq_inc_nr"}]
    return [
        structural("2.4", _in_order(lock, test), _where(s, ENQUEUE_FN, test),
                   "dispatch_enqueue reads dsq->id after taking dsq->lock"),
        structural("2.4", redirect, _where(s, ENQUEUE_FN, test),
                   "an INVALID queue is unlocked and replaced by the locked global DSQ (find_global_dsq)"),
        structural("2.4", bool(links) and all(_in_order(test, x) for x in links),
                   _where(s, ENQUEUE_FN, links[0] if links else None),
                   "every link of the task (list_add, rb_add, dsq_inc_nr) comes after the check"),
        _assumed("2.4", "A2", _where(s, ENQUEUE_FN), "insertion receives a detached task"),
    ]


def _count_matches(s):
    """2.5: nr starts at 0 and only changes through dsq_inc_nr / dsq_dec_nr, next to a link change."""
    zero = _first(facts_of(s, INIT_FN), "call", "memset", "memset ( dsq , 0")
    out = [structural("2.5", zero is not None, _where(s, INIT_FN, zero), "init_dsq zeroes the new DSQ: nr starts at 0")]
    out += [structural("2.5", fn in COUNTERS, f"{fn} {loc}",
                       f"write of dsq->nr in {fn}" + ("" if fn in COUNTERS else ": not dsq_inc_nr or dsq_dec_nr"))
            for fn, loc in writers(s, NR)]
    for counter, linkers in COUNTERS.items():
        for fn in _callers(s, counter):
            fx = facts_of(s, fn)
            out.append(structural("2.5", any(x.kind == "call" and x.target in linkers for x in fx),
                                  _where(s, fn, _first(fx, "call", counter)),
                                  f"{fn} calls {counter} together with " + " / ".join(sorted(linkers))))
    out += [
        _assumed("2.5", "A1", "per-queue count bound", "the 32-bit count never wraps"),
        _assumed("2.5", "A2", _where(s, UNLINK_FN), "removal receives a task linked into the same locked DSQ"),
        _assumed("2.5", "A4", "typed scheduler model",
                 "no write outside the parsed scheduler code changes dsq->nr or the links"),
    ]
    return out


def _freed_after_grace_period(s):
    """2.6: destroy_dsq runs under RCU and hands the queue to IRQ work, which frees it with call_rcu."""
    fx = facts_of(s, DESTROY_FN)
    rcu = _first(fx, "lock", "rcu")
    mark = _first(fx, "write", ID)
    handoff = _first(fx, "call", "llist_add", "free_node", after=mark)
    work = _first(fx, "call", "irq_work_queue", after=handoff)
    free = _first(facts_of(s, FREE_FN), "call", "call_rcu")
    return [
        structural("2.6", _in_order(rcu, mark), _where(s, DESTROY_FN, rcu),
                   "destroy_dsq looks up and marks the queue inside rcu_read_lock()"),
        structural("2.6", _in_order(mark, handoff, work), _where(s, DESTROY_FN, handoff),
                   "after the INVALID write the queue goes on the free list, then irq_work_queue()"),
        structural("2.6", free is not None, _where(s, FREE_FN, free),
                   "the IRQ work frees each queue with call_rcu(): only after an RCU grace period"),
        _assumed("2.6", "A3", _where(s, "process_deferred_reenq_users"),
                 "a pointer kept across invalidation still points to the live allocation through its last use"),
    ]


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
    rules=[
        LockAt(
            "2.1",
            "Every write of the DSQ ID is done under dsq->lock.",
            kinds=("write",),
            fields=frozenset({ID}),
            any_of=(DSQ_LOCK,),
            exempt={INIT_FN: "fresh allocation, not yet published in the hash"},
        ),
        Structural("2.2", "Destroy checks the count, unlinks and marks INVALID in one lock hold.", check=_one_hold),
        Structural("2.3", "The ID stays INVALID: only init_dsq and destroy_dsq write it.", check=_stays_invalid),
        Structural("2.4", "Enqueue checks for INVALID under the lock and redirects to the global DSQ.",
                   check=_enqueue_refuses),
        Structural("2.5", "The count starts at 0 and only changes together with a link or unlink.",
                   check=_count_matches),
        Structural("2.6", "The memory is freed only after an RCU grace period.", check=_freed_after_grace_period),
    ],
)
