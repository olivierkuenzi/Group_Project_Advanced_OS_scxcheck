"""Invariant 1: the DSQ iterator returns a snapshot.

A BPF program iterating a DSQ (bpf_iter_scx_dsq_new / _next) only sees tasks
that were queued before the iteration started, each at most once:
p->scx.dsq_seq <= cursor.priv for every returned task.

Mechanism, as the rules below check it:
* every enqueue stamps the task: dsq->seq + 1, then p->scx.dsq_seq = dsq->seq
  (dispatch_enqueue, ext.c:1610-1611), under dsq->lock; a local DSQ, which the
  iterator cannot target, is protected by its rq lock instead (1.1). The stamp
  is the only writer of both fields and its values grow by exactly one (1.7);
* the iterator takes its snapshot once, cursor.priv = READ_ONCE(dsq->seq)
  (INIT_DSQ_LIST_CURSOR, include/linux/sched/ext.h:167-172), only for user DSQs
  (1.3, 1.4);
* each step compares under dsq->lock (1.2) and skips newer tasks:
  u32_before(cursor->priv, p->scx.dsq_seq) (ext.c:646), in that argument order
  (1.5), then moves the cursor right after the returned task in the direction
  of the walk, so no task is returned twice (1.6). scx_dsq_move uses the same
  comparison, under the same lock, to refuse a task re-enqueued after the
  snapshot (nldsq_cursor_lost_task, ext.c:684; 1.2 and 1.5).
"""

from __future__ import annotations

import clang.cindex as ci

from ..facts import binary_op, children, field_id, strip, unary_op
from .base import INSERT_REQUESTS, Invariant, LockAt, Structural
from .helpers import assigned_from, facts_of, structural, writers

K = ci.CursorKind

DSQ_LOCK = "scx_dispatch_q.lock"
RQ_LOCK = "rq.__lock"

SEQ = "scx_dispatch_q.seq"  # dsq->seq: the DSQ's enqueue counter
DSQ_SEQ = "sched_ext_entity.dsq_seq"  # p->scx.dsq_seq: the task's stamp
PRIV = "scx_dsq_list_node.priv"  # cursor->priv: the snapshot
NODE = "scx_dsq_list_node.node"
STAMP = frozenset({SEQ, DSQ_SEQ})
FILTER = frozenset({PRIV, DSQ_SEQ})
STEP_FN = "nldsq_cursor_next_task"
LOST_FN = "nldsq_cursor_lost_task"
NEW_FN = "bpf_iter_scx_dsq_new"


# ------------------------------------------------------------- AST helpers

def _peel(c: ci.Cursor) -> ci.Cursor:
    """Skip parentheses, implicit and explicit casts."""
    while True:
        c = strip(c)
        if c.kind == K.CSTYLE_CAST_EXPR and children(c):
            c = children(c)[-1]
            continue
        return c


def _text(c: ci.Cursor) -> str:
    return "".join(t.spelling for t in c.get_tokens())


def _member(c: ci.Cursor) -> tuple[str | None, str]:
    """(field, base) of `b->f`, `&b->f` or `*(volatile T *)&(b->f)` (READ/WRITE_ONCE); else (None, "")."""
    c = _peel(c)
    while c.kind == K.UNARY_OPERATOR and unary_op(c)[0] in ("*", "&") and children(c):
        c = _peel(children(c)[0])
    if c.kind == K.MEMBER_REF_EXPR and children(c):
        return field_id(c), _text(children(c)[0])
    return None, ""


def _calls(c: ci.Cursor, name: str) -> list[ci.Cursor]:
    return [x for x in c.walk_preorder() if x.kind == K.CALL_EXPR and x.referenced is not None and x.referenced.spelling == name]


def _args(call: ci.Cursor) -> list[tuple[str | None, str]]:
    return [_member(a) for a in call.get_arguments()]


def _assignments(fn_cursor: ci.Cursor, fld: str) -> list[tuple[ci.Cursor, ci.Cursor, str]]:
    """(assignment, rhs, base of the lhs) for every `b->fld = rhs`, also through WRITE_ONCE."""
    out = []
    for c in fn_cursor.walk_preorder():
        if c.kind == K.BINARY_OPERATOR and binary_op(c) == "=" and len(children(c)) == 2:
            lhs, rhs = children(c)
            f, base = _member(lhs)
            if f == fld:
                out.append((c, _peel(rhs), base))
    return out


def _int(c: ci.Cursor) -> int | None:
    c = _peel(c)
    if c.kind == K.INTEGER_LITERAL:
        try:
            return int(_text(c).rstrip("uUlL"), 0)
        except ValueError:
            return None
    return None


def _loc(s, fn: str, c: ci.Cursor) -> str:
    return f"{fn} {s.program.get(fn).tu.cursor_loc(c).short}"


# ------------------------------------------------------------- structural rules

def _snapshot(s):
    reads = [x for x in facts_of(s, NEW_FN, "read", SEQ)]
    once = [x for x in reads if x.once]
    out = [
        structural(
            "1.3", bool(once) and len(once) == len(reads),
            f"{NEW_FN} {reads[0].loc.short if reads else '?'}",
            "cursor.priv is taken once, with READ_ONCE(dsq->seq) (INIT_DSQ_LIST_CURSOR)",
        ),
        structural(
            "1.3", writers(s, PRIV) == [],
            "all scheduler code",
            "no code assigns cursor->priv afterwards: the snapshot cannot move",
        ),
    ]
    return out


def _user_dsqs_only(s):
    src = assigned_from(s, NEW_FN, "bpf_iter_scx_dsq_kern.dsq")
    calls = {name for name, _ in src if name != "?"}
    where = ", ".join(loc for _, loc in src)
    return [
        structural(
            "1.4", calls == {"find_user_dsq"}, f"{NEW_FN} {where}",
            "the iterator's DSQ comes from find_user_dsq(): never a local DSQ",
        )
    ]


def _skips_newer(s):
    """1.5: the comparison is u32_before(cursor->priv, p->scx.dsq_seq), in that order.

    In nldsq_cursor_next_task it must be the condition of the loop that steps
    with nldsq_next_task (newer tasks are skipped, not returned). In
    nldsq_cursor_lost_task it must make the function return true (a task
    re-enqueued after the snapshot counts as lost). Swapping the arguments
    would skip the old tasks and return the new ones.
    """
    out = []
    step_text = "the step loops past newer tasks: do { p = nldsq_next_task() } while (p && u32_before(cursor->priv, p->scx.dsq_seq))"
    lost_text = "a move refuses a task stamped after the snapshot: if (... || u32_before(cursor->priv, p->scx.dsq_seq) || ...) return true"

    step = s.program.get(STEP_FN)
    if step is None:
        out.append(structural("1.5", False, STEP_FN, f"{STEP_FN} not found: " + step_text))
    else:
        good = []
        for d in (x for x in step.cursor.walk_preorder() if x.kind == K.DO_STMT and len(children(x)) == 2):
            body, cond = children(d)
            if not _calls(body, "nldsq_next_task"):
                continue
            core, neg = _bool_core(cond)
            if neg or core.kind != K.BINARY_OPERATOR or binary_op(core) != "&&" or len(children(core)) != 2:
                continue
            lhs, rhs = children(core)
            l, lneg = _bool_core(lhs)
            r, rneg = _bool_core(rhs)
            if not lneg and l.kind == K.DECL_REF_EXPR and l.spelling == "p" and not rneg and _is_filter(r):
                good.append(r)
        cmp = _calls(step.cursor, "u32_before")
        out.append(structural(
            "1.5", len(good) == 1 and len(cmp) == 1, _loc(s, STEP_FN, (good or cmp or [step.cursor])[0]), step_text,
        ))

    lost = s.program.get(LOST_FN)
    if lost is None:
        out.append(structural("1.5", False, LOST_FN, f"{LOST_FN} not found: " + lost_text))
    else:
        good = []
        for i in (x for x in lost.cursor.walk_preorder() if x.kind == K.IF_STMT and len(children(x)) >= 2):
            cond, then = children(i)[:2]
            if not _returns_true(then):
                continue
            core, neg = _bool_core(cond)
            if neg:
                continue
            good += [o for o in _or_operands(core) if _is_filter(o)]
        cmp = _calls(lost.cursor, "u32_before")
        out.append(structural(
            "1.5", len(good) == 1 and len(cmp) == 1, _loc(s, LOST_FN, (good or cmp or [lost.cursor])[0]), lost_text,
        ))
    return out


def _bool_core(c: ci.Cursor) -> tuple[ci.Cursor, bool]:
    """Strip what does not change a truth value: parentheses, casts, __builtin_expect(x, c)
    (likely/unlikely) and `!!`. Returns (core, negated): a single `!` sets negated."""
    neg = False
    while True:
        c = _peel(c)
        if c.kind == K.CALL_EXPR and c.referenced is not None and c.referenced.spelling == "__builtin_expect":
            args = list(c.get_arguments())
            if args:
                c = args[0]
                continue
        if c.kind == K.UNARY_OPERATOR and unary_op(c)[0] == "!" and children(c):
            neg = not neg
            c = children(c)[0]
            continue
        return c, neg


def _is_filter(c: ci.Cursor) -> bool:
    """c is exactly u32_before(cursor->priv, p->scx.dsq_seq), in that order."""
    return (
        c.kind == K.CALL_EXPR and c.referenced is not None and c.referenced.spelling == "u32_before"
        and _args(c) == [(PRIV, "cursor"), (DSQ_SEQ, "p->scx")]
    )


def _or_operands(c: ci.Cursor) -> list[ci.Cursor]:
    """The un-negated operands of a chain a || b || c (each one alone makes it true)."""
    core, neg = _bool_core(c)
    if neg:
        return []
    if core.kind == K.BINARY_OPERATOR and binary_op(core) == "||" and len(children(core)) == 2:
        return _or_operands(children(core)[0]) + _or_operands(children(core)[1])
    return [core]


def _returns_true(stmt: ci.Cursor) -> bool:
    """stmt is `return true;` (or `return 1;`), possibly inside braces."""
    s = stmt
    while s.kind == K.COMPOUND_STMT and len(children(s)) == 1:
        s = children(s)[0]
    if s.kind != K.RETURN_STMT or len(children(s)) != 1:
        return False
    v = _peel(children(s)[0])
    return _text(v) in ("true", "1")


def _moves_past(s):
    """1.6: after returning p, the cursor is moved next to p in the walk's direction.

    Forward walks (rev == 0) need list_move(&cursor->node, &p->scx.dsq_list.node):
    the cursor goes right after p, so the next step starts after p. Reverse
    walks need list_move_tail(...) on the same arguments: the cursor goes right
    before p. Both branches are checked: if either one is missing or moves
    the wrong node, the next step finds p again (a duplicate) or skips tasks.
    """
    step = s.program.get(STEP_FN).cursor
    right = [(NODE, "cursor"), (NODE, "p->scx.dsq_list")]
    rev_from_flags = any(
        v.kind == K.VAR_DECL and v.spelling == "rev" and "SCX_DSQ_ITER_REV" in _text(v)
        for v in step.walk_preorder()
    )
    found, head, tail = None, [], []
    for i in (x for x in step.walk_preorder() if x.kind == K.IF_STMT and len(children(x)) == 3):
        cond, then, other = children(i)
        if _peel(cond).kind == K.DECL_REF_EXPR and _peel(cond).spelling == "rev":
            found = i
            tail = [c for c in _calls(then, "list_move_tail") if _args(c) == right]
            head = [c for c in _calls(other, "list_move") if _args(c) == right]
            break
    where = _loc(s, STEP_FN, found if found is not None else step)
    return [
        structural("1.6", rev_from_flags and found is not None, where,
                   "the step direction comes from the iterator flags: rev = cursor->flags & SCX_DSQ_ITER_REV"),
        structural("1.6", bool(head), _loc(s, STEP_FN, head[0]) if head else where,
                   "forward walk: list_move(&cursor->node, &p->scx.dsq_list.node) puts the cursor right after p"),
        structural("1.6", bool(tail), _loc(s, STEP_FN, tail[0]) if tail else where,
                   "reverse walk: list_move_tail(&cursor->node, &p->scx.dsq_list.node) puts the cursor right before p"),
    ]


def _stamps_grow(s):
    """1.7: dsq->seq only ever becomes dsq->seq + 1, and p->scx.dsq_seq only ever copies it.

    This is the value half of the stamp: 1.1 proves it is written under the
    right lock, this rule proves what is written. With +1 steps, a task queued
    after the snapshot has a stamp that u32_before() sees as newer (as long as
    fewer than 2^31 enqueues happen during one walk), and one queued before
    has a stamp <= the snapshot.
    """
    out = []
    seq_w = writers(s, SEQ)
    stamps = []  # (fn, offset, base) of the good counter increments
    for fn in sorted({f for f, _ in seq_w}):
        cur = s.program.get(fn).cursor
        assigns = _assignments(cur, SEQ)
        n_facts = len(facts_of(s, fn, "write", SEQ))
        for a, rhs, base in assigns:
            ok = (
                rhs.kind == K.BINARY_OPERATOR and binary_op(rhs) == "+" and len(children(rhs)) == 2
                and _member(children(rhs)[0]) == (SEQ, base) and _int(children(rhs)[1]) == 1
            )
            out.append(structural("1.7", ok, _loc(s, fn, a), "the DSQ counter only grows by one: dsq->seq = dsq->seq + 1"))
            if ok:
                stamps.append((fn, a.extent.start.offset, base))
        if n_facts != len(assigns):  # ++, +=, or a write the pattern does not see
            out.append(structural("1.7", False, fn, f"dsq->seq is written {n_facts} times but only {len(assigns)} are plain assignments"))
    if not seq_w:
        out.append(structural("1.7", False, "all scheduler code", "no write of dsq->seq found: the stamp is missing"))

    task_w = writers(s, DSQ_SEQ)
    for fn in sorted({f for f, _ in task_w}):
        cur = s.program.get(fn).cursor
        assigns = _assignments(cur, DSQ_SEQ)
        n_facts = len(facts_of(s, fn, "write", DSQ_SEQ))
        for a, rhs, _ in assigns:
            f, base = _member(rhs)
            after = any(sfn == fn and off < a.extent.start.offset and sb == base for sfn, off, sb in stamps)
            out.append(structural(
                "1.7", f == SEQ and after, _loc(s, fn, a),
                "the task's stamp is the counter just incremented: p->scx.dsq_seq = dsq->seq",
            ))
        if n_facts != len(assigns):
            out.append(structural("1.7", False, fn, f"p->scx.dsq_seq is written {n_facts} times but only {len(assigns)} are plain assignments"))
    if not task_w:
        out.append(structural("1.7", False, "all scheduler code", "no write of p->scx.dsq_seq found: tasks are never stamped"))
    return out


INV1 = Invariant(
    id="inv1",
    title="DSQ iterator snapshot",
    summary="bpf_iter_scx_dsq returns only tasks queued before the iteration began "
    "(p->scx.dsq_seq <= cursor.priv), each at most once.",
    state=frozenset(
        {("write", f) for f in STAMP} | {("read", f) for f in FILTER}
        | {("read", SEQ)}  # the snapshot (bpf_iter_scx_dsq_new)
    ),
    request_fields=INSERT_REQUESTS,
    rules=[
        LockAt(
            "1.1",
            "Every enqueue stamp (dsq->seq, p->scx.dsq_seq) is written under dsq->lock; "
            "on a local DSQ, under the rq lock that protects it.",
            kinds=("write",),
            fields=STAMP,
            any_of=(DSQ_LOCK,),
            alt={("dispatch_enqueue", "is_local"): ((RQ_LOCK,), "local DSQ, protected by its rq lock (ext.c:1522)")},
        ),
        LockAt(
            "1.2",
            "Every comparison of the snapshot with a stamp (cursor->priv, p->scx.dsq_seq) is done under dsq->lock: "
            "in each iterator step and when a move checks for a lost task.",
            kinds=("read",),
            fields=FILTER,
            any_of=(DSQ_LOCK,),
            fns=frozenset({STEP_FN, LOST_FN}),
        ),
        Structural("1.3", "The snapshot is taken once and never changes.", check=_snapshot),
        Structural("1.4", "The iterator only targets user DSQs.", check=_user_dsqs_only),
        Structural("1.5", "Tasks stamped after the snapshot are skipped by a step and refused by a move.", check=_skips_newer),
        Structural("1.6", "Each step moves the cursor past the returned task, in both walk directions.", check=_moves_past),
        Structural("1.7", "Stamps grow: dsq->seq only becomes dsq->seq + 1, and a task's stamp is that new value.", check=_stamps_grow),
    ],
)
