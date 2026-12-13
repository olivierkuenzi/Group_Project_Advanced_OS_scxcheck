"""Invariant 3: pi_lock and affinity in the default CPU selection.

The select_cpu kfuncs (scx_bpf_select_cpu_dfl, scx_bpf_select_cpu_and,
__scx_bpf_select_cpu_and) read p->cpus_ptr and p->nr_cpus_allowed; these fields
may only be read with p->pi_lock or p's rq lock held. The returned CPU, when
reported idle, is in p->cpus_ptr.

Mechanism (select_cpu_from_kfunc, ext_idle.c:912-975), three cases:
* inside ops.select_cpu(): try_to_wake_up() holds p->pi_lock;
  scx_kf_arg_task_ok(sch, p) refuses any task other than the one being woken,
  and lockdep_assert_held(&p->pi_lock) confirms it (ext_idle.c:940-943);
* inside another rq-locked op: the held rq must be p's rq,
  task_rq(p) != scx_locked_rq() -> error (ext_idle.c:944-946);
* unlocked (unlocked ops, SYSCALL programs): the kfunc takes p->pi_lock
  itself and unlocks it before returning (ext_idle.c:948, 970).
The kfuncs are registered with KF_RCU, without KF_SLEEPABLE, and not for
TRACING programs where none of these locking assumptions hold.
"""

from __future__ import annotations

from dataclasses import dataclass

import clang.cindex as ci

from ..facts import binary_op, children, field_id, strip
from .base import Analysis, Check, FlagAt, Invariant, LockAt, Lockdep, Rule, Runtime, Structural
from .helpers import facts_of, structural

K = ci.CursorKind

PI_LOCK = "task_struct.pi_lock"
RQ_LOCK = "rq.__lock"
AFFINITY = frozenset({"task_struct.cpus_ptr", "task_struct.nr_cpus_allowed"})
SET = "scx_kfunc_ids_select_cpu"
SELECT_FN = "select_cpu_from_kfunc"


def _is_select_cpu_kfunc(s, kfunc):
    return SET in s.inventory.kfuncs[kfunc].sets


# ------------------------------------------------------- rule 3.5: BTF flags

def _btf_entry_preconditions(s):
    """3.5: select_cpu kfuncs are not TRACING, are KF_RCU, and are not KF_SLEEPABLE."""
    out = []
    for name, k in sorted(s.inventory.kfuncs.items()):
        if SET not in k.sets:
            continue
        not_tracing = "BPF_PROG_TYPE_TRACING" not in k.prog_types
        has_rcu = "KF_RCU" in k.flags
        non_sleepable = "KF_SLEEPABLE" not in k.flags
        progs = ", ".join(t.replace("BPF_PROG_TYPE_", "") for t in k.prog_types)
        flags = ", ".join(k.flags) or "none"
        out.append(
            structural(
                "3.5",
                not_tracing and has_rcu and non_sleepable,
                name,
                f"progs=[{progs}] (not TRACING), flags=[{flags}] (KF_RCU, non-sleepable)",
            )
        )
    return out


# -------------------------------------------- rule 3.6: balance & no re-lock

@dataclass
class LockDiscipline(Rule):
    """3.6: every select_cpu kfunc preserves locks on exit and never double-locks p->pi_lock."""

    lock: str = PI_LOCK

    def evaluate(self, an: Analysis) -> list[Check]:
        from ..dataflow import check_balance

        out: list[Check] = []

        # 1. Exit lockset must match entry lockset (catches leaked p->pi_lock).
        for ctx, h in check_balance(an.result):
            held = tuple(sorted(c for c, n in h if n > 0))
            out.append(Check(
                self.id, "FAIL", an.root,
                "exit lockset differs from entry lockset (leaked or mismatched lock)",
                ctx, held, origin=an.origin, origin_kind=an.origin_kind,
                consumer=an.consumer, entry_locks=an.entry_locks,
            ))

        # 2. Never unlock a lock that is not held.
        for anom in an.result.anomalies:
            out.append(Check(
                self.id, "FAIL", f"{anom.fn} {anom.loc}", f"unlock anomaly: {anom.what}",
                anom.ctx, origin=an.origin, origin_kind=an.origin_kind,
                consumer=an.consumer, entry_locks=an.entry_locks,
            ))

        # 3. Never acquire p->pi_lock twice on the same path (self-deadlock in ops.select_cpu).
        for (fn, idx), states in sorted(an.result.seen_full.items()):
            f = an.la.model(fn).facts[idx]
            for ctx, h, _ in sorted(states, key=repr):
                if dict(h).get(self.lock, 0) > 1:
                    out.append(self._check(
                        an, fn, idx, f, ctx, h, False,
                        f"{self.lock} held more than once (self-deadlock)",
                        requirements=(self.lock,),
                    ))

        if not out:
            out.append(Check(
                self.id, "OK", an.root,
                f"preserves entry lockset on all exits, no unlock anomalies, and never double-acquires {self.lock}",
                origin=an.origin, origin_kind=an.origin_kind,
                consumer=an.consumer, entry_locks=an.entry_locks,
            ))
        return out


# ----------------------------------------- rule 3.7: AST binding to param `p`

def _calls(root: ci.Cursor, name: str) -> list[ci.Cursor]:
    return [
        c for c in root.walk_preorder()
        if c.kind == K.CALL_EXPR and c.referenced is not None and c.referenced.spelling == name
    ]


def _is_param(expr: ci.Cursor, param: str) -> bool:
    e = strip(expr)
    return e.kind == K.DECL_REF_EXPR and e.spelling == param


def _has_param_pi_lock(expr: ci.Cursor, param: str) -> bool:
    """Does expr reference `<param>->pi_lock` (e.g. `&p->pi_lock` or `&(&p->pi_lock)->dep_map`)?"""
    for c in expr.walk_preorder():
        if c.kind == K.MEMBER_REF_EXPR and field_id(c) == PI_LOCK:
            kids = children(c)
            if kids and _is_param(kids[0], param):
                return True
    return False


def _select_cpu_bindings(s):
    """3.7: all three locking cases in select_cpu_from_kfunc bind to parameter `p`,
    and prev_cpu is validated with ops_cpu_valid() before reading affinity.
    """
    fn = s.program.get(SELECT_FN)
    if fn is None:
        return [structural("3.7", False, SELECT_FN, f"{SELECT_FN}() not found")]

    params = [c.spelling for c in children(fn.cursor) if c.kind == K.PARM_DECL]
    task_p = params[1] if len(params) > 1 else "p"
    cpu_p = params[2] if len(params) > 2 else "prev_cpu"

    def loc(c: ci.Cursor) -> str:
        return f"{SELECT_FN} {fn.tu.cursor_loc(c).short}"

    out: list[Check] = []

    # Case 1 (ops.select_cpu): scx_kf_arg_task_ok(sch, p) + lockdep_assert_held(&p->pi_lock)
    arg_ok_calls = _calls(fn.cursor, "scx_kf_arg_task_ok")
    arg_ok_match = [c for c in arg_ok_calls if len(list(c.get_arguments())) >= 2 and _is_param(list(c.get_arguments())[1], task_p)]
    out.append(structural(
        "3.7", bool(arg_ok_match),
        loc(arg_ok_match[0]) if arg_ok_match else SELECT_FN,
        f"case 1 checks scx_kf_arg_task_ok(..., {task_p}) on parameter `{task_p}`",
    ))

    assert_calls = _calls(fn.cursor, "lock_is_held")
    assert_match = [c for c in assert_calls if list(c.get_arguments()) and _has_param_pi_lock(list(c.get_arguments())[0], task_p)]
    out.append(structural(
        "3.7", bool(assert_match),
        loc(assert_match[0]) if assert_match else SELECT_FN,
        f"case 1 asserts lockdep_assert_held(&{task_p}->pi_lock)",
    ))

    # Case 2 (rq-locked op): task_rq(p) != scx_locked_rq() compares task_cpu(p)'s rq
    rq_cmp = None
    for c in fn.cursor.walk_preorder():
        if c.kind == K.BINARY_OPERATOR and binary_op(c) in ("!=", "=="):
            kids = children(c)
            if len(kids) == 2 and _calls(c, "scx_locked_rq"):
                tcpu = _calls(c, "task_cpu")
                if any(list(tc.get_arguments()) and _is_param(list(tc.get_arguments())[0], task_p) for tc in tcpu):
                    rq_cmp = c
                    break
    out.append(structural(
        "3.7", rq_cmp is not None,
        loc(rq_cmp) if rq_cmp is not None else SELECT_FN,
        f"case 2 compares task_rq({task_p}) against scx_locked_rq()",
    ))

    # Case 3 (unlocked / syscall): lock and unlock &p->pi_lock on the same parameter `p`
    lock_calls = _calls(fn.cursor, "_raw_spin_lock_irqsave")
    lock_match = [c for c in lock_calls if list(c.get_arguments()) and _has_param_pi_lock(list(c.get_arguments())[0], task_p)]
    out.append(structural(
        "3.7", bool(lock_match),
        loc(lock_match[0]) if lock_match else SELECT_FN,
        f"case 3 acquires &{task_p}->pi_lock on parameter `{task_p}`",
    ))

    unlock_calls = _calls(fn.cursor, "_raw_spin_unlock_irqrestore")
    unlock_match = [c for c in unlock_calls if list(c.get_arguments()) and _has_param_pi_lock(list(c.get_arguments())[0], task_p)]
    out.append(structural(
        "3.7", bool(unlock_match),
        loc(unlock_match[0]) if unlock_match else SELECT_FN,
        f"case 3 releases &{task_p}->pi_lock on parameter `{task_p}`",
    ))

    # Entry guard: ops_cpu_valid(sch, prev_cpu, ...) runs before any affinity read
    valid_calls = [
        c for c in _calls(fn.cursor, "ops_cpu_valid")
        if len(list(c.get_arguments())) >= 2 and _is_param(list(c.get_arguments())[1], cpu_p)
    ]
    affinity_reads = [x for x in facts_of(s, SELECT_FN, "read") if x.target in AFFINITY]
    first_read = min((x.offset for x in affinity_reads), default=float("inf"))
    valid_before = [c for c in valid_calls if c.extent.start.offset < first_read]
    out.append(structural(
        "3.7", bool(valid_before),
        loc(valid_before[0]) if valid_before else SELECT_FN,
        f"validates `{cpu_p}` via ops_cpu_valid() before reading affinity",
    ))

    return out


# -------------------------------------------------------------- Invariant 3

INV3 = Invariant(
    id="inv3",
    title="pi_lock and affinity in default CPU selection",
    summary="p->cpus_ptr / p->nr_cpus_allowed are read only with p->pi_lock or p's rq lock held, "
    "and only for the task the held lock covers.",
    state=frozenset({("read", f) for f in AFFINITY}),
    # The invariant is about the kfunc's own reads; kernel code that later runs
    # because of a kfunc request reads affinity under its own, unrelated rules.
    follow_deferred=False,
    rules=[
        LockAt(
            "3.1",
            "Every read of p->cpus_ptr / p->nr_cpus_allowed holds p->pi_lock or an rq lock.",
            kinds=("read",),
            fields=AFFINITY,
            any_of=(PI_LOCK, RQ_LOCK),
        ),
        FlagAt(
            "3.2",
            "When the lock is inherited from the caller, the kfunc first checks that it covers p "
            "before reading affinity or calling scx_select_cpu_dfl(): "
            "scx_kf_arg_task_ok(p) in ops.select_cpu(), task_rq(p) == scx_locked_rq() in rq-locked ops.",
            kinds=("read", "call"),
            fields=AFFINITY | {"scx_select_cpu_dfl"},
            fns=frozenset({SELECT_FN}),
            require={"select_cpu": "$ret:scx_kf_arg_task_ok", "rq_locked": "$eq:locked_rq"},
            meaning={
                "$ret:scx_kf_arg_task_ok": "scx_kf_arg_task_ok(p) returned true",
                "$eq:locked_rq": "task_rq(p) == scx_locked_rq()",
            },
        ),
        Lockdep(
            "3.3",
            "Every lockdep requirement involving p->pi_lock on the kfunc's paths is met.",
            lock=PI_LOCK,
            applies=_is_select_cpu_kfunc,
        ),
        Runtime(
            "3.4",
            "When the returned CPU is reported idle, it is in p->cpus_ptr (a value property: checked at run time).",
            test="tests/runtime/p7_select_cpu_affinity",
            applies=_is_select_cpu_kfunc,
        ),
        Structural(
            "3.5",
            "The select_cpu kfuncs are not callable from TRACING programs, are KF_RCU, and are non-sleepable.",
            check=_btf_entry_preconditions,
            applies=_is_select_cpu_kfunc,
        ),
        LockDiscipline(
            "3.6",
            "The select_cpu kfuncs preserve entry locks on all exit paths, have no unlock anomalies, "
            "and never acquire p->pi_lock twice (no self-deadlock).",
            lock=PI_LOCK,
            applies=_is_select_cpu_kfunc,
        ),
        Structural(
            "3.7",
            "All three locking cases in select_cpu_from_kfunc bind to parameter `p`, "
            "and prev_cpu is checked with ops_cpu_valid() before reading affinity.",
            check=_select_cpu_bindings,
            applies=_is_select_cpu_kfunc,
        ),
    ],
)
