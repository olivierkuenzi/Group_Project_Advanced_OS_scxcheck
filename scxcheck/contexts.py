"""Execution contexts: which locks are held when a kfunc starts running.

A kfunc is called by BPF code, which is itself called by the kernel. The locks
the kernel holds at that moment depend on *which* BPF program calls the kfunc:

* a sched_ext callback ("op") is invoked by the kernel through the macros
  SCX_CALL_OP*(sch, op, locked_rq, ...) (ext.c:474-545). When `locked_rq` is
  not NULL, update_locked_rq() asserts that this rq is locked
  (lockdep_assert_rq_held, ext.c:465) and records it in scx_locked_rq_state, so
  the op runs with an rq lock held. With NULL, no rq lock is held.
* ops.select_cpu() is the exception (ext.c:511, 3338-3340): it is called with
  locked_rq == NULL, but from try_to_wake_up(), which holds the task's
  pi_lock, and with this_rq()->scx.in_select_cpu set to true around the call.
* BPF_PROG_TYPE_SYSCALL programs run from the bpf() syscall: no scheduler lock.
* BPF_PROG_TYPE_TRACING programs can run almost anywhere; we cannot know which
  locks are held, so for "must be held" questions we assume none.

The op -> rq-lock part is parsed from the source (every SCX_CALL_OP* site);
the select_cpu and program-type rules are written here, with the citation.

A context also fixes the value of two run-time tests the kernel uses to find
out where it is (used by the dataflow to prune impossible branches):
  this_rq()->scx.in_select_cpu   true only inside ops.select_cpu()
  scx_locked_rq()                non-NULL only when an rq lock is held by the caller
  this_rq()->scx.flags & SCX_RQ_IN_BALANCE
                                 set only inside balance_one(), which holds this
                                 CPU's rq lock (and runs ops.dispatch)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

RQ_LOCK = "rq.__lock"
PI_LOCK = "task_struct.pi_lock"

# predicate names used by the dataflow (see dataflow.PREDICATES)
P_IN_SELECT_CPU = "in_select_cpu"
P_LOCKED_RQ = "locked_rq"
P_IN_BALANCE = "in_balance"


@dataclass(frozen=True)
class Context:
    name: str  # "select_cpu", "rq_locked", "unlocked", "syscall", "tracing"
    held: tuple[str, ...]  # lock classes held on entry
    preds: tuple[tuple[str, bool | None], ...]  # known values of run-time tests
    why: str = ""

    def pred(self, name: str) -> bool | None:
        return dict(self.preds).get(name)


SELECT_CPU = Context(
    "select_cpu",
    (PI_LOCK,),
    ((P_IN_SELECT_CPU, True), (P_LOCKED_RQ, False), (P_IN_BALANCE, False)),
    "ops.select_cpu(): try_to_wake_up() holds p->pi_lock; SCX_CALL_OP_TASK_RET(sch, select_cpu, NULL, ...) "
    "with scx.in_select_cpu = true (ext.c:511, 3338-3340)",
)
RQ_LOCKED = Context(
    "rq_locked",
    (RQ_LOCK,),
    ((P_IN_SELECT_CPU, False), (P_LOCKED_RQ, True), (P_IN_BALANCE, None)),
    "SCX_CALL_OP*(sch, op, rq, ...): update_locked_rq() asserts the rq lock (ext.c:458-468)",
)
UNLOCKED = Context(
    "unlocked",
    (),
    ((P_IN_SELECT_CPU, False), (P_LOCKED_RQ, False), (P_IN_BALANCE, False)),
    "SCX_CALL_OP*(sch, op, NULL, ...): no rq lock",
)
SYSCALL = Context(
    "syscall",
    (),
    ((P_IN_SELECT_CPU, False), (P_LOCKED_RQ, False), (P_IN_BALANCE, False)),
    "BPF_PROG_TYPE_SYSCALL: bpf() syscall",
)
TRACING = Context(
    "tracing",
    (),
    ((P_IN_SELECT_CPU, None), (P_LOCKED_RQ, None), (P_IN_BALANCE, None)),
    "BPF_PROG_TYPE_TRACING: unknown context",
)
ALL = {c.name: c for c in (SELECT_CPU, RQ_LOCKED, UNLOCKED, SYSCALL, TRACING)}


@dataclass
class OpSites:
    """For each sched_ext op: the SCX_CALL_OP* sites and their locked_rq argument."""

    sites: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # op -> [(loc, locked_rq)]

    def context_names(self, op: str) -> set[str]:
        if op == "select_cpu":
            return {"select_cpu"}
        if op not in self.sites:
            raise ValueError(
                f"no SCX_CALL_OP* site found for ops.{op}: the kernel calls it some other way; "
                "add its context by hand in contexts.py, with a citation"
            )
        return {"unlocked" if arg == "NULL" else "rq_locked" for _, arg in self.sites[op]}


# SCX_CALL_OP*(<sch>, <op>, <locked_rq>, ...) or SCX_CALL_OP_RET(<sch>, <op>, <locked_rq>);
# the first argument is usually `sch` but can be e.g. `parent` (ext.c:5894)
CALL_OP = re.compile(
    r"\bSCX_CALL_OP(?:_TASK|_2TASKS)?(?:_RET)?\(\s*[^,()]+\s*,\s*(\w+)\s*,\s*((?:[^,()]|\([^()]*\))+?)\s*[,)]"
)


def parse_op_sites(src_dir: str | Path) -> OpSites:
    out = OpSites()
    for fname in ("ext.c", "ext_idle.c"):
        text = (Path(src_dir) / fname).read_text()
        for m in CALL_OP.finditer(text):  # on the whole text: some calls span two lines
            line_start = text.rfind("\n", 0, m.start()) + 1
            line_end = text.find("\n", m.start())
            line = text[line_start:line_end]
            if line.lstrip().startswith("#define") or line.rstrip().endswith("\\"):
                continue  # inside a macro definition: `op` is a macro parameter
            n = text.count("\n", 0, m.start()) + 1
            out.sites.setdefault(m.group(1), []).append((f"{fname}:{n}", m.group(2).strip()))
    return out


def kfunc_contexts(kfunc, sites: OpSites, all_ops: list[str]) -> dict[str, list[str]]:
    """Contexts a kfunc can run in -> the ops / program types that lead there."""
    out: dict[str, list[str]] = {}
    if "BPF_PROG_TYPE_STRUCT_OPS" in kfunc.prog_types:
        ops = all_ops if kfunc.struct_ops_ops == "all" else kfunc.struct_ops_ops
        for op in ops:
            for name in sorted(sites.context_names(op)):
                out.setdefault(name, []).append(op)
    if "BPF_PROG_TYPE_SYSCALL" in kfunc.prog_types:
        out.setdefault("syscall", []).append("SYSCALL prog")
    if "BPF_PROG_TYPE_TRACING" in kfunc.prog_types:
        out.setdefault("tracing", []).append("TRACING prog")
    return out
