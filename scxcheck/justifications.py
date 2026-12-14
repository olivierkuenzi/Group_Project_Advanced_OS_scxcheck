"""Manual justifications for paths the analysis cannot rule out by itself.

The lockset analysis is path-insensitive except for a few kinds of tests (see
dataflow.py). When it reports that a lockdep assertion may fail, and a human
has checked that the path leading there is impossible, the reason is written
here, with source citations. The lockdep self-check then shows such a case as
JUSTIFIED, never as a plain pass. The invariant report counts it as passed and
prints the reason with the evidence, so a reader can check our reasoning.

Keep this list short. Every entry is a place where the tool alone is not
enough, and it must be re-checked when the kernel changes.

Key: (function containing the assertion, assertion location, calling function).
"""

from __future__ import annotations

INFEASIBLE: dict[tuple[str, str, str], str] = {
    ("nldsq_next_task", "ext.c:588", "dispatch_enqueue"): (
        "dispatch_enqueue() takes dsq->lock only when the DSQ is not the local DSQ "
        "(`is_local` at ext.c:1522, `if (!is_local)` lock at ext.c:1528-1530). The call at ext.c:1563 is in the "
        "`enq_flags & SCX_ENQ_DSQ_PRIQ` branch, which a local DSQ never reaches: "
        "for built-in DSQs SCX_ENQ_DSQ_PRIQ is cleared at ext.c:1541-1552, and "
        "SCX_DSQ_LOCAL = SCX_DSQ_FLAG_BUILTIN | 2 (include/linux/sched/ext.h:59). "
        "So on every feasible path to this call, dsq->lock is held. Proving this "
        "automatically would need value analysis of dsq->id and enq_flags."
    ),
}


def justify(fn: str, loc: str, via: tuple[str, ...]) -> str | None:
    caller = via[-2] if len(via) >= 2 else ""
    return INFEASIBLE.get((fn, loc, caller))

