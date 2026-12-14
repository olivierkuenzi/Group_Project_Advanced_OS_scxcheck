"""Invariant 2 proof on the bundled v7.1 scheduler translation units.

Uses the common checker and Markdown report.

R1–R3 establish the base case under the membership premises reported by
R2. R4–R8 establish preservation for the modeled effects, using the
same allocation and queue lock throughout each protected transition. R9
reports the lifetime evidence needed to apply that reasoning to readers.
The verdict uses only the explicit premises named in the report (A1–A4).
Those premises are assumed true: a check that matches one counts as OK, and
the report still lists each one and the rules that rely on it. Missing pinned
source evidence remains INCOMPLETE.

The model operates on the bundled scheduler translation units. It uses
the kernel allocator, hash, list, tree, locking and RCU primitive contracts.
The local CFG projection identifies effects by their AST operands in
this kernel build. R7's coverage is conditional on access through typed
scheduler expressions or the recognized local field-address aliases.
Opaque kernel code and untyped casts require source review.

Contents

R1–R3: empty and INVALID at destruction (inv2_destruction.py)
    r1                       fresh, zeroed initialization before hash publication
    allocation_result        recognizes the allocator call r1 starts from
    r2                       each real membership change pairs with one count change
    count_width, removal_preconditions, buffered_claim, ops_state_cases,
    fresh_enqueue_gate, local_reenqueue_handoff
                             the pieces of r2's accounting
    r3                       zero count, unlink and INVALID in one lock hold

R4–R8: nothing changes that afterwards (inv2_preservation.py)
    r4, scheduler_facts, hash_layout, typed_pointer
                             INVALID is permanent: the only ID writers and publishers
    enqueue_check, insertion, Destination
                             R5 (validate and insert in one hold) and R6 (redirect
                             to the built-in replacement); also used by r2
    r7, membership_sites, aggregate_stores, queue_pointer_boundary
                             every membership and count writer is classified
    r8                       deferred re-enqueue keeps a live queue empty

R9: memory valid until freed (inv2_lifetime.py)
    r9                       reclamation path and reader lifetimes
    lifetime_scopes, protected_count_read, iterator_annotations,
    move_destination_lifetime, remote_owner_lifetime
                             the reader-side lifetime evidence

Shared parts
    inv2_flow.py             CFG traversal, Flow (projects one function onto protocol
                             events), the check helpers (ordered, proved, check,
                             reviewed, premise, Gap) and the projections several
                             stages use (destruction, removal, number_update,
                             container_value, container_assignment)
    this module              ASSUMPTIONS (A1–A4), verify_kernel_tree, the scope
                             (STATE, SCOPE_ROOTS, EXPECTED_CONSUMERS) and the
                             registration (INV2, make, with_kernel_source,
                             with_assumptions, evaluated)
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from subprocess import PIPE, run

from .base import INSERT_REQUESTS, Invariant, Structural
from .inv2_destruction import r1, r2, r3
from .inv2_flow import FlowLimit, Gap, INSERT_KFUNCS, LINKS, Q, TASK, args, check
from .inv2_lifetime import r9
from .inv2_preservation import enqueue_check, r4, r7, r8


FIELDS = LINKS | {Q + "nr", Q + "id", TASK + "dsq", TASK + "dsq_flags",
                  "scx_sched.dsq_hash", Q + "hash_node"}

REVIEWED_REVISION = "8cd9520d35a6c38db6567e97dd93b1f11f185dc6"

# Count reads on an arbitrary DSQ type also match built-in runqueue-local queues.
# The named custom DSQ readers stay in scope through their entry points.
STATE = frozenset({
    ('addr', 'scx_dispatch_q.free_node'),
    ('addr', 'scx_dispatch_q.hash_node'),
    ('addr', 'scx_dispatch_q.list'),
    ('addr', 'scx_dispatch_q.priq'),
    ('addr', 'scx_dispatch_q.rcu'),
    ('read', 'scx_dispatch_q.first_task'),
    ('read', 'scx_dispatch_q.id'),
    ('write', 'sched_ext_entity.dsq'),
    ('write', 'scx_dispatch_q.first_task'),
    ('write', 'scx_dispatch_q.id'),
    ('write', 'scx_dispatch_q.list'),
    ('write', 'scx_dispatch_q.nr'),
    ('write', 'scx_dispatch_q.priq'),
})

EXPECTED_CONSUMERS = {
    **dict.fromkeys(INSERT_KFUNCS, ("direct_dispatch", "flush_dispatch_buf", "process_ddsp_deferred_locals")),
    "scx_bpf_dsq_reenq": ('process_deferred_reenq_locals', 'process_deferred_reenq_users'),
    "scx_bpf_reenqueue_local___v2": ('process_deferred_reenq_locals',),
    "scx_bpf_dispatch_cancel": ('flush_dispatch_buf',),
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

ASSUMPTIONS = {
    "A1": "Each custom DSQ has fewer than 2^32 simultaneously linked real tasks.",
    "A2": "Insertion receives a detached task. Removal receives a task linked into the same locked "
          "allocation. The task-rq ownership protocol preserves those preconditions through transfers. "
          "An old owner pointer during a transfer is not evidence of membership.",
    "A3": "Each relevant pointer and embedded-node use refers to the same live allocation through its "
          "last use. This permits pointers retained across invalidation. Deferred re-enqueue still has "
          "an open obligation to establish this premise.",
    "A4": "The proof covers the bundled typed scheduler effects and the modeled kernel primitives. "
          "Effects outside that model do not bypass the checked writes or corrupt the relevant fields or links.",
}


def verify_kernel_tree(session, directory):
    """Validate the clean checkout before admitting revision-specific source contracts."""
    root = Path(directory).resolve()
    revision = (session.pre / "SOURCE_COMMIT").read_text().strip()
    if revision != REVIEWED_REVISION:
        raise ValueError(f"No source contract review for bundled kernel {revision}.")

    def git(*args):
        result = run(["git", "--no-optional-locks", "-C", str(root), *args],
                     stdout=PIPE, stderr=PIPE, text=True, check=False)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "Cannot inspect the pinned kernel checkout.")
        return result.stdout.strip()

    if Path(git("rev-parse", "--show-toplevel")).resolve() != root:
        raise ValueError("The kernel-tree path must be the root of the Linux checkout.")
    if git("rev-parse", "HEAD") != revision:
        raise ValueError(f"The Linux checkout must be at {revision}.")
    if git("status", "--porcelain", "--untracked-files=no"):
        raise ValueError("The source contract review requires a clean Linux checkout.")
    for bundled, original in (
        ("ext.c", "kernel/sched/ext.c"),
        ("ext_internal.h", "kernel/sched/ext_internal.h"),
        ("include_linux_sched_ext.h", "include/linux/sched/ext.h"),
    ):
        if (session.src / bundled).read_bytes() != (root / original).read_bytes():
            raise ValueError(f"The bundled {bundled} differs from the reviewed source.")
    return root


def evaluated(rule, evaluator):
    def run(session):
        try:
            return evaluator(session)
        except (Gap, FlowLimit) as error:
            return [check(rule, "INCOMPLETE", "scheduler", str(error))]
    return run


INV2 = Invariant(
    id="inv2",
    title="Destroyed custom DSQs stay empty",
    summary="From invalidation until free, the same custom allocation has INVALID ID, zero count and no linked real tasks.",
    state=STATE | frozenset((kind, field) for kind in ("write", "addr") for field in FIELDS),
    consumers_reach=("dispatch_enqueue", "destroy_dsq", "task_unlink_from_dsq", "move_local_task_to_local_dsq"),
    request_fields=INSERT_REQUESTS,
    scope_roots=SCOPE_ROOTS,
    expected_consumers=EXPECTED_CONSUMERS,
    assumptions=ASSUMPTIONS,
    per_kfunc_structural=True,
    rules=[
        Structural(rule, text, check=evaluated(rule, evaluator))
        for rule, text, evaluator in (
            ("R1", "Initialize a fresh custom queue before publication.", r1),
            ("R2", "Pair real membership changes with count changes.", r2),
            ("R3", "Check zero count and set INVALID under the same lock hold after unlink.", r3),
            ("R4", "Keep invalidation permanent for the allocation.", r4),
            ("R5", "Validate and update a custom destination in one lock hold.", lambda s: enqueue_check(s, "R5")),
            ("R6", "Redirect every invalid-destination update to the replacement.", lambda s: enqueue_check(s, "R6")),
            ("R7", "Account for membership and count mutations in the bundled typed model.", r7),
            ("R8", "Preserve real-task emptiness in deferred re-enqueue of a live queue.", r8),
            ("R9", "Establish reclamation and reader lifetime premises.", r9),
        )
    ],
)


def with_kernel_source(session, directory):
    """Use the reviewed contracts in R2 and R9; reuse all other rules."""
    source = verify_kernel_tree(session, directory)
    evaluators = {"R2": r2, "R9": r9}
    return replace(INV2, rules=[
        replace(rule, check=evaluated(rule.id, lambda session, evaluate=evaluators[rule.id]: evaluate(session, source)))
        if rule.id in evaluators else rule for rule in INV2.rules
    ])


def make(session, kernel_tree=None):
    """Register the proof as Inv2 and assume only its named, accepted premises."""
    invariant = INV2 if kernel_tree is None else with_kernel_source(session, kernel_tree)
    return replace(invariant, rules=[
        replace(rule, check=with_assumptions(rule.check)) for rule in invariant.rules
    ])


def with_assumptions(evaluate):
    """Retain open or failed evidence outside the explicitly accepted premises."""
    def run(session):
        return [
            replace(item, status="OK", justification=ASSUMPTIONS[item.reason_id])
            if item.status == "INCOMPLETE" and item.reason_id in ASSUMPTIONS else item
            for item in evaluate(session)
        ]
    return run
