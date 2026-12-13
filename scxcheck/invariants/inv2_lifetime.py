"""Inv2 lifetime, R9: the queue memory stays valid until it is freed.

R9 follows invalidation through the IRQ free list and RCU callback, and
collects the reader-side evidence that each pointer use ends before reclamation.
The deferred re-enqueue reader remains the open A3 premise.
"""

from __future__ import annotations

from ..facts import K
from .inv2_flow import (
    Flow, Gap, Q, args, assignment, check, code, container_assignment, container_value,
    destruction, function, no_branch, ordered, premise, proved, reviewed, where,
)
from .inv2_preservation import scheduler_facts


def protected_count_read(session):
    flow = Flow(session, "scx_bpf_dsq_nr_queued")
    flow.calls("__preempt_count_add", ("1",), "disable")
    flow.calls("__preempt_count_dec_and_test", (), "enable")
    flow.statements("dsq = find_user_dsq ( sch , dsq_id )", "lookup")
    flow.stable("dsq")
    for fact in flow.facts:
        if fact.kind == "read" and fact.target == Q + "nr" and code(fact.node) == "dsq -> nr":
            flow.event(fact.node, "read")

    def step(disabled, label):
        if label == "disable":
            return True, None if not disabled else "Unexpected nested preemption disable."
        if label == "enable":
            return False, None if disabled else "Preemption may be enabled without entering the section."
        if label in {"lookup", "read"} and not disabled:
            return disabled, "Count lookup or use is outside its preemption-disabled read-side region."
        if label == "exit" and disabled:
            return disabled, "The count query can exit without restoring preemption."
        return disabled, None

    return proved("R9", flow.run("R9", False, step, no_branch, {"disable", "lookup", "read", "enable"}),
                  flow.fn, "The count query keeps preemption disabled from lookup through its last custom DSQ read.")


def iterator_annotations(session, source=None):
    required = {
        "bpf_iter_scx_dsq_new": {"KF_ITER_NEW", "KF_RCU_PROTECTED"},
        "bpf_iter_scx_dsq_next": {"KF_ITER_NEXT"},
        "bpf_iter_scx_dsq_destroy": {"KF_ITER_DESTROY"},
        "scx_bpf_dsq_peek": {"KF_RCU_PROTECTED"},
    }
    out = []
    for name, flags in required.items():
        item = session.inventory.kfuncs.get(name)
        present = item is not None and flags <= set(item.flags)
        out.append(check("R9", "OK" if present else "INCOMPLETE", name,
                         "Observed verifier-facing annotations " + ", ".join(sorted(flags)) + "."
                         if present else "Missing verifier-facing annotations " + ", ".join(sorted(flags)) + "."))
    if source is None:
        out.append(check("R9", "INCOMPLETE", "peek and retained BPF iterator pointers",
                         "Supply the audited source checkout to connect kfunc annotations to verifier and runtime protection."))
    else:
        for name in ("scx_bpf_dsq_move", "scx_bpf_dsq_move_vtime"):
            fn = function(session, name)
            parameters = list(fn.cursor.get_arguments())
            if not parameters or parameters[0].spelling != "it__iter":
                out.append(check("R9", "INCOMPLETE", where(fn), "Cannot bind the move argument to the verifier's iterator parameter check."))
        out.extend([
            reviewed("R9", "kernel/bpf/verifier.c:17626,13149; kernel/bpf/trampoline.c:1272–1290",
                     "The verifier rejects an unprotected KF_RCU_PROTECTED constructor or peek call. "
                     "DSQ kfuncs are outside the BPF spinlock call allowlist. Sleepable execution needs "
                     "explicit BPF RCU protection and non-sleepable struct_ops is bracketed by trampoline RCU."),
            reviewed("R9", "kernel/bpf/verifier.c:946–972,1034–1065,13110–13127",
                     "The constructor marks protected iterator slots MEM_RCU. The last explicit RCU "
                     "unlock marks those STACK_ITER slots untrusted. The common iterator argument "
                     "validator rejects them, including next, destroy and __iter move arguments."),
        ])
    return out


def move_destination_lifetime(session):
    flow = Flow(session, "scx_dsq_move")
    flow.statements("flags = arch_local_irq_save ( )", "save IRQ")
    if not flow.statements("dst_dsq = find_dsq_for_dispatch ( sch , this_rq , dsq_id , task_cpu ( p ) )", "lookup"):
        raise Gap("Cannot bind the iterator move destination lookup to dst_dsq.")
    flow.calls("move_task_between_dsqs", ("sch", "p", "enq_flags", "src_dsq", "dst_dsq"), "last destination use")
    flow.calls("raw_spin_rq_unlock_irqrestore", ("locked_rq", "flags"), "restore IRQ")
    flow.statements("in_balance = this_rq -> scx . flags & SCX_RQ_IN_BALANCE", "read balance")
    flow.stable("dst_dsq", "flags", "in_balance")
    flow.condition("in_balance", "balance")
    for fact in flow.facts:
        if fact.kind == "call" and fact.target in {"arch_local_irq_restore", "arch_local_irq_enable",
                                                   "_raw_spin_unlock_irq", "raw_spin_rq_unlock_irq"}:
            flow.event(fact.node, "restore IRQ")

    def step(state, label):
        disabled, balance, looked_up = state
        if label == "save IRQ":
            return (True, balance, looked_up), None
        if label == "restore IRQ":
            return (False, balance, looked_up), None if disabled else "IRQ restore has no matching disable."
        if label == "lookup":
            return (disabled, balance, True), None if disabled else "Destination lookup runs with IRQs unprotected."
        if label == "last destination use" and not (disabled and looked_up):
            return state, "The move can use its destination without a protected lookup-to-use interval."
        if label == "exit" and disabled and not balance:
            return state, "The move can return without restoring IRQs outside balance."
        return state, None

    def branch(state, _label, truth):
        disabled, balance, looked_up = state
        if balance is not None and balance != truth:
            return None, None
        return (disabled, truth, looked_up), None

    return proved("R9", flow.run("R9", (False, None, False), step, branch,
                                  {"save IRQ", "lookup", "last destination use", "restore IRQ", "balance"}),
                  flow.fn, "Iterator move protects its destination lookup and move call with local IRQ disable. The source is a retained iterator pointer.")


def remote_owner_lifetime(session):
    """Bind the old custom owner to the RCU-protected consumption route."""
    sources = {
        "consume_global_dsq": ("sch", "rq", "& sch -> pnode [ node ] -> global_dsq", "0"),
        "scx_dispatch_sched": ("sch", "rq", "bypass_dsq ( sch , cpu )", "0"),
        "scx_bpf_dsq_move_to_local___v2": ("sch", "dspc -> rq", "dsq", "enq_flags"),
    }
    transfer = set()
    seen_sources = set()
    gaps = []
    for fn, facts in scheduler_facts(session):
        for fact in facts:
            if fact.kind != "call":
                continue
            if fact.target == "consume_dispatch_q":
                seen_sources.add(fn.name)
                if args(fact.node) != sources.get(fn.name):
                    gaps.append(check("R9", "INCOMPLETE", where(fn, fact.node),
                                      "A source queue can enter remote consumption outside the reviewed lifetime contracts."))
            if fact.target in {"consume_remote_task", "unlink_dsq_and_lock_src_rq"}:
                transfer.add((fn.name, fact.target))
    if seen_sources != set(sources) or transfer != {
        ("consume_dispatch_q", "consume_remote_task"),
        ("consume_remote_task", "unlink_dsq_and_lock_src_rq"),
    }:
        gaps.append(check("R9", "INCOMPLETE", "remote consumption",
                          "The remote source-owner handoff graph differs from the reviewed routes."))
    if gaps:
        return gaps
    return [reviewed("R9", "kernel/sched/ext.c:2406–2444,8520–8547; kernel/sched/core.c:2209–2224",
                     "The only custom source of remote consumption comes from move-to-local's explicit "
                     "RCU region. The transfer retains that region while waiting for the source task rq. "
                     "With R2's ownership and same-task rq contract, either the transfer deactivates the "
                     "task and clears the old owner, or the competing dequeuer clears it under that rq. "
                     "This bridges a dequeuer's protected read of the old owner after the last unlink. "
                     "The conclusion depends on the remaining R2 ownership obligation.")]


def lifetime_scopes(session):
    """Record the source of the reader coverage obligations."""
    move = Flow(session, "scx_bpf_dsq_move_to_local___v2")
    guards = [f for f in move.facts if f.kind == "guard" and f.target == "rcu"]
    lookups = [f for f in move.facts if f.kind == "call" and f.target == "find_user_dsq"]
    out = []
    consumers = [f for f in move.facts if f.kind == "call" and f.target == "consume_dispatch_q"
                 and args(f.node) == ("sch", "dspc -> rq", "dsq", "enq_flags")]
    if (len(guards) == len(lookups) == len(consumers) == 1
            and guards[0].end < lookups[0].offset < consumers[0].end
            < guards[0].extra["scope_end_offset"]):
        out.append(check("R9", "OK", where(move.fn, lookups[0].node),
                         "The move-to-local lookup and consumption call are inside the same explicit RCU guard."))
    else:
        out.append(check("R9", "INCOMPLETE", where(move.fn), "Cannot locate the move-to-local lookup and consumption inside the same RCU guard."))

    producer = Flow(session, "scx_bpf_dsq_reenq")
    preempt = [f for f in producer.facts if f.kind == "guard" and f.target == "preempt"]
    dispatch_lookup = [f for f in producer.facts if f.kind == "call" and f.target == "find_dsq_for_dispatch"]
    register = [f for f in producer.facts if f.kind == "call" and f.target == "schedule_dsq_reenq"
                and args(f.node) == ("sch", "dsq", "reenq_flags", "scx_locked_rq ( )")]
    if (len(preempt) == len(dispatch_lookup) == len(register) == 1
            and preempt[0].end < dispatch_lookup[0].offset < register[0].offset
            < preempt[0].extra["scope_end_offset"]):
        out.append(check("R9", "OK", where(producer.fn, register[0].node),
                         "The producer's preemption guard spans the lookup and registration of the deferred request."))
    else:
        out.append(check("R9", "INCOMPLETE", where(producer.fn), "Cannot establish the producer's lookup and registration scope."))

    drain = Flow(session, "process_deferred_reenq_users")
    guard = [f for f in drain.facts if f.kind == "guard" and f.target == "scx_rq.deferred_reenq_lock"]
    detach = [f for f in drain.facts if f.kind == "call" and f.target == "list_del_init"
              and args(f.node) == ("& dru -> node",)]
    use = [f for f in drain.facts if f.kind == "call" and f.target == "reenq_user"
           and args(f.node) == ("rq", "dsq", "reenq_flags")]
    capture = [f for f in drain.facts if f.kind == "read" and f.target == "scx_dsq_pcpu.dsq"]
    if (len(guard) == len(detach) == len(use) == len(capture) == 1
            and guard[0].end < capture[0].offset < detach[0].offset
            < guard[0].extra["scope_end_offset"] < use[0].offset):
        out.append(check("R9", "OK", where(drain.fn, use[0].node),
                         "The pop captures the DSQ under the pending-list guard. reenq_user uses it outside that guard."))
    else:
        out.append(check("R9", "INCOMPLETE", where(drain.fn), "Cannot account for the pop and last-use scopes."))
    cleanup = Flow(session, "exit_dsq")
    guard = [f for f in cleanup.facts if f.kind == "guard" and f.target == "scx_rq.deferred_reenq_lock"]
    detach = [f for f in cleanup.facts if f.kind == "call" and f.target == "list_del_init"
              and args(f.node) == ("& dru -> node",)]
    release = [f for f in cleanup.facts if f.kind == "call" and f.target == "free_percpu"
               and args(f.node) == ("dsq -> pcpu",)]
    if (len(guard) == len(detach) == len(release) == 1
            and guard[0].end < detach[0].offset < guard[0].extra["scope_end_offset"] < release[0].offset):
        out.append(check("R9", "OK", where(cleanup.fn, release[0].node),
                         "Pending-node cleanup is guarded and precedes release of the per-CPU backing storage."))
    else:
        out.append(check("R9", "INCOMPLETE", where(cleanup.fn), "Cannot account for the pending-node cleanup scope."))
    return out


def r9(session, source=None):
    callback = Flow(session, "free_dsq_rcufn")
    container_assignment(callback, "dsq", "rcu", "struct scx_dispatch_q", "rcu", "recover")
    callback.calls("exit_dsq", ("dsq",), "cleanup")
    callback.calls("kfree", ("dsq",), "free")
    callback.stable("dsq")
    out = ordered(callback, "R9", ("recover", "cleanup", "free"),
                  "The RCU callback cleans up and frees the DSQ containing its RCU head.")

    worker = Flow(session, "free_dsq_irq_workfn")
    worker.statements("struct llist_node * to_free = llist_del_all ( & dsqs_to_free ) ;", "detach")
    worker.calls("call_rcu", ("& dsq -> rcu", "free_dsq_rcufn"), "register")
    container_assignment(worker, "dsq", "to_free", "typeof ( * dsq )", "free_node", "recover first")
    worker.statements("dsq = tmp_dsq", "advance")
    # The loop test saves the successor before the callback is registered.
    successors = [pair for node in worker.cfg.nodes if node.kind == "cond"
                  for expr in node.cursor.walk_preorder() if (pair := assignment(expr))
                  and pair[0].kind == K.DECL_REF_EXPR and pair[0].spelling == "tmp_dsq"]
    if len(successors) != 1 or not container_value(
        successors[0][1], "dsq -> free_node . next", "typeof ( * tmp_dsq )", "free_node"
    ):
        raise Gap("Cannot identify the next DSQ in the detached reclamation list.")
    worker.stable("dsq", "to_free")

    def register(stage, label):
        if label == "detach":
            return 1, None
        if label == "recover first":
            return 2, None if stage == 1 else "Reclamation must use the detached free list."
        if label in {"register", "advance"} and stage != 2:
            return stage, "RCU registration requires an item of the detached free list."
        return stage, None

    out += proved("R9", worker.run("R9", 0, register, no_branch, {"detach", "recover first", "register", "advance"}),
                  worker.fn, "The worker starts from the detached free list and registers the embedded per-queue RCU head.")

    destroy = destruction(session)
    destroy.condition("llist_add ( & dsq -> free_node , & dsqs_to_free )", "free-list")
    destroy.calls("irq_work_queue", ("& free_dsq_irq_work",), "queue work")
    destroy.calls("rcu_read_lock", (), "rcu enter")
    destroy.calls("rcu_read_unlock", (), "rcu exit")

    def life_step(state, label):
        rcu, invalidated, linked = state
        if label == "rcu enter":
            rcu = True
        elif label == "rcu exit":
            rcu = False
        elif label in {"lookup", "lock", "unlock", "invalidate"} and not rcu:
            return state, "Destroy uses the looked-up queue outside its explicit RCU read section."
        if label == "invalidate":
            invalidated = True
        if label == "queue work" and not linked:
            return (rcu, invalidated, linked), "IRQ handoff lacks prior free-list registration."
        if label == "exit" and (invalidated and not linked):
            return (rcu, invalidated, linked), "Invalidation can exit without registering for reclamation."
        return (rcu, invalidated, linked), None

    def life_branch(state, label, _truth):
        if label == "free-list":
            return (state[0], state[1], True), None if state[1] else "Free-list registration can precede invalidation."
        return state, None

    out += proved("R9", destroy.run("R9", (False, False, False), life_step, life_branch,
                                    {"lookup", "invalidate", "free-list", "queue work", "rcu enter", "rcu exit"}),
                  destroy.fn, "Invalidation hands the queue to the IRQ free list. Destroy itself spans lookup through final unlock with RCU.")
    out += protected_count_read(session)
    out += iterator_annotations(session, source)
    out += lifetime_scopes(session)
    out += move_destination_lifetime(session)
    if source is None:
        out.append(check("R9", "INCOMPLETE", "direct and buffered dispatch",
                         "The inherited runqueue and scheduler entry contracts are reviewed with --kernel-tree."))
    else:
        out.extend([
            reviewed("R9", "kernel/sched/core.c:644–669,2153–2175; kernel/sched/ext.c:1818–1869",
                     "The direct-dispatch route inherits the task runqueue lock, which disables "
                     "preemption, and keeps that protection through custom destination lookup and insertion. "
                     "The deferred-local branch handles a built-in destination."),
            reviewed("R9", "kernel/sched/core.c:7043; kernel/sched/ext.c:2848,8530,8668–8691",
                     "The balance route enters dispatch with IRQs disabled. The other buffered-flush "
                     "entry is move-to-local inside its explicit RCU guard. Nested sub-dispatch supplies "
                     "its own RCU guard. A runqueue lock switch in the flush does not end these regions."),

            reviewed("R9", "kernel/sched/core.c:3705–3738,7192–7194; kernel/sched/ext.c:1176–1213",
                     "The wakeup hook is called from task activation and the normal balance callback "
                     "runs before the scheduler's IRQ-restoring unlock. This supplies a read-side region "
                     "when the request and drain belong to that same protected activation. Pending-list "
                     "coalescing alone does not associate an arbitrary request with that activation."),
            reviewed("R9", "kernel/irq_work.c:76–158,210–242; arch/arm64/kernel/smp.c:857–861,991–993",
                     "The same-CPU IRQ-work path puts hard work on raised_list and requests IPI_IRQ_WORK. "
                     "The ARM64 handler drains the list with IRQs disabled. Queuing publishes work; it "
                     "does not synchronously enter the consumer or take a reference on the DSQ."),
            reviewed("R9", "kernel/rcu/tree.c:3193–3230; kernel/rcu/tree_plugin.h:306–369",
                     "The reclamation callback follows the pre-existing RCU readers. A later IRQ-disabled "
                     "consumer is a read-side section, but it must have an ordering relationship with "
                     "this grace period for that period to protect its final use."),
        ])
    if source is not None:
        out += remote_owner_lifetime(session)
    else:
        out.append(check("R9", "INCOMPLETE", "dispatch_dequeue / unlink_dsq_and_lock_src_rq",
                         "Supply the audited source checkout to check the retained owner across the transfer."))
    timing = ("The arm64 local IPI drain and the scheduler's context-switch quiescent-state report are separate "
              "paths (arch/arm64/kernel/smp.c:991–993 and kernel/sched/core.c:7043–7045). The source audit does "
              "not establish that pending work is consumed in a read-side region covered by this grace period. "
              if source is not None else "The compiled scheduler inputs omit the IRQ-work and RCU implementations. ")
    out.append(premise("R9", "A3", where(function(session, "process_deferred_reenq_users")),
                     "The pending-list lock serializes acquisition and cleanup. The consumer uses the copied "
                     "pointer after unlock. " + timing +
                     "The open obligation is that cleanup excludes the pop or the queue stays live "
                     "through the last use. R8 already establishes logical preservation on a live queue."))

    return out
