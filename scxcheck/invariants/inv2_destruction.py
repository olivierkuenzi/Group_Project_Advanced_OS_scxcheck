"""Inv2 base case, R1–R3: a destroyed custom queue is empty and INVALID.

R1 checks fresh, zeroed initialization before hash publication. R2 checks that
each real membership change pairs with one count change, under the A1 and A2
premises. R3 checks zero count, unlink and INVALID in one queue-lock hold.
"""

from __future__ import annotations

from clang.cindex import TypeKind

from ..facts import K, children
from .inv2_flow import (
    CREATE, ENQUEUE, Event, Flow, Gap, Q, UNLINK, args, assignment, call_name, check, code,
    destruction, function, no_branch, number_update, only_return, ordered, premise, proved,
    removal, reviewed, unwrap, where,
)
from .inv2_preservation import enqueue_check


def allocation_result(cursor):
    """Recognize the plain allocator and its two-arm profiling wrapper."""
    value = unwrap(cursor)
    if call_name(value) == "kmalloc_node_noprof":
        return True
    if value.kind != K.StmtExpr:
        return False
    statements = [c for c in children(children(value)[0]) if c.kind != K.NULL_STMT]
    if len(statements) == 1:
        return allocation_result(statements[0])
    if len(statements) != 3 or statements[1].kind != K.IF_STMT:
        return False
    final = unwrap(statements[2])
    if final.kind != K.DECL_REF_EXPR or final.referenced not in children(statements[0]):
        return False
    arms = children(statements[1])[1:]
    if len(arms) != 2 or call_name(children(statements[1])[0]) != "mem_alloc_profiling_enabled":
        return False
    for arm in arms:
        stores = [pair for child in arm.walk_preorder() if (pair := assignment(child))
                  and pair[0].kind == K.DECL_REF_EXPR and pair[0].referenced == final.referenced]
        if len(stores) != 1 or call_name(stores[0][1]) != "kmalloc_node_noprof":
            return False
        store = stores[0][0]
        if not any((pair := assignment(child)) and pair[0] == store
                   for child in (children(arm) if arm.kind == K.COMPOUND_STMT else [arm])):
            return False
    return True


def r1(session):
    init = Flow(session, "init_dsq")
    init.calls("memset", ("dsq", "0", "sizeof ( * dsq )"), "zero")
    init.calls("INIT_LIST_HEAD", ("& dsq -> list",), "head", allow_other=True)
    init.statements("dsq -> id = dsq_id", "id")
    out = ordered(init, "R1", ("zero", "head", "id"),
                  "Full zero initialization clears nr and the priority root, then initializes the list and ID.")

    create = Flow(session, CREATE)
    # kmalloc_node() is an expanded profiling statement-expression. The two
    # alternatives in this build both return a typed allocation of sizeof(*dsq).
    allocations = [f for f in create.facts if f.kind == "call" and f.target == "kmalloc_node_noprof"]
    if not allocations or any(args(f.node)[:1] != ("sizeof ( * dsq )",) for f in allocations):
        raise Gap("Cannot recognize the allocation size in scx_bpf_create_dsq.")
    alloc_nodes = {create.cfg.owner(f.offset).id for f in allocations}
    if len(alloc_nodes) != 1:
        raise Gap("Cannot identify the assignment of the freshly allocated queue.")
    node = create.cfg.nodes[alloc_nodes.pop()]
    pair = assignment(node.cursor)
    if pair is None or code(pair[0]) != "dsq":
        raise Gap("The allocation is not assigned to dsq.")
    if not allocation_result(pair[1]):
        raise Gap("Cannot summarize the value returned by the allocation wrapper.")
    create.event(node.cursor, "allocate")
    create.calls("init_dsq", ("dsq", "dsq_id", "0"), "initialize")
    if not create.statements("ret = init_dsq ( dsq , dsq_id , ( ( void * ) 0 ) )", "save result"):
        raise Gap("Initialization result must be the result tested before publication.")
    create.stable("dsq", "dsq_id")
    create.statements("ret = rhashtable_lookup_insert_fast ( & sch -> dsq_hash , & dsq -> hash_node , dsq_hash_params )",
                      "save publication")
    create.statements("ret = - 19", "no scheduler")
    create.stable("ret")
    create.calls("rhashtable_lookup_insert_fast",
                 ("& sch -> dsq_hash", "& dsq -> hash_node", "dsq_hash_params"), "publish")
    create.calls("kfree", ("dsq",), "free")
    create.condition("dsq_id & SCX_DSQ_FLAG_BUILTIN", "builtin")
    create.condition("dsq", "nonnull")
    create.condition("ret", "result")

    def transfer(state, label):
        custom, allocation, initialized, pending = state
        if label == "allocate":
            allocation = "maybe"
        elif label == "initialize":
            if allocation != "live" or not custom:
                return state, "Initialization requires a fresh nonnull allocation and a custom ID."
            pending = True
        elif label == "publish" and not (allocation == "live" and initialized and custom):
            return state, "Publication may run without successful initialization of a fresh custom queue."
        elif label == "free":
            allocation = "freed"
        return (custom, allocation, initialized, pending), None

    def assume(state, label, truth):
        custom, allocation, initialized, pending = state
        if label == "builtin":
            custom = not truth
        elif label == "nonnull" and allocation == "maybe":
            allocation = "live" if truth else "null"
        elif label == "result" and pending:
            initialized, pending = not truth, False
        return (custom, allocation, initialized, pending), None

    # R4's write/escape inventory is a premise of this local projection.
    out += proved("R1", create.run("R1", (False, "none", False, False), transfer, assume,
                                   {"allocate", "builtin", "nonnull", "initialize", "result", "publish"}),
                  create.fn, "Every hash publication follows successful initialization of the fresh allocation with a custom ID.")
    return out


def r3(session):
    flow = destruction(session)
    only_return(session, "find_user_dsq", "rhashtable_lookup ( & sch -> dsq_hash , & dsq_id , dsq_hash_params )")

    def transfer(state, label):
        found, locked, zero, unlink, invalid = state
        if label == "lock":
            if not found or locked:
                return state, "The queue lock acquisition must use the nonnull lookup result."
            locked, zero = True, False
        if label == "unlock":
            if not locked or (unlink and not invalid):
                return state, "The lookup result must stay locked through invalidation after successful unlink."
            locked, zero = False, False
        if label == "invalidate":
            if not (locked and zero and unlink) or invalid:
                return state, "Invalidation requires successful removal after the zero check in the same lock hold."
            invalid = True
        if label == "exit" and (locked or (unlink and not invalid)):
            return state, "Destruction may exit with the lock held or with an unlink still awaiting invalidation."
        return (found, locked, zero, unlink, invalid), None

    def assume(state, label, truth):
        found, locked, zero, unlink, invalid = state
        if label == "found":
            found = truth
        if label == "nonempty":
            if not locked:
                return state, "The zero-count check must hold the lookup result's queue lock."
            zero = not truth
        if label == "remove":
            if not (locked and zero) or unlink:
                return state, "Hash removal requires the zero-count check under the current lock hold."
            unlink = not truth
        return (found, locked, zero, unlink, invalid), None

    flow.stable("dsq")
    return proved("R3", flow.run("R3", (False,) * 5, transfer, assume,
                                  {"lookup", "found", "lock", "nonempty", "remove", "invalidate", "unlock"}),
                  flow.fn, "Only zero-count and successful-unlink paths reach INVALID, in the same queue-lock hold.")


def removal_preconditions(session):
    """Check the actual task and queue entering the two custom-source paths."""
    remote = Flow(session, "consume_remote_task")
    remote.calls("unlink_dsq_and_lock_src_rq", ("p", "dsq", "src_rq"), "transfer")
    out = ordered(remote, "R2", ("transfer",),
                  "Remote consumption passes the selected task and source queue to the locked transfer helper.")

    consume = Flow(session, "consume_dispatch_q")
    consume.locks()
    for previous in ("( ( void * ) 0 )", "( p )"):
        consume.statements(f"( p ) = nldsq_next_task ( ( dsq ) , {previous} , false )", "select")
    consume.condition("p", "candidate")
    consume.condition("consume_remote_task ( rq , p , enq_flags , dsq , task_rq )", "remote")
    consume.calls(UNLINK, ("p", "dsq"), "unlink")
    consume.stable("p", "dsq")

    def consume_step(state, label):
        held, selected, linked = state
        if label == "lock":
            return (True, False, False), None if not held else "Consume takes an already held queue lock."
        if label == "unlock":
            return (False, False, False), None if held else "Consume unlocks without holding the queue lock."
        if label == "select":
            return (held, True, False), None if held else "Consume selects a task without the queue lock."
        if label == "unlink":
            return (held, False, False), None if held and linked else "Consume may unlink without a locked real task."
        return state, None

    def consume_branch(state, label, truth):
        held, selected, linked = state
        if label == "candidate":
            return (held, selected, held and selected and truth), None
        if label == "remote":
            return (False, False, False), None if held and linked else "Remote consumption requires a locked real task."
        return state, None

    out += proved("R2", consume.run("R2", (False, False, False), consume_step, consume_branch,
                                    {"lock", "unlock", "select", "candidate", "remote", "unlink"}),
                  consume.fn, "Consumption gets a nonnull real task from the same locked queue before either remove path.")

    move = Flow(session, "scx_dsq_move")
    move.locks("src_dsq")
    move.statements("struct scx_dispatch_q * src_dsq = kit -> dsq , * dst_dsq ;", "source")
    move.stable("src_dsq", "p")
    move.condition("nldsq_cursor_lost_task ( & kit -> cursor , src_rq , src_dsq , p )", "revalidate")
    move.calls("move_task_between_dsqs", ("sch", "p", "enq_flags", "src_dsq", "dst_dsq"), "move")

    def move_step(state, label):
        if label == "lock":
            return "locked", None
        if label == "unlock":
            return "unlocked", None
        if label == "move" and state != "member":
            return state, "Iterator move requires current membership in the same locked source."
        return state, None

    def move_branch(state, _label, lost):
        if state != "locked":
            return state, "Iterator membership is tested without the source lock."
        return ("locked" if lost else "member"), None

    out += proved("R2", move.run("R2", "unlocked", move_step, move_branch, {"source", "lock", "revalidate", "move"}),
                  move.fn, "The iterator move passes the revalidated task and same locked source to the move helper.")
    return out


def ops_state_cases(flow):
    """Bind and exhaust the four states selected by the same low-bit mask."""
    mask = "opss & ( ( 1LU << SCX_OPSS_QSEQ_SHIFT ) - 1 )"
    switch = next((n for n in flow.cfg.nodes if n.label == "switch" and code(n.cursor) == mask), None)
    cases = {}
    for statement in flow.fn.cursor.walk_preorder():
        if statement.kind == K.CASE_STMT:
            value = unwrap(children(statement)[0]).referenced
            if value is not None and value.kind == K.ENUM_CONSTANT_DECL:
                cases[value.spelling] = value.enum_value, statement
    expected = {"SCX_OPSS_NONE": 0, "SCX_OPSS_QUEUEING": 1, "SCX_OPSS_QUEUED": 2, "SCX_OPSS_DISPATCHING": 3}
    if switch is None or {name: value for name, (value, _) in cases.items()} != expected:
        raise Gap(f"Cannot account for all possible ownership states in {flow.fn.name}.")
    shift = next((e.referenced for e in switch.cursor.walk_preorder()
                  if e.kind == K.DECL_REF_EXPR and e.spelling == "SCX_OPSS_QSEQ_SHIFT"), None)
    if shift is None or shift.enum_value != 2:
        raise Gap(f"Cannot show that the ownership switch in {flow.fn.name} is exhaustive.")
    switch.succ = [(dest, edge) for dest, edge in switch.succ if edge != "false"]
    for name, (_, statement) in cases.items():
        dest = next((dest for dest, _ in switch.succ if dest.start == statement.extent.start.offset), None)
        if dest is None:
            raise Gap(f"Cannot link {name} to its branch in {flow.fn.name}.")
        flow.events.setdefault(dest.id, []).append(Event(statement, name))


def buffered_claim(session):
    flow = Flow(session, "finish_dispatch")
    ops_state_cases(flow)
    flow.statements("opss = atomic_long_read ( & p -> scx . ops_state )", "read state")
    flow.stable("p", "opss")
    flow.condition("( opss & ( ~ ( ( 1LU << SCX_OPSS_QSEQ_SHIFT ) - 1 ) ) ) != qseq_at_dispatch", "stale")
    flow.condition("atomic_long_try_cmpxchg ( & p -> scx . ops_state , & opss , SCX_OPSS_DISPATCHING )", "claim")
    flow.calls(ENQUEUE, ("sch", "rq", "dsq", "p", "enq_flags | SCX_ENQ_CLEAR_OPSS"), "enqueue")

    def step(state, label):
        if label == "read state":
            return "unchecked", None
        if label == "SCX_OPSS_QUEUED":
            return "queued", None
        if label == "enqueue" and state != "claimed":
            return state, "Buffered enqueue is reachable without a successful atomic claim for this sequence."
        return state, None

    def branch(state, label, truth):
        if label == "stale":
            return ("same sequence" if not truth and state == "queued" else "unchecked"), None
        if label == "claim" and truth:
            return "claimed", None if state == "same sequence" else "Buffered claim requires QUEUED and the matching sequence."
        return state, None

    return proved("R2", flow.run("R2", "unchecked", step, branch, {"read state", "stale", "claim", "enqueue"}),
                  flow.fn, "Buffered insertion requires the saved sequence and a successful atomic claim of the task.")


def fresh_enqueue_gate(session):
    flow = Flow(session, "enqueue_task_scx")
    flow.condition("p -> scx . flags & SCX_TASK_QUEUED", "already queued")
    flow.statements("p -> scx . flags |= SCX_TASK_QUEUED", "publish runnable")
    flow.calls("do_enqueue_task", ("rq", "p", "enq_flags", "sticky_cpu"), "enqueue")
    flow.stable("p", "rq")

    def step(state, label):
        if label == "publish runnable":
            return "published", None if state == "fresh" else "Runnable publication can bypass the QUEUED guard."
        if label == "enqueue":
            return "enqueued", None if state == "published" else "Enqueue can take a previously queued task."
        return state, None

    def branch(state, _label, already_queued):
        if state in {"published", "enqueued"}:
            return "already queued", None
        return ("already queued" if already_queued else "fresh"), None

    return proved("R2", flow.run("R2", "unchecked", step, branch, {"already queued", "publish runnable", "enqueue"}),
                  flow.fn, "The standard enqueue hook skips an already queued task and publishes the runnable flag before dispatch.")


def local_reenqueue_handoff(session):
    flow = Flow(session, "reenq_local")
    flow.calls("dispatch_dequeue", ("rq", "p"), "detach")
    flow.calls("list_add_tail", ("& p -> scx . dsq_list . node", "& tasks"), "stage")
    flow.calls("list_del_init", ("& p -> scx . dsq_list . node",), "unstage")
    flow.calls("do_enqueue_task", ("rq", "p", "SCX_ENQ_REENQ", "- 1"), "submit")

    def step(state, label):
        if label == "detach":
            return "detached", None
        if label == "stage":
            return "idle", None if state == "detached" else "The local staging list can take a task without a dequeue."
        if label == "unstage":
            return "unstaged", None
        if label == "submit":
            return "idle", None if state == "unstaged" else "Re-enqueue can submit a task still linked on its staging list."
        return state, None

    return proved("R2", flow.run("R2", "idle", step, no_branch, {"detach", "stage", "unstage", "submit"}),
                  flow.fn, "The local re-enqueue path dequeues before staging and removes the selected node from staging before dispatch.")


def count_width(session):
    fn = function(session, "dsq_inc_nr")
    fields = [fact.node for fact in session.facts.facts(fn)
              if fact.kind == "write" and fact.target == Q + "nr"]
    if len(fields) != 1:
        raise Gap("Cannot identify the queue counter store.")
    counter = fields[0].type.get_canonical()
    if counter.kind != TypeKind.UINT or counter.get_size() != 4:
        raise Gap("The bundled counter must be unsigned 32-bit for the stated accounting premise.")
    return check("R2", "OK", where(fn, fields[0]),
                 "The queue counter is unsigned 32-bit, so its paired updates are modulo 2^32.")


def r2(session, source=None):
    out = enqueue_check(session, "R2")
    for name in ("reenq_user", "bpf_iter_scx_dsq_new", "bypass_lb_cpu"):
        fn = function(session, name)
        marker = ". flags = SCX_DSQ_LNODE_ITER_CURSOR |"
        initialized = any(marker in code(expr) for expr in fn.cursor.walk_preorder()
                          if expr.kind == K.COMPOUND_LITERAL_EXPR
                          and expr.type.get_canonical().spelling == "struct scx_dsq_list_node")
        out.append(check("R2", "OK" if initialized else "INCOMPLETE", where(fn),
                         "The cursor initializer sets the cursor bit. R7 classifies its link operations independently of the real-task count."
                         if initialized else "Cannot establish that the iterator node starts with the cursor bit."))
    for name, op in (("dsq_inc_nr", "+"), ("dsq_dec_nr", "-")):
        flow = number_update(session, name, op)
        unexpected = [f for f in flow.facts if f.kind == "write" and f.target == Q + "nr"
                      and not flow.projected(f.offset)]
        out += [check("R2", "INCOMPLETE", where(flow.fn, f.node), "Count store is outside the paired update.")
                for f in unexpected]
        out += ordered(flow, "R2", ("update",), f"Every modeled path applies exactly one {op}1 update to the passed queue's nr.")

    unlink = removal(session)
    expected = ("erase", "clear flag", "unlink", "decrement")

    def remove(state, label):
        if label == "exit" and state == len(expected):
            return state, None
        if state < len(expected) and label == expected[state]:
            return state + 1, None
        return state, f"Unexpected {label} in the removal update."

    def priority(index, _label, truth):
        return (index if truth else 2), None

    out += proved("R2", unlink.run("R2", 0, remove, priority, set(expected) | {"priority"}),
                  unlink.fn, "Both removal paths unlink the real list node and decrement once. The PRIQ path erases its tree node.")

    remote = Flow(session, "unlink_dsq_and_lock_src_rq")
    remote.locks()
    remote.calls(UNLINK, ("p", "dsq"), "unlink")
    remote.statements("p -> scx . holding_cpu = cpu", "mark transfer")
    out += ordered(remote, "R2", ("unlink", "mark transfer", "unlock"),
                   "Remote transfer unlinks and decrements before setting holding_cpu and releasing the queue lock.")

    dequeue = Flow(session, "dispatch_dequeue")
    dequeue.locks()
    if not dequeue.statements("struct scx_dispatch_q * dsq = p -> scx . dsq ;", "source"):
        raise Gap("Cannot identify the task's source allocation at dequeue.")
    if not dequeue.statements("bool is_local = dsq == & rq -> scx . local_dsq ;", "local source"):
        raise Gap("Cannot identify the built-in local source exception at dequeue.")
    dequeue.stable("dsq", "is_local", "p")
    dequeue.calls(UNLINK, ("p", "dsq"), "unlink")
    dequeue.statements("p -> scx . dsq = ( ( void * ) 0 )", "clear owner")
    dequeue.condition("dsq", "owned")
    dequeue.condition("is_local", "local")
    dequeue.condition("p -> scx . holding_cpu < 0", "linked")

    def dequeue_event(state, label):
        owned, local, linked, locked, removed = state
        error = None
        if label == "unlink":
            if not owned or not linked or removed or not (local or locked):
                error = "Unlink can run without ownership, a non-transfer task, or source protection."
            removed = True
        elif label == "lock":
            locked = True
        elif label == "unlock":
            locked = False
        elif label == "clear owner" and (not owned or not (local or locked) or removed != linked):
            error = "Ownership clears without the required single unlink, or during an unlocked update."
        elif label == "exit" and locked:
            error = "Dequeue exits with the queue lock held."
        return (owned, local, linked, locked, removed), error

    def dequeue_test(state, label, truth):
        index = {"owned": 0, "local": 1, "linked": 2}[label]
        if state[index] is not None and state[index] != truth:
            return None, None
        return state[:index] + (truth,) + state[index + 1:], None

    out += proved("R2", dequeue.run("R2", (None, None, None, False, False), dequeue_event, dequeue_test,
                                     {"owned", "local", "linked", "lock", "unlock", "unlink", "clear owner"}),
                  dequeue.fn, "Regular dequeue skips the decrement for an in-flight remote transfer.")

    locked = Flow(session, "dispatch_dequeue_locked")
    locked.calls(UNLINK, ("p", "dsq"), "unlink")
    locked.statements("p -> scx . dsq = ( ( void * ) 0 )", "clear owner")
    out += ordered(locked, "R2", ("unlink", "clear owner"),
                   "Locked dequeue unlinks once then clears ownership, with caller-supplied protection.")
    out += removal_preconditions(session)
    out += buffered_claim(session)
    out += fresh_enqueue_gate(session)
    out += local_reenqueue_handoff(session)
    out.append(count_width(session))
    if source is not None:
        out += [
            reviewed("R2", "kernel/sched/ext.c:1766–1794,1918–1968,2690–2746",
                     "Direct dispatch records a verdict for the enqueue task. Buffered dispatch claims a "
                     "matching QUEUED task before submitting it. These gates support the detached-task contract "
                     "at enqueue. The caller supplies the link-state precondition."),
            reviewed("R2", "kernel/sched/ext.c:2073–2146,2166–2198,2965–2975",
                     "Normal dequeue and task selection settle BPF ownership before detaching the task. "
                     "The dequeue path cancels a queued claim or waits for dispatch to finish. This supports "
                     "the task-rq ownership contract used by dispatch_dequeue."),
            reviewed("R2", "kernel/exit.c:738–780,988–1019; kernel/sched/ext_internal.h:132–143",
                     "The initial-namespace PID ceiling bounds reserved IDs. Exit can release a PID before "
                     "the task's final switch, and SCX_OPS_ENQ_EXITING permits enqueue of these tasks. "
                     "The PID ceiling alone therefore cannot supply a bound on DSQ membership."),
        ]
    out += [
        premise("R2", "A1", "per-queue count bound",
                "The proof assumes the number of simultaneously linked real tasks in any custom DSQ "
                "is less than 2^32."),
        premise("R2", "A2", where(function(session, ENQUEUE)),
                "The verified caller gates and reviewed handoffs support the task-local membership "
                "contract. The proof assumes its application at all covered enqueue and unlink calls."),
    ]
    return out
