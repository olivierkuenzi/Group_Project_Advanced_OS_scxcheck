"""Inv2 preservation, R4–R8: nothing changes a destroyed queue afterwards.

R4 keeps INVALID permanent. R5 validates and inserts into a custom destination
in one lock hold, and R6 redirects an invalid destination to the built-in
replacement. R7 classifies every membership and count writer. R8 checks that
deferred re-enqueue keeps a live queue empty.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from functools import cache

from clang.cindex import TypeKind

from ..callgraph import SCHED_FILES
from ..facts import K, binary_op, children, field_id
from .inv2_flow import (
    CREATE, DESTROY, ENQUEUE, Flow, Gap, INSERT_KFUNCS, LINKS, Q, TASK, UNLINK, alias_stores,
    args, check, code, container_assignment, container_value, field_aliases, function,
    no_branch, number_update, only_return, ordered, premise, proved, referenced_fields, removal,
    unwrap, where,
)


def insertion(session):
    flow = Flow(session, ENQUEUE)
    if not flow.statements("bool is_local = dsq -> id == SCX_DSQ_LOCAL ;", "classify"):
        raise Gap("Cannot establish that only SCX_DSQ_LOCAL bypasses custom destination locking.")
    flow.locks()
    flow.condition("is_local", "local")
    flow.condition("dsq -> id == SCX_DSQ_INVALID", "invalid")
    flow.condition("enq_flags & SCX_ENQ_DSQ_PRIQ", "vtime")
    flow.statements("dsq = find_global_dsq ( sch , task_cpu ( p ) )", "fallback")
    flow.calls("list_add", ("& p -> scx . dsq_list . node", "& dsq -> list"), "link", allow_other=True)
    flow.calls("list_add", ("& p -> scx . dsq_list . node", "& prev -> scx . dsq_list . node"),
               "link after predecessor", allow_other=True)
    flow.calls("list_add_tail", ("& p -> scx . dsq_list . node", "& dsq -> list"), "link")
    flow.calls("rb_add", ("& p -> scx . dsq_priq", "& dsq -> priq", "scx_dsq_priq_less"), "tree")
    flow.statements("p -> scx . dsq_flags |= SCX_TASK_DSQ_ON_PRIQ", "tree flag")
    flow.calls("dsq_inc_nr", ("dsq", "p", "enq_flags"), "count")
    flow.statements("p -> scx . dsq = dsq", "owner")
    flow.statements("rbp = rb_prev ( & p -> scx . dsq_priq )", "find predecessor")
    container_assignment(flow, "prev", "rbp", "struct task_struct", "scx . dsq_priq", "get predecessor")
    flow.stable("rbp", "prev")
    flow.stable("dsq", "p", "is_local")
    return flow


MUTATIONS = {"tree flag", "tree", "link", "link after predecessor", "count", "owner"}


@dataclass(frozen=True)
class Destination:
    target: str = "original"
    local: bool | None = None
    lock: str = ""
    observed_invalid: bool = False
    validated: bool = False
    vtime: bool = False
    predecessor: int = 0
    effects: tuple[str, ...] = ()


def enqueue_check(session, rule):
    flow = insertion(session)
    if rule == "R6":
        only_return(session, "find_global_dsq", "& sch -> pnode [ cpu_to_node ( cpu ) ] -> global_dsq")

    def step(state, label):
        error = None
        if label == "lock":
            if state.lock:
                error = "A destination lock is already held at the new acquisition."
            state = replace(state, lock=state.target, validated=False)
        elif label == "unlock":
            if state.lock != state.target:
                error = "Unlock must release the current destination's lock."
            if rule == "R2" and state.effects and state.effects[-1] != "owner":
                error = "The membership and count update must complete before unlock."
            state = replace(state, lock="", validated=False)
        elif label == "fallback":
            if rule == "R6" and state.lock:
                error = "The original destination lock stays held across destination replacement."
            state = replace(state, target="global", validated=False)
        elif label == "find predecessor":
            state = replace(state, predecessor=1)
        elif label == "get predecessor":
            if rule == "R2" and state.predecessor != 1:
                error = "The insertion predecessor must come from the just-inserted priority node."
            state = replace(state, predecessor=2)
        elif label in MUTATIONS:
            if rule == "R5" and state.local is not True and state.target == "original":
                if state.lock != "original" or not state.validated:
                    error = "Original destination effect outside a continuous locked non-INVALID path."
            if rule == "R6" and state.observed_invalid:
                if state.target != "global" or state.lock != "global":
                    error = "An invalid-destination path can still affect the original or an unlocked replacement."
            if rule == "R2":
                effect = "link" if label == "link after predecessor" else label
                expected = ("tree flag", "tree", "link", "count", "owner") if state.vtime else (
                    "link", "count", "owner")
                index = len(state.effects)
                if index >= len(expected) or effect != expected[index]:
                    error = f"Unexpected {label} in the {'vtime' if state.vtime else 'FIFO'} update."
                elif label == "link after predecessor" and (not state.vtime or state.predecessor != 2):
                    error = "A predecessor link requires the same queue's vtime predecessor."
                else:
                    state = replace(state, effects=state.effects + (effect,))
        elif label == "exit":
            if (rule == "R2" and (not state.effects or state.effects[-1] != "owner")
                    and not (state.observed_invalid and not state.effects)):
                error = "The path does not complete exactly one task link, increment and ownership update."
        return state, error

    def assume(state, label, truth):
        if label == "local":
            if state.local is not None and state.local != truth:
                return None, None
            return replace(state, local=truth), None
        if label == "invalid":
            error = None
            if rule == "R5" and (state.target != "original" or state.lock != "original"):
                error = "The INVALID test does not hold the original destination's lock."
            return replace(state, observed_invalid=truth,
                           validated=not truth and state.lock == state.target == "original"), error
        if label == "vtime":
            return replace(state, vtime=truth), None
        return state, None

    required = MUTATIONS | {"classify", "local", "lock", "unlock", "invalid", "vtime"}
    if rule == "R2":
        required |= {"find predecessor", "get predecessor"}
    messages = {
        "R2": "Each FIFO or vtime update links one task, increments once and records ownership.",
        "R5": "Original custom destination effects follow a non-INVALID test in the same queue-lock hold.",
        "R6": "On the INVALID branch, all modeled destination effects act on the locked built-in replacement.",
    }
    return proved(rule, flow.run(rule, Destination(), step, assume, required), flow.fn, messages[rule])


@cache
def scheduler_facts(session):
    return [(fn, session.facts.facts(fn)) for fn in session.program.functions.values()
            if SCHED_FILES.match(fn.loc.file)]


def typed_pointer(cursor, record):
    return unwrap(cursor).type.get_canonical().spelling == f"struct {record} *"


def hash_layout(session):
    fn = function(session, DESTROY)
    declaration = next((d for d in fn.tu.tu.cursor.get_children()
                        if d.kind == K.VAR_DECL and d.spelling == "dsq_hash_params"), None)
    if declaration is None:
        raise Gap("Missing custom DSQ hash layout.")
    layout = code(declaration)
    expected = (
        ". key_len = sizeof ( ( ( ( struct scx_dispatch_q * ) 0 ) -> id ) )",
        ". key_offset = __builtin_offsetof ( struct scx_dispatch_q , id )",
        ". head_offset = __builtin_offsetof ( struct scx_dispatch_q , hash_node )",
    )
    if not all(field in layout for field in expected):
        raise Gap("Cannot establish that the custom hash uses the full DSQ ID and the DSQ's hash node.")


def r4(session):
    hash_layout(session)
    out = []
    counts = Counter()
    sites = {
        ("init_dsq", "write", Q + "id"): "dsq -> id",
        (DESTROY, "write", Q + "id"): "dsq -> id",
    }
    published = "rhashtable_lookup_insert_fast"
    removed = "rhashtable_remove_fast"
    init_sites = {
        CREATE: ("dsq", "dsq_id", "0"),
        "alloc_pnode": ("& pnode -> global_dsq", "SCX_DSQ_GLOBAL", "sch"),
        "scx_alloc_and_add_sched": ("bypass_dsq ( sch , cpu )", "SCX_DSQ_BYPASS", "sch"),
        "init_sched_ext_class": ("& rq -> scx . local_dsq", "SCX_DSQ_LOCAL", "0"),
    }
    identity = {Q + "id", Q + "hash_node", "scx_sched.dsq_hash"}

    for fn, facts in scheduler_facts(session):
        if any(f.kind == "addr" and f.target in identity for f in facts):
            aliases = field_aliases(fn.cursor, identity)
            for lhs, fields in alias_stores(fn.cursor, identity, aliases):
                out.append(check("R4", "INCOMPLETE", where(fn, lhs), f"Aliased identity store to {', '.join(sorted(fields))}."))
        else:
            aliases = {}
        for f in facts:
            key = fn.name, f.kind, f.target
            supported = None
            if f.kind == "write" and f.target in identity:
                supported = code(f.node) == sites.get(key) and f.op == "="
            if f.kind == "call":
                operands = args(f.node) if f.target.startswith(("rhashtable_", "mem", "init_dsq")) else ()
                if f.target.startswith("rhashtable_"):
                    operands_ast = list(f.node.get_arguments())
                    if (operands[:1] != ("& sch -> dsq_hash",)
                            and any(referenced_fields(arg, identity, aliases) for arg in operands_ast)):
                        supported = False
                if f.target == "init_dsq":
                    supported = operands == init_sites.get(fn.name)
                if f.target in {published, removed} and operands[:1] == ("& sch -> dsq_hash",):
                    supported = fn.name == (CREATE if f.target == published else DESTROY)
                if f.target.startswith("mem") and operands:
                    dst = next(f.node.get_arguments())
                    if typed_pointer(dst, "scx_dispatch_q"):
                        supported = fn.name == "init_dsq" and f.target == "memset" and operands == (
                            "dsq", "0", "sizeof ( * dsq )")
                if f.target.startswith("rhashtable_") and operands[:1] == ("& sch -> dsq_hash",):
                    if f.target == "rhashtable_free_and_destroy":
                        supported = operands[1:] == ("0", "0")
                    elif f.target not in {"rhashtable_lookup", "rhashtable_init", "rhashtable_init_noprof", published, removed,
                                          "rhashtable_walk_enter"}:
                        supported = False
            if f.kind == "addr" and f.target == Q + "id":
                supported = False
            if supported is not None:
                counts[key] += 1
                if not supported:
                    out.append(check("R4", "INCOMPLETE", where(fn, f.node), f"Unclassified identity effect {f.kind} {f.target}."))

    required = set(sites) | {(CREATE, "call", published), (DESTROY, "call", removed),
                             ("init_dsq", "call", "memset")} | {
                                 (fn, "call", "init_dsq") for fn in init_sites}
    if any(counts[key] != 1 for key in required):
        out.append(check("R4", "INCOMPLETE", "scheduler", "Identity inventory is missing a unique initialization, publication or invalidation site."))
    if not out:
        out.append(check("R4", "OK", where(function(session, CREATE)),
                         "The typed identity inventory finds initialization and invalidation as the only ID writers, "
                         "with creation the only custom initializer and publisher. R1 establishes freshness and R3 establishes INVALID."))
    return out


MEMBERSHIP_CALLS = {"list_add", "list_add_tail", "list_move", "list_move_tail", "list_del_init",
                    "INIT_LIST_HEAD", "rb_add", "rb_erase"}

MEMBERSHIP_READS = {"list_empty", "list_is_head", "rb_prev", "rb_next", "rb_first", "rb_last"}

REMOVAL_CALLERS = {
    UNLINK: {
        "dispatch_dequeue": ("p", "dsq"),
        "dispatch_dequeue_locked": ("p", "dsq"),
        "unlink_dsq_and_lock_src_rq": ("p", "dsq"),
        "move_task_between_dsqs": ("p", "src_dsq"),
        "consume_dispatch_q": ("p", "dsq"),
    },
    "dispatch_dequeue_locked": {
        "move_task_between_dsqs": ("p", "src_dsq"),
        "reenq_user": ("p", "dsq"),
        "bypass_lb_cpu": ("p", "donor_dsq"),
    },
}

MEMBERSHIP_RECORDS = {"scx_dispatch_q", "sched_ext_entity"}

TYPED_BOUNDARIES = {"memset", "memcpy", "memmove", "kfree", "IS_ERR_OR_NULL"}

DIRECT_WRITES = {
    Q + "nr": {"dsq_inc_nr", "dsq_dec_nr"},
    TASK + "dsq": {ENQUEUE, "dispatch_dequeue", "dispatch_dequeue_locked", "move_local_task_to_local_dsq"},
    TASK + "dsq_flags": {ENQUEUE, UNLINK},
}


def aggregate_stores(fn):
    """Catch writes which replace a complete queue or task's SCX entity."""
    aggregates = {f"struct {record}" for record in MEMBERSHIP_RECORDS | {"task_struct"}}
    for node in fn.cursor.walk_preorder():
        if node.kind != K.BINARY_OPERATOR:
            continue
        operands = children(node)
        if (len(operands) == 2 and operands[0].type.get_canonical().spelling in aggregates
                and binary_op(node) == "="):
            yield node


def queue_pointer_boundary(session, fact, operands):
    """Flag tracked object pointers leaving the indexed scheduler code."""
    if fact.kind == "call":
        target = session.program.get(fact.target)
        if fact.target in TYPED_BOUNDARIES or (target and SCHED_FILES.match(target.loc.file)):
            return False
    return any(typed_pointer(operand, record) for operand in operands for record in MEMBERSHIP_RECORDS)


def membership_sites(session):
    """Discover typed writers independently of kfunc call reachability."""
    out = []
    tally = Counter()
    projections = {
        ENQUEUE: insertion(session),
        UNLINK: removal(session),
        "dsq_inc_nr": number_update(session, "dsq_inc_nr", "+"),
        "dsq_dec_nr": number_update(session, "dsq_dec_nr", "-"),
    }
    for fn, facts in scheduler_facts(session):
        name = fn.name
        for store in aggregate_stores(fn):
            lhs, rhs = children(store)
            lhs = unwrap(lhs)
            if (lhs.kind == K.MEMBER_REF_EXPR and field_id(lhs) == "scx_task_iter.cursor"
                    and code(unwrap(rhs)) == "( struct sched_ext_entity ) { . flags = SCX_TASK_CURSOR }"):
                tally["standalone task-iterator cursor initialization"] += 1
            else:
                out.append(check("R7", "INCOMPLETE", where(fn, store),
                                 "Whole-object replacement may overwrite a DSQ field or real-task node."))
        tracked = LINKS | DIRECT_WRITES.keys()
        aliases = field_aliases(fn.cursor, tracked) if any(f.kind == "addr" and f.target in tracked for f in facts) else {}
        for lhs, fields in alias_stores(fn.cursor, tracked, aliases) if aliases else ():
            out.append(check("R7", "INCOMPLETE", where(fn, lhs), f"Aliased store to {', '.join(sorted(fields))}."))

        for f in facts:
            role = None
            if f.kind == "write":
                fields = referenced_fields(f.node, LINKS, {})
                if f.target in DIRECT_WRITES:
                    role = "paired field store" if name in DIRECT_WRITES[f.target] else "unknown"
                elif fields:
                    role = ("priority node clear" if f.target == "rb_node.__rb_parent_color"
                            and name in {UNLINK, "init_scx_entity"} else "unknown")
            if f.kind in {"call", "icall"}:
                operands = list(f.node.get_arguments())
                if queue_pointer_boundary(session, f, operands):
                    out.append(check("R7", "INCOMPLETE", where(fn, f.node),
                                     f"A typed queue or task-entity pointer reaches opaque callee {f.target}."))
                if f.target in REMOVAL_CALLERS:
                    role = ("removal caller" if args(f.node) == REMOVAL_CALLERS[f.target].get(name)
                            else "unknown")
                elif f.target == "dsq_inc_nr":
                    role = "count helper" if name in {ENQUEUE, "move_local_task_to_local_dsq"} else "unknown"
                elif f.target == "dsq_dec_nr":
                    role = "count helper" if name == UNLINK else "unknown"
                elif f.target in MEMBERSHIP_READS:
                    continue
                elif f.target in {"memset", "memcpy", "memmove"}:
                    if operands and any(typed_pointer(operands[0], rec) for rec in MEMBERSHIP_RECORDS):
                        role = ("private initialization" if f.target == "memset"
                                and name in {"init_dsq", "init_scx_entity"} else "unknown")
                    elif operands and referenced_fields(operands[0], tracked, aliases):
                        role = "unknown"
                else:
                    fields = [referenced_fields(a, tracked, aliases) if a.type.get_canonical().kind == TypeKind.POINTER else set()
                              for a in operands]
                    if not any(fields):
                        continue
                    spellings = args(f.node)
                    role = "unknown"
                    if f.target in MEMBERSHIP_CALLS:
                        first, *rest = spellings
                        if f.target == "INIT_LIST_HEAD" and (
                            (name == "init_dsq" and first == "& dsq -> list") or
                            (name == "init_scx_entity" and first == "& scx -> dsq_list . node")
                        ):
                            role = "private initialization"
                        elif first in {"& cursor -> node", "& cursor . node", "& kit -> cursor . node"}:
                            if name in {"nldsq_cursor_next_task", "bpf_iter_scx_dsq_destroy", "reenq_user", "bypass_lb_cpu"}:
                                role = "cursor only"
                        elif first in {"& p -> scx . dsq_list . node", "& p -> scx . dsq_priq"}:
                            if name in {ENQUEUE, UNLINK}:
                                role = "checked membership operation"
                            elif name == "move_local_task_to_local_dsq" and rest == ["& dst_dsq -> list"]:
                                role = "built-in local writer"
                            elif (name in {"direct_dispatch", "process_ddsp_deferred_locals", "reenq_local", "dispatch_dequeue"}
                                  and rest in ([], ["& rq -> scx . ddsp_deferred_locals"], ["& tasks"])):
                                role = "staging list"
                    elif f.target in {"nldsq_next_task"}:
                        continue
            if role in {"checked membership operation", "count helper"} and name in projections:
                if not projections[name].modeled(f.offset):
                    role = "unknown"
            elif role == "paired field store" and name in projections:
                if not projections[name].projected(f.offset):
                    role = "unknown"
            if role == "unknown":
                out.append(check("R7", "INCOMPLETE", where(fn, f.node), f"Unclassified membership effect {f.kind} {f.target}."))
            elif role:
                tally[role] += 1
    if not tally:
        out.append(check("R7", "INCOMPLETE", "scheduler", "The typed scan found no mutation sites."))
    else:
        out.append(check("R7", "OK", "scheduler", "Classified direct, aggregate, and typed pointer effects in the scheduler TUs (" +
                         ", ".join(f"{key} {value}" for key, value in sorted(tally.items())) + ")."))
        out.append(premise("R7", "A4", "scheduler",
                           "The typed scan sees writes through scheduler-typed expressions and recognized "
                           "field-address aliases. The proof assumes no untyped cast, opaque callee or code "
                           "outside the bundled units writes these fields or links."))
    return out


def r7(session):
    out = membership_sites(session)
    local = Flow(session, "move_local_task_to_local_dsq")
    local.statements("struct scx_dispatch_q * dst_dsq = & dst_rq -> scx . local_dsq ;", "local destination")
    local.stable("dst_dsq")
    for call in ("list_add", "list_add_tail"):
        local.calls(call, ("& p -> scx . dsq_list . node", "& dst_dsq -> list"), "link")
    local.calls("dsq_inc_nr", ("dst_dsq", "p", "enq_flags"), "count")
    local.statements("p -> scx . dsq = dst_dsq", "owner")
    out += ordered(local, "R7", ("local destination", "link", "count", "owner"),
                   "The alternate writer links and counts only in embedded runqueue-local storage.")
    move = Flow(session, "move_task_between_dsqs")
    move.locks("src_dsq")
    move.calls("dispatch_dequeue_locked", ("p", "src_dsq"), "remove source")
    move.calls(ENQUEUE, ("sch", "dst_rq", "dst_dsq", "p", "enq_flags"), "insert destination")

    def moved(stage, label):
        if label == "remove source":
            return 1, None
        if label == "unlock" and stage == 1:
            return 2, None
        if label == "insert destination" and stage != 2:
            return stage, "Nonlocal move can insert without detaching the task and releasing the source lock."
        return stage, None

    out += proved("R7", move.run("R7", 0, moved, no_branch, {"remove source", "unlock", "insert destination"}),
                  move.fn, "Nonlocal moves detach and unlock the source before guarded insertion. The same-DSQ case follows this order too.")
    handoffs = {
        "direct_dispatch": {"sched_ext_entity.ddsp_dsq_id", "sched_ext_entity.ddsp_enq_flags"},
        "flush_dispatch_buf": {"scx_dsp_ctx.buf", "scx_dsp_ctx.cursor"},
    }
    inventory = session.inventory.kfuncs
    for root in INSERT_KFUNCS:
        for consumer, fields in handoffs.items():
            edges = {edge.field for edge in session.deferred.edges(root)
                     if edge.kind == "request" and edge.consumer == consumer} if root in inventory else set()
            good = fields <= edges and session.deferred.reaches(consumer, ENQUEUE)
            out.append(check("R7", "OK" if good else "INCOMPLETE", root,
                             f"Field-mediated request to {consumer} and onward to guarded enqueue." if good
                             else f"Unable to follow the dispatch request through {consumer}."))
    for root in ("scx_bpf_dsq_move", "scx_bpf_dsq_move_vtime"):
        good = (root in inventory and session.deferred.reaches(root, "move_task_between_dsqs")
                and session.deferred.reaches(root, ENQUEUE))
        out.append(check("R7", "OK" if good else "INCOMPLETE", root,
                         "Iterator move reaches the remove/unlock/insert protocol." if good
                         else "Unable to follow iterator move through guarded enqueue."))
    # The direct and buffered field edges describe reachability. Same-task
    # authorization belongs to the R2 caller argument.
    return out


def r8(session):
    traversal = Flow(session, "nldsq_next_task")
    traversal.statements("list_node = list_node -> next", "advance")
    traversal.statements("list_node = list_node -> prev", "advance")
    traversal.condition("list_node == & dsq -> list", "head")
    traversal.condition("dsq_lnode -> flags & SCX_DSQ_LNODE_ITER_CURSOR", "cursor")
    traversal.statements("return ( ( void * ) 0 )", "no task")
    container_assignment(traversal, "dsq_lnode", "list_node", "struct scx_dsq_list_node", "node", "node")
    for node in traversal.cfg.nodes:
        if (node.label == "return" and len(children(node.cursor)) == 1
                and container_value(children(node.cursor)[0], "dsq_lnode", "struct task_struct", "scx . dsq_list")):
            traversal.event(node.cursor, "task")
    traversal.statements("list_node = & cur -> scx . dsq_list . node", "start")
    traversal.statements("list_node = & dsq -> list", "start")
    traversal.stable("list_node", "dsq_lnode", "dsq", "cur")

    def visit(stage, label):
        if label == "start":
            return "position", None
        if label == "advance":
            return "unchecked", None if stage in {"position", "cursor"} else "Traversal advances without a valid position."
        if label == "node":
            return "node", None if stage == "off head" else "Traversal converts the head into a list node."
        if label == "no task" and stage == "head":
            return "returned", None
        if label == "task" and stage == "real":
            return "returned", None
        if label in {"no task", "task", "exit"} and stage != "returned":
            return stage, "Traversal can return without excluding the head and cursor nodes."
        return stage, None

    def next_node(stage, label, truth):
        if label == "head":
            return ("head" if truth else "off head"), None if stage == "unchecked" else "Head tested without advancing."
        if label == "cursor":
            return ("cursor" if truth else "real"), None if stage == "node" else "Cursor tested before excluding the head."
        return stage, None

    out = proved("R8", traversal.run("R8", "start", visit, next_node,
                                     {"start", "advance", "head", "node", "cursor", "task", "no task"}),
                 traversal.fn, "Traversal stops on the sentinel and skips cursor-flagged nodes before returning a task.")

    cursor = Flow(session, "nldsq_cursor_next_task")
    cursor.statements("p = nldsq_next_task ( dsq , p , rev )", "select")
    cursor.statements("p = ( ( void * ) 0 )", "start at head")
    container_assignment(cursor, "p", "cursor", "struct task_struct", "scx . dsq_list", "start at cursor")
    cursor.statements("return p", "return task")
    cursor.stable("p", "dsq", "cursor")

    def cursor_step(stage, label):
        if label in {"start at head", "start at cursor"}:
            return 1, None
        if label == "select":
            return 2, None if stage in {1, 2} else "Cursor traversal has no valid start position."
        if label == "return task":
            return 3, None if stage == 2 else "The cursor helper returns without selecting a real task."
        return stage, None if label != "exit" or stage == 3 else "Cursor helper may return an unchecked position."

    out += proved("R8", cursor.run("R8", 0, cursor_step, no_branch,
                                   {"start at head", "start at cursor", "select", "return task"}),
                  cursor.fn, "The cursor position seeds traversal. Every returned candidate comes from real-task selection.")

    recheck = Flow(session, "nldsq_cursor_lost_task")
    recheck.condition("p -> scx . dsq != dsq || u32_before ( cursor -> priv , p -> scx . dsq_seq ) || p -> scx . holding_cpu >= 0", "lost")
    recheck.statements("return true", "retry")
    recheck.statements("return false", "keep")

    def rechecked(state, label):
        if label == "keep" and state != "matches":
            return state, "A successful membership recheck can accept a stale or in-transfer task."
        return state, None

    out += proved("R8", recheck.run("R8", "unchecked", rechecked,
                                    lambda _, _label, lost: ("lost" if lost else "matches", None),
                                    {"lost", "keep", "retry"}),
                  recheck.fn, "Successful revalidation requires same-queue ownership, cursor age and no remote transfer.")

    flow = Flow(session, "reenq_user")
    flow.locks()
    flow.statements("p = nldsq_cursor_next_task ( & cursor , dsq )", "select")
    flow.condition("p", "found")
    flow.condition("nldsq_cursor_lost_task ( & cursor , task_rq , dsq , p )", "lost")
    flow.calls("dispatch_dequeue_locked", ("p", "dsq"), "dequeue")
    flow.calls("do_enqueue_task", ("task_rq", "p", "SCX_ENQ_REENQ", "- 1"), "enqueue")
    flow.stable("dsq", "p")

    def step(state, label):
        locked, candidate = state
        if label == "lock":
            return (True, candidate), None if not locked else "Re-enqueue takes an already held queue lock."
        if label == "unlock":
            if candidate == "ready":
                candidate = "stale"
            return (False, candidate), None if locked else "Re-enqueue releases an unheld queue lock."
        if label == "select":
            return (locked, "unchecked"), None if locked else "Selection must hold the queue lock."
        if label == "dequeue":
            return (locked, "removed"), None if locked and candidate == "ready" else (
                "Dequeue requires a real candidate selected or revalidated under the current lock hold.")
        if label == "enqueue":
            return (locked, "none"), None if not locked and candidate == "removed" else (
                "Re-enqueue must follow a successful removal and unlock.")
        return state, None

    def branch(state, label, truth):
        locked, candidate = state
        if label == "found":
            return (locked, "ready" if truth and candidate == "unchecked" else "none"), None
        if label == "lost":
            good = locked and candidate in {"ready", "stale"}
            return (locked, "ready" if good and not truth else "none"), None if good else (
                "Revalidation needs a previously selected candidate and the queue lock.")
        return state, None

    out += proved("R8", flow.run("R8", (False, "none"), step, branch,
                                 {"lock", "unlock", "select", "found", "lost", "dequeue", "enqueue"}),
                  flow.fn, "A live empty queue gives no candidate. The dequeue requires current locked membership, "
                  "and re-enqueue runs after unlock through the ordinary enqueue decision.")
    return out
