"""Path traversal, AST expressions and the shared Inv2 protocol projection.

The R1–R3, R4–R8 and R9 modules build on Flow and the check helpers at the end.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace

import clang.cindex as ci

from ..cfg import CFG, Node
from ..facts import binary_op, children, field_id, strip, tokens, unary_op
from .base import Check

K = ci.CursorKind


class FlowLimit(Exception):
    """The checker could not enumerate the relevant states."""


@dataclass(frozen=True)
class Step:
    node: Node
    state: object
    path: tuple[str, ...]


def walk_flow(fn, initial, transfer, assume, *, max_states=4096, effects=(), atomic_expressions=(), cfg=None):
    """Yield each reachable node and input state with a representative CFG path.

    Transfer and assume receive the path for diagnostics. Returning None
    makes the continuation infeasible. Paths do not contribute to state identity.
    """
    if cfg is None:
        cfg = CFG(fn.cursor)
    if cfg.unsupported:
        raise FlowLimit(", ".join(cfg.unsupported))
    expression_branches = {node.id for node in cfg.nodes if node.cursor is not None
                           and conditional_effect(node.cursor, effects, atomic_expressions)}
    todo = deque([Step(cfg.entry, initial, ())])
    seen = set()
    while todo:
        step = todo.popleft()
        node, state, path = step.node, step.state, step.path
        key = (node.id, state)
        if key in seen:
            continue
        seen.add(key)
        if len(seen) > max_states:
            raise FlowLimit(f"more than {max_states:,} path states")
        if node.id in expression_branches:
            loc = fn.tu.cursor_loc(node.cursor).short
            raise FlowLimit(f"a tracked effect inside unsupported expression-level control flow at {loc}")
        yield step

        after = transfer(node, state, path)
        if after is None:
            continue
        for dest, edge in node.succ:
            branch_path = path
            if node.kind == "cond" and edge:
                loc = fn.tu.cursor_loc(node.cursor).short
                branch_path += (f"{loc} {edge}",)
            branch = assume(node, edge, after, branch_path)
            if branch is not None:
                todo.append(Step(dest, branch, branch_path))


def unwrap(cursor):
    """Remove parentheses, implicit conversions and explicit C casts."""
    if cursor is None:
        return None
    cursor = strip(cursor)
    while cursor.kind == K.CSTYLE_CAST_EXPR:
        operands = children(cursor)
        if not operands:
            break
        cursor = strip(operands[-1])
    return cursor


def conditional_effect(cursor, offsets, atomic_expressions):
    """Detect tracked effects in expression branches the statement CFG flattens."""
    def includes_effect(expr):
        return any(expr.extent.start.offset <= offset < expr.extent.end.offset for offset in offsets)

    stack = [(cursor, False)]
    while stack:
        expression, in_block_expression = stack.pop()
        if expression.hash in atomic_expressions or not includes_effect(expression):
            continue
        kind = expression.kind
        operands = children(expression)
        if kind == K.CONDITIONAL_OPERATOR and any(includes_effect(arm) for arm in operands[1:]):
            return True
        if kind == K.BINARY_OPERATOR and binary_op(expression) in {"&&", "||"} and includes_effect(operands[1]):
            return True
        if in_block_expression and kind in {K.IF_STMT, K.FOR_STMT, K.WHILE_STMT, K.SWITCH_STMT, K.GOTO_STMT,
                                             K.INDIRECT_GOTO_STMT, K.RETURN_STMT}:
            return True
        inside = in_block_expression or kind == K.StmtExpr
        stack.extend((child, inside) for child in operands)
    return False


def call_name(cursor):
    cursor = unwrap(cursor)
    if cursor is not None and cursor.kind == K.CALL_EXPR:
        ref = cursor.referenced
        if ref is not None and ref.kind == K.FUNCTION_DECL:
            return ref.spelling
    return None


def declaration_key(cursor):
    cursor = unwrap(cursor)
    if cursor is not None and cursor.kind == K.DECL_REF_EXPR:
        cursor = cursor.referenced
    if cursor is not None and cursor.kind in (K.VAR_DECL, K.PARM_DECL, K.ENUM_CONSTANT_DECL):
        return cursor.location.offset
    return None


def initializer(cursor):
    if cursor.kind == K.VAR_DECL:
        operands = [child for child in children(cursor) if child.kind.is_expression()]
        if operands:
            return operands[-1]
    return None


def assignment(cursor):
    cursor = unwrap(cursor)
    if cursor is not None and cursor.kind == K.BINARY_OPERATOR and binary_op(cursor) == "=":
        lhs, rhs = children(cursor)
        return unwrap(lhs), rhs
    if cursor is not None and cursor.kind == K.VAR_DECL:
        rhs = initializer(cursor)
        if rhs is not None:
            return cursor, rhs
    return None


def is_zero(cursor):
    cursor = unwrap(cursor)
    if cursor is None or cursor.kind != K.INTEGER_LITERAL:
        return False
    parts = tokens(cursor)
    if len(parts) != 1:
        return False
    try:
        return int(parts[0].spelling.rstrip("uUlL"), 0) == 0
    except ValueError:
        return parts[0].spelling == "00"


def unwrap_condition(cursor):
    """Return the tested expression and whether truth means nonzero."""
    cursor, positive = unwrap(cursor), True
    while cursor is not None:
        if call_name(cursor) in ("__builtin_expect", "__builtin_expect_with_probability"):
            cursor = unwrap(next(cursor.get_arguments()))
        elif cursor.kind == K.UNARY_OPERATOR and unary_op(cursor)[0] == "!":
            cursor = unwrap(children(cursor)[0])
            positive = not positive
        elif cursor.kind == K.BINARY_OPERATOR and binary_op(cursor) in ("==", "!="):
            left, right = children(cursor)
            if not (is_zero(left) or is_zero(right)):
                break
            positive = positive == (binary_op(cursor) == "!=")
            cursor = unwrap(right if is_zero(left) else left)
        else:
            break
    return cursor, positive


def referenced_fields(cursor, tracked, aliases):
    """Collect field bases of a direct or aliased lvalue or pointer argument."""
    fields = set()
    cursor = unwrap(cursor)
    while cursor is not None:
        if cursor.kind == K.DECL_REF_EXPR:
            fields.update(aliases.get(declaration_key(cursor), ()))
            break
        if cursor.kind == K.MEMBER_REF_EXPR:
            field = field_id(cursor)
            if field in tracked:
                fields.add(field)
        elif cursor.kind != K.UNARY_OPERATOR or unary_op(cursor)[0] not in {"&", "*"}:
            break
        operands = children(cursor)
        cursor = unwrap(operands[0]) if operands else None
    return fields


def field_aliases(cursor, tracked):
    """Find field pointers that may be assigned to local variables."""
    assignments = []
    for expression in cursor.walk_preorder():
        pair = assignment(expression)
        if (pair is not None and pair[0].type.get_canonical().kind == ci.TypeKind.POINTER
                and (key := declaration_key(pair[0])) is not None):
            assignments.append((key, pair[1]))
    aliases = {}
    changed = True
    while changed:
        changed = False
        for key, value in assignments:
            value = unwrap(value)
            if value.kind == K.DECL_REF_EXPR:
                fields = aliases.get(declaration_key(value), set())
            elif value.kind == K.UNARY_OPERATOR and unary_op(value)[0] == "&":
                fields = referenced_fields(value, tracked, aliases)
            else:
                continue
            if fields - aliases.get(key, set()):
                aliases.setdefault(key, set()).update(fields)
                changed = True
    return aliases


def alias_stores(cursor, tracked, aliases):
    """Find writes through field-address aliases outside ordinary field facts."""
    for expression in cursor.walk_preorder():
        pair = assignment(expression)
        if pair is not None:
            lhs = pair[0]
        elif expression.kind == K.COMPOUND_ASSIGNMENT_OPERATOR:
            lhs = children(expression)[0]
        elif expression.kind == K.UNARY_OPERATOR and unary_op(expression)[0] in {"++", "--"}:
            lhs = children(expression)[0]
        else:
            continue
        lhs = unwrap(lhs)
        if lhs.kind == K.DECL_REF_EXPR:
            continue
        direct = referenced_fields(lhs, tracked, {})
        if fields := referenced_fields(lhs, tracked, aliases) - direct:
            yield lhs, fields


# ------------------------------------------------ Inv2 protocol projection
# Flow and the check helpers shared by the R1–R3, R4–R8 and R9 modules.

Q = "scx_dispatch_q."

TASK = "sched_ext_entity."

LINKS = {Q + "list", Q + "priq", TASK + "dsq_priq", "scx_dsq_list_node.node"}

ENQUEUE = "dispatch_enqueue"

UNLINK = "task_unlink_from_dsq"

CREATE = "scx_bpf_create_dsq"

DESTROY = "destroy_dsq"

INSERT_KFUNCS = (
    "__scx_bpf_dsq_insert_vtime",
    "scx_bpf_dsq_insert",
    "scx_bpf_dsq_insert___v2",
    "scx_bpf_dsq_insert_vtime",
)


def code(cursor):
    """Canonical token spelling for recognizing operands in the pinned dialect."""
    return " ".join(t.spelling for t in tokens(cursor))


def args(call):
    return tuple(code(unwrap(arg)) for arg in call.get_arguments())


def where(fn, cursor=None):
    loc = fn.loc if cursor is None else fn.tu.cursor_loc(cursor)
    return f"{fn.name} {loc.short}"


def check(rule, status, site, message, path=()):
    return Check(rule, status, site, message, via=path,
                 witness_kind="cfg" if path else "", origin_kind="structural")


class Gap(Exception):
    """The projection does not support an observed source construct."""


def function(session, name):
    fn = session.program.get(name)
    if fn is None:
        raise Gap(f"Missing definition of {name}.")
    return fn


@dataclass(frozen=True)
class Event:
    cursor: object
    label: str


class Flow:
    """Project scheduler statements onto a small protocol for one function.

    Exact operands identify effects. Branch-sensitive checks run over the CFG.
    The projection gaps are reported as INCOMPLETE.
    """

    def __init__(self, session, name):
        self.fn = function(session, name)
        self.cfg = CFG(self.fn.cursor)
        self.facts = session.facts.facts(self.fn)
        self.events = {}
        self.tests = {}

    def event(self, cursor, label):
        node = self.cfg.owner(cursor.extent.start.offset)
        if node is None:
            raise Gap(f"Cannot place {label} at {where(self.fn, cursor)}.")
        self.events.setdefault(node.id, []).append(Event(cursor, label))

    def calls(self, name, operands, label, *, prefix=False, allow_other=False):
        hits = []
        for f in self.facts:
            if f.kind != "call" or f.target != name:
                continue
            actual = args(f.node)
            if (actual[:len(operands)] if prefix else actual) == operands:
                self.event(f.node, label)
                hits.append(f.node)
            elif not allow_other:
                raise Gap(f"Unsupported operands to {name} at {where(self.fn, f.node)}.")
        return hits

    def statements(self, spelling, label):
        hits = []
        for node in self.cfg.nodes:
            if node.kind == "stmt" and code(node.cursor) == spelling:
                self.event(node.cursor, label)
                hits.append(node.cursor)
        return hits

    def condition(self, spelling, label):
        for node in self.cfg.nodes:
            if node.kind != "cond":
                continue
            expr, positive = unwrap_condition(node.cursor)
            if code(expr) == spelling:
                self.tests[node.id] = label, positive

    def locks(self, queue="dsq"):
        for fact in self.facts:
            if fact.kind == "guard" and fact.target == Q + "lock":
                raise Gap(f"Scoped queue lock at {where(self.fn, fact.node)}.")
            if fact.kind not in {"lock", "unlock", "trylock"}:
                continue
            operands = args(fact.node)
            if fact.target != Q + "lock" and not any("-> lock" in arg for arg in operands):
                continue
            if operands[:1] != (f"& {queue} -> lock",) or fact.kind == "trylock":
                raise Gap(f"Unsupported queue lock operand at {where(self.fn, fact.node)}.")
            self.event(fact.node, fact.kind)

    def stable(self, *names):
        """Require every store to these local bindings to be modeled."""
        modeled = {e.cursor for events in self.events.values() for e in events}
        for cursor in self.fn.cursor.walk_preorder():
            pair = assignment(cursor)
            if pair is None or pair[0].kind not in {K.VAR_DECL, K.DECL_REF_EXPR}:
                continue
            if pair[0].spelling not in names:
                continue
            node = self.cfg.owner(cursor.extent.start.offset)
            if node is None or (node.cursor not in modeled and cursor not in modeled):
                raise Gap(f"Unmodeled reassignment of {pair[0].spelling} at {where(self.fn, cursor)}.")

    def projected(self, offset):
        """The statement containing offset carries some modeled event."""
        node = self.cfg.owner(offset)
        return node is not None and bool(self.events.get(node.id))

    def modeled(self, offset):
        """An event was recorded for the expression starting exactly at offset."""
        node = self.cfg.owner(offset)
        return node is not None and any(e.cursor.extent.start.offset == offset
                                        for e in self.events.get(node.id, ()))

    def run(self, rule, initial, transfer, assume, required):
        seen = set()
        failures = {}

        def emit(message, state, cursor, path, status="FAIL"):
            site = where(self.fn, cursor)
            failures.setdefault((site, message, status), check(rule, status, site, message, path))
            return state

        def step(node, state, path):
            events = self.events.get(node.id, ())
            for event in sorted(events, key=lambda e: e.cursor.extent.end.offset):
                seen.add(event.label)
                state, error = transfer(state, event.label)
                if error:
                    emit(error, state, event.cursor, path)
            if node.kind == "exit":
                seen.add("exit")
                _, error = transfer(state, "exit")
                if error:
                    emit(error, state, None, path)
            return state

        def branch(node, edge, state, path):
            if node.id in self.tests:
                label, positive = self.tests[node.id]
                seen.add(label)
                state, error = assume(state, label, (edge == "true") == positive)
                if error:
                    emit(error, state, node.cursor, path)
                return state
            if node.kind == "cond" and is_zero(node.cursor) and edge == "true":
                return None
            return state

        offsets = [e.cursor.extent.start.offset for events in self.events.values() for e in events]
        for _ in walk_flow(self.fn, initial, step, branch, cfg=self.cfg, effects=offsets):
            pass
        missing = (set(required) | {"exit"}) - seen
        if missing:
            emit(f"Missing reachable evidence for {', '.join(sorted(missing))}.",
                 initial, None, (), "INCOMPLETE")
        return list(failures.values())


def proved(rule, failures, fn, message):
    return failures or [check(rule, "OK", where(fn), message)]


def no_branch(state, _label, _truth):
    return state, None


def ordered(flow, rule, labels, message):
    """Every normal path visits the protocol milestones once, in order."""
    def step(index, label):
        if label == "exit" and index == len(labels):
            return index, None
        if index < len(labels) and label == labels[index]:
            return index + 1, None
        return index, f"Unexpected {label} at milestone {index + 1}."

    return proved(rule, flow.run(rule, 0, step, no_branch, labels), flow.fn, message)


def only_return(session, name, expression):
    fn = function(session, name)
    body = children(fn.cursor)[-1]
    if [code(c) for c in children(body)] != [f"return {expression}"]:
        raise Gap(f"Review the return value of {where(fn)}.")
    return fn


def destruction(session):
    flow = Flow(session, DESTROY)
    flow.locks()
    flow.statements("dsq = find_user_dsq ( sch , dsq_id )", "lookup")
    flow.statements("dsq -> id = SCX_DSQ_INVALID", "invalidate")
    flow.condition("dsq", "found")
    flow.condition("dsq -> nr", "nonempty")
    flow.condition("rhashtable_remove_fast ( & sch -> dsq_hash , & dsq -> hash_node , dsq_hash_params )", "remove")
    return flow


def removal(session):
    unlink = Flow(session, UNLINK)
    unlink.calls("list_del_init", ("& p -> scx . dsq_list . node",), "unlink")
    unlink.calls("rb_erase", ("& p -> scx . dsq_priq", "& dsq -> priq"), "erase")
    unlink.statements("p -> scx . dsq_flags &= ~ SCX_TASK_DSQ_ON_PRIQ", "clear flag")
    unlink.calls("dsq_dec_nr", ("dsq", "p"), "decrement")
    unlink.condition("p -> scx . dsq_flags & SCX_TASK_DSQ_ON_PRIQ", "priority")
    unlink.stable("p", "dsq")
    return unlink


def number_update(session, name, operator):
    flow = Flow(session, name)
    flow.statements(f"* ( volatile typeof ( dsq -> nr ) * ) & ( dsq -> nr ) = ( dsq -> nr {operator} 1 )", "update")
    return flow


def reviewed(rule, site, message):
    """Record a manually audited contract, admitted only for the verified pin."""
    return replace(check(rule, "OK", site, message), witness_kind="source-review")


def premise(rule, identifier, site, message):
    """Record an explicit, unproved premise with the other evidence."""
    return replace(check(rule, "INCOMPLETE", site, message), reason_id=identifier)


def container_value(value, pointer, typ, member):
    value = unwrap(value)
    if value.kind != K.StmtExpr:
        return False
    body = children(children(value)[0])
    if len(body) != 3 or body[0].kind != K.DECL_STMT or body[1].kind != K.DECL_STMT or [c.kind for c in children(body[1])] != [K.STATIC_ASSERT]:
        return False
    temp = assignment(children(body[0])[0])
    return (temp is not None and temp[0].spelling == "__mptr"
            and code(unwrap(temp[1])) == pointer
            and code(unwrap(body[-1])) == f"__mptr - __builtin_offsetof ( {typ} , {member} )")


def container_assignment(flow, name, pointer, typ, member, label):
    for node in flow.cfg.nodes:
        if node.kind != "stmt":
            continue
        cursor = node.cursor
        if cursor.kind == K.DECL_STMT and len(children(cursor)) == 1:
            cursor = children(cursor)[0]
        pair = assignment(cursor)
        if pair and pair[0].spelling == name and container_value(pair[1], pointer, typ, member):
            flow.event(node.cursor, label)
