# CursorKind constants are added after the class is defined, so Pylance can't see them.
# pyright: reportAttributeAccessIssue=false
"""
List what one function does, in source order.

A fact is one event that our invariants care about:

  - call / icall : a direct call, or an indirect call through a function pointer
  - read / write: an access to a struct field, named "struct.field" (for example "scx_dispatch_q.seq")
  - addr: the address of a field is passed on (e.g. &dsq->list to list_add)
  - lock / unlock: a lock primitive (spinlock, RCU, mutex), with its lock class
  - trylock: a lock that is only held if the call returned true
  - guard: a scoped lock from guard() / scoped_guard(), released at the end of its block
  - assert_held: lockdep_assert_held(): the developers say this lock is held here

Facts only look at one function at a time and don't know about if/else: they say what happens and 
where. Which locks are held at each point is worked out later by the dataflow step, which follows the control flow and the calls.

We work on the preprocessed code, so all kernel macros are already expanded. Here, we mostly work on recognizing what the expanded 
code means: for example WRITE_ONCE(dsq->seq, dsq->seq + 1) mentions dsq->seq ten times, but it is only one write and one read.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import clang.cindex as ci

from .frontend import SrcLoc
from .program import Function

K = ci.CursorKind

########### lock primitives (names after macro expansion)
# raw_spin_lock(l): _raw_spin_lock(l)
# raw_spin_lock_irqsave(l, f): f = _raw_spin_lock_irqsave(l)
# spin_lock(l): spin_lock(l) (static inline wrapper, kept as is)
# mutex_lock(l): mutex_lock_nested(l, 0) (with lockdep)
# rcu_read_lock(): rcu_read_lock() (static inline)
ACQUIRE = {
    "_raw_spin_lock": "spin", "_raw_spin_lock_irqsave": "spin", "_raw_spin_lock_irq": "spin",
    "_raw_spin_lock_bh": "spin", "_raw_spin_lock_nested": "spin",
    "_raw_spin_lock_irqsave_nested": "spin", "_raw_spin_lock_nest_lock": "spin",
    "spin_lock": "spin", "spin_lock_irq": "spin", "spin_lock_bh": "spin",
    "mutex_lock": "mutex", "mutex_lock_nested": "mutex", "_raw_read_lock": "rw", "_raw_write_lock": "rw",
    "rcu_read_lock": "rcu", "rcu_read_lock_sched": "rcu", "rcu_read_lock_bh": "rcu",
    "rcu_read_lock_any_held": None,  # a query, not an acquire (filtered below)
}
RELEASE = {
    "_raw_spin_unlock": "spin", "_raw_spin_unlock_irqrestore": "spin", "_raw_spin_unlock_irq": "spin",
    "_raw_spin_unlock_bh": "spin", "spin_unlock": "spin", "spin_unlock_irq": "spin",
    "spin_unlock_irqrestore": "spin", "spin_unlock_bh": "spin", "mutex_unlock": "mutex",
    "_raw_read_unlock": "rw", "_raw_write_unlock": "rw",
    "rcu_read_unlock": "rcu", "rcu_read_unlock_sched": "rcu", "rcu_read_unlock_bh": "rcu",
}
TRYLOCK = {"_raw_spin_trylock": "spin", "spin_trylock": "spin", "mutex_trylock": "mutex"}
ACQUIRE = {k: v for k, v in ACQUIRE.items() if v}
RCU_CLASS = "rcu"
# lockdep_assert_held(l): WARN_ON(debug_locks && !lock_is_held(&(l)->dep_map))
ASSERT_HELD = {"lock_is_held", "lock_is_held_type"}
# Functions that just return their (lock) argument
PASSTHROUGH = {"spinlock_check"}

PRIMITIVES = set(ACQUIRE) | set(RELEASE) | set(TRYLOCK) | ASSERT_HELD

# Every kind of fact this module produces (see the module docstring).
# The facts command only accepts these for --kinds.
# Compiler builtins that write memory like the library calls they stand for: kept as calls.
MEMORY_BUILTINS = frozenset({"__builtin_memset", "__builtin_memcpy", "__builtin_memmove"})

FACT_KINDS = ("call", "icall", "read", "write", "addr", "lock", "unlock", "trylock", "guard", "assert_held")

# Tokens that start a region whose operand is never evaluated (only its type
# is used). READ_ONCE/WRITE_ONCE/BUILD_BUG_ON put field accesses in these
UNEVALUATED_KEYWORDS = {
    "sizeof", "typeof", "__typeof__", "__typeof", "typeof_unqual", "__typeof_unqual__",
    "_Alignof", "__alignof__", "__alignof", "_Generic", "__builtin_types_compatible_p",
}

PREFIX_OPS = {"&", "*", "!", "-", "~", "+", "++", "--"}
ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}

@dataclass
class Fact:
    kind: str
    loc: SrcLoc
    target: str = ""  #field ("struct.field"), lock class, or callee name
    text: str = ""  #source text of the expression
    once: bool = False  #access through READ_ONCE/WRITE_ONCE (volatile)
    op: str = ""  # '=', '+=', '++' for writes; primitive name for locks
    scope_end: SrcLoc | None = None  #guards: destructor runs here
    extra: dict = field(default_factory=dict)
    offset: int = 0  #start offset in the .i file (ordering, scope tests)
    end: int = 0  #end offset in the .i file
    node: object = field(default=None, repr=False, compare=False)  #libclang cursor

    @property
    def time(self) -> int:
        """
        When the event happens during execution of its statement.

        A call takes effect after its arguments are evaluated, aka at its end, and a field access at its start. For a guard, the 
        lock is taken when the initializer (aka the constructor call) has run,aka at the end of the declaration.
        """
        if self.kind in ("call", "icall", "lock", "unlock", "trylock", "assert_held", "guard"):
            return self.end
        return self.offset

    def __str__(self) -> str:
        s = f"{self.loc.short:>16}  {self.kind:<11} {self.target}"
        if self.op:
            s += f"  [{self.op}]"
        if self.once:
            s += "  (ONCE)"
        if self.scope_end:
            s += f"  until {self.scope_end.short}"
        return s

#################################################### small AST helpers #################################################### 

def tokens(c: ci.Cursor) -> list[ci.Token]:
    return list(c.get_tokens())


def text(c: ci.Cursor, limit: int = 160) -> str:
    return " ".join(t.spelling for t in c.get_tokens())[:limit]


def children(c: ci.Cursor) -> list[ci.Cursor]:
    return list(c.get_children())


def strip(c: ci.Cursor) -> ci.Cursor:
    """
    skip parentheses and implicit casts (shown by libclang as UNEXPOSED_EXPR)
    """
    while c.kind in (K.PAREN_EXPR, K.UNEXPOSED_EXPR) and len(children(c)) == 1:
        c = children(c)[0]
    return c


def unary_op(c: ci.Cursor) -> tuple[str, bool]:
    """
    operator of a UNARY_OPERATOR and whether it is postfix
    """
    toks = tokens(c)
    kids = children(c)
    if not toks or not kids:
        return "", False
    sub_start = kids[0].extent.start.offset
    if toks[0].extent.start.offset < sub_start and toks[0].spelling in PREFIX_OPS:
        return toks[0].spelling, False
    if toks[-1].spelling in ("++", "--"):
        return toks[-1].spelling, True
    return "", False


def binary_op(c: ci.Cursor) -> str:
    """
    operator of a BINARY_OPERATOR / COMPOUND_ASSIGNMENT_OPERATOR.
    """
    kids = children(c)
    if len(kids) == 2:
        lhs_end = kids[0].extent.end.offset
        for t in c.get_tokens():
            if t.extent.start.offset >= lhs_end:
                return t.spelling
    return c.spelling


def record_name(decl: ci.Cursor) -> str | None:
    """
    Name of the struct a FIELD_DECL belongs to, skipping anonymous structs/unions.

    Returns None for a struct declared inside a function body (for example the local `union { typeof(x) __val; char __c[1]; }` 
    of WRITE_ONCE): those are temporaries, not shared state.
    """
    p = decl.semantic_parent
    while p is not None and (not p.spelling or "(anonymous" in p.spelling or "unnamed" in p.spelling):
        if p.kind == K.FUNCTION_DECL:
            return None
        p = p.semantic_parent
    if p is None or p.kind == K.FUNCTION_DECL:
        return None
    return p.spelling


def field_id(member: ci.Cursor) -> str | None:
    ref = member.referenced
    if ref is None or ref.kind != K.FIELD_DECL:
        return f"?.{member.spelling}"
    rec = record_name(ref)
    return f"{rec}.{ref.spelling}" if rec else None


def unevaluated_ranges(fn: ci.Cursor) -> list[tuple[int, int]]:
    """
    offsets [start, end) of sizeof(...)/typeof(...) operands in a function
    """
    toks = tokens(fn)
    out = []
    for i, t in enumerate(toks):
        if t.spelling in UNEVALUATED_KEYWORDS and i + 1 < len(toks) and toks[i + 1].spelling == "(":
            depth = 0
            for j in range(i + 1, len(toks)):
                if toks[j].spelling == "(":
                    depth += 1
                elif toks[j].spelling == ")":
                    depth -= 1
                    if depth == 0:
                        out.append((toks[i + 1].extent.start.offset, toks[j].extent.end.offset))
                        break
    return out


def cleanup_function(var: ci.Cursor) -> str | None:
    """
    `__attribute__((__cleanup__(f)))` on a variable -> f.

    guard(x)(l) declares two such variables. The second one, `__class_x_cleanup_ctx`, has an empty body (it only exists for clang's lock
    context analysis), so it is ignored here.
    """
    m = re.search(r"__cleanup__ \( (\w+) \)", text(var, 100000))
    if not m or CLEANUP_CTX.match(m.group(1)):
        return None
    return m.group(1)


CLEANUP_CTX = re.compile(r"^__class_\w+_cleanup_ctx$")
GUARD_CTOR = re.compile(r"^class_(\w+)_constructor$")

#################################################### lock class resolution #################################################### 

class LockResolver:
    """Turn the argument of a lock primitive into a lock *class*.

    Like lockdep, we name a lock by where it lives, not by its address:
      &dsq->lock: "scx_dispatch_q.lock"
      &p->pi_lock: "task_struct.pi_lock"
      &rq->__lock: "rq.__lock"
      &scx_tasks_lock: "global:scx_tasks_lock"
      a parameter `lock`: "param:lock" (the caller fills in its argument later)
      __rq_lockp(rq):  found by looking at what the callee returns
    """

    def __init__(self, program):
        self.program = program
        self._ret_cache: dict[str, str] = {}

    def resolve(self, expr: ci.Cursor, fn: ci.Cursor, depth: int = 0) -> str:
        e = strip(expr)
        if depth > 6:
            return f"unknown:{text(e, 60)}"
        if e.kind == K.CSTYLE_CAST_EXPR:
            return self.resolve(children(e)[-1], fn, depth + 1)
        if e.kind == K.UNARY_OPERATOR:
            op, _ = unary_op(e)
            sub = strip(children(e)[0])
            if op == "&":
                if sub.kind == K.MEMBER_REF_EXPR:
                    if sub.spelling == "dep_map":  # &(l)->dep_map from lockdep_assert_held
                        return self.resolve(self._member_base(sub), fn, depth + 1)
                    return field_id(sub) or f"local:{text(sub, 40)}"
                if sub.kind == K.DECL_REF_EXPR:
                    return self._decl(sub, fn, depth, address_of=True)
                if sub.kind == K.ARRAY_SUBSCRIPT_EXPR:
                    return self.resolve(children(sub)[0], fn, depth + 1)
            return f"unknown:{text(e, 60)}"
        if e.kind == K.MEMBER_REF_EXPR:
            # a pointer-to-lock field or ->dep_map base
            return f"ptrfield:{field_id(e) or text(e, 40)}"
        if e.kind == K.DECL_REF_EXPR:
            return self._decl(e, fn, depth, address_of=False)
        if e.kind == K.CALL_EXPR:
            callee = e.referenced.spelling if e.referenced is not None else ""
            args = list(e.get_arguments())
            if callee in PASSTHROUGH and args:
                return self.resolve(args[0], fn, depth + 1)
            return self._returns(callee, depth)
        if e.kind == K.CONDITIONAL_OPERATOR:
            kids = children(e)
            a, b = self.resolve(kids[1], fn, depth + 1), self.resolve(kids[2], fn, depth + 1)
            return a if a == b else f"{a}|{b}"
        return f"unknown:{text(e, 60)}"

    def _member_base(self, member: ci.Cursor) -> ci.Cursor:
        kids = children(member)
        return kids[0] if kids else member

    def _decl(self, ref: ci.Cursor, fn: ci.Cursor, depth: int, address_of: bool) -> str:
        d = ref.referenced
        if d is None:
            return f"unknown:{ref.spelling}"
        if d.kind == K.PARM_DECL:
            return f"param:{d.spelling}"
        if d.kind == K.VAR_DECL:
            if d.semantic_parent is not None and d.semantic_parent.kind == K.TRANSLATION_UNIT:
                return f"global:{d.spelling}"
            if address_of:
                return f"local:{d.spelling}"
            init = self._initializer(d)
            if init is not None:
                return self.resolve(init, fn, depth + 1)
            # assigned later: use the first plain assignment in the function
            for c in fn.walk_preorder():
                if c.kind == K.BINARY_OPERATOR and binary_op(c) == "=":
                    lhs, rhs = children(c)
                    lhs = strip(lhs)
                    if lhs.kind == K.DECL_REF_EXPR and lhs.referenced == d:
                        return self.resolve(rhs, fn, depth + 1)
            return f"local:{d.spelling}"
        return f"unknown:{ref.spelling}"

    @staticmethod
    def _initializer(var: ci.Cursor) -> ci.Cursor | None:
        toks = tokens(var)
        if "=" not in [t.spelling for t in toks]:
            return None
        kids = [k for k in children(var) if k.kind not in (K.TYPE_REF, K.UNEXPOSED_ATTR)]
        return kids[-1] if kids else None

    def _returns(self, callee: str, depth: int) -> str:
        if callee in self._ret_cache:
            return self._ret_cache[callee]
        f = self.program.get(callee)
        if f is None:
            return f"unknown:{callee}()"
        self._ret_cache[callee] = f"unknown:{callee}()"  #recursion guard
        classes = []
        for c in f.cursor.walk_preorder():
            if c.kind == K.RETURN_STMT and children(c):
                classes.append(self.resolve(children(c)[0], f.cursor, depth + 1))
        uniq = sorted(set(classes))
        res = uniq[0] if len(uniq) == 1 else ("|".join(uniq) if uniq else f"unknown:{callee}()")
        self._ret_cache[callee] = res
        return res

#################################################### the fact extraction ####################################################
class FactExtractor:
    """
    Walks one function's syntax tree once and returns its facts in source order.
    """

    def __init__(self, program):
        self.program = program
        self.locks = LockResolver(program)
        self._cache: dict[str, list[Fact]] = {}

    def facts(self, fn: Function) -> list[Fact]:
        if fn.name not in self._cache:
            self._cache[fn.name] = self._extract(fn)
        return self._cache[fn.name]

    def _extract(self, fn: Function) -> list[Fact]:
        tu, root = fn.tu, fn.cursor
        skip = unevaluated_ranges(root)
        out: list[Fact] = []

        def unevaluated(c: ci.Cursor) -> bool:
            o = c.extent.start.offset
            return any(a <= o < b for a, b in skip)

        def add(kind: str, c: ci.Cursor, **kw) -> None:
            out.append(
                Fact(
                    kind,
                    tu.cursor_loc(c),
                    text=text(c),
                    offset=c.extent.start.offset,
                    end=c.extent.end.offset,
                    node=c,
                    **kw,
                )
            )

        # parent pointers: libclang expressions have no .parent
        parent: dict = {}
        stack = [root]
        order = []
        while stack:
            c = stack.pop()
            order.append(c)
            kids = children(c)
            for k in kids:
                parent[k.hash] = c
            stack.extend(reversed(kids))

        for c in order:
            if unevaluated(c):
                continue
            if c.kind == K.CALL_EXPR:
                self._call(c, root, add)
            elif c.kind == K.MEMBER_REF_EXPR:
                self._member(c, parent, add)
            elif c.kind == K.VAR_DECL:
                fn_name = cleanup_function(c)
                if fn_name:
                    scope = parent.get(c.hash)
                    while scope is not None and scope.kind not in (K.COMPOUND_STMT, K.FOR_STMT):
                        scope = parent.get(scope.hash)
                    end = scope.extent.end if scope is not None else c.extent.end
                    add(
                        "guard",
                        c,
                        target=self._guard_class(c, root),
                        op=c.type.spelling.replace("class_", "").removesuffix("_t"),
                        scope_end=tu.loc(end),
                        extra={"scope_end_offset": end.offset, "var": c.spelling, "destructor": fn_name},
                    )
        out.sort(key=lambda f: f.offset)
        return out

    def _call(self, c: ci.Cursor, fn: ci.Cursor, add) -> None:
        ref = c.referenced
        if ref is None or ref.kind != K.FUNCTION_DECL:
            kids = children(c)
            add("icall", c, target=text(kids[0], 80) if kids else "?")
            return
        name = ref.spelling
        if (name.startswith("__builtin") and name not in MEMORY_BUILTINS) or name.startswith("__compiletime_assert"):
            return
        args = list(c.get_arguments())
        if name in ACQUIRE:
            cls = RCU_CLASS if ACQUIRE[name] == "rcu" else self._lock_arg(args, fn)
            add("lock", c, target=cls, op=name)
        elif name in RELEASE:
            cls = RCU_CLASS if RELEASE[name] == "rcu" else self._lock_arg(args, fn)
            add("unlock", c, target=cls, op=name)
        elif name in TRYLOCK:
            add("trylock", c, target=self._lock_arg(args, fn), op=name)
        elif name in ASSERT_HELD:
            add("assert_held", c, target=self._lock_arg(args, fn), op=name)
        add("call", c, target=name, extra={"args": [text(a, 80) for a in args]})

    def _guard_class(self, var: ci.Cursor, fn: ci.Cursor) -> str:
        """
        Lock class of guard(x)(arg): resolve arg if it is a lock pointer.
        """
        init = LockResolver._initializer(var)
        init = strip(init) if init is not None else None
        if init is None or init.kind != K.CALL_EXPR or init.referenced is None:
            return "unknown:guard"
        ctor = init.referenced.spelling
        args = list(init.get_arguments())
        if not args:  # guard(rcu)(), guard(preempt)() ...
            m = GUARD_CTOR.match(ctor)
            return m.group(1) if m else ctor
        cls = self.locks.resolve(args[0], fn)
        # guard(rq_lock)(rq), guard(task_rq_lock)(p): the argument is the object,
        # not the lock. the dataflow pass finds the lock inside the constructor.
        return cls if not cls.startswith("param:") and not cls.startswith("unknown") else f"via {ctor}"

    def _lock_arg(self, args, fn) -> str:
        return self.locks.resolve(args[0], fn) if args else "unknown:noarg"

    
    @staticmethod
    def _is_lock_operand(c: ci.Cursor) -> bool:
        """
        is c an argument of a lock primitive / guard constructor or the initializer of a guard variable?
        """
        if c.kind == K.CALL_EXPR and c.referenced is not None:
            n = c.referenced.spelling
            return n in PRIMITIVES or bool(GUARD_CTOR.match(n)) or n in PASSTHROUGH
        if c.kind == K.MEMBER_REF_EXPR and c.spelling == "dep_map":
            return True
        if c.kind == K.VAR_DECL:
            return "__cleanup__" in text(c, 100000)
        return False

    def _member(self, m: ci.Cursor, parent: dict, add) -> None:
        """
        Decide whether a field access (a->b or a.b) is a read, a write or an addr.

        Looking at dsq->seq alone doesn't tell us what happens to it, what matters is what is around it. So we walk up from the field through its
        parents and decide at the first one that means something:
          dsq->id = x : the left side of an assignment -> write
          d->seq += 2, d->nr++: changed in place -> write + read
          foo(&dsq->list): its address is passed on -> addr
          if (dsq->nr) ...: anything else  -> read

        Parentheses and casts don't change anything, so we just step over them. A volatile cast means READ_ONCE / WRITE_ONCE, so we mark the fact "once".

        Three cases to check:
          - p->scx.dsq_seq: p->scx is only part of the path, not an access of its own (but in kit->dsq->lock, kit->dsq loads a pointer: a read)
          - *(volatile T *)&x is what READ_ONCE/WRITE_ONCE expand to, so we treat it as x and keep walking up
          - &dsq->lock given to a lock function is already a lock fact, so it doesn't also become an addr
        """
        fid = field_id(m)
        if fid is None:
            return
        e, once = m, False
        while True:
            p = parent.get(e.hash)
            if p is None:
                add("read", m, target=fid)
                return
            if p.kind in (K.PAREN_EXPR, K.UNEXPOSED_EXPR):
                e = p
                continue
            if p.kind == K.CSTYLE_CAST_EXPR:
                if "volatile" in p.type.spelling:
                    once = True
                e = p
                continue
            if p.kind == K.MEMBER_REF_EXPR:
                # m is the base of another access: `a.b` names a sub-object (no
                # access of its own); `a->b` reads the pointer a.
                after = [t.spelling for t in p.get_tokens() if t.extent.start.offset >= e.extent.end.offset]
                if after[:1] == ["->"]:
                    add("read", m, target=fid, once=once)
                return
            if p.kind == K.ARRAY_SUBSCRIPT_EXPR and children(p)[0] == e:
                e = p  # x->arr[i] = v counts as a write of x->arr
                continue
            if p.kind in (K.BINARY_OPERATOR, K.COMPOUND_ASSIGNMENT_OPERATOR):
                op = binary_op(p)
                if op in ASSIGN_OPS and children(p)[0] == e:
                    add("write", m, target=fid, op=op, once=once)
                    if op != "=":
                        add("read", m, target=fid, once=once)
                else:
                    add("read", m, target=fid, once=once)
                return
            if p.kind == K.UNARY_OPERATOR:
                op, postfix = unary_op(p)
                if op in ("++", "--"):
                    add("write", m, target=fid, op=op, once=once)
                    add("read", m, target=fid, once=once)
                    return
                if op == "&":
                    # &x: if it is immediately dereferenced (*(volatile T *)&x, which is
                    # what READ_ONCE/WRITE_ONCE expand to), it is an access of x.
                    q = p
                    while True:
                        qp = parent.get(q.hash)
                        if qp is None:
                            break
                        if qp.kind in (K.PAREN_EXPR, K.UNEXPOSED_EXPR):
                            q = qp
                            continue
                        if qp.kind == K.CSTYLE_CAST_EXPR:
                            if qp.type.spelling == "void":
                                # (void)(&x) throws the address away: no access at all
                                # lockdep_assert_held() ends with this in v7.1
                                return
                            once = once or "volatile" in qp.type.spelling
                            q = qp
                            continue
                        break
                    if qp is not None and qp.kind == K.UNARY_OPERATOR and unary_op(qp)[0] == "*":
                        e = qp
                        continue
                    if qp is not None and self._is_lock_operand(qp):
                        return  # &dsq->lock given to a lock primitive: recorded as a lock fact
                    add("addr", m, target=fid)
                    return
                add("read", m, target=fid, once=once)
                return
            add("read", m, target=fid, once=once)
            return