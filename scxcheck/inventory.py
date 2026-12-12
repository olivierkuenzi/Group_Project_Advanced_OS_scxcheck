"""
Find every sched_ext kfunc and where a BPF scheduler may call it from.

We read this from the kernel source (ext.c, ext_idle.c) instead of writing the list by hand, so it always 
matches the kernel version we analyze. We read the plain .c text here, not the .i file, because in the .i file the
BTF_ID_FLAGS macros have turned into assembly and the kfunc names are gone.

A kfunc is declared in four layers, and we parse each one:

* kfunc sets:   BTF_KFUNCS_START(set) ... BTF_ID_FLAGS(func, name, flags) ... END, with #ifdef CONFIG_ blocks 
                evaluated against our .config
* set objects:  static const struct btf_kfunc_id_set X = { .set = &set, .filter = f }
* registration: register_btf_kfunc_id_set(BPF_PROG_TYPE_*, &X)
* filter:       scx_kfunc_context_filter() and its table scx_kf_allow_flags[], which say which sched_ext 
                callback (op) may use which set.

Three rules of the filter are if statements, not data, so we copy them into FILTER_RULES by hand. check_filter_rules() makes 
sure that exact text is still in the kernel source, so a kernel change can't make them silently wrong.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .kconfig import KConfig

PROG_STRUCT_OPS = "BPF_PROG_TYPE_STRUCT_OPS"
PROG_SYSCALL = "BPF_PROG_TYPE_SYSCALL"
PROG_TRACING = "BPF_PROG_TYPE_TRACING"

# Source text the hand-encoded rules depend on. check_filter_rules() fails if
# any of these lines disappear, so a kernel change cannot silently invalidate them.
FILTER_RULES = {
    "syscall": "if (prog->type == BPF_PROG_TYPE_SYSCALL)\n"
    "\t\treturn (in_unlocked || in_select_cpu || in_idle || in_any) ? 0 : -EACCES;",
    "non_struct_ops": "if (prog->type != BPF_PROG_TYPE_STRUCT_OPS)\n"
    "\t\treturn (in_any || in_idle) ? 0 : -EACCES;",
    "any_idle_every_op": "if (in_any || in_idle)\n\t\treturn 0;",
}
# Variables of the filter that are allowed under each rule above
SYSCALL_ALLOWED_VARS = {"in_unlocked", "in_select_cpu", "in_idle", "in_any"}
NON_STRUCT_OPS_ALLOWED_VARS = {"in_any", "in_idle"}
EVERY_OP_VARS = {"in_any", "in_idle"}

@dataclass
class Loc:
    file: str
    line: int

    def __str__(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class KfuncEntry:
    """One BTF_ID_FLAGS(func, ...) line in one kfunc set."""

    name: str
    flags: list[str]
    set: str
    loc: Loc
    config_condition: str | None = None


@dataclass
class Kfunc:
    """Everything we know about one kfunc, merged over all the sets it is in."""

    name: str
    sets: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    entries: list[Loc] = field(default_factory=list)
    config_condition: str | None = None
    prog_types: list[str] = field(default_factory=list)
    struct_ops_ops: list[str] | str = field(default_factory=list)  # list of ops, or "all"


@dataclass
class Inventory:
    kfuncs: dict[str, Kfunc]
    sets: dict[str, list[str]]  # set name -> kfunc names (enabled ones)
    set_objects: dict[str, dict]  # btf_kfunc_id_set var -> {"set", "filter", "loc"}
    registrations: dict[str, list[str]]  # set name -> prog types
    allow_groups: dict[str, str]  # filter var (in_x) -> set name
    group_of_var: dict[str, str]  # filter var (in_x) -> SCX_KF_ALLOW_* group
    op_groups: dict[str, list[str]]  # op -> SCX_KF_ALLOW_* groups
    disabled: list[KfuncEntry]  # entries compiled out by the .config

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, default=str)



def _strip_comments(line: str) -> str:
    return re.sub(r"/\*.*?\*/|//.*$", "", line)

################# kfunc sets

def parse_kfunc_sets(path: Path, cfg: KConfig) -> tuple[list[KfuncEntry], list[KfuncEntry]]:
    """
    Return (enabled, disabled) BTF_ID_FLAGS entries of all kfunc sets in a file
    """
    enabled: list[KfuncEntry] = []
    disabled: list[KfuncEntry] = []
    cur_set: str | None = None
    cond_stack: list[tuple[str, bool]] = []  # (directive, value) of #if blocks inside a set
    for n, raw in enumerate(path.read_text().splitlines(), 1):
        line = _strip_comments(raw).strip()
        m = re.match(r"BTF_KFUNCS_START\((\w+)\)", line)
        if m:
            cur_set, cond_stack = m.group(1), []
            continue
        if cur_set is None:
            continue
        if re.match(r"BTF_KFUNCS_END\(", line):
            if cond_stack:
                raise ValueError(f"{path}:{n}: unbalanced #if inside {cur_set}")
            cur_set = None
            continue
        if re.match(r"#\s*if", line):
            cond_stack.append((line, cfg.eval_condition(line)))
            continue
        if re.match(r"#\s*else", line):
            d, v = cond_stack.pop()
            cond_stack.append((f"!({d})", not v))
            continue
        if re.match(r"#\s*endif", line):
            cond_stack.pop()
            continue
        m = re.match(r"BTF_ID_FLAGS\(\s*func\s*,\s*(\w+)\s*(?:,\s*(.*))?\)", line)
        if m:
            flags = [f.strip() for f in (m.group(2) or "").split("|") if f.strip()]
            cond = " && ".join(d for d, _ in cond_stack) or None
            e = KfuncEntry(m.group(1), flags, cur_set, Loc(path.name, n), cond)
            (enabled if all(v for _, v in cond_stack) else disabled).append(e)
        elif line:
            raise ValueError(f"{path}:{n}: unexpected line inside {cur_set}: {raw!r}")
    return enabled, disabled

################# set objects
def parse_set_objects(text: str, fname: str) -> dict[str, dict]:
    out = {}
    for m in re.finditer(
        r"static const struct btf_kfunc_id_set (\w+) = \{(.*?)\};", text, re.S
    ):
        body = m.group(2)
        s = re.search(r"\.set\s*=\s*&(\w+)", body)
        f = re.search(r"\.filter\s*=\s*(\w+)", body)
        out[m.group(1)] = {
            "set": s.group(1) if s else None,
            "filter": f.group(1) if f else None,
            "loc": Loc(fname, text.count("\n", 0, m.start()) + 1),
        }
    return out

#################  registrations
def parse_registrations(text: str) -> list[tuple[str, str]]:
    """(prog_type, btf_kfunc_id_set var) for every register_btf_kfunc_id_set() call."""
    return re.findall(r"register_btf_kfunc_id_set\(\s*(BPF_PROG_TYPE_\w+)\s*,\s*&(\w+)\s*\)", text)

################# filter 
def _function_body(text: str, signature_regex: str) -> str:
    m = re.search(signature_regex, text)
    if not m:
        raise ValueError(f"function not found: {signature_regex}")
    i = text.index("{", m.end() - 1)
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[i : j + 1]
    raise ValueError("unbalanced braces")


def parse_filter(text: str, cfg: KConfig) -> tuple[dict[str, str], dict[str, str], dict[str, list[str]]]:
    """Parse scx_kfunc_context_filter() and scx_kf_allow_flags[]."""
    body = _function_body(text, r"int scx_kfunc_context_filter\([^)]*\)\s*\{")
    var_set = dict(re.findall(r"bool (in_\w+) = btf_id_set8_contains\(&(\w+),", body))
    group_of_var = {
        var: grp for grp, var in re.findall(r"\(flags & (SCX_KF_ALLOW_\w+)\) && (in_\w+)", body)
    }
    table = re.search(r"static const u32 scx_kf_allow_flags\[\] = \{(.*?)\n\};", text, re.S)
    if not table:
        raise ValueError("scx_kf_allow_flags[] not found")
    op_groups: dict[str, list[str]] = {}
    active = [True]
    for line in table.group(1).splitlines():
        s = _strip_comments(line).strip()
        if s.startswith("#if"):
            active.append(active[-1] and cfg.eval_condition(s))
        elif s.startswith("#else"):
            v = active.pop()
            active.append(active[-1] and not v)
        elif s.startswith("#endif"):
            active.pop()
        elif active[-1]:
            m = re.match(r"\[SCX_OP_IDX\((\w+)\)\]\s*=\s*([^,]+),", s)
            if m:
                op_groups[m.group(1)] = [g.strip() for g in m.group(2).split("|")]
    return var_set, group_of_var, op_groups


def check_filter_rules(text: str) -> None:
    body = _function_body(text, r"int scx_kfunc_context_filter\([^)]*\)\s*\{")
    for name, snippet in FILTER_RULES.items():
        if snippet not in body:
            raise ValueError(
                f"scx_kfunc_context_filter() no longer contains rule {name!r}; "
                "re-check FILTER_RULES in inventory.py against the kernel source"
            )


def sched_ext_ops(internal_h: str) -> list[str]:
    """All callbacks of struct sched_ext_ops (function-pointer members)."""
    body = re.search(r"struct sched_ext_ops \{(.*?)\n\};", internal_h, re.S)
    if not body:
        raise ValueError("struct sched_ext_ops not found")
    return re.findall(r"\(\*(\w+)\)\(", body.group(1))

################# combine all 4 layers to build our inventory

def build_inventory(src_dir: str | Path, config_path: str | Path) -> Inventory:
    """
    Read the four layers and aswer the two questions for each kfunc kf:
    * What BPF program types can call this kf?
    * From which operations (op) can this kf be called from?
    """
    src = Path(src_dir)
    cfg = KConfig.load(config_path)
    files = [src / "ext.c", src / "ext_idle.c"]
    texts = {f.name: f.read_text() for f in files}
    ext_c = texts["ext.c"]

    #layer 1: kfunc sets
    entries: list[KfuncEntry] = []
    disabled: list[KfuncEntry] = []
    for f in files:
        e, d = parse_kfunc_sets(f, cfg)
        entries += e
        disabled += d

    #layers 2 and 3: set objects and registrations
    set_objects: dict[str, dict] = {}
    regs: dict[str, list[str]] = {}
    for fname, t in texts.items():
        set_objects.update(parse_set_objects(t, fname))
    for t in texts.values():
        for prog, obj in parse_registrations(t):
            regs.setdefault(set_objects[obj]["set"], []).append(prog)

    #layer 4: the filter
    var_set, group_of_var, op_groups = parse_filter(ext_c, cfg)
    check_filter_rules(ext_c)
    set_var = {s: v for v, s in var_set.items()}
    all_ops = sched_ext_ops(texts.get("ext_internal.h") or (src / "ext_internal.h").read_text())

    #one kfunc per name, merging all its entries
    sets: dict[str, list[str]] = {}
    kfuncs: dict[str, Kfunc] = {}
    for e in entries:
        sets.setdefault(e.set, []).append(e.name)
        k = kfuncs.setdefault(e.name, Kfunc(e.name))
        k.sets.append(e.set)
        k.entries.append(e.loc)
        for fl in e.flags:
            if fl not in k.flags:
                k.flags.append(fl)
        if e.config_condition:
            k.config_condition = e.config_condition

    #where can we call kfuncs from?
    for k in kfuncs.values():
        vars_ = {set_var[s] for s in k.sets if s in set_var}
        unfiltered = [s for s in k.sets if s not in set_var]
        if unfiltered:
            raise ValueError(f"{k.name}: set(s) {unfiltered} not governed by scx_kfunc_context_filter")
        progs = {p for s in k.sets for p in regs.get(s, [])}
        allowed = []
        if PROG_STRUCT_OPS in progs:
            allowed.append(PROG_STRUCT_OPS)
        if PROG_SYSCALL in progs and vars_ & SYSCALL_ALLOWED_VARS:
            allowed.append(PROG_SYSCALL)
        if PROG_TRACING in progs and vars_ & NON_STRUCT_OPS_ALLOWED_VARS:
            allowed.append(PROG_TRACING)
        k.prog_types = allowed
        if PROG_STRUCT_OPS in allowed:
            if vars_ & EVERY_OP_VARS:
                k.struct_ops_ops = "all"
            else:
                groups = {group_of_var[v] for v in vars_ if v in group_of_var}
                k.struct_ops_ops = [op for op in all_ops if groups & set(op_groups.get(op, []))]

    return Inventory(
        kfuncs=kfuncs,
        sets=sets,
        set_objects=set_objects,
        registrations=regs,
        allow_groups=var_set,
        group_of_var=group_of_var,
        op_groups=op_groups,
        disabled=disabled,
    )

################# formatting the inventory, creating the out/kfuncs.md file
def format_table(inv: Inventory) -> str:
    rows = ["| kfunc | sets | flags | prog types | sched_ext ops | defined at |", "|---|---|---|---|---|---|"]
    short = lambda s: s.replace("scx_kfunc_ids_", "")  # noqa: E731
    for k in sorted(inv.kfuncs.values(), key=lambda k: (k.sets[0], k.name)):
        ops = "all" if k.struct_ops_ops == "all" else ", ".join(k.struct_ops_ops) or "-"
        progs = ", ".join(p.replace("BPF_PROG_TYPE_", "") for p in k.prog_types)
        rows.append(
            f"| `{k.name}` | {', '.join(map(short, k.sets))} | {' '.join(k.flags) or '-'} "
            f"| {progs} | {ops} | {', '.join(map(str, k.entries))} |"
        )
    return "\n".join(rows)