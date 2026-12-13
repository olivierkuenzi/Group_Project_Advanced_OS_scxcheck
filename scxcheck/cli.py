#### command line 

from __future__ import annotations

import argparse
import shutil
import sys
from os.path import relpath
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SRC = ROOT / "kernel" / "src"
DEFAULT_PRE = ROOT / "kernel" / "preprocessed"
EXAMPLES = """\
examples:
python -m scxcheck parse-check                              check that the .i files parse cleanly
python -m scxcheck inventory                                list the 59 kfuncs (writes out/kfuncs.md)
python -m scxcheck facts destroy_dsq                        locks, reads and writes in one function
python -m scxcheck facts destroy_dsq --kinds lock unlock write
python -m scxcheck callgraph scx_bpf_destroy_dsq
python -m scxcheck callgraph scx_bpf_destroy_dsq --dot --facts | dot -Tsvg > destroy.svg (get a graph)
python -m scxcheck contexts scx_bpf_select_cpu_dfl          locks held on entry, per context
python -m scxcheck selfcheck                                check all lockdep assertions vs. computed locksets
python -m scxcheck deferred scx_bpf_dsq_insert --target dispatch_enqueue --contexts
python -m scxcheck check scx_bpf_destroy_dsq                verdicts of the invariants on one kfunc
python -m scxcheck report                                   write the Markdown report (docs/report.md)
"""

def cmd_parse_check(a: argparse.Namespace) -> int:
    """ Create a TU for the .i file that is asked
    """
    from .frontend import ParseError, TU

    rc = 0
    for name in a.files:
        try:
            tu = TU(Path(a.pre) / name)
        except ParseError as e:
            print(f"{name}: FAIL\n{e}")
            rc = 1
            continue
        print(
            f"{name}: ok  libclang={tu.lib}  functions={len(tu.functions)}  "
            f"errors={len(tu.errors)} (none in analyzed files)"
        )
        for loc, msg in tu.errors[: a.show]:
            print(f"    ignored: {loc}: {msg[:110]}")
    return rc

def cmd_inventory(a: argparse.Namespace) -> int:
    """
    Create an inventory of kfuncs and create the out/kfuncs.md file
    """
    from .inventory import build_inventory, format_table

    inv = build_inventory(a.src, a.config)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "kfuncs.json").write_text(inv.to_json())
    (out / "kfuncs.md").write_text(format_table(inv) + "\n")
    n_entries = sum(len(v) for v in inv.sets.values())
    print(f"{len(inv.kfuncs)} kfuncs ({n_entries} set entries) in {len(inv.sets)} sets")
    for s, names in inv.sets.items():
        print(f"  {s:34} {len(names):3}  registered for {', '.join(inv.registrations.get(s, []))}")
    if inv.disabled:
        print("compiled out by .config:", ", ".join(f"{e.name} ({e.config_condition})" for e in inv.disabled))
    print(f"wrote {out/'kfuncs.json'} and {out/'kfuncs.md'}")
    return 0

def _program(a: argparse.Namespace):
    """load both .i files and a fact extractor"""
    from .facts import FactExtractor
    from .program import Program

    prog = Program(a.pre)
    return prog, FactExtractor(prog)


def cmd_facts(a: argparse.Namespace) -> int:
    prog, fx = _program(a)
    rc = 0
    for name in a.functions:
        f = prog.get(name)
        if f is None:
            print(f"{name}: no definition found")
            rc = 1
            continue
        print(f"== {name}  ({f.loc})")
        for fact in fx.facts(f):
            if a.kinds and fact.kind not in a.kinds:
                continue
            if fact.kind == "call" and not a.calls:
                continue
            print("  " + str(fact))
    return rc

GRAPHVIZ_HINT = """\
note: to turn this into a picture, install Graphviz
  Mac:           brew install graphviz
  Ubuntu / WSL:  sudo apt install graphviz
then run:  python -m scxcheck callgraph KFUNC --dot | dot -Tpng > graph.png"""

def cmd_callgraph(a: argparse.Namespace) -> int:
    from .callgraph import build_callgraph, fact_notes

    prog, fx = _program(a)
    g = build_callgraph(prog, fx, a.kfunc)
    if a.dot:
        print(g.dot(fact_notes(g, prog, fx) if a.facts else None))
        if shutil.which("dot") is None:
            # a note on stderr, so that `--dot > graph.dot` still gets only the graph
            print(GRAPHVIZ_HINT, file=sys.stderr)
    else:
        print(g.tree(max_depth=a.depth, show_boundary=a.boundary))
        print(f"\n{len(g.functions)} functions reached, max depth {max(g.depth.values())}")
    return 0


def cmd_contexts(a: argparse.Namespace) -> int:
    """List the execution contexts (locks held on entry) of kfuncs."""
    from .contexts import ALL, kfunc_contexts, parse_op_sites
    from .inventory import build_inventory, sched_ext_ops

    src = Path(a.src)
    inv = build_inventory(src, Path(a.pre) / "kernel.config")
    ops = sched_ext_ops((src / "ext_internal.h").read_text())
    sites = parse_op_sites(src)
    names = a.kfuncs or sorted(inv.kfuncs)
    for name in names:
        if name not in inv.kfuncs:
            print(f"{name}: unknown kfunc", file=sys.stderr)
            return 1
        cm = kfunc_contexts(inv.kfuncs[name], sites, ops)
        print(name)
        for ctx, via in sorted(cm.items()):
            held = ", ".join(ALL[ctx].held) or "nothing"
            print(f"  {ctx:11} holds {held:22} via {', '.join(via)}")
    return 0

def _held(h) -> str:
    return "{" + ", ".join(c if n == 1 else f"{c}x{n}" for c, n in h) + "}"


def _path_lines(s, steps) -> list[str]:
    """Readable lines for Result.path(): each branch with its source line.

    The line is read from the original sources (kernel/src) here, not through
    invariants/helpers.py, so that `locks` only needs the dataflow (pipeline step 4).
    """
    lines: dict[str, list[str]] = {}

    def source_line(loc) -> str:
        if loc.file not in lines:
            path = Path(s.src) / Path(loc.file).name
            lines[loc.file] = path.read_text().splitlines() if path.exists() else []
        text = lines[loc.file]
        return text[loc.line - 1] if 0 < loc.line <= len(text) else ""

    out = []
    last = None
    for kind, fn, loc, *rest in steps:
        # one source line can hold several conditions after macro expansion
        # (BUG_ON, lockdep_assert_held ...): show it once
        key = (kind, fn, loc.file if loc else None, loc.line if loc else None, tuple(rest))
        if key == last:
            continue
        last = key
        if kind == "call":
            out.append(f"call  {fn}  ({loc.short})")
        elif kind == "gap":
            out.append(f"...   (part of the path in {fn} was merged by the state cap)")
        else:
            out.append(f"{rest[0]:5} {loc.short:20} {source_line(loc).strip()}")
    return out or ["(no branch on the way)"]


def cmd_locks(a: argparse.Namespace) -> int:
    """Locksets at the facts of the functions reached from a kfunc."""
    from .session import Session

    s = Session(a.src, a.pre)
    s.locksets.record_paths = a.path
    r = s.analyze(a.kfunc, a.contexts)
    la = s.locksets
    fns = a.functions or sorted({fn for fn, _ in r.seen})
    for fn in fns:
        m = la.model(fn)
        rows = []
        for idx, f in enumerate(m.facts):
            if (fn, idx) not in r.seen or (a.kinds and f.kind not in a.kinds):
                continue
            states = sorted({(c, _held(h)) for c, h in r.states_at(fn, idx)})
            rows.append(f"  {f.loc.short:22} {f.kind:11} {f.target:32} " + "  ".join(f"{c}:{h}" for c, h in states))
            if a.path:
                for c, h in sorted(r.states_at(fn, idx), key=repr):
                    rows.append(f"      path [{c}] {_held(h)}:")
                    rows += ["        " + line for line in _path_lines(s, r.path(fn, idx, c, h))]
        if rows:
            print(f"== {fn}")
            print("\n".join(rows))
    for ctx, exits in sorted(r.exits.items()):
        print(f"exit [{ctx}]: " + " | ".join(sorted(_held(h) for _, h in exits)))
    for an in r.anomalies:
        print(f"ANOMALY {an.loc} in {an.fn} [{an.ctx}]: {an.what}")
    return 0


def cmd_selfcheck(a: argparse.Namespace) -> int:
    """Check every lockdep assertion reached from every kfunc against the computed locksets."""
    from collections import Counter

    from .dataflow import check_asserts, check_balance
    from .session import Session

    s = Session(a.src, a.pre)
    verdicts: Counter = Counter()
    problems: dict[tuple, set] = {}
    for name in sorted(s.inventory.kfuncs):
        r = s.analyze(name)
        for c in check_asserts(s.locksets, name, r):
            verdicts[c.verdict] += 1
            if c.verdict != "OK":
                key = (c.verdict, c.fn, c.loc, c.justification or "")
                problems.setdefault(key, set()).add(f"{name}[{c.ctx}] via {' -> '.join(c.via)}")
        for ctx, h in check_balance(r):
            verdicts["UNBALANCED"] += 1
            problems.setdefault(("UNBALANCED", name, ctx, _held(h), ""), set()).add(name)
        for an in r.anomalies:
            verdicts["ANOMALY"] += 1
            problems.setdefault(("ANOMALY", an.fn, an.loc, an.what, ""), set()).add(f"{name}[{an.ctx}]")
    print("lockdep assertions reached from the kfuncs, per (kfunc, context, lockset):")
    for v in ("OK", "JUSTIFIED", "UNEXPLAINED", "UNBALANCED", "ANOMALY"):
        print(f"  {v:12} {verdicts.get(v, 0)}")
    for (verdict, *rest, why), where in sorted(problems.items()):
        print(f"\n{verdict}: {' | '.join(rest)}")
        for w in sorted(where):
            print(f"  from: {w}")
        if why:
            print(f"  why:  {why}")
    return 0 if not (verdicts["UNEXPLAINED"] or verdicts["UNBALANCED"] or verdicts["ANOMALY"]) or a.no_fail else 1


def cmd_deferred(a: argparse.Namespace) -> int:
    """Field-mediated edges from a kfunc to the functions that act on its request later."""
    from .dataflow import check_asserts
    from .session import Session

    s = Session(a.src, a.pre)
    d = s.deferred
    edges = d.reaching(a.kfunc, a.target, a.errors) if a.target else d.edges(a.kfunc)
    if not a.errors:
        edges = [e for e in edges if e.kind == "request"]
    print(f"{a.kfunc}: {len(edges)} deferred edges" + (f" whose consumer reaches {a.target}" if a.target else ""))
    for e in edges:
        print("  " + str(e))
    incomplete = False
    if a.contexts:
        for consumer in sorted({e.consumer for e in edges}):
            cc = d.consumer_context(consumer)
            if not cc.complete:
                incomplete = True
                print(f"\n== {consumer}: locking context inference incomplete")
                for diagnostic in cc.diagnostics:
                    print(f"  {diagnostic.where}: {diagnostic.message}")
                    if diagnostic.required:
                        print("    required: " + " or ".join(diagnostic.required))
                    if diagnostic.held:
                        print("    held: " + ", ".join(diagnostic.held))
                    if diagnostic.via:
                        print("    path: " + " -> ".join(diagnostic.via))
                for location in sorted(cc.capped):
                    print(f"  {location}: state cap discarded path information")
                continue
            print(f"\n== {consumer}: callers must hold {{{', '.join(cc.held) or 'nothing'}}}")
            for lock, why in cc.evidence.items():
                for w in why:
                    print(f"  {lock} because {w}")
            for chain in cc.entry_chains:
                print("  entry: " + " -> ".join(chain))
            bad = [c for c in check_asserts(s.locksets, consumer, cc.result) if not c.ok]
            for c in bad:
                print(f"  {c.verdict}: {c.fn} {c.loc} needs {' or '.join(c.any_of)}")
    return int(incomplete)


def _run_checks(s, kfuncs, ids, kernel_tree=None):
    from .invariants import all_invariants
    from .invariants.engine import Engine

    eng = Engine(s)
    invs = [i for i in all_invariants(s, kernel_tree=kernel_tree) if not ids or i.id in ids]
    verdicts = {(k, i.id): eng.check(i, k) for i in invs for k in kfuncs}
    return invs, verdicts, eng.capped


def cmd_check(a: argparse.Namespace) -> int:
    """Check the three invariants on kfuncs; print verdicts (and explanations with -v)."""
    from .invariants.report import explain
    from .session import Session

    s = Session(a.src, a.pre)
    kfuncs = a.kfuncs or sorted(s.inventory.kfuncs)
    try:
        invs, verdicts, _ = _run_checks(s, kfuncs, a.inv, a.kernel_tree)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    bad = 0
    for k in kfuncs:
        for inv in invs:
            v = verdicts[(k, inv.id)]
            bad += v.static_status in {"VIOLATED", "INCOMPLETE"}
            if a.verbose or a.full or len(kfuncs) == 1:
                print(f"== {k} / {inv.id} ({inv.title}): {v.verdict}")
                for line in explain(v, full=a.full):
                    print("   " + line)
            elif v.static_status != "N/A":
                print(f"{k:36} {inv.id}  {v.verdict}")
    return 1 if bad and not a.no_fail else 0


def cmd_report(a: argparse.Namespace) -> int:
    """Write the per-kfunc Markdown report for all kfuncs and all invariants."""
    from .dataflow import MAX_ELEMS
    from .invariants.report import Build, markdown
    from .session import Session

    s = Session(a.src, a.pre)
    try:
        invs, verdicts, capped = _run_checks(s, sorted(s.inventory.kfuncs), None, a.kernel_tree)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if capped:
        print(
            f"error: state cap (MAX_ELEMS={MAX_ELEMS:,} per CFG node) discarded path information.",
            file=sys.stderr,
        )
        for location in sorted(capped):
            print(f"  {location}", file=sys.stderr)
        print("Increase MAX_ELEMS in scxcheck/dataflow.py and rerun scxcheck report.", file=sys.stderr)
        return 1
    out = Path(a.out)
    runtime_doc = Path(relpath(ROOT / "docs" / "09-runtime.md", out.parent)).as_posix()
    build = Build.load(s.pre, MAX_ELEMS, runtime_doc)
    out.write_text(markdown(invs, verdicts, build), encoding="utf-8")
    print(f"wrote {a.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    from .facts import FACT_KINDS
    
    p = argparse.ArgumentParser(prog="scxcheck", description=__doc__, epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    ## parsing the ast, using command parse-check
    s = sub.add_parser("parse-check", help="parse the .i files and report diagnostics")
    s.add_argument("--pre", default=DEFAULT_PRE, help="folder with the .i files (default: kernel/preprocessed)")
    s.add_argument("--show", type=int, default=0, help="also list N ignored errors")
    s.add_argument("files", nargs="*", default=["build_policy.i", "core.i"], help=".i files to parse (default: both)")
    s.set_defaults(fn=cmd_parse_check)
    ## creating inventory, using command inventory
    s = sub.add_parser("inventory", help="list all sched_ext kfuncs, their flags and where they may be called from")
    s.add_argument("--src", default=DEFAULT_SRC, help="folder with ext.c and ext_idle.c (default: kernel/src)")
    s.add_argument("--config", default=DEFAULT_PRE / "kernel.config", help="kernel .config used for #ifdef (default: kernel/preprocessed/kernel.config)")
    s.add_argument("--out", default=ROOT / "out", help="where to write kfuncs.json and kfuncs.md (default: out/)")
    s.set_defaults(fn=cmd_inventory)
    ## extracting facts from kfuncs, using command facts
    s = sub.add_parser("facts", help="list the facts of functions: locks, field reads/writes, calls")
    s.add_argument("--pre", default=DEFAULT_PRE, help="folder with the .i files (default: kernel/preprocessed)")
    s.add_argument("--kinds", nargs="*", choices=FACT_KINDS, metavar="KIND",help=f"only these fact kinds: {', '.join(FACT_KINDS)}")    
    s.add_argument("--calls", action="store_true", help="also list plain calls")
    s.add_argument("functions", nargs="+", help="one or more function names")
    s.set_defaults(fn=cmd_facts)
    ## creating a callgraph, using command callgraph
    s = sub.add_parser("callgraph", help="the call tree of a kfunc, followed recursively")
    s.add_argument("--pre", default=DEFAULT_PRE, help="folder with the .i files (default: kernel/preprocessed)")
    s.add_argument("--depth", type=int, default=99, help="only show this many levels")
    s.add_argument("--boundary", action="store_true", help="also show calls we do not follow (library code)")
    s.add_argument("--dot", action="store_true", help="print Graphviz instead of a tree")
    s.add_argument("--facts", action="store_true", help="with --dot: list the locks and writes of each function in its box")
    s.add_argument("kfunc", help="the function to start from, usually a kfunc")
    s.set_defaults(fn=cmd_callgraph)
    ## execution contexts of kfuncs, using command contexts
    s = sub.add_parser("contexts", help="execution contexts (locks held on entry) of kfuncs")
    s.add_argument("--src", default=DEFAULT_SRC, help="folder with ext.c and ext_idle.c (default: kernel/src)")
    s.add_argument("--pre", default=DEFAULT_PRE, help="folder with kernel.config (default: kernel/preprocessed)")
    s.add_argument("kfuncs", nargs="*", help="kfunc names (default: all 59)")
    s.set_defaults(fn=cmd_contexts)


    s = sub.add_parser("locks", help="locks held at each fact reached from a kfunc")
    s.add_argument("--src", default=DEFAULT_SRC)
    s.add_argument("--pre", default=DEFAULT_PRE)
    s.add_argument("--contexts", nargs="*", help="only these contexts (default: all the kfunc's)")
    s.add_argument("--kinds", nargs="*", help="only these fact kinds (read write addr assert_held icall)")
    s.add_argument("--functions", nargs="*", help="only these functions")
    s.add_argument("--path", action="store_true", help="also print one example path (branches taken) per lockset")
    s.add_argument("kfunc")
    s.set_defaults(fn=cmd_locks)

    s = sub.add_parser("selfcheck", help="check all lockdep assertions against the computed locksets")
    s.add_argument("--src", default=DEFAULT_SRC)
    s.add_argument("--pre", default=DEFAULT_PRE)
    s.add_argument("--no-fail", action="store_true", help="exit 0 even with unexplained results")
    s.set_defaults(fn=cmd_selfcheck)

    s = sub.add_parser("deferred", help="deferred effects of a kfunc (field-mediated edges)")
    s.add_argument("--src", default=DEFAULT_SRC)
    s.add_argument("--pre", default=DEFAULT_PRE)
    s.add_argument("--target", help="only edges whose consumer reaches this function (e.g. dispatch_enqueue)")
    s.add_argument("--contexts", action="store_true", help="also infer each consumer's locking context")
    s.add_argument("--errors", action="store_true", help="also show edges written only by the error/exit path")
    s.add_argument("kfunc")
    s.set_defaults(fn=cmd_deferred)

    s = sub.add_parser("check", help="check the three invariants on kfuncs")
    s.add_argument("--src", default=DEFAULT_SRC)
    s.add_argument("--pre", default=DEFAULT_PRE)
    s.add_argument("--inv", nargs="+", choices=("inv1", "inv2", "inv3"), help="only these invariants")
    s.add_argument("--kernel-tree", type=Path, help="clean pinned Linux checkout for Inv2 source-reviewed contracts")
    s.add_argument("-v", "--verbose", action="store_true", help="explain every verdict")
    s.add_argument("--full", action="store_true", help="show detailed evidence at every checked site")
    s.add_argument("--no-fail", action="store_true")
    s.add_argument("kfuncs", nargs="*")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("report", help="write the per-kfunc invariant report (Markdown)")
    s.add_argument("--src", default=DEFAULT_SRC)
    s.add_argument("--pre", default=DEFAULT_PRE)
    s.add_argument("--kernel-tree", type=Path, help="clean pinned Linux checkout for Inv2 source-reviewed contracts")
    s.add_argument("--out", default=ROOT / "docs" / "report.md")
    s.set_defaults(fn=cmd_report)

    a = p.parse_args(argv)
    if a.cmd == "callgraph" and a.facts and not a.dot:
        p.error("--facts only works with --dot")
    return a.fn(a)

if __name__ == "__main__":
    sys.exit(main())
