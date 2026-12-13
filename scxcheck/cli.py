#### command line 

from __future__ import annotations

import argparse
import shutil
import sys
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


    a = p.parse_args(argv)
    if a.cmd == "callgraph" and a.facts and not a.dot:
        p.error("--facts only works with --dot")
    return a.fn(a)

if __name__ == "__main__":
    sys.exit(main())
