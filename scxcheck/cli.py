#### command line 

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SRC = ROOT / "kernel" / "src"
DEFAULT_PRE = ROOT / "kernel" / "preprocessed"
EXAMPLES = """\
examples:
  python -m scxcheck parse-check            check that the .i files parse cleanly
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



def main(argv: list[str] | None = None) -> int:
    
    p = argparse.ArgumentParser(prog="scxcheck", description=__doc__, epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    ## parsing the ast, using command parse-check
    s = sub.add_parser("parse-check", help="parse the .i files and report diagnostics")
    s.add_argument("--pre", default=DEFAULT_PRE, help="folder with the .i files (default: kernel/preprocessed)")
    s.add_argument("--show", type=int, default=0, help="also list N ignored errors")
    s.add_argument("files", nargs="*", default=["build_policy.i", "core.i"], help=".i files to parse (default: both)")
    s.set_defaults(fn=cmd_parse_check)

    a = p.parse_args(argv)
    return a.fn(a)

if __name__ == "__main__":
    sys.exit(main())