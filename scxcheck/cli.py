#### command line 

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SRC = ROOT / "kernel" / "src"
DEFAULT_PRE = ROOT / "kernel" / "preprocessed"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scxcheck", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    a = p.parse_args(argv)
    return a.fn(a)

if __name__ == "__main__":
    sys.exit(main())