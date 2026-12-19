"""offsec - dispatcher for the toolkit.  `offsec <tool> [args]`"""
from __future__ import annotations

import sys

from . import __version__
from . import dirscan, hashid, portscan, revshell, subenum

TOOLS = {
    "portscan": (portscan.main, "threaded TCP connect scanner + banner grab"),
    "subenum":  (subenum.main,  "DNS subdomain brute force"),
    "dirscan":  (dirscan.main,  "HTTP content/directory discovery"),
    "hashid":   (hashid.main,   "identify hash types"),
    "revshell": (revshell.main, "reverse-shell one-liner generator"),
}


def usage() -> str:
    lines = ["offsec - a small offensive-security toolkit", "",
             "usage: offsec <tool> [args]    (try: offsec <tool> -h)", "",
             "tools:"]
    for name, (_, desc) in TOOLS.items():
        lines.append(f"  {name:<10} {desc}")
    return "\n".join(lines)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(usage())
        return 0
    if argv[0] in ("-V", "--version"):
        print(f"offsec {__version__}")
        return 0
    tool = argv[0]
    if tool not in TOOLS:
        print(f"offsec: unknown tool {tool!r}\n", file=sys.stderr)
        print(usage(), file=sys.stderr)
        return 2
    return TOOLS[tool][0](argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
