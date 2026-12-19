"""hashid - identify likely hash types from format, length and charset."""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from typing import List

from .core import C, good, info

HEX = r"[a-fA-F0-9]"


@dataclass
class Sig:
    name: str
    pattern: re.Pattern
    note: str = ""


# Ordered: prefixed/structured formats are unambiguous; bare-hex ones are guesses.
SIGNATURES: List[Sig] = [
    Sig("bcrypt",        re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$"), "Blowfish crypt"),
    Sig("md5crypt",      re.compile(r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$")),
    Sig("sha256crypt",   re.compile(r"^\$5\$")),
    Sig("sha512crypt",   re.compile(r"^\$6\$"), "Linux /etc/shadow"),
    Sig("argon2",        re.compile(r"^\$argon2(id|i|d)\$")),
    Sig("phpass",        re.compile(r"^\$(P|H)\$[./A-Za-z0-9]{31}$"), "WordPress/phpBB"),
    Sig("MySQL5",        re.compile(rf"^\*{HEX}{{40}}$"), "MySQL 4.1+ ('*' prefix)"),
    Sig("MD5 / NTLM",    re.compile(rf"^{HEX}{{32}}$"), "also MD4, LM half, MD5crypt raw"),
    Sig("SHA-1",         re.compile(rf"^{HEX}{{40}}$"), "also MySQL-SHA1, RIPEMD-160"),
    Sig("SHA-224",       re.compile(rf"^{HEX}{{56}}$")),
    Sig("SHA-256",       re.compile(rf"^{HEX}{{64}}$"), "also SHA3-256, Keccak"),
    Sig("SHA-384",       re.compile(rf"^{HEX}{{96}}$")),
    Sig("SHA-512",       re.compile(rf"^{HEX}{{128}}$"), "also SHA3-512, Whirlpool"),
    Sig("CRC32",         re.compile(rf"^{HEX}{{8}}$")),
]


def identify(h: str) -> List[Sig]:
    h = h.strip()
    return [s for s in SIGNATURES if s.pattern.match(h)]


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="offsec hashid",
                                description="Guess hash type by format/length.")
    p.add_argument("hash", nargs="?", help="the hash (or pipe via stdin / use -f)")
    p.add_argument("-f", "--file", help="file of hashes, one per line")
    args = p.parse_args(argv)

    hashes: List[str] = []
    if args.file:
        with open(args.file, encoding="utf-8", errors="replace") as fh:
            hashes = [ln.strip() for ln in fh if ln.strip()]
    elif args.hash:
        hashes = [args.hash]
    elif not sys.stdin.isatty():
        hashes = [ln.strip() for ln in sys.stdin if ln.strip()]
    else:
        p.error("provide a hash, -f FILE, or pipe via stdin")

    for h in hashes:
        matches = identify(h)
        info(f"{C.paint(h, C.BOLD)}")
        if not matches:
            print("    " + C.paint("no match (unknown format)", C.YELLOW))
            continue
        for s in matches:
            label = C.paint(s.name, C.GREEN)
            note = C.paint(f"  ({s.note})", C.GREY) if s.note else ""
            print(f"    {label}{note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
