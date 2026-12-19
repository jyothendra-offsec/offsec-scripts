"""subenum - DNS subdomain enumeration by brute force (stdlib resolver)."""
from __future__ import annotations

import argparse
import random
import socket
import string
from dataclasses import dataclass, field
from typing import List, Optional, Set

from .core import good, info, load_wordlist, thread_map, warn


@dataclass
class SubResult:
    name: str
    ips: List[str] = field(default_factory=list)


def resolve(host: str) -> Set[str]:
    try:
        infos = socket.getaddrinfo(host, None)
        return {i[4][0] for i in infos}
    except socket.gaierror:
        return set()
    except OSError:
        return set()


def detect_wildcard(domain: str) -> Set[str]:
    """Resolve a random label; anything it returns is a wildcard IP to ignore."""
    rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=20))
    return resolve(f"{rand}.{domain}")


def enumerate_subs(domain: str, words: List[str], threads: int = 50,
                   wildcard_ips: Optional[Set[str]] = None,
                   resolver=resolve) -> List[SubResult]:
    wildcard_ips = wildcard_ips or set()

    def check(word: str) -> Optional[SubResult]:
        host = f"{word}.{domain}"
        ips = resolver(host)
        real = ips - wildcard_ips
        return SubResult(host, sorted(real)) if real else None

    return sorted(thread_map(check, words, threads), key=lambda r: r.name)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="offsec subenum",
                                description="Brute-force DNS subdomain discovery.")
    p.add_argument("domain", help="base domain, e.g. example.com")
    p.add_argument("-w", "--wordlist", required=True, help="subdomain wordlist")
    p.add_argument("-t", "--threads", type=int, default=50)
    args = p.parse_args(argv)

    words = load_wordlist(args.wordlist)
    info(f"enumerating {len(words)} candidates under {args.domain}")

    wc = detect_wildcard(args.domain)
    if wc:
        warn(f"wildcard DNS detected ({', '.join(sorted(wc))}); filtering those IPs")

    results = enumerate_subs(args.domain, words, args.threads, wc)
    for r in results:
        good(f"{r.name:<40} {', '.join(r.ips)}")
    info(f"{len(results)} subdomains resolved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
