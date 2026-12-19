"""dirscan - HTTP content/directory discovery with status+size filtering."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from typing import List, Optional, Set

from .core import C, good, http_request, info, load_wordlist, thread_map


@dataclass
class HitResult:
    path: str
    status: int
    length: int
    redirect: str = ""


def _status_color(code: int) -> str:
    if 200 <= code < 300:
        return C.GREEN
    if 300 <= code < 400:
        return C.CYAN
    if code in (401, 403):
        return C.YELLOW
    return C.GREY


def scan(base_url: str, words: List[str], exts: List[str], threads: int = 30,
         timeout: float = 10.0, verify: bool = True, follow: bool = False,
         hide_codes: Optional[Set[int]] = None, show_codes: Optional[Set[int]] = None,
         hide_sizes: Optional[Set[int]] = None,
         headers: Optional[dict] = None) -> List[HitResult]:
    base = base_url.rstrip("/")
    hide_codes = hide_codes or {404}
    candidates = []
    for w in words:
        w = w.lstrip("/")
        candidates.append(w)
        for e in exts:
            candidates.append(f"{w}.{e.lstrip('.')}")

    def probe(path: str) -> Optional[HitResult]:
        url = f"{base}/{path}"
        r = http_request(url, headers=headers, timeout=timeout, verify=verify,
                         allow_redirects=follow, read_body=True)
        if r is None:
            return None
        if show_codes is not None and r.status not in show_codes:
            return None
        if show_codes is None and r.status in hide_codes:
            return None
        if hide_sizes and r.length in hide_sizes:
            return None
        loc = "" if follow else r.headers.get("Location", "")
        return HitResult(path, r.status, r.length, loc)

    return sorted(thread_map(probe, candidates, threads),
                  key=lambda h: (h.status, h.path))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="offsec dirscan",
                                description="Brute-force HTTP paths/files.")
    p.add_argument("url", help="base URL, e.g. https://target.com")
    p.add_argument("-w", "--wordlist", required=True)
    p.add_argument("-x", "--ext", default="", help="comma list, e.g. php,txt,bak")
    p.add_argument("-t", "--threads", type=int, default=30)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--insecure", action="store_true", help="skip TLS verification")
    p.add_argument("--follow", action="store_true", help="follow redirects")
    p.add_argument("--hc", help="hide status codes (default 404)")
    p.add_argument("--mc", help="show ONLY these status codes")
    p.add_argument("--hs", help="hide responses of these byte sizes")
    p.add_argument("-H", "--header", action="append", default=[],
                   help="extra header 'Name: value' (repeatable)")
    args = p.parse_args(argv)

    words = load_wordlist(args.wordlist)
    exts = [e for e in args.ext.split(",") if e] if args.ext else []
    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    def codeset(s):
        return {int(x) for x in s.split(",") if x.strip()} if s else None

    info(f"scanning {args.url} :: {len(words)} words x {len(exts)+1} :: {args.threads} threads")
    hits = scan(args.url, words, exts, args.threads, args.timeout,
                verify=not args.insecure, follow=args.follow,
                hide_codes=codeset(args.hc) or {404},
                show_codes=codeset(args.mc),
                hide_sizes=codeset(args.hs), headers=headers or None)
    for h in hits:
        line = f"{C.paint(str(h.status), _status_color(h.status))}  {h.length:>8}B  /{h.path}"
        if h.redirect:
            line += C.paint(f"  -> {h.redirect}", C.GREY)
        good(line)
    info(f"{len(hits)} hits")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
