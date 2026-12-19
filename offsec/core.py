"""Shared helpers for the offsec toolkit: colours, a thread-pool runner,
wordlist loading, and a small HTTP client. Standard library only."""
from __future__ import annotations

import concurrent.futures
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, List, Optional, Tuple


class C:
    RESET = "\033[0m"; BOLD = "\033[1m"; DIM = "\033[2m"
    RED = "\033[31m"; GREEN = "\033[32m"; YELLOW = "\033[33m"
    BLUE = "\033[34m"; CYAN = "\033[36m"; GREY = "\033[90m"

    _enabled = sys.stdout.isatty()

    @classmethod
    def paint(cls, text: str, color: str) -> str:
        return f"{color}{text}{cls.RESET}" if cls._enabled else text

    @classmethod
    def disable(cls):
        cls._enabled = False


def info(msg):  print(C.paint("[*] ", C.BLUE) + msg)
def good(msg):  print(C.paint("[+] ", C.GREEN) + msg)
def warn(msg):  print(C.paint("[!] ", C.YELLOW) + msg)
def err(msg):   print(C.paint("[-] ", C.RED) + msg, file=sys.stderr)


def load_wordlist(path: str) -> List[str]:
    """Load a wordlist, dropping blank lines and `#` comments."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            out = []
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    out.append(line)
            return out
    except OSError as e:
        raise SystemExit(f"cannot read wordlist {path!r}: {e}")


def thread_map(fn: Callable, items: Iterable, threads: int = 20) -> Iterator:
    """Run fn over items concurrently, yielding non-None results as completed."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futs = [ex.submit(fn, it) for it in items]
        for f in concurrent.futures.as_completed(futs):
            r = f.result()
            if r is not None:
                yield r


# --- tiny HTTP client --------------------------------------------------------
@dataclass
class HttpResponse:
    url: str
    status: int
    length: int
    final_url: str
    headers: dict
    body: bytes = b""


def _ssl_context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        # Opt-in only (the --insecure flag), mirroring `curl -k`: pentest targets
        # routinely use self-signed certs. Never the default.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def http_request(url: str, method: str = "GET", headers: Optional[dict] = None,
                 timeout: float = 10.0, verify: bool = True,
                 allow_redirects: bool = True,
                 read_body: bool = True) -> Optional[HttpResponse]:
    headers = headers or {}
    headers.setdefault("User-Agent", "offsec-scripts/0.1 (+authorized-testing)")
    handlers = [urllib.request.HTTPSHandler(context=_ssl_context(verify))]
    if not allow_redirects:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, method=method, headers=headers)
    try:
        resp = opener.open(req, timeout=timeout)
        body = resp.read() if read_body else b""
        return HttpResponse(url, resp.status, len(body),
                            resp.geturl(), dict(resp.headers), body)
    except urllib.error.HTTPError as e:
        body = e.read() if read_body else b""
        return HttpResponse(url, e.code, len(body), url, dict(e.headers), body)
    except (urllib.error.URLError, ssl.SSLError, OSError, ValueError):
        return None
