"""portscan - threaded TCP connect scanner with banner grabbing."""
from __future__ import annotations

import argparse
import socket
from dataclasses import dataclass
from typing import List, Optional

from .core import C, good, info, thread_map

COMMON = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 443: "https", 445: "smb", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 2049: "nfs", 3306: "mysql",
    3389: "rdp", 5432: "postgres", 5900: "vnc", 6379: "redis",
    8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}
TOP_PORTS = sorted(COMMON) + [20, 69, 161, 389, 636, 873, 1080, 2222, 5000,
                              5601, 7001, 8000, 8888, 9000, 9090, 11211]


@dataclass
class PortResult:
    port: int
    service: str
    banner: str = ""


def parse_ports(spec: str) -> List[int]:
    if spec == "top":
        return sorted(set(TOP_PORTS))
    ports: set = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p <= 65535)


def _grab_banner(sock: socket.socket) -> str:
    try:
        sock.settimeout(1.5)
        data = sock.recv(128)
        return data.decode("utf-8", "replace").strip().replace("\r", " ").replace("\n", " ")
    except OSError:
        return ""


def scan_port(host: str, port: int, timeout: float, banner: bool) -> Optional[PortResult]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            b = _grab_banner(s) if banner else ""
            return PortResult(port, COMMON.get(port, "unknown"), b)
    except OSError:
        return None


def scan(host: str, ports: List[int], threads: int = 200,
         timeout: float = 1.0, banner: bool = True) -> List[PortResult]:
    results = list(thread_map(
        lambda p: scan_port(host, p, timeout, banner), ports, threads))
    return sorted(results, key=lambda r: r.port)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="offsec portscan",
                                description="Threaded TCP connect scanner.")
    p.add_argument("host", help="target host or IP")
    p.add_argument("-p", "--ports", default="top",
                   help="'top', a list (22,80,443) or ranges (1-1024). default: top")
    p.add_argument("-t", "--threads", type=int, default=200)
    p.add_argument("--timeout", type=float, default=1.0)
    p.add_argument("--no-banner", action="store_true")
    args = p.parse_args(argv)

    try:
        ip = socket.gethostbyname(args.host)
    except socket.gaierror:
        p.error(f"cannot resolve host {args.host!r}")
    ports = parse_ports(args.ports)
    info(f"scanning {args.host} ({ip}) :: {len(ports)} ports :: {args.threads} threads")

    found = scan(args.host, ports, args.threads, args.timeout, not args.no_banner)
    for r in found:
        line = f"{r.port:>6}/tcp  {C.paint(r.service, C.CYAN):<14}"
        if r.banner:
            line += C.paint(f"  {r.banner[:70]}", C.GREY)
        good(line)
    info(f"{len(found)} open / {len(ports)} scanned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
