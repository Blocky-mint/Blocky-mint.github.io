#!/usr/bin/env python3
"""
Network Diagnostic Suite — Seraphina Prime Edition.
Supports TCP, TCP Fast Open (TFO), TLSv1.3, raw UDP, QUIC (via quic-go),
HTTP/2 & HTTP/3 1:N multiplexing, and Linux BDP kernel tuning.
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
import json
import os
from pathlib import Path
import random
import shutil
import socket
import ssl
import statistics
import string
import subprocess
import sys
import time
from typing import Optional

TCP_FASTOPEN_CONNECT = getattr(socket, "TCP_FASTOPEN_CONNECT", 30)
TCP_CONGESTION = getattr(socket, "TCP_CONGESTION", 13)
MSG_FASTOPEN = getattr(socket, "MSG_FASTOPEN", 0x20000000)

QUICK_TARGETS: list[tuple[str, int]] = [
    ("one.one.one.one", 443),
    ("www.google.com", 443),
    ("8.8.8.8", 53),
]

PANTHEON_HOSTS: list[str] = [
    "www.google.com",
    "www.cloudflare.com",
    "www.facebook.com",
    "www.apple.com",
    "www.microsoft.com",
    "www.amazon.com",
    "one.one.one.one",
]


@dataclass
class ProbeResult:
    sequence: int
    host: str
    ip: str
    port: int
    phase1_ms: float
    phase2_ms: float
    total_ms: float
    success: bool
    detail: Optional[str] = None
    error_msg: Optional[str] = None


def build_dns_query(qname: str = "example.com") -> tuple[bytes, bytes]:
    txid = os.urandom(2)
    header = txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    labels = b"".join(
        bytes([len(p)]) + p.encode("ascii") for p in qname.strip(".").split(".") if p
    )
    if not labels:
        raise ValueError("qname must contain at least one valid DNS label")
    return txid, header + labels + b"\x00\x00\x01\x00\x01"


def resolve_targets(host: str, port: int, socktype: int) -> list[tuple[int, int, int, tuple]]:
    infos = socket.getaddrinfo(host, port, type=socktype)
    seen: set[tuple[int, tuple]] = set()
    out: list[tuple[int, int, int, tuple]] = []
    for fam, stype, proto, _, sa in infos:
        if (fam, sa) not in seen:
            seen.add((fam, sa))
            out.append((fam, stype, proto, sa))
    return out


def apply_tcp_tuning(sock: socket.socket, use_tfo: bool, use_bbr: bool, nodelay: bool) -> list[str]:
    notes: list[str] = []
    if nodelay:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            notes.append("nodelay")
        except OSError as exc:
            notes.append(f"nodelay_err({exc.errno})")
    if use_bbr:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, TCP_CONGESTION, b"bbr")
            notes.append("bbr")
        except OSError as exc:
            notes.append(f"bbr_err({exc.errno})")
    if use_tfo:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, TCP_FASTOPEN_CONNECT, 1)
            notes.append("tfo_connect")
        except OSError as exc:
            notes.append(f"tfo_err({exc.errno})")
    return notes


def run_quick_check(timeout: float, use_tfo: bool, use_bbr: bool) -> int:
    print(f"[Seraphina Prime] TCP sweep (timeout={timeout:.1f}s, tfo={use_tfo}, bbr={use_bbr})...")
    for host, port in QUICK_TARGETS:
        try:
            targets = resolve_targets(host, port, socket.SOCK_STREAM)
        except socket.gaierror as exc:
            print(f"[FAIL] {host}:{port} -> DNS error: {exc}")
            continue
        for fam, stype, proto, sa in targets:
            try:
                with socket.socket(fam, stype, proto) as sock:
                    sock.settimeout(timeout)
                    notes = apply_tcp_tuning(sock, use_tfo, use_bbr, nodelay=True)
                    t0 = time.perf_counter()
                    sock.connect(sa)
                    ms = (time.perf_counter() - t0) * 1000.0
                    print(f"[OK] {host} ({sa[0]}:{port}) | {ms:.2f}ms | opts={','.join(notes)}")
                    return 0
            except (socket.timeout, OSError) as exc:
                print(f"[FAIL] {host} ({sa[0]}:{port}) -> {type(exc).__name__}: {exc}")
    return 1


def run_tfo_check(host: str, port: int, timeout: float, use_bbr: bool) -> int:
    print(f"[Seraphina Prime] Direct SYN+DATA TFO (MSG_FASTOPEN) probe to {host}:{port}...")
    try:
        targets = resolve_targets(host, port, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        print(f"[FAIL] DNS resolution failed: {exc}", file=sys.stderr)
        return 1

    req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
    for fam, stype, proto, sa in targets:
        try:
            with socket.socket(fam, stype, proto) as sock:
                sock.settimeout(timeout)
                notes = apply_tcp_tuning(sock, use_tfo=False, use_bbr=use_bbr, nodelay=True)
                t0 = time.perf_counter()
                sent = sock.sendto(req, MSG_FASTOPEN, sa)
                reply = sock.recv(1024)
                rtt_ms = (time.perf_counter() - t0) * 1000.0
                first_line = reply.splitlines()[0].decode("latin1", errors="replace") if reply else "<EOF>"
                print(
                    f"[OK] {sa[0]}:{port} | sent={sent}B recv={len(reply)}B | "
                    f"RTT={rtt_ms:.2f}ms | opts={','.join(notes)} | {first_line}"
                )
                return 0
        except OSError as exc:
            hint = " (hint: sudo sysctl -w net.ipv4.tcp_fastopen=1)" if exc.errno in (32, 95) else ""
            print(f"[FAIL] {sa[0]}:{port} -> errno={exc.errno} ({exc}){hint}")
    return 1


def run_udp_check(host: str, port: int, timeout: float, qname: str, payload_hex: Optional[str]) -> int:
    print(f"[Seraphina Prime] UDP datagram probe to {host}:{port}...")
    try:
        targets = resolve_targets(host, port, socket.SOCK_DGRAM)
    except socket.gaierror as exc:
        print(f"[FAIL] DNS resolution failed: {exc}", file=sys.stderr)
        return 1

    try:
        if payload_hex is not None:
            payload = bytes.fromhex(payload_hex)
            txid = None
        else:
            txid, payload = build_dns_query(qname)
    except ValueError as exc:
        print(f"[FAIL] Invalid UDP payload: {exc}", file=sys.stderr)
        return 2

    for fam, stype, proto, sa in targets:
        try:
            with socket.socket(fam, stype, proto) as sock:
                sock.settimeout(timeout)
                t0 = time.perf_counter()
                sock.sendto(payload, sa)
                data, peer = sock.recvfrom(4096)
                rtt_ms = (time.perf_counter() - t0) * 1000.0
                if txid is not None and (len(data) < 2 or data[:2] != txid):
                    print(f"[WARN] Mismatched DNS txid from {peer[0]} ({len(data)}B)")
                    continue
                print(f"[OK] {peer[0]}:{port} | {len(data)}B | RTT={rtt_ms:.2f}ms")
                return 0
        except (socket.timeout, OSError) as exc:
            print(f"[FAIL] {sa[0]}:{port} -> {type(exc).__name__}: {exc}")
    return 1


class SecureConnectionDiagnostic:
    def __init__(self, timeout: float = 2.0, port: int = 443, use_tfo: bool = False, use_bbr: bool = False) -> None:
        self.timeout = timeout
        self.port = port
        self.use_tfo = use_tfo
        self.use_bbr = use_bbr
        self.context = ssl.create_default_context()
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.check_hostname = True
        self.results: list[ProbeResult] = []

    def probe_tls_once(self, host: str, sequence: int) -> ProbeResult:
        try:
            targets = resolve_targets(host, self.port, socket.SOCK_STREAM)
        except socket.gaierror as exc:
            return ProbeResult(sequence, host, "unresolved", self.port, 0.0, 0.0, 0.0, False, error_msg=str(exc))

        last_err = "No addresses returned"
        last_ip = "unresolved"
        for fam, stype, proto, sa in targets:
            last_ip = str(sa[0])
            try:
                with socket.socket(fam, stype, proto) as raw_sock:
                    raw_sock.settimeout(self.timeout)
                    notes = apply_tcp_tuning(raw_sock, self.use_tfo, self.use_bbr, nodelay=True)
                    t0 = time.perf_counter()
                    raw_sock.connect(sa)
                    t1 = time.perf_counter()
                    with self.context.wrap_socket(raw_sock, server_hostname=host, do_handshake_on_connect=False) as tls_sock:
                        tls_sock.settimeout(self.timeout)
                        tls_sock.do_handshake()
                        t2 = time.perf_counter()
                        tcp_ms = (t1 - t0) * 1000.0
                        tls_ms = (t2 - t1) * 1000.0
                        return ProbeResult(
                            sequence,
                            host,
                            last_ip,
                            self.port,
                            tcp_ms,
                            tls_ms,
                            tcp_ms + tls_ms,
                            True,
                            detail=f"{tls_sock.version()} [{','.join(notes)}]",
                        )
            except (socket.timeout, ssl.SSLError, OSError) as exc:
                last_err = f"{type(exc).__name__}: {exc}"

        return ProbeResult(sequence, host, last_ip, self.port, 0.0, 0.0, 0.0, False, error_msg=last_err)


def _run_go_helper(go_bin: str, args: list[str], timeout: float) -> dict:
    resolved = shutil.which(go_bin) or go_bin
    if not os.path.exists(resolved):
        raise FileNotFoundError(
            f"Go helper '{go_bin}' missing. Build it first: go build -o quic_probe quic_probe.go"
        )
    proc = subprocess.run([resolved, *args], capture_output=True, text=True, timeout=timeout + 5.0, check=False)
    if not proc.stdout.strip():
        raise RuntimeError(proc.stderr.strip() or f"Go helper exited with code {proc.returncode}")
    return json.loads(proc.stdout)


async def _run_h2_mux(url: str, streams: int, timeout: float, pad: bool, insecure: bool) -> int:
    import httpx

    def _headers() -> dict[str, str]:
        if not pad:
            return {}
        pad_len = random.randint(48, 72)
        pad_val = "".join(random.choices(string.ascii_letters + string.digits, k=pad_len))
        return {"X-Pad": pad_val}

    limits = httpx.Limits(max_connections=1, max_keepalive_connections=1)
    t0 = time.perf_counter()
    async with httpx.AsyncClient(http2=True, limits=limits, timeout=timeout, verify=not insecure) as client:
        warm = await client.head(url, headers=_headers())
        warm_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        tasks = [client.head(url, headers=_headers()) for _ in range(streams)]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        burst_ms = (time.perf_counter() - t1) * 1000.0

    ok = [r for r in responses if not isinstance(r, Exception)]
    errs = [r for r in responses if isinstance(r, Exception)]
    versions = sorted({r.http_version for r in ok})
    print(
        f"[OK] H2 1:N Mux | warm={warm_ms:.2f}ms ({warm.http_version}) | "
        f"{len(ok)}/{streams} concurrent streams in {burst_ms:.2f}ms | "
        f"amortized={burst_ms / max(len(ok), 1):.2f}ms/stream | versions={versions} | padded={pad}"
    )
    if errs:
        print(f"[WARN] {len(errs)} stream(s) errored (first: {type(errs[0]).__name__}: {errs[0]})")
    return 0 if ok else 1


def run_mux_bench(url: str, proto: str, streams: int, timeout: float, pad: bool, go_bin: str, insecure: bool) -> int:
    print(f"[Seraphina Prime] Benchmarking {proto.upper()} 1:N multiplexing ({streams} streams) -> {url}")
    if proto == "h2":
        try:
            return asyncio.run(_run_h2_mux(url, streams, timeout, pad, insecure))
        except ImportError:
            print("Missing httpx[http2]. Install with: pip install 'httpx[http2]'", file=sys.stderr)
            return 2

    args = ["mux", "-url", url, "-streams", str(streams), "-timeout", f"{timeout}s"]
    if pad:
        args.append("-pad")
    if insecure:
        args.append("-insecure")
    try:
        res = _run_go_helper(go_bin, args, timeout)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    if not res.get("success"):
        print(f"[FAIL] {res.get('error')}")
        return 1
    print(
        f"[OK] H3/QUIC 1:N Mux | warm={res['warm_ms']:.2f}ms | "
        f"{res['succeeded']}/{streams} concurrent streams in {res['burst_ms']:.2f}ms | "
        f"amortized={res['burst_ms'] / max(res['succeeded'], 1):.2f}ms/stream | padded={pad}"
    )
    return 0


def run_tune_check(mbps: float, rtt_ms: float) -> int:
    print("[Seraphina Prime] Inspecting Linux TCP/BDP tuning...")
    sysctls = {
        "net.ipv4.tcp_fastopen": Path("/proc/sys/net/ipv4/tcp_fastopen"),
        "net.ipv4.tcp_fastopen_blackhole_timeout_sec": Path("/proc/sys/net/ipv4/tcp_fastopen_blackhole_timeout_sec"),
        "net.ipv4.tcp_congestion_control": Path("/proc/sys/net/ipv4/tcp_congestion_control"),
        "net.core.default_qdisc": Path("/proc/sys/net/core/default_qdisc"),
        "net.ipv4.tcp_rmem": Path("/proc/sys/net/ipv4/tcp_rmem"),
        "net.ipv4.tcp_wmem": Path("/proc/sys/net/ipv4/tcp_wmem"),
    }
    for name, path in sysctls.items():
        val = path.read_text().strip() if path.exists() else "<unavailable>"
        print(f"  {name:<46} = {val}")

    bdp_bytes = int((mbps * 1_000_000 / 8.0) * (rtt_ms / 1000.0))
    rec_rmem_max = max(2 * bdp_bytes, 6_291_456)
    print("\nBDP Calculator:")
    print(f"  Link={mbps:.1f} Mbps, RTT={rtt_ms:.1f} ms -> BDP = {bdp_bytes:,} bytes (~{bdp_bytes / (1024*1024):.2f} MiB)")
    print(f"  Recommended max tcp_rmem/tcp_wmem (~2x BDP) = {rec_rmem_max:,} bytes")
    print(f"  Suggested sysctl: net.ipv4.tcp_rmem = 4096 131072 {rec_rmem_max}")
    print("  Suggested qdisc/CC: net.core.default_qdisc = fq  |  net.ipv4.tcp_congestion_control = bbr")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Seraphina Prime Network Diagnostic Suite")
    sub = p.add_subparsers(dest="command", required=True)

    pq = sub.add_parser("quick", help="Fast TCP reachability check.")
    pq.add_argument("--timeout", type=float, default=3.0)
    pq.add_argument("--tfo", action="store_true")
    pq.add_argument("--bbr", action="store_true")

    ptfo = sub.add_parser("tfo-check", help="Direct Linux MSG_FASTOPEN SYN+DATA probe.")
    ptfo.add_argument("host")
    ptfo.add_argument("--port", type=int, default=80)
    ptfo.add_argument("--timeout", type=float, default=3.0)
    ptfo.add_argument("--bbr", action="store_true")

    ptls = sub.add_parser("tls-check", help="Sweep Pantheon hosts with TLSv1.3.")
    ptls.add_argument("--timeout", type=float, default=2.0)
    ptls.add_argument("--port", type=int, default=443)
    ptls.add_argument("--all", action="store_true")
    ptls.add_argument("--tfo", action="store_true")
    ptls.add_argument("--bbr", action="store_true")

    plat = sub.add_parser("latency-test", help="Measure split TCP + TLSv1.3 handshakes.")
    plat.add_argument("host")
    plat.add_argument("count", nargs="?", type=int, default=10)
    plat.add_argument("interval", nargs="?", type=float, default=1.0)
    plat.add_argument("--timeout", type=float, default=2.0)
    plat.add_argument("--port", type=int, default=443)
    plat.add_argument("--tfo", action="store_true")
    plat.add_argument("--bbr", action="store_true")

    pudp = sub.add_parser("udp-check", help="Live UDP DNS or hex payload probe.")
    pudp.add_argument("--host", default="1.1.1.1")
    pudp.add_argument("--port", type=int, default=53)
    pudp.add_argument("--qname", default="example.com")
    pudp.add_argument("--payload-hex", default=None)
    pudp.add_argument("--timeout", type=float, default=2.0)

    pq3 = sub.add_parser("quic-check", help="Pure QUIC handshake & datagram probe via quic-go.")
    pq3.add_argument("host", nargs="?", default="cloudflare.com")
    pq3.add_argument("--port", type=int, default=443)
    pq3.add_argument("--timeout", type=float, default=3.0)
    pq3.add_argument("--go-bin", default="./quic_probe")
    pq3.add_argument("--insecure", action="store_true")

    pmux = sub.add_parser("mux-bench", help="1:N HTTP/2 or HTTP/3 multiplexing & padding benchmark.")
    pmux.add_argument("url")
    pmux.add_argument("--proto", choices=["h2", "h3"], default="h2")
    pmux.add_argument("--streams", type=int, default=16)
    pmux.add_argument("--timeout", type=float, default=6.0)
    pmux.add_argument("--pad", action="store_true", help="Include 48-72B random header padding.")
    pmux.add_argument("--go-bin", default="./quic_probe")
    pmux.add_argument("--insecure", action="store_true")

    ptun = sub.add_parser("tune-check", help="Audit Linux kernel sysctls and compute BDP windows.")
    ptun.add_argument("--mbps", type=float, default=1000.0)
    ptun.add_argument("--rtt-ms", type=float, default=150.0)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if hasattr(args, "timeout") and args.timeout <= 0:
        parser.error("--timeout must be > 0")
    if hasattr(args, "port") and not (1 <= args.port <= 65535):
        parser.error("--port must be between 1 and 65535")
    if hasattr(args, "streams") and args.streams <= 0:
        parser.error("--streams must be > 0")
    if hasattr(args, "count") and args.count <= 0:
        parser.error("count must be > 0")
    if hasattr(args, "interval") and args.interval < 0:
        parser.error("interval must be >= 0")

    try:
        if args.command == "tune-check":
            if args.mbps <= 0 or args.rtt_ms <= 0:
                parser.error("--mbps and --rtt-ms must be > 0")
            return run_tune_check(args.mbps, args.rtt_ms)
        if args.command == "quick":
            return run_quick_check(args.timeout, args.tfo, args.bbr)
        if args.command == "tfo-check":
            return run_tfo_check(args.host, args.port, args.timeout, args.bbr)
        if args.command == "udp-check":
            return run_udp_check(args.host, args.port, args.timeout, args.qname, args.payload_hex)
        if args.command == "mux-bench":
            return run_mux_bench(args.url, args.proto, args.streams, args.timeout, args.pad, args.go_bin, args.insecure)
        if args.command == "quic-check":
            gargs = ["quic", "-host", args.host, "-port", str(args.port), "-timeout", f"{args.timeout}s"]
            if args.insecure:
                gargs.append("-insecure")
            try:
                res = _run_go_helper(args.go_bin, gargs, args.timeout)
            except Exception as exc:
                print(f"[ERROR] {exc}", file=sys.stderr)
                return 2
            print(json.dumps(res, indent=2))
            return 0 if res.get("success") else 1

        diag = SecureConnectionDiagnostic(args.timeout, args.port, args.tfo, args.bbr)
        if args.command == "tls-check":
            any_ok = False
            for idx, host in enumerate(PANTHEON_HOSTS, start=1):
                r = diag.probe_tls_once(host, idx)
                if r.success:
                    any_ok = True
                    print(f"[OK] {host} ({r.ip}) | {r.detail} | TCP={r.phase1_ms:.2f}ms | TLS={r.phase2_ms:.2f}ms")
                    if not args.all:
                        return 0
                else:
                    print(f"[FAIL] {host} ({r.ip}) -> {r.error_msg}")
            return 0 if any_ok else 1

        for seq in range(1, args.count + 1):
            r = diag.probe_tls_once(args.host, seq)
            diag.results.append(r)
            if r.success:
                print(f"seq={seq:<3} | {r.ip:<15} | {r.detail} | TCP={r.phase1_ms:6.2f}ms | TLS={r.phase2_ms:6.2f}ms | Total={r.total_ms:6.2f}ms")
            else:
                print(f"seq={seq:<3} | {r.ip:<15} | FAILED ({r.error_msg})")
            if seq < args.count and args.interval > 0:
                time.sleep(args.interval)
        ok_totals = [r.total_ms for r in diag.results if r.success]
        if ok_totals:
            sd = statistics.stdev(ok_totals) if len(ok_totals) > 1 else 0.0
            print(f"\nSummary: {len(ok_totals)}/{len(diag.results)} ok | min/avg/max/sd = {min(ok_totals):.2f}/{statistics.mean(ok_totals):.2f}/{max(ok_totals):.2f}/{sd:.2f} ms")
            return 0
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
