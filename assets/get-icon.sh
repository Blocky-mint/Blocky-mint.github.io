#!/bin/bash
set -Eeuo pipefail

# -----------------------------------------------------------------------------
# AUTOMATED YOUTUBE ICON EXTRACTOR v4.1 (Linux Mint Edition)
# Full Exclave-style direct stack: DoH + TLS record frag + TCP segmentation +
# NaiveProxy preamble + HTTP/2 mux + encrypted record/frame padding + PAR2 ECC
# Required prerequisites; par2, python3-h2
# -----------------------------------------------------------------------------

DEFAULT_PICTURES_DIR="$HOME/Pictures"
if command -v xdg-user-dir >/dev/null 2>&1; then
    XDG_PIC=$(xdg-user-dir PICTURES 2>/dev/null || true)
    [ -n "$XDG_PIC" ] && DEFAULT_PICTURES_DIR="$XDG_PIC"
fi

TARGET_DIR="${TARGET_DIR:-$DEFAULT_PICTURES_DIR}"
FORCE_DOWNLOAD=0
VERIFY_MODE=0
TLS_FRAG=1
TCP_SEG=1
DOH_ENABLED=1
PREAMBLE_ENABLED=1
PAD_ENABLED=1
MAX_STREAMS=4
INPUT_FILE=""
URL_LIST=()

usage() {
    cat <<EOF
Usage:
  $0 [options] <url_or_@handle> [more_urls...]
  $0 [options] -i channels.txt
  $0 --verify

Options:
  -f, --force         Re-download even if URL SHAKE128 hash is already saved
  -j, --jobs <1-8>    Max concurrent HTTP/2 multiplexed streams (default: 4)
  -i, --input <file>  Read channel URLs/@handles from file (one per line)
  -v, --verify        Verify all saved icons (SHAKE128 + PAR2 Reed-Solomon)
      --no-tls-frag   Disable TLS record fragmentation on ClientHello
      --no-tcp-seg    Disable TCP segmentation on ClientHello
      --no-doh        Disable DNS-over-HTTPS (use system DNS)
      --no-preamble   Disable per-connection preamble request
      --no-pad        Disable TLS record splitting & H2 frame padding
  -h, --help          Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        -f|--force)       FORCE_DOWNLOAD=1 ;;
        -v|--verify)      VERIFY_MODE=1 ;;
        --no-tls-frag)    TLS_FRAG=0 ;;
        --no-tcp-seg)     TCP_SEG=0 ;;
        --no-doh)         DOH_ENABLED=0 ;;
        --no-preamble)    PREAMBLE_ENABLED=0 ;;
        --no-pad)         PAD_ENABLED=0 ;;
        -j|--jobs)
            shift
            [ "$#" -gt 0 ] || { echo "❌ --jobs needs a number (1-8)" >&2; exit 2; }
            MAX_STREAMS="$1"
            ;;
        -i|--input)
            shift
            [ "$#" -gt 0 ] || { echo "❌ --input needs a file path" >&2; exit 2; }
            INPUT_FILE="$1"
            ;;
        -h|--help)        usage; exit 0 ;;
        -*)
            echo "❌ Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
        *) URL_LIST+=("$1") ;;
    esac
    shift
done

if ! [[ "$MAX_STREAMS" =~ ^[1-9][0-9]*$ ]] || [ "$MAX_STREAMS" -gt 8 ]; then
    MAX_STREAMS=8
fi

if [ -n "$INPUT_FILE" ]; then
    [ -f "$INPUT_FILE" ] || { echo "❌ Input file not found: $INPUT_FILE" >&2; exit 1; }
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line//$'\r'/}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "$line" || "$line" == \#* ]] && continue
        URL_LIST+=("$line")
    done < "$INPUT_FILE"
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "❌ Missing required tool: python3 (sudo apt install python3)" >&2
    exit 1
fi

if [ "$VERIFY_MODE" -eq 0 ] && [ "${#URL_LIST[@]}" -eq 0 ]; then
    usage >&2
    exit 1
fi

mkdir -p "$TARGET_DIR" "$TARGET_DIR/.parity"

exec python3 - \
    "$TARGET_DIR" "$FORCE_DOWNLOAD" "$VERIFY_MODE" \
    "$TLS_FRAG" "$TCP_SEG" "$DOH_ENABLED" "$PREAMBLE_ENABLED" "$PAD_ENABLED" \
    "$MAX_STREAMS" "${URL_LIST[@]}" <<'PY_ENGINE'
import base64
import fcntl
import hashlib
import html
import ipaddress
import os
import random
import re
import secrets
import shutil
import socket
import ssl
import string
import struct
import subprocess
import sys
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

try:
    import h2.config
    import h2.connection
    import h2.events
    import h2.settings
    HAS_H2 = True
except ImportError:
    HAS_H2 = False

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)

IS_TTY = sys.stdout.isatty()
C_CYAN = "\033[36m" if IS_TTY else ""
C_GREEN = "\033[32m" if IS_TTY else ""
C_YELLOW = "\033[33m" if IS_TTY else ""
C_RED = "\033[31m" if IS_TTY else ""
C_DIM = "\033[2m" if IS_TTY else ""
C_RESET = "\033[0m" if IS_TTY else ""

BLOCKS = " ▏▎▍▌▋▊▉█"
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


def fmt_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{n} B"


def shake128_bytes(data: bytes) -> str:
    return hashlib.shake_128(data).hexdigest(32)


def shake128_file(path: Path) -> str:
    h = hashlib.shake_128()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest(32)


def detect_image_ext(path: Path) -> Optional[str]:
    with path.open("rb") as f:
        head = f.read(16)
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    return None


def random_id(length: int = 13) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# --- Progress Bar UI ---------------------------------------------------------
class ProgressUI:
    def __init__(self, label: str, total: Optional[int], initial: int = 0):
        self.label = label
        self.total = total if (total and total > 0) else None
        self.current = initial
        self.initial = initial
        self.start = time.monotonic()
        self.last_draw = 0.0
        self.tick = 0
        self.width = 24

    def _bar(self, frac: float) -> str:
        frac = max(0.0, min(1.0, frac))
        exact = frac * self.width
        full = int(exact)
        idx = int((exact - full) * 8)
        if full >= self.width:
            return "█" * self.width
        return ("█" * full) + BLOCKS[idx] + ("░" * max(0, self.width - full - 1))

    def update(self, downloaded: int, total: Optional[int] = None, force: bool = False):
        if total and total > 0:
            self.total = total
        self.current = downloaded
        now = time.monotonic()
        if not force and (now - self.last_draw) < 0.05:
            return
        self.last_draw = now
        self.tick += 1

        elapsed = max(0.001, now - self.start)
        speed = max(0, self.current - self.initial) / elapsed

        if self.total:
            frac = min(1.0, self.current / self.total)
            pct = f"{frac * 100:5.1f}%"
            bar = self._bar(frac)
            size_str = f"{fmt_bytes(self.current)} / {fmt_bytes(self.total)}"
            rem_bytes = max(0, self.total - self.current)
            eta = f"ETA {rem_bytes / speed:4.1f}s" if speed > 10 else "ETA  --.-s"
        else:
            pos = self.tick % (self.width - 4)
            bar = ("░" * pos) + "█████" + ("░" * (self.width - 5 - pos))
            pct = "  --.-%"
            size_str = fmt_bytes(self.current)
            eta = "streaming"

        spin = SPINNER[self.tick % len(SPINNER)]
        line = (
            f"\r\033[K{C_CYAN}{spin}{C_RESET} "
            f"[{C_CYAN}{bar}{C_RESET}] {pct} │ "
            f"{size_str} │ {fmt_bytes(int(speed))}/s │ {C_DIM}{eta}  {self.label}{C_RESET}"
        )
        if IS_TTY:
            sys.stdout.write(line)
            sys.stdout.flush()

    def finish(self, ext: str, filename: str):
        elapsed = max(0.001, time.monotonic() - self.start)
        speed = max(0, self.current - self.initial) / elapsed
        bar = "█" * self.width
        line = (
            f"[{C_GREEN}{bar}{C_RESET}] 100.0% │ "
            f"{fmt_bytes(self.current)} ({ext}) │ {fmt_bytes(int(speed))}/s │ {filename}"
        )
        if IS_TTY:
            sys.stdout.write(f"\r\033[K{C_GREEN}✅{C_RESET} {line}\n")
            sys.stdout.flush()
        else:
            print(f"✅ {line}")

    def abort(self):
        if IS_TTY:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()


# --- TLS Record Fragmentation + TCP Segmentation Socket ----------------------
def fragment_tls_handshake_records(raw: bytes, min_sz: int = 20, max_sz: int = 52) -> bytes:
    """Split TLS 0x16 Handshake record (ClientHello) across multiple TLSPlaintext records."""
    out = bytearray()
    pos = 0
    n = len(raw)
    while pos + 5 <= n:
        ctype = raw[pos]
        ver = raw[pos + 1 : pos + 3]
        rlen = int.from_bytes(raw[pos + 3 : pos + 5], "big")
        if pos + 5 + rlen > n:
            out.extend(raw[pos:])
            return bytes(out)
        payload = raw[pos + 5 : pos + 5 + rlen]
        pos += 5 + rlen

        if ctype == 0x16 and rlen > min_sz:
            p = 0
            while p < rlen:
                step = random.randint(min_sz, max_sz)
                chunk = payload[p : p + step]
                out.append(ctype)
                out.extend(ver)
                out.extend(len(chunk).to_bytes(2, "big"))
                out.extend(chunk)
                p += len(chunk)
        else:
            out.append(ctype)
            out.extend(ver)
            out.extend(rlen.to_bytes(2, "big"))
            out.extend(payload)

    if pos < n:
        out.extend(raw[pos:])
    return bytes(out)


class FragmentedTLSSocket:
    def __init__(
        self,
        sni_host: str,
        connect_ip: Optional[str] = None,
        port: int = 443,
        alpn: Optional[List[str]] = None,
        tls_frag: bool = True,
        tcp_seg: bool = True,
        app_split_pad: bool = True,
        timeout: float = 25.0,
    ):
        self.host = sni_host
        self.connect_target = connect_ip or sni_host
        self.port = port
        self.tls_frag = tls_frag
        self.tcp_seg = tcp_seg
        self.app_split_pad = app_split_pad

        self.sock = socket.create_connection((self.connect_target, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(timeout)

        ctx = ssl.create_default_context()
        if alpn:
            ctx.set_alpn_protocols(alpn)

        self.in_bio = ssl.MemoryBIO()
        self.out_bio = ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.in_bio, self.out_bio, server_hostname=sni_host)
        self._handshake()
        self.alpn = self.tls.selected_alpn_protocol()

    def _send_wire(self, data: bytes, apply_tls_frag: bool = False, apply_tcp_seg: bool = False):
        if not data:
            return
        if apply_tls_frag and self.tls_frag:
            data = fragment_tls_handshake_records(data)
        if not (apply_tcp_seg and self.tcp_seg):
            self.sock.sendall(data)
            return
        pos = 0
        n = len(data)
        while pos < n:
            step = random.randint(16, 44)
            self.sock.sendall(data[pos : pos + step])
            pos += step
            if pos < n:
                time.sleep(random.uniform(0.001, 0.003))

    def _handshake(self):
        first_flight = True
        while True:
            try:
                self.tls.do_handshake()
                out = self.out_bio.read()
                if out:
                    self._send_wire(out, apply_tls_frag=first_flight, apply_tcp_seg=first_flight)
                break
            except ssl.SSLWantReadError:
                out = self.out_bio.read()
                if out:
                    self._send_wire(out, apply_tls_frag=first_flight, apply_tcp_seg=first_flight)
                    first_flight = False
                raw = self.sock.recv(65536)
                if not raw:
                    raise ConnectionError(f"TLS handshake closed by {self.host}")
                self.in_bio.write(raw)
            except ssl.SSLWantWriteError:
                out = self.out_bio.read()
                if out:
                    self._send_wire(out, apply_tls_frag=first_flight, apply_tcp_seg=first_flight)
                    first_flight = False

    def write_all(self, data: bytes, split_records: bool = False):
        # Splitting plaintext writes creates multiple small encrypted 0x17 TLS records
        pos = 0
        total = len(data)
        view = memoryview(data)
        while pos < total:
            step = random.randint(28, 80) if (split_records and self.app_split_pad) else (total - pos)
            end = min(total, pos + step)
            sub_pos = pos
            while sub_pos < end:
                try:
                    n = self.tls.write(view[sub_pos:end])
                    sub_pos += n
                    out = self.out_bio.read()
                    if out:
                        self._send_wire(out, apply_tls_frag=False, apply_tcp_seg=split_records)
                except ssl.SSLWantWriteError:
                    out = self.out_bio.read()
                    if out:
                        self._send_wire(out, apply_tls_frag=False, apply_tcp_seg=split_records)
                except ssl.SSLWantReadError:
                    out = self.out_bio.read()
                    if out:
                        self._send_wire(out, apply_tls_frag=False, apply_tcp_seg=split_records)
                    raw = self.sock.recv(65536)
                    if not raw:
                        raise ConnectionError(f"Socket closed during TLS write to {self.host}")
                    self.in_bio.write(raw)
            pos = end

    def read_some(self, bufsize: int = 65536) -> bytes:
        while True:
            out = self.out_bio.read()
            if out:
                self.sock.sendall(out)
            try:
                data = self.tls.read(bufsize)
                out = self.out_bio.read()
                if out:
                    self.sock.sendall(out)
                return data
            except ssl.SSLWantReadError:
                out = self.out_bio.read()
                if out:
                    self.sock.sendall(out)
                raw = self.sock.recv(65536)
                if not raw:
                    return b""
                self.in_bio.write(raw)
            except ssl.SSLWantWriteError:
                out = self.out_bio.read()
                if out:
                    self.sock.sendall(out)
            except ssl.SSLEOFError:
                return b""

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# --- Persistent Transport Pool (H2 Multiplexed + HTTP/1.1 Keep-Alive + DoH) ---
@dataclass
class HttpResult:
    status: int
    headers: Dict[str, str]
    body: bytes = b""
    error: Optional[str] = None


@dataclass
class ActiveStream:
    stream_id: int
    method: str
    path: str
    headers: Dict[str, str] = field(default_factory=dict)
    status: int = 0
    buf: Optional[bytearray] = None
    file_obj: Optional[object] = None
    part_path: Optional[Path] = None
    progress: Optional[ProgressUI] = None
    expected_total: Optional[int] = None
    written_total: int = 0
    content_encoding: str = ""


class HostSession:
    def __init__(
        self,
        host: str,
        port: int,
        tls_frag: bool,
        tcp_seg: bool,
        preamble: bool,
        pad: bool,
        preamble_path: str = "/robots.txt",
        connect_ip: Optional[str] = None,
    ):
        self.host = host
        self.connect_ip = connect_ip
        self.port = port
        self.tls_frag = tls_frag
        self.tcp_seg = tcp_seg
        self.preamble = preamble
        self.pad = pad
        self.preamble_path = preamble_path
        self.conn_obj: Optional[FragmentedTLSSocket] = None
        self.h2_conn = None
        self.is_h2 = False
        self.max_concurrent = 8
        self.preamble_done = False

    def ensure_connected(self):
        if self.conn_obj is not None:
            return
        alpn = ["h2", "http/1.1"] if HAS_H2 else ["http/1.1"]
        self.conn_obj = FragmentedTLSSocket(
            sni_host=self.host,
            connect_ip=self.connect_ip,
            port=self.port,
            alpn=alpn,
            tls_frag=self.tls_frag,
            tcp_seg=self.tcp_seg,
            app_split_pad=self.pad,
        )
        self.is_h2 = HAS_H2 and (self.conn_obj.alpn == "h2")
        self.preamble_done = False

        if self.is_h2:
            cfg = h2.config.H2Configuration(client_side=True, header_encoding="utf-8")
            self.h2_conn = h2.connection.H2Connection(config=cfg)
            self.h2_conn.initiate_connection()
            win_code = getattr(h2.settings.SettingCodes, "INITIAL_WINDOW_SIZE", 4)
            self.h2_conn.update_settings({win_code: 1048576})
            self.conn_obj.write_all(self.h2_conn.data_to_send(), split_records=self.pad)

        if self.preamble and not self.preamble_done:
            self._run_preamble()
            self.preamble_done = True

    def _reset(self):
        if self.conn_obj is not None:
            self.conn_obj.close()
        self.conn_obj = None
        self.h2_conn = None
        self.is_h2 = False
        self.preamble_done = False

    def _run_preamble(self):
        method = "GET" if self.preamble_path == "/robots.txt" else "HEAD"
        if self.is_h2:
            self._h2_batch(
                [
                    {
                        "method": method,
                        "path": self.preamble_path,
                        "accept": "text/plain,*/*;q=0.8",
                        "accept_encoding": "gzip",
                        "cookie": "SOCS=CAI" if "youtube.com" in self.host else "",
                    }
                ],
                is_preamble=True,
            )
        else:
            self._h1_request(
                method,
                self.preamble_path,
                accept="text/plain,*/*;q=0.8",
                accept_encoding="identity",
                cookie="SOCS=CAI" if "youtube.com" in self.host else "",
            )

    def _send_h2_headers_padded(self, stream_id: int, hdrs: List[Tuple[str, str]]):
        if self.pad:
            for _ in range(random.randint(1, 4)):
                self.h2_conn.ping(os.urandom(8))
        self.h2_conn.send_headers(stream_id, hdrs, end_stream=True)
        self.conn_obj.write_all(self.h2_conn.data_to_send(), split_records=self.pad)

    def _h2_batch(self, specs: List[dict], is_preamble: bool = False) -> List[HttpResult]:
        results: List[Optional[HttpResult]] = [None] * len(specs)
        queue = list(enumerate(specs))
        active: Dict[int, Tuple[int, ActiveStream]] = {}

        while queue or active:
            while queue and len(active) < self.max_concurrent:
                idx, spec = queue.pop(0)
                sid = self.h2_conn.get_next_available_stream_id()
                hdrs = [
                    (":method", spec.get("method", "GET")),
                    (":authority", self.host),
                    (":scheme", "https"),
                    (":path", spec["path"]),
                    ("user-agent", USER_AGENT),
                    ("accept", spec.get("accept", "*/*")),
                    ("accept-language", "en-US,en;q=0.9"),
                    ("accept-encoding", spec.get("accept_encoding", "identity")),
                ]
                if spec.get("cookie"):
                    hdrs.append(("cookie", spec["cookie"]))
                for k, v in spec.get("extra_headers", {}).items():
                    hdrs.append((k.lower(), v))

                st = ActiveStream(
                    stream_id=sid,
                    method=spec.get("method", "GET"),
                    path=spec["path"],
                    part_path=spec.get("part_path"),
                    progress=spec.get("progress"),
                    written_total=spec.get("resume_offset", 0),
                    buf=None if spec.get("part_path") else bytearray(),
                )
                active[sid] = (idx, st)
                self._send_h2_headers_padded(sid, hdrs)

            if not active:
                break

            raw = self.conn_obj.read_some()
            if not raw:
                raise ConnectionError(f"EOF on H2 connection to {self.host}")

            events = self.h2_conn.receive_data(raw)
            pending_out = self.h2_conn.data_to_send()
            if pending_out:
                self.conn_obj.write_all(pending_out, split_records=False)

            for ev in events:
                if isinstance(ev, h2.events.RemoteSettingsChanged):
                    mcs = ev.changed_settings.get(
                        getattr(h2.settings.SettingCodes, "MAX_CONCURRENT_STREAMS", 3)
                    )
                    if mcs and mcs.new_value > 0:
                        self.max_concurrent = max(1, min(16, int(mcs.new_value)))
                elif isinstance(ev, h2.events.ResponseReceived):
                    pair = active.get(ev.stream_id)
                    if not pair:
                        continue
                    _, st = pair
                    hdict = {}
                    for k, v in ev.headers:
                        ks = k.decode("latin-1") if isinstance(k, bytes) else k
                        vs = v.decode("latin-1") if isinstance(v, bytes) else v
                        hdict[ks.lower()] = vs
                    st.headers = hdict
                    st.status = int(hdict.get(":status", "0"))
                    st.content_encoding = hdict.get("content-encoding", "").lower()

                    if st.part_path is not None and not is_preamble:
                        if st.status == 206:
                            m = re.search(r"/(\d+)$", hdict.get("content-range", ""))
                            if m:
                                st.expected_total = int(m.group(1))
                            st.file_obj = st.part_path.open("ab")
                        elif st.status == 200:
                            cl = hdict.get("content-length")
                            if cl and cl.isdigit():
                                st.expected_total = int(cl)
                            st.written_total = 0
                            if st.progress:
                                st.progress.initial = 0
                            st.file_obj = st.part_path.open("wb")

                elif isinstance(ev, h2.events.DataReceived):
                    if ev.flow_controlled_length > 0:
                        self.h2_conn.acknowledge_received_data(
                            ev.flow_controlled_length, ev.stream_id
                        )
                    pair = active.get(ev.stream_id)
                    if pair:
                        _, st = pair
                        if st.file_obj is not None:
                            st.file_obj.write(ev.data)
                            st.written_total += len(ev.data)
                            if st.progress:
                                st.progress.update(st.written_total, st.expected_total)
                        elif st.buf is not None:
                            st.buf.extend(ev.data)

                elif isinstance(ev, h2.events.StreamEnded):
                    pair = active.pop(ev.stream_id, None)
                    if pair:
                        idx, st = pair
                        if st.file_obj is not None:
                            st.file_obj.close()
                            st.file_obj = None
                        body = bytes(st.buf) if st.buf is not None else b""
                        if body and "gzip" in st.content_encoding:
                            body = zlib.decompress(body, 16 + zlib.MAX_WBITS)
                        elif body and "deflate" in st.content_encoding:
                            body = zlib.decompress(body)
                        results[idx] = HttpResult(st.status, st.headers, body)

                elif isinstance(ev, h2.events.StreamReset):
                    pair = active.pop(ev.stream_id, None)
                    if pair:
                        idx, st = pair
                        if st.file_obj is not None:
                            st.file_obj.close()
                        results[idx] = HttpResult(0, st.headers, b"", f"RST_STREAM {ev.error_code}")

                elif isinstance(ev, h2.events.ConnectionTerminated):
                    for _, st in active.values():
                        if st.file_obj is not None:
                            st.file_obj.close()
                    raise ConnectionError(f"H2 GOAWAY from {self.host}")

            ack_data = self.h2_conn.data_to_send()
            if ack_data:
                self.conn_obj.write_all(ack_data, split_records=False)

        return [r if r is not None else HttpResult(0, {}, b"", "incomplete") for r in results]

    def _h1_request(
        self,
        method: str,
        path: str,
        accept: str = "*/*",
        accept_encoding: str = "identity",
        cookie: str = "",
        extra_headers: Optional[dict] = None,
        part_path: Optional[Path] = None,
        progress: Optional[ProgressUI] = None,
        resume_offset: int = 0,
    ) -> HttpResult:
        lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {self.host}",
            f"User-Agent: {USER_AGENT}",
            f"Accept: {accept}",
            "Accept-Language: en-US,en;q=0.9",
            f"Accept-Encoding: {accept_encoding}",
            "Connection: keep-alive",
        ]
        if cookie:
            lines.append(f"Cookie: {cookie}")
        if extra_headers:
            for k, v in extra_headers.items():
                lines.append(f"{k}: {v}")
        req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        self.conn_obj.write_all(req, split_records=self.pad)

        rx = bytearray()
        while b"\r\n\r\n" not in rx:
            chunk = self.conn_obj.read_some()
            if not chunk:
                raise ConnectionError(f"EOF reading HTTP/1.1 headers from {self.host}")
            rx.extend(chunk)

        hdr_end = rx.index(b"\r\n\r\n")
        hdr_raw = bytes(rx[:hdr_end]).decode("latin-1", errors="replace").split("\r\n")
        rest = bytearray(rx[hdr_end + 4 :])

        status = int(hdr_raw[0].split(" ", 2)[1])
        hdict: Dict[str, str] = {}
        for line in hdr_raw[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdict[k.strip().lower()] = v.strip()

        if method == "HEAD" or status in (204, 304):
            return HttpResult(status, hdict, b"")

        fobj = None
        written = resume_offset
        exp_total = None
        if part_path is not None:
            if status == 206:
                m = re.search(r"/(\d+)$", hdict.get("content-range", ""))
                if m:
                    exp_total = int(m.group(1))
                fobj = part_path.open("ab")
            elif status == 200:
                cl = hdict.get("content-length")
                if cl and cl.isdigit():
                    exp_total = int(cl)
                written = 0
                if progress:
                    progress.initial = 0
                fobj = part_path.open("wb")

        out_buf = bytearray()

        def emit(data: bytes):
            nonlocal written
            if fobj is not None:
                fobj.write(data)
                written += len(data)
                if progress:
                    progress.update(written, exp_total)
            else:
                out_buf.extend(data)

        try:
            te = hdict.get("transfer-encoding", "").lower()
            cl = hdict.get("content-length")
            if "chunked" in te:
                while True:
                    while b"\r\n" not in rest:
                        more = self.conn_obj.read_some()
                        if not more:
                            raise ConnectionError("EOF in chunked header")
                        rest.extend(more)
                    nl = rest.index(b"\r\n")
                    sz = int(bytes(rest[:nl]).split(b";", 1)[0].strip(), 16)
                    del rest[: nl + 2]
                    if sz == 0:
                        while b"\r\n" not in rest:
                            more = self.conn_obj.read_some()
                            if not more:
                                break
                            rest.extend(more)
                        if rest.startswith(b"\r\n"):
                            del rest[:2]
                        break
                    while len(rest) < sz + 2:
                        more = self.conn_obj.read_some()
                        if not more:
                            raise ConnectionError("EOF in chunked body")
                        rest.extend(more)
                    emit(bytes(rest[:sz]))
                    del rest[: sz + 2]
            elif cl and cl.isdigit():
                need = int(cl)
                if rest:
                    take = min(need, len(rest))
                    emit(bytes(rest[:take]))
                    need -= take
                while need > 0:
                    more = self.conn_obj.read_some(min(65536, need))
                    if not more:
                        raise ConnectionError("EOF before Content-Length")
                    emit(more)
                    need -= len(more)
            else:
                if rest:
                    emit(bytes(rest))
                while True:
                    more = self.conn_obj.read_some()
                    if not more:
                        break
                    emit(more)
                self._reset()
        finally:
            if fobj is not None:
                fobj.close()

        body = bytes(out_buf)
        ce = hdict.get("content-encoding", "").lower()
        if body and "gzip" in ce:
            body = zlib.decompress(body, 16 + zlib.MAX_WBITS)
        elif body and "deflate" in ce:
            body = zlib.decompress(body)
        return HttpResult(status, hdict, body)

    def run_batch(self, specs: List[dict]) -> List[HttpResult]:
        for attempt in range(2):
            try:
                self.ensure_connected()
                if self.is_h2:
                    return self._h2_batch(specs)
                return [
                    self._h1_request(
                        sp.get("method", "GET"),
                        sp["path"],
                        accept=sp.get("accept", "*/*"),
                        accept_encoding=sp.get("accept_encoding", "identity"),
                        cookie=sp.get("cookie", ""),
                        extra_headers=sp.get("extra_headers"),
                        part_path=sp.get("part_path"),
                        progress=sp.get("progress"),
                        resume_offset=sp.get("resume_offset", 0),
                    )
                    for sp in specs
                ]
            except Exception as exc:
                self._reset()
                if attempt == 1:
                    return [HttpResult(0, {}, b"", str(exc)) for _ in specs]
        return [HttpResult(0, {}, b"", "failed") for _ in specs]


# --- DNS-over-HTTPS (RFC 8484 over Fragmented TLS, Direct IP) ----------------
def _build_dns_query(domain: str, qtype: int = 1) -> bytes:
    txid = os.urandom(2)
    flags_counts = b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    qname = bytearray()
    for lbl in domain.rstrip(".").split("."):
        enc = lbl.encode("ascii")
        qname.append(len(enc))
        qname.extend(enc)
    qname.append(0)
    return txid + flags_counts + bytes(qname) + struct.pack("!HH", qtype, 1)


def _skip_dns_name(pkt: bytes, off: int) -> int:
    while off < len(pkt):
        l = pkt[off]
        if l == 0:
            return off + 1
        if (l & 0xC0) == 0xC0:
            return off + 2
        off += 1 + l
    return off


def _parse_dns_ips(pkt: bytes) -> List[str]:
    if len(pkt) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", pkt[4:8])
    off = 12
    for _ in range(qdcount):
        off = _skip_dns_name(pkt, off) + 4
    ips = []
    for _ in range(ancount):
        if off >= len(pkt):
            break
        off = _skip_dns_name(pkt, off)
        if off + 10 > len(pkt):
            break
        rtype, _rcls, _ttl, rdlen = struct.unpack("!HHIH", pkt[off : off + 10])
        off += 10
        rdata = pkt[off : off + rdlen]
        off += rdlen
        if rtype == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and len(rdata) == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return ips


class TransportPool:
    def __init__(self, tls_frag: bool, tcp_seg: bool, doh: bool, preamble: bool, pad: bool, max_streams: int):
        self.tls_frag = tls_frag
        self.tcp_seg = tcp_seg
        self.doh = doh
        self.preamble = preamble
        self.pad = pad
        self.max_streams = max_streams
        self.sessions: Dict[Tuple[str, int], HostSession] = {}
        self.dns_cache: Dict[str, Optional[str]] = {}

    def resolve_doh(self, host: str) -> Optional[str]:
        if not self.doh or is_ip_literal(host):
            return None
        if host in self.dns_cache:
            return self.dns_cache[host]

        for doh_ip in ("1.1.1.1", "8.8.8.8"):
            try:
                sess = self.get_session(doh_ip, 443, "/dns-query", bypass_doh=True)
                q_b64 = base64.urlsafe_b64encode(_build_dns_query(host, 1)).decode("ascii").rstrip("=")
                res = sess.run_batch(
                    [
                        {
                            "method": "GET",
                            "path": f"/dns-query?dns={q_b64}",
                            "accept": "application/dns-message",
                            "accept_encoding": "identity",
                        }
                    ]
                )[0]
                if res.status == 200 and res.body:
                    ips = _parse_dns_ips(res.body)
                    if ips:
                        self.dns_cache[host] = ips[0]
                        return ips[0]
            except Exception:
                continue
        self.dns_cache[host] = None
        return None

    def get_session(
        self,
        host: str,
        port: int = 443,
        preamble_path: str = "/robots.txt",
        bypass_doh: bool = False,
    ) -> HostSession:
        key = (host, port)
        if key not in self.sessions:
            connect_ip = None if bypass_doh else self.resolve_doh(host)
            is_doh_ep = host in ("1.1.1.1", "8.8.8.8")
            sess = HostSession(
                host=host,
                port=port,
                tls_frag=self.tls_frag,
                tcp_seg=self.tcp_seg,
                preamble=(False if is_doh_ep else self.preamble),
                pad=self.pad,
                preamble_path=preamble_path,
                connect_ip=connect_ip,
            )
            sess.max_concurrent = self.max_streams
            self.sessions[key] = sess
        return self.sessions[key]

    def close_all(self):
        for s in self.sessions.values():
            s._reset()
        self.sessions.clear()


# --- PAR2 & Registry ---------------------------------------------------------
class ParityManager:
    def __init__(self, target_dir: Path):
        self.target_dir = target_dir
        self.parity_dir = target_dir / ".parity"
        self.registry_file = target_dir / ".icon_registry.tsv"
        self.reg_lock = self.parity_dir / ".reg.lock"
        self.has_par2 = shutil.which("par2") is not None
        self.par2_has_basepath = False
        if self.has_par2:
            hp = subprocess.run(["par2", "-h"], capture_output=True, text=True)
            self.par2_has_basepath = "-B" in (hp.stdout + hp.stderr)
        else:
            print(f"{C_YELLOW}⚠️  'par2' not found — ECC disabled (sudo apt install par2){C_RESET}", file=sys.stderr)

    def create(self, filename: str):
        if not self.has_par2:
            return
        for p in self.parity_dir.glob(f"{filename}*.par2"):
            p.unlink(missing_ok=True)
        res = subprocess.run(
            ["par2", "create", "-q", "-s512", "-r15", "-n1", f"{filename}.par2", filename],
            cwd=self.target_dir,
            capture_output=True,
        )
        if res.returncode != 0:
            subprocess.run(
                ["par2", "create", "-q", "-r15", "-n1", f"{filename}.par2", filename],
                cwd=self.target_dir,
                capture_output=True,
            )
        for p in self.target_dir.glob(f"{filename}*.par2"):
            shutil.move(str(p), str(self.parity_dir / p.name))

    def _run_par2(self, mode: str, filename: str) -> bool:
        if self.par2_has_basepath:
            res = subprocess.run(
                ["par2", mode, "-q", f"-B{self.target_dir}", f".parity/{filename}.par2"],
                cwd=self.target_dir,
                capture_output=True,
            )
            return res.returncode == 0
        moved = list(self.parity_dir.glob(f"{filename}*.par2"))
        if not moved:
            return False
        for p in moved:
            shutil.move(str(p), str(self.target_dir / p.name))
        try:
            res = subprocess.run(
                ["par2", mode, "-q", f"{filename}.par2"],
                cwd=self.target_dir,
                capture_output=True,
            )
            return res.returncode == 0
        finally:
            for p in self.target_dir.glob(f"{filename}*.par2"):
                shutil.move(str(p), str(self.parity_dir / p.name))

    def verify_and_heal(self, filename: str, expected_hash: str) -> bool:
        full_path = self.target_dir / filename
        if not full_path.is_file():
            return False
        par2_idx = self.parity_dir / f"{filename}.par2"
        if self.has_par2 and par2_idx.is_file():
            if not self._run_par2("verify", filename):
                print(f"{C_YELLOW}⚠️  Corruption in {filename} — running Reed-Solomon repair...{C_RESET}")
                if self._run_par2("repair", filename):
                    print(f"🛠️  Repaired {filename} via PAR2!")
                else:
                    print(f"{C_RED}❌ Damage exceeds 15% PAR2 capacity for {filename}.{C_RESET}", file=sys.stderr)
                    return False
        if expected_hash and shake128_file(full_path) != expected_hash:
            print(f"{C_RED}❌ SHAKE128 mismatch for {filename}!{C_RESET}", file=sys.stderr)
            return False
        return True

    def lookup(self, url_hash: str) -> Optional[Tuple[str, str]]:
        if not self.registry_file.is_file():
            return None
        with self.reg_lock.open("a+") as lk:
            fcntl.flock(lk.fileno(), fcntl.LOCK_SH)
            with self.registry_file.open("r", encoding="utf-8") as f:
                for line in f:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) >= 3 and parts[0] == url_hash:
                        return parts[1], parts[2]
        return None

    def upsert(self, url_hash: str, file_hash: str, filename: str, url: str, ts: str):
        with self.reg_lock.open("a+") as lk:
            fcntl.flock(lk.fileno(), fcntl.LOCK_EX)
            rows = []
            if self.registry_file.is_file():
                with self.registry_file.open("r", encoding="utf-8") as f:
                    rows = [ln for ln in f if not ln.startswith(url_hash + "\t")]
            rows.append(f"{url_hash}\t{file_hash}\t{filename}\t{url}\t{ts}\n")
            tmp = self.registry_file.with_suffix(".tsv.tmp")
            tmp.write_text("".join(rows), encoding="utf-8")
            tmp.replace(self.registry_file)


# --- Scraping & Download Flow ------------------------------------------------
def normalize_channel_url(raw: str) -> Optional[str]:
    u = raw.strip()
    if u.startswith("@"):
        u = f"https://www.youtube.com/{u}"
    if not re.match(r"^https?://", u, re.I):
        return None
    return u


def extract_og_image(html_bytes: bytes) -> Optional[str]:
    text = html_bytes.decode("utf-8", errors="replace")
    m = re.search(
        r'<meta\b[^>]*\bproperty=["\']og:image["\'][^>]*\bcontent=["\']([^"\']+)["\']',
        text,
        re.I,
    )
    if not m:
        m = re.search(
            r'<meta\b[^>]*\bcontent=["\']([^"\']+)["\'][^>]*\bproperty=["\']og:image["\']',
            text,
            re.I,
        )
    if not m:
        return None
    raw_icon = html.unescape(m.group(1)).strip().replace("\r", "")
    return re.sub(r'=s\d+[^"]*$', "=s900-c-k-c0x00ffffff-no-rj", raw_icon)


def fetch_with_redirects(pool: TransportPool, url: str, is_youtube: bool = True) -> HttpResult:
    cur = url
    for _ in range(5):
        pu = urlparse(cur)
        port = pu.port or 443
        path = (pu.path or "/") + (f"?{pu.query}" if pu.query else "")
        sess = pool.get_session(pu.hostname, port, "/robots.txt" if is_youtube else "/")
        res = sess.run_batch(
            [
                {
                    "method": "GET",
                    "path": path,
                    "accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                    "accept_encoding": "gzip, deflate",
                    "cookie": "SOCS=CAI" if is_youtube else "",
                }
            ]
        )[0]
        if res.status in (301, 302, 303, 307, 308) and "location" in res.headers:
            cur = urljoin(cur, res.headers["location"])
            continue
        return res
    return HttpResult(0, {}, b"", "too many redirects")


def main():
    target_dir = Path(sys.argv[1])
    force = sys.argv[2] == "1"
    verify_mode = sys.argv[3] == "1"
    tls_frag = sys.argv[4] == "1"
    tcp_seg = sys.argv[5] == "1"
    doh = sys.argv[6] == "1"
    preamble = sys.argv[7] == "1"
    pad = sys.argv[8] == "1"
    max_streams = int(sys.argv[9])
    raw_urls = sys.argv[10:]

    pm = ParityManager(target_dir)

    if verify_mode:
        if not pm.registry_file.is_file() or pm.registry_file.stat().st_size == 0:
            print(f"ℹ️  No registry entries at {pm.registry_file}")
            return 0
        print("🛡️  Auditing saved icons with SHAKE128 + Reed-Solomon...")
        ok = bad = 0
        with pm.registry_file.open("r", encoding="utf-8") as f:
            for ln in f:
                parts = ln.rstrip("\n").split("\t")
                if len(parts) < 3:
                    continue
                _, fh, fn = parts[:3]
                if pm.verify_and_heal(fn, fh):
                    print(f"✅ {fn} (SHAKE128: {fh[:16]}...)")
                    ok += 1
                else:
                    print(f"❌ {fn} failed verification")
                    bad += 1
        print(f"📊 Audit complete: {ok} intact, {bad} failed.")
        return 0 if bad == 0 else 1

    if not HAS_H2:
        print(
            f"{C_YELLOW}⚠️  python3-h2 not installed — running fragmented TLS HTTP/1.1 Keep-Alive.\n"
            f"   For full HTTP/2 multiplexing + frame padding: sudo apt install python3-h2{C_RESET}"
        )

    pool = TransportPool(
        tls_frag=tls_frag,
        tcp_seg=tcp_seg,
        doh=doh,
        preamble=preamble,
        pad=pad,
        max_streams=max_streams,
    )
    tags = ["HTTP/2 mux" if HAS_H2 else "HTTP/1.1 keep-alive"]
    if tls_frag:
        tags.append("TLS-record-frag")
    if tcp_seg:
        tags.append("TCP-seg")
    if doh:
        tags.append("DoH")
    if preamble:
        tags.append("preamble")
    if pad:
        tags.append("TLS+H2-pad" if HAS_H2 else "TLS-rec-split")
    print(f"{C_DIM}🛰️  Transport: {', '.join(tags)}{C_RESET}")

    failed = 0
    try:
        by_host: Dict[Tuple[str, int], List[Tuple[str, str, str]]] = {}
        for r in raw_urls:
            u = normalize_channel_url(r)
            if not u:
                print(f"{C_RED}❌ Invalid URL: {r}{C_RESET}", file=sys.stderr)
                failed += 1
                continue
            pu = urlparse(u)
            path = (pu.path or "/") + (f"?{pu.query}" if pu.query else "")
            by_host.setdefault((pu.hostname, pu.port or 443), []).append((r, u, path))

        icon_targets: List[Tuple[str, str, str]] = []
        for (host, port), items in by_host.items():
            sess = pool.get_session(host, port, "/robots.txt")
            specs = [
                {
                    "method": "GET",
                    "path": path,
                    "accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                    "accept_encoding": "gzip, deflate",
                    "cookie": "SOCS=CAI",
                }
                for (_, _, path) in items
            ]
            print(f"🔍 Scanning {len(items)} channel(s) on {host}...")
            responses = sess.run_batch(specs)

            for (label, full_u, _), res in zip(items, responses):
                if res.status in (301, 302, 303, 307, 308) and "location" in res.headers:
                    res = fetch_with_redirects(pool, urljoin(full_u, res.headers["location"]), True)
                if res.error or res.status < 200 or res.status >= 400:
                    print(f"{C_RED}❌ Failed {label}: http={res.status} {res.error or ''}{C_RESET}", file=sys.stderr)
                    failed += 1
                    continue
                icon_url = extract_og_image(res.body)
                if not icon_url:
                    print(f"{C_RED}❌ No og:image found on {label}{C_RESET}", file=sys.stderr)
                    failed += 1
                    continue
                url_hash = shake128_bytes(icon_url.encode("utf-8"))
                print(f"🔐 {label} → SHAKE128: {url_hash[:24]}...")

                if not force:
                    hit = pm.lookup(url_hash)
                    if hit and pm.verify_and_heal(hit[1], hit[0]):
                        print(f"⏭️  Duplicate skipped: {target_dir / hit[1]}")
                        continue
                icon_targets.append((label, icon_url, url_hash))

        cdn_groups: Dict[Tuple[str, int], List[Tuple[str, str, str]]] = {}
        seen_hashes = set()
        for label, icon_url, url_hash in icon_targets:
            if url_hash in seen_hashes:
                print(f"⏭️  In-batch duplicate skipped: {label}")
                continue
            seen_hashes.add(url_hash)
            pu = urlparse(icon_url)
            cdn_groups.setdefault((pu.hostname, pu.port or 443), []).append((label, icon_url, url_hash))

        for (host, port), tasks in cdn_groups.items():
            sess = pool.get_session(host, port, "/")
            for label, icon_url, url_hash in tasks:
                pu = urlparse(icon_url)
                path = (pu.path or "/") + (f"?{pu.query}" if pu.query else "")
                part_file = pm.parity_dir / f".part_{url_hash}.download"
                resume_at = part_file.stat().st_size if part_file.is_file() else 0
                if resume_at == 0 and part_file.is_file():
                    part_file.unlink(missing_ok=True)

                extra = {"Range": f"bytes={resume_at}-"} if resume_at > 0 else {}
                if resume_at > 0:
                    print(f"⏯️  Resuming {label} from {fmt_bytes(resume_at)}...")

                ui = ProgressUI(label, None, resume_at)
                res = sess.run_batch(
                    [
                        {
                            "method": "GET",
                            "path": path,
                            "accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
                            "accept_encoding": "identity",
                            "extra_headers": extra,
                            "part_path": part_file,
                            "progress": ui,
                            "resume_offset": resume_at,
                        }
                    ]
                )[0]

                if res.status == 416 and resume_at > 0:
                    cr = res.headers.get("content-range", "")
                    m = re.search(r"/(\d+)$", cr)
                    if m and int(m.group(1)) == resume_at:
                        ui.update(resume_at, resume_at, force=True)
                    else:
                        part_file.unlink(missing_ok=True)
                        ui = ProgressUI(label, None, 0)
                        res = sess.run_batch(
                            [
                                {
                                    "method": "GET",
                                    "path": path,
                                    "accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
                                    "accept_encoding": "identity",
                                    "part_path": part_file,
                                    "progress": ui,
                                    "resume_offset": 0,
                                }
                            ]
                        )[0]

                if res.error or res.status not in (200, 206, 416) or not part_file.is_file() or part_file.stat().st_size == 0:
                    ui.abort()
                    print(f"{C_RED}❌ Download error for {label}: http={res.status} {res.error or ''}{C_RESET}", file=sys.stderr)
                    failed += 1
                    continue

                ext = detect_image_ext(part_file)
                if not ext:
                    ui.abort()
                    part_file.unlink(missing_ok=True)
                    print(f"{C_RED}❌ Invalid image payload for {label}{C_RESET}", file=sys.stderr)
                    failed += 1
                    continue

                while True:
                    filename = f"profileIcon_{random_id()}.{ext}"
                    dest = target_dir / filename
                    if not dest.exists():
                        break

                part_file.replace(dest)
                ui.current = dest.stat().st_size
                ui.finish(ext, filename)

                file_hash = shake128_file(dest)
                pm.create(filename)
                ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                pm.upsert(url_hash, file_hash, filename, icon_url, ts)
                print(f"{C_DIM}🔑 File SHAKE128: {file_hash[:24]}...  🛡️ PAR2: 15% RS{C_RESET}")
    finally:
        pool.close_all()

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
PY_ENGINE
