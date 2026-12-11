#!/usr/bin/env python3
"""
Local Connection & ASN Forensics (Linux Mint + Android Termux, stdlib only)
Verifies live HTTP/DNS exit ASNs, Shodan InternetDB gateway profile,
first-10 TTL hop path (double-NAT / CGNAT / Multi-layer),
and Path MTU encapsulation signatures (PPPoE vs EoIP/L2TP/VPN).
"""

import ipaddress
import json
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request

UA = {"User-Agent": "Conn-Forensics/1.0"}
PING_BIN = shutil.which("ping") or "/system/bin/ping"


def get_json(url, data=None, timeout=10):
    headers = dict(UA)
    body = None
    if data is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        return None if e.code == 404 else {"_err": f"HTTP {e.code}"}
    except Exception as e:
        return {"_err": str(e)}


def classify_ip(ip_str):
    ip = ipaddress.ip_address(ip_str)
    if ip in ipaddress.ip_network("100.64.0.0/10"):
        return "CGNAT (RFC6598)"
    if ip in ipaddress.ip_network("10.20.0.0/16"):
        return "RFC1918 [Matches Terabit 10.20.x.x range]"
    if ip.is_private:
        return "RFC1918 Private NAT"
    if ip in ipaddress.ip_network("165.99.150.0/24"):
        return "AS138932 (PT Bagus Citra Persada Utama)"
    if ip in ipaddress.ip_network("103.102.146.0/24"):
        return "AS136852 (PT Diginet Media)"
    return "Public"


def run_ping(args):
    try:
        p = subprocess.run([PING_BIN] + args, capture_output=True, text=True, timeout=4)
        return p.returncode, p.stdout + "\n" + p.stderr
    except Exception as e:
        return -1, str(e)


def main():
    print("=== 1. Public Exit IP & BGP Origin Check ===")
    ip_info = get_json("https://api.ipify.org?format=json")
    my_ip = ip_info.get("ip") if ip_info else None
    print("  Public IPv4:", my_ip)

    if my_ip:
        ripe = get_json(f"https://stat.ripe.net/data/network-info/data.json?resource={my_ip}")
        rdata = ripe.get("data", {}) if ripe else {}
        asns = rdata.get("asns", [])
        print("  Routed Prefix:", rdata.get("prefix"), "| Origin ASNs:", asns)
        for asn in asns:
            ov = get_json(f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}")
            print(f"    -> AS{asn} Holder:", ov.get("data", {}).get("holder") if ov else "?")

        idb = get_json(f"https://internetdb.shodan.io/{my_ip}")
        print("  Shodan Gateway Info:", json.dumps(idb) if idb else "None indexed")

    # Quick IPv6 socket route test (never sends payload)
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.connect(("2606:4700:4700::1111", 53))
        print("  IPv6 Local Source:", s.getsockname()[0])
        s.close()
    except Exception as e:
        print("  IPv6 Check: Unavailable ->", e)

    print("\n=== 2. Default DNS Egress Check (Split-WAN Detection) ===")
    if shutil.which("dig"):
        out = subprocess.run(
            ["dig", "+short", "TXT", "o-o.myaddr.l.google.com"],
            capture_output=True, text=True, timeout=5
        ).stdout.strip().replace('"', "")
        m = re.search(r"\d+\.\d+\.\d+\.\d+", out)
        if m:
            dns_ip = m.group(0)
            dripe = get_json(f"https://stat.ripe.net/data/network-info/data.json?resource={dns_ip}")
            print(f"  DNS Egress IP: {dns_ip} ->", dripe.get("data") if dripe else "?")
        else:
            print("  DNS Egress raw:", out or "No response")
    else:
        print("  Install dnsutils for DNS split-routing test.")

    print("\n=== 3. First 10 Hops (Double-NAT / CGNAT / 10.20.x.x Probe) ===")
    for ttl in range(1, 11):
        rc, out = run_ping(["-c", "1", "-W", "1", "-t", str(ttl), "1.1.1.1"])
        hop_m = re.search(r"[Ff]rom\s+(?:\S+\s+\()?(\d+\.\d+\.\d+\.\d+)", out)
        if hop_m:
            hip = hop_m.group(1)
            print(f"  Hop {ttl:2d}: {hip:15} ({classify_ip(hip)})")
            if hip == "1.1.1.1":
                break
        elif rc == 0:
            print(f"  Hop {ttl:2d}: 1.1.1.1 (Destination reached)")
            break
        else:
            print(f"  Hop {ttl:2d}: * (ICMP time-exceeded suppressed)")

    print("\n=== 4. Path MTU Probe (PPPoE vs VPN/EoIP/L2TP Tunnel) ===")
    for payload in (1472, 1464, 1420, 1372):
        rc, _ = run_ping(["-c", "1", "-W", "1", "-M", "do", "-s", str(payload), "1.1.1.1"])
        status = "PASS" if rc == 0 else "FRAG/DROP"
        print(f"  Payload {payload} (MTU {payload + 28}): {status}")

    if my_ip:
        print("\n=== 5. Reverse Inbound Traceroute from Indonesia (Globalping) ===")
        job = get_json(
            "https://api.globalping.io/v1/measurements",
            data={"target": my_ip, "type": "traceroute", "locations": [{"country": "ID"}]},
        )
        jid = job.get("id") if isinstance(job, dict) else None
        if jid:
            time.sleep(5)
            res = get_json(f"https://api.globalping.io/v1/measurements/{jid}")
            results = res.get("results", []) if isinstance(res, dict) else []
            if results:
                probe = results[0].get("probe", {})
                print(f"  Probe: {probe.get('city')}, {probe.get('network')} (AS{probe.get('asn')})")
                for idx, h in enumerate(results[0].get("result", {}).get("hops", []), 1):
                    addr = h.get("resolvedAddress") or "*"
                    rtt = h["timings"][0]["rtt"] if h.get("timings") else "-"
                    print(f"    In-Hop {idx:2d}: {addr:16} ({rtt} ms)")
        else:
            print("  Globalping rate-limited or unavailable:", job)


if __name__ == "__main__":
    main()
