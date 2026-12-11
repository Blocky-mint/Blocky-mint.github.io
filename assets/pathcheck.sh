#!/bin/sh
# pathcheck.sh - Local egress, VPN-leak, split-DNS, hop-class & PMTU forensics
# Usage: ./pathcheck.sh [-r] [target_ip] [max_hops]   (-r enables Globalping ID reverse trace)
set -u

REV=0
while getopts "hr" opt; do
    case "$opt" in
        r) REV=1 ;;
        *) printf 'usage: %s [-r] [target_ip] [max_hops]\n' "$0" >&2; exit 2 ;;
    esac
done
shift $((OPTIND - 1))

TARGET="${1:-1.1.1.1}"
MAX_HOPS="${2:-10}"
PING_BIN="$(command -v ping || echo /system/bin/ping)"

kv() { printf '%s=%s\n' "$1" "$2"; }

ripe_asn() {
    curl -sf --max-time 6 "https://stat.ripe.net/data/network-info/data.json?resource=$1" \
        | jq -r '[.data.prefix // "-", (.data.asns // [] | join(","))] | join("|")' 2>/dev/null || echo "-|-"
}

classify_ip() {
    case "$1" in
        10.*|192.168.*) echo "RFC1918" ;;
        172.*)
            o2=$(printf '%s' "$1" | cut -d. -f2)
            [ "$o2" -ge 16 ] && [ "$o2" -le 31 ] && echo "RFC1918" || echo "Public"
            ;;
        100.*)
            o2=$(printf '%s' "$1" | cut -d. -f2)
            [ "$o2" -ge 64 ] && [ "$o2" -le 127 ] && echo "CGNAT" || echo "Public"
            ;;
        *) echo "Public" ;;
    esac
}

# 1. Local route & active tunnel check (Linux)
if command -v ip >/dev/null 2>&1; then
    rt=$(ip -4 route get "$TARGET" 2>/dev/null | tr '\n' ' ' || true)
    [ -n "$rt" ] && kv "local_route" "$rt"
    vpns=$(ip -o link show up 2>/dev/null | awk -F': ' '{print $2}' | grep -E '^(tun|tap|wg|proton|ppp|cloudflare)' | tr '\n' ',' | sed 's/,$//' || true)
    [ -n "$vpns" ] && kv "warn_tunnel_ifaces" "$vpns"
    gw=$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}' || true)
    if [ -n "$gw" ]; then
        mac=$(ip neigh show "$gw" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="lladdr") print $(i+1)}' || true)
        [ -n "$mac" ] && kv "gw_mac" "$gw|$mac"
    fi
fi

# 2. Public egress + IPv6
pub4=$(curl -4sf --max-time 6 https://api.ipify.org || true)
[ -n "$pub4" ] && kv "egress_v4" "$pub4|$(ripe_asn "$pub4")"
pub6=$(curl -6sf --max-time 3 https://api64.ipify.org || true)
kv "egress_v6" "${pub6:-none}"

# 3. System DNS egress vs Hop-1 LAN gateway DNS (separates local DoT/VPN from ISP DNS)
hop1=""
if command -v dig >/dev/null 2>&1; then
    dns_sys=$(dig +time=2 +tries=1 +short TXT o-o.myaddr.l.google.com 2>/dev/null | tr -d '"' \
        | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+' | head -n1 || true)
    [ -n "$dns_sys" ] && kv "dns_sys_exit" "$dns_sys|$(ripe_asn "$dns_sys")"
fi

# 4. TTL hop trace with RFC1918 / CGNAT classification
hops_list=""
ttl=1
while [ "$ttl" -le "$MAX_HOPS" ]; do
    out=$("$PING_BIN" -n -c 1 -W 1 -t "$ttl" "$TARGET" 2>&1 || true)
    hop=$(printf '%s\n' "$out" | sed -nE 's/.*[Ff]rom ([^ :(]+).*/\1/p' | head -n1)
    bytes=$(printf '%s\n' "$out" | grep -E 'bytes from ' || true)
    rtt=$(printf '%s\n' "$out" | sed -nE 's/.*time=([0-9.]+).*/\1/p' | head -n1)
    if [ -n "$hop" ] && [ -z "$bytes" ]; then
        cls=$(classify_ip "$hop")
        kv "hop_${ttl}" "$hop|$cls|${rtt:--}ms"
        [ "$ttl" -eq 1 ] && hop1="$hop"
        [ "$cls" != "Public" ] && hops_list="$hops_list $ttl:$hop"
    elif [ -n "$bytes" ]; then
        kv "hop_${ttl}" "$TARGET|Reached|${rtt:--}ms"
        break
    else
        kv "hop_${ttl}" "*"
    fi
    ttl=$((ttl + 1))
done

if [ -n "$hop1" ] && command -v dig >/dev/null 2>&1; then
    dns_gw=$(dig +time=2 +tries=1 +short TXT o-o.myaddr.l.google.com "@$hop1" 2>/dev/null | tr -d '"' \
        | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+' | head -n1 || true)
    [ -n "$dns_gw" ] && kv "dns_gw_exit" "$dns_gw|$(ripe_asn "$dns_gw")"
fi

# 5. Exact PMTU detection: reads ICMP Frag-Needed culprit/hint first, falls back to binary search
probe_df() { "$PING_BIN" -n -c 1 -W 1 -M do -s "$1" "$TARGET" 2>&1 || true; }

p1500=$(probe_df 1472)
if printf '%s\n' "$p1500" | grep -q 'bytes from '; then
    kv "pmtu_max" "1500"
else
    hint_ip=$(printf '%s\n' "$p1500" | sed -nE 's/.*[Ff]rom ([^ :(]+).*/\1/p' | head -n1)
    hint_mtu=$(printf '%s\n' "$p1500" | sed -nE 's/.*mtu[= ]+([0-9]+).*/\1/p' | head -n1)
    [ -n "$hint_mtu" ] && kv "pmtu_icmp_hint" "${hint_ip:-local}|$hint_mtu"

    lo=1200; hi=1471
    if [ -n "$hint_mtu" ] && [ "$hint_mtu" -ge 1228 ] && [ "$hint_mtu" -le 1499 ]; then
        cand=$((hint_mtu - 28))
        if probe_df "$cand" | grep -q 'bytes from '; then
            lo=$cand; hi=$cand
        else
            hi=$((cand - 1))
        fi
    fi
    while [ "$lo" -lt "$hi" ]; do
        mid=$(((lo + hi + 1) / 2))
        if probe_df "$mid" | grep -q 'bytes from '; then
            lo=$mid
        else
            hi=$((mid - 1))
        fi
    done
    kv "pmtu_max" "$((lo + 28))"

    # Pinpoint which private hop first clamps below 1500
    for item in $hops_list; do
        ht="${item%%:*}"; hip="${item#*:}"
        hout=$("$PING_BIN" -n -c 1 -W 1 -M do -s 1472 "$hip" 2>&1 || true)
        if printf '%s\n' "$hout" | grep -qiE 'frag needed|message too long'; then
            kv "pmtu_culprit_hop" "hop_${ht}|$hip"
            break
        fi
    done
fi

# 6. Optional Globalping inbound reverse traceroute (-r)
if [ "$REV" -eq 1 ] && [ -n "$pub4" ]; then
    jid=$(curl -sf -X POST https://api.globalping.io/v1/measurements \
        -H 'Content-Type: application/json' \
        -d "{\"target\":\"$pub4\",\"type\":\"traceroute\",\"locations\":[{\"country\":\"ID\"}]}" | jq -r '.id // empty')
    if [ -n "$jid" ]; then
        sleep 5
        curl -sf "https://api.globalping.io/v1/measurements/$jid" \
            | jq -r '.results[0].result.hops[]? | "rev_hop=" + (.resolvedAddress // "*") + "|" + ((.timings[0].rtt // "-") | tostring) + "ms"'
    fi
fi
