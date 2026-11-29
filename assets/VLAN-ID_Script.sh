#!/usr/bin/env bash
set -uo pipefail

IFACE="enp0s25"
TARGET="192.168.1.254"
LOCAL_CIDR="192.168.1.200/24"
MCAST_GROUP="224.0.0.2"
VLAN_PROTO="802.1Q"
PROBE_MODE="ping"
START_ID=1
END_ID=100
SETTLE_SEC="0.5"
PCP=""
TOS="0x00"
MTU=""
PASSIVE_SEC=0
PASSIVE_ONLY=0
USE_VRF=0
VRF_TABLE=999
DELETE_ON_HIT=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]
  -i <iface>      Parent interface (default: $IFACE)
  -t <target>     Unicast IPv4 target for ping/arping (default: $TARGET)
  -l <cidr>       Local probe IPv4/CIDR (default: $LOCAL_CIDR)
  -m <mode>       Probe mode: ping | arping | ipv6-mcast | ipv4-mcast | all (default: $PROBE_MODE)
  -g <mcast_ip>   IPv4 multicast group for ipv4-mcast mode (default: $MCAST_GROUP)
  -P <proto>      802.1Q or 802.1ad (QinQ outer tag) (default: $VLAN_PROTO)
  -q <pcp>        802.1p priority (0..7) applied via egress-qos-map
  -Q <tos_hex>    IPv4 TOS/DSCP byte passed to ping -Q, e.g. 0xc0 or 0xb8 (default: $TOS)
  -M <mtu>        Optional MTU (e.g. 1520 or 9000 for MPLS-labeled trunks)
  -p <seconds>    Passive tcpdump recon duration before probing (0 disables)
  -O              Passive recon only (exit after reporting tagged trunk protocols)
  -V              Isolate transient VLAN probes inside a dedicated Linux VRF
  -T <table_id>   Routing table ID for -V (default: $VRF_TABLE)
  -s <start_id>   Start VLAN ID (default: $START_ID)
  -e <end_id>     End VLAN ID (default: $END_ID)
  -w <seconds>    Settle delay after link up (default: $SETTLE_SEC)
  -d              Delete winning VLAN interface before exiting
EOF
}

while getopts ":i:t:l:m:g:P:q:Q:M:p:OVT:s:e:w:dh" opt; do
    case "$opt" in
        i) IFACE="$OPTARG" ;;
        t) TARGET="$OPTARG" ;;
        l) LOCAL_CIDR="$OPTARG" ;;
        m) PROBE_MODE="$OPTARG" ;;
        g) MCAST_GROUP="$OPTARG" ;;
        P) VLAN_PROTO="$OPTARG" ;;
        q) PCP="$OPTARG" ;;
        Q) TOS="$OPTARG" ;;
        M) MTU="$OPTARG" ;;
        p) PASSIVE_SEC="$OPTARG" ;;
        O) PASSIVE_ONLY=1 ;;
        V) USE_VRF=1 ;;
        T) VRF_TABLE="$OPTARG" ;;
        s) START_ID="$OPTARG" ;;
        e) END_ID="$OPTARG" ;;
        w) SETTLE_SEC="$OPTARG" ;;
        d) DELETE_ON_HIT=1 ;;
        h) usage; exit 0 ;;
        \?) echo "Invalid option: -$OPTARG" >&2; usage; exit 2 ;;
        :) echo "Option -$OPTARG requires an argument." >&2; usage; exit 2 ;;
    esac
done

for bin in ip ping sudo; do
    command -v "$bin" >/dev/null 2>&1 || { echo "Missing required tool: $bin" >&2; exit 1; }
done

[[ -d "/sys/class/net/$IFACE" ]] || { echo "Interface '$IFACE' not found." >&2; exit 1; }

if ! grep -q '^8021q' /proc/modules 2>/dev/null; then
    sudo modprobe 8021q || { echo "Failed to load 8021q kernel module." >&2; exit 1; }
fi

sudo ip link set dev "$IFACE" up || exit 1
if [[ -n "$MTU" ]]; then
    sudo ip link set dev "$IFACE" mtu "$MTU" || echo "Warning: could not set MTU $MTU on $IFACE" >&2
fi

DISCOVERED_VLANS=()
if [[ "$PASSIVE_SEC" -gt 0 ]]; then
    command -v tcpdump >/dev/null 2>&1 || { echo "Passive mode requires tcpdump." >&2; exit 1; }
    TMP_CAP="$(mktemp)"
    echo "[Recon] Passively sniffing tagged trunk traffic on $IFACE for ${PASSIVE_SEC}s..."
    sudo timeout "$PASSIVE_SEC" tcpdump -i "$IFACE" -e -nn -l 2>/dev/null > "$TMP_CAP" || true

    mapfile -t DISCOVERED_VLANS < <(grep -oE 'vlan [0-9]+' "$TMP_CAP" | awk '{print $2}' | sort -un)
    echo "[Recon] Observed VLAN IDs: ${DISCOVERED_VLANS[*]:-none}"

    for label_regex in \
        "MPLS:mpls|0x8847|0x8848" \
        "IS-IS:IS-IS|01:80:c2:00:00:1[45]|0x8870" \
        "EIGRP:eigrp|proto 88|224\.0\.0\.10" \
        "BGP:179" \
        "OSPF:ospf|proto 89|224\.0\.0\.[56]" \
        "LDP:646" \
        "Multicast:224\.|239\.|ff02::"
    do
        name="${label_regex%%:*}"
        pat="${label_regex#*:}"
        hits="$(grep -ciE "$pat" "$TMP_CAP" || true)"
        [[ "$hits" -gt 0 ]] && echo "[Recon] Detected $name frames: $hits"
    done
    rm -f "$TMP_CAP"
    [[ "$PASSIVE_ONLY" -eq 1 ]] && exit 0
fi

VRF_NAME=""
CREATED_IF=""
cleanup() {
    if [[ -n "$CREATED_IF" ]]; then
        sudo ip link delete "$CREATED_IF" 2>/dev/null || true
        CREATED_IF=""
    fi
    if [[ -n "$VRF_NAME" ]]; then
        sudo ip link delete "$VRF_NAME" 2>/dev/null || true
        VRF_NAME=""
    fi
}
trap 'cleanup; exit 130' INT TERM

if [[ "$USE_VRF" -eq 1 ]]; then
    VRF_NAME="vrfp_${$}"
    VRF_NAME="${VRF_NAME:0:15}"
    sudo ip link add dev "$VRF_NAME" type vrf table "$VRF_TABLE" || { echo "Failed to create VRF $VRF_NAME" >&2; exit 1; }
    sudo ip link set dev "$VRF_NAME" up || { cleanup; exit 1; }
    echo "[VRF] Isolating probes inside $VRF_NAME (table $VRF_TABLE)"
fi

make_ifname() {
    local id="$1"
    local candidate="${IFACE}.${id}"
    if [[ "${#candidate}" -le 15 ]]; then
        printf '%s' "$candidate"
    else
        printf 'v%s_%s' "$id" "${IFACE:0:$((13 - ${#id}))}"
    fi
}

run_exec() {
    if [[ -n "$VRF_NAME" ]]; then
        sudo ip vrf exec "$VRF_NAME" "$@"
    else
        "$@"
    fi
}

probe_vlan() {
    local v_if="$1"
    local hit=1

    if [[ "$PROBE_MODE" == "ping" || "$PROBE_MODE" == "all" ]]; then
        if run_exec ping -I "$v_if" -Q "$TOS" -c 2 -W 1 "$TARGET" >/dev/null 2>&1; then
            echo "  -> Unicast IPv4 ICMP hit ($TARGET, TOS=$TOS)"
            hit=0
        fi
    fi

    if [[ "$PROBE_MODE" == "arping" || "$PROBE_MODE" == "all" ]]; then
        if command -v arping >/dev/null 2>&1; then
            local src_ip="${LOCAL_CIDR%%/*}"
            if sudo arping -I "$v_if" -s "$src_ip" -c 2 -w 1 "$TARGET" >/dev/null 2>&1; then
                echo "  -> Layer-2 ARP reply hit ($TARGET)"
                hit=0
            fi
        elif [[ "$PROBE_MODE" == "arping" ]]; then
            echo "arping requested but not installed." >&2
            exit 1
        fi
    fi

    if [[ "$PROBE_MODE" == "ipv6-mcast" || "$PROBE_MODE" == "all" ]]; then
        if run_exec ping -6 -I "$v_if" -c 2 -W 1 ff02::2 >/dev/null 2>&1; then
            echo "  -> IPv6 all-routers multicast reply (ff02::2)"
            hit=0
        fi
    fi

    if [[ "$PROBE_MODE" == "ipv4-mcast" || "$PROBE_MODE" == "all" ]]; then
        if run_exec ping -I "$v_if" -Q "$TOS" -t 1 -c 2 -W 1 "$MCAST_GROUP" >/dev/null 2>&1; then
            echo "  -> IPv4 multicast reply ($MCAST_GROUP)"
            hit=0
        fi
    fi

    return "$hit"
}

CANDIDATES=()
declare -A SEEN=()
for id in "${DISCOVERED_VLANS[@]}" $(seq "$START_ID" "$END_ID"); do
    if [[ -z "${SEEN[$id]:-}" ]]; then
        SEEN["$id"]=1
        CANDIDATES+=("$id")
    fi
done

QOS_ARGS=()
if [[ -n "$PCP" ]]; then
    QOS_ARGS=(egress-qos-map "0:${PCP}" "1:${PCP}" "2:${PCP}" "3:${PCP}" "4:${PCP}" "5:${PCP}" "6:${PCP}" "7:${PCP}")
fi

for ID in "${CANDIDATES[@]}"; do
    VLAN_IF="$(make_ifname "$ID")"
    if ip link show "$VLAN_IF" >/dev/null 2>&1; then
        echo "Skipping VLAN $ID ($VLAN_IF already exists)."
        continue
    fi

    echo "Testing VLAN $ID ($VLAN_IF, proto=$VLAN_PROTO${PCP:+, pcp=$PCP})..."
    if ! sudo ip link add link "$IFACE" name "$VLAN_IF" type vlan protocol "$VLAN_PROTO" id "$ID" "${QOS_ARGS[@]}"; then
        echo "Failed to create $VLAN_IF; aborting." >&2
        cleanup
        exit 1
    fi
    CREATED_IF="$VLAN_IF"

    [[ -n "$MTU" ]] && sudo ip link set dev "$VLAN_IF" mtu "$MTU" 2>/dev/null || true
    [[ -n "$VRF_NAME" ]] && sudo ip link set dev "$VLAN_IF" master "$VRF_NAME"

    if [[ "$PROBE_MODE" != "ipv6-mcast" ]]; then
        sudo ip addr add "$LOCAL_CIDR" dev "$VLAN_IF" || { sudo ip link delete "$CREATED_IF" 2>/dev/null; CREATED_IF=""; continue; }
    fi
    sudo ip link set dev "$VLAN_IF" up || { sudo ip link delete "$CREATED_IF" 2>/dev/null; CREATED_IF=""; continue; }

    sleep "$SETTLE_SEC"

    if probe_vlan "$VLAN_IF"; then
        echo "FOUND ACTIVE VLAN: ID=$ID ($VLAN_IF)"
        if [[ "$DELETE_ON_HIT" -eq 1 ]]; then
            cleanup
        else
            CREATED_IF=""
            if [[ -n "$VRF_NAME" ]]; then
                echo "Keeping $VLAN_IF up inside VRF $VRF_NAME (use: sudo ip vrf exec $VRF_NAME ...)."
                VRF_NAME=""
            else
                echo "Keeping $VLAN_IF up."
            fi
        fi
        exit 0
    fi

    sudo ip link delete "$CREATED_IF" 2>/dev/null || true
    CREATED_IF=""
done

cleanup
echo "No responding VLAN found across tested IDs."
exit 1
