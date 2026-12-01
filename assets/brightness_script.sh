#!/bin/bash
set -euo pipefail

readonly MIN=0.1 MAX=2.0 STEP=0.1

# Read live state directly from Xorg (prefer primary active output, fall back to first active)
state=$(xrandr --verbose --current | awk '
    /^[^[:space:]]/ { out = ($2 == "connected") ? $1 : ""; pri = ($3 == "primary") }
    out && $1 == "Brightness:" {
        if (pri) { print out, $2; found = 1; exit }
        if (!first) first = out " " $2
    }
    END { if (!found && first) print first }
')

read -r display current <<< "$state"
if [[ -z "$display" ]]; then
    echo "Error: no active display found" >&2
    exit 1
fi

case "${1:-}" in
    "")
        echo "$display: $current"
        exit 0
        ;;
    up)   base=$current; delta=$STEP ;;
    down) base=$current; delta=-$STEP ;;
    *)
        if [[ "$1" =~ ^[0-9]*\.?[0-9]+$ ]]; then
            base=$1; delta=0
        else
            echo "Usage: ${0##*/} [${MIN}-${MAX} | up | down]" >&2
            exit 1
        fi
        ;;
esac

target=$(awk -v b="$base" -v d="$delta" -v min="$MIN" -v max="$MAX" '
    BEGIN {
        v = b + d
        if (v < min) v = min
        if (v > max) v = max
        printf "%.6g\n", v
    }
')

xrandr --output "$display" --brightness "$target"
