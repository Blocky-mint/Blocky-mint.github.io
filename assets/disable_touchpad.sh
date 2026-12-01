#!/bin/bash
set -euo pipefail

readonly DEVICE="SynPS/2 Synaptics TouchPad"
readonly TIMEOUT=30

for ((i = 0; i < TIMEOUT; i++)); do
    if xinput disable "$DEVICE" 2>/dev/null; then
        exit 0
    fi
    sleep 1
done

# Run once more without silencing stderr so the real error surfaces on failure
xinput disable "$DEVICE"
