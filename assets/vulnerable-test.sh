#!/usr/bin/env bash
set -u

BASH_BIN="${1:-$(command -v bash)}"
if [[ ! -x "$BASH_BIN" ]]; then
    echo "Target bash binary not found or not executable: $BASH_BIN" >&2
    exit 2
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT
cd "$WORK_DIR" || exit 2

echo "Auditing: $BASH_BIN"
"$BASH_BIN" --version | head -n 1
echo "------------------------------------------------------------"

VULN_COUNT=0

out_6271="$(env 'x=() { :;}; echo VULN_6271' "$BASH_BIN" -c 'echo ok' 2>/dev/null)"
if [[ "$out_6271" == *"VULN_6271"* ]]; then
    echo "[VULN] CVE-2014-6271 (function import code execution)"
    ((VULN_COUNT++))
else
    echo "[PASS] CVE-2014-6271"
fi

rm -f echo
env 'X=() { (a)=>\' "$BASH_BIN" -c 'echo date' >/dev/null 2>&1 || true
if [[ -f echo ]]; then
    echo "[VULN] CVE-2014-7169 (parser file creation leak)"
    ((VULN_COUNT++))
else
    echo "[PASS] CVE-2014-7169"
fi

if ! "$BASH_BIN" -c 'true <<EOF <<EOF <<EOF <<EOF <<EOF <<EOF <<EOF <<EOF <<EOF <<EOF <<EOF <<EOF <<EOF <<EOF' >/dev/null 2>&1; then
    echo "[VULN] CVE-2014-7186 (redir_stack)"
    ((VULN_COUNT++))
else
    echo "[PASS] CVE-2014-7186"
fi

if ! {
    for x in {1..200}; do echo "for x$x in ; do :"; done
    for x in {1..200}; do echo "done"; done
} | "$BASH_BIN" >/dev/null 2>&1; then
    echo "[VULN] CVE-2014-7187 (word_lineno)"
    ((VULN_COUNT++))
else
    echo "[PASS] CVE-2014-7187"
fi

echo "------------------------------------------------------------"
if [[ "$VULN_COUNT" -eq 0 ]]; then
    echo "Result: All 4 checks passed."
    exit 0
else
    echo "Result: $VULN_COUNT check(s) reported vulnerable."
    exit 1
fi
