#!/usr/bin/env bash
set -Eeuo pipefail
test_failure(){
  local code=$? line="$1" command="$2"
  printf 'SQLi test failure: line=%s code=%s command=%s\n' "$line" "$code" "$command" >&2
  if [[ -n "${OUT:-}" && -f "$OUT/durations" ]]; then
    printf 'Simulated tool durations:\n' >&2
    cat "$OUT/durations" >&2
  fi
  if [[ -n "${OUT:-}" && -f "$OUT/log" ]]; then
    printf 'Phase log:\n' >&2
    tail -n 12 "$OUT/log" >&2
  fi
  exit "$code"
}
trap 'test_failure "$LINENO" "$BASH_COMMAND"' ERR
cd "$(dirname "$0")/.."
source <(sed '/^while \[\[ \$# -gt 0 \]\]; do/,$d' cyberpm.sh)
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
mkdir -p "$OUT/07_params"
BASE=https://example.invalid
AUDIT_HELPER="$PWD/audit_helpers.py"
SQLMAP_TIMEOUT=90
have(){ return 0; }
# Use only simulated elapsed time; real Git Bash startup time must not alter it.
unset SECONDS
SECONDS=0
bounded_tool(){
  printf '%s\n' "$1" >> "$OUT/durations"
  : > "$2.stdout"; : > "$2.stderr"
  SECONDS=$((SECONDS + ${MOCK_SECONDS:-$1}))
  return "$MOCK_RC"
}
prepare(){
  SECONDS=0
  : > "$OUT/durations"
  : > "$OUT/07_params/com_param.txt"
  for ((i=0; i<$1; i++)); do
    printf 'https://example.invalid/item/%s?id=1\n' "$i" >> "$OUT/07_params/com_param.txt"
  done
}
MODE=completo; MOCK_RC=0
prepare 10
if phase_11 > "$OUT/log"; then exit 1; fi
[[ $(paste -sd, "$OUT/durations") == 30,30,30 ]]
grep -q 'Limite total' "$OUT/11_sqli/interrupcao.txt"
[[ $(wc -l < "$OUT/11_sqli/cobertura.tsv") == 4 ]]
MOCK_RC=124
prepare 10
if phase_11 > "$OUT/log"; then exit 1; fi
[[ $(wc -l < "$OUT/durations") == 3 ]]
grep -q '3 timeouts consecutivos' "$OUT/11_sqli/interrupcao.txt"
MODE=rapido; MOCK_RC=0
prepare 10
if phase_11 > "$OUT/log"; then exit 1; fi
[[ $(paste -sd, "$OUT/durations") == 30,30,30 ]]
MODE=completo
prepare 2
phase_11 > "$OUT/log"
[[ ! -s "$OUT/11_sqli/interrupcao.txt" ]]
MOCK_SECONDS=0
prepare 20
if phase_11 > "$OUT/log"; then exit 1; fi
[[ $(wc -l < "$OUT/durations") == 10 ]]
grep -q 'Amostragem limitada' "$OUT/11_sqli/interrupcao.txt"
printf 'SQLi budget tests passed\n'
