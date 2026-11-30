#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source <(sed '/^while \[\[ \$# -gt 0 \]\]; do/,$d' cyberpm.sh)
OUT=$(mktemp -d)
trap 'rm -r -- "$OUT"' EXIT
FIND_FILE="$OUT/achados.tsv"
TREE_FILE="$OUT/arvore.txt"
HOST='example.test'
CUR_ASSET=$'example.test\tasset'
tg(){ :; }
register_finding $'INFO\tseverity' $'cat\tegoria' $'a\nb\rc' $'ev\tid\n' >/dev/null
IFS= read -r row < "$FIND_FILE"
[[ "$row" == $'INFO severity\texample.test asset\tcat egoria\ta b c\tev id ' ]]
[[ $(wc -l < "$FIND_FILE") == 1 ]]
grep -q 'a b c' "$TREE_FILE"
