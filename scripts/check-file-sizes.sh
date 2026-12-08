#!/usr/bin/env bash
# Source file line-count gate.
# Every Rust source file under src/ must stay at or below MAX_LINES (default 500).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MAX_LINES="${MAX_LINES:-500}"

if [[ ! "$MAX_LINES" =~ ^[1-9][0-9]{0,8}$ ]]; then
  echo "ERROR: MAX_LINES must be a positive integer (got: '$MAX_LINES')." >&2
  exit 2
fi

if [[ ! -d "$ROOT_DIR/src" ]]; then
  echo "ERROR: source directory not found: $ROOT_DIR/src" >&2
  exit 1
fi

tmp_list="$(mktemp)"
trap 'rm -f "$tmp_list"' EXIT

find "$ROOT_DIR/src" -type f -name '*.rs' -print0 > "$tmp_list"

checked=0
failures=0
while IFS= read -r -d '' file; do
  rel="${file#"$ROOT_DIR/"}"
  lines="$(awk 'END { print NR }' < "$file")"
  checked=$((checked + 1))
  if (( lines > MAX_LINES )); then
    printf 'FAIL  %5d > %5d  %s\n' "$lines" "$MAX_LINES" "$rel"
    failures=$((failures + 1))
  fi
done < "$tmp_list"

if (( checked == 0 )); then
  echo "ERROR: File-size gate checked 0 Rust source files under $ROOT_DIR/src." >&2
  exit 1
fi

if (( failures > 0 )); then
  echo ""
  echo "File-size gate failed: $failures file(s) exceeded ${MAX_LINES} lines."
  echo "Decompose large modules into cohesive files by responsibility."
  exit 1
fi

echo "File-size gate passed (${checked} source files checked; ceiling ${MAX_LINES} lines)."
