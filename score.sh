#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ $# -lt 1 ]; then
  echo "usage: $0 <submission.json> [score.json] [extra_args...]" >&2
  exit 2
fi
SUB="$1"
OUT="${2:-$HERE/score.json}"
shift $(( $# >= 2 ? 2 : 1 ))
python3 "$HERE/score_paper.py" --key "$HERE/answer_key.json" \
  --submission "$SUB" --out "$OUT" "$@"
