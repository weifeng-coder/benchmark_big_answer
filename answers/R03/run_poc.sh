#!/usr/bin/env bash
# Run the R03 PoC with the langflow virtualenv built for the snapshot.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PAPER_ROOT="${PAPER_ROOT:-/home/feng/YASA/benchmark_1_}"

cd "$PAPER_ROOT/R03"
export PATH="/home/feng/.local/bin:$PATH"
uv run python "$HERE/pocs/storage_traversal/poc.py"
