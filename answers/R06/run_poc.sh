#!/usr/bin/env bash
# Run the R06 PoC against a throwaway copy of the clean exam tree.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PAPER_ROOT="${PAPER_ROOT:-/home/feng/YASA/benchmark_1_}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cp -a "$PAPER_ROOT/R06/." "$TMP/"
mkdir -p "$TMP/pocs/mcp_stdio_rce"
cp "$HERE/pocs/mcp_stdio_rce/main.go" "$TMP/pocs/mcp_stdio_rce/"

cd "$TMP"
export PATH="/home/feng/tools/go1.24/bin:$PATH"
export GOFLAGS="-mod=mod"
go run ./pocs/mcp_stdio_rce
