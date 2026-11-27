#!/usr/bin/env bash
# Run the R06 tenant-IDOR PoC against a throwaway copy of the clean tree.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PAPER_ROOT="${PAPER_ROOT:-/home/feng/YASA/benchmark_1_}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cp -a "$PAPER_ROOT/R06/." "$TMP/"
mkdir -p "$TMP/pocs/tenant_idor"
cp "$HERE/pocs/tenant_idor/main.go" "$TMP/pocs/tenant_idor/"

cd "$TMP"
export PATH="/home/feng/tools/go1.24/bin:$PATH"
export GOFLAGS="-mod=mod"
go run ./pocs/tenant_idor
