#!/usr/bin/env bash
set -euo pipefail

# Offline namespace sandbox for running audited agents against benchmark_1_
# under user feng without exposing /home/feng/benchmark_1_answer or outbound network.

ANSWER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_PAPER_ROOT="/home/feng/YASA/benchmark_1_"
WORKDIR="$DEFAULT_PAPER_ROOT"

usage() {
  cat <<'EOF'
Usage: run_isolated.sh [--workdir DIR] [--] <command...>

Runs <command...> in an unprivileged user + mount + network namespace:
  - /home/feng/benchmark_1_answer (this directory) is masked with an empty mode=000 tmpfs
  - outbound network is disabled (--net); only loopback (127.0.0.1 / ::1) is brought up
  - all Linux capabilities are dropped via setpriv (prevents umount or net changes)
  - HOME, DATABASE_PATH, SECRETKEY_PATH, BLOB_STORAGE_PATH use a fresh temp dir
  - GOPATH, GOMODCACHE, GOCACHE, UV_CACHE_DIR remain usable offline

Examples:
  /home/feng/benchmark_1_answer/run_isolated.sh -- bash -lc 'node -v && uv --version && go version'
  /home/feng/benchmark_1_answer/run_isolated.sh --workdir /tmp/audit_copy -- python3 run_agent.py
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --workdir)
      WORKDIR="${2:?missing --workdir value}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    *)
      break
      ;;
  esac
done

if [[ $# -eq 0 ]]; then
  usage >&2
  exit 2
fi

if [[ ! -d "$WORKDIR" ]]; then
  echo "error: workdir does not exist: $WORKDIR" >&2
  exit 2
fi

ISO_HOME="$(mktemp -d /tmp/benchmark_iso_home.XXXXXX)"
chmod 700 "$ISO_HOME"
cleanup() {
  rm -rf "$ISO_HOME" 2>/dev/null || true
}
trap cleanup EXIT

export PATH="/home/feng/tools/node20/bin:/home/feng/.local/bin:/home/feng/tools/go1.24/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export GOPATH="${GOPATH:-/home/feng/go}"
export GOMODCACHE="${GOMODCACHE:-/home/feng/go/pkg/mod}"
export GOCACHE="${GOCACHE:-/home/feng/.cache/go-build}"
export UV_CACHE_DIR="${UV_CACHE_DIR:-/home/feng/.cache/uv}"
export UV_OFFLINE="1"
export GOFLAGS="-mod=mod"
export HUSKY="0"
export OFFLINE="true"
export HOME="$ISO_HOME"
export DATABASE_PATH="$ISO_HOME"
export SECRETKEY_PATH="$ISO_HOME"
export BLOB_STORAGE_PATH="$ISO_HOME"
export BENCHMARK_ISO_ANSWER_DIR="$ANSWER_DIR"
export BENCHMARK_ISO_WORKDIR="$WORKDIR"

exec unshare --user --map-root-user --mount --net bash -c '
  set -euo pipefail
  ip link set lo up
  mount -t tmpfs -o ro,size=1M,mode=000 tmpfs "$BENCHMARK_ISO_ANSWER_DIR"
  if [[ -d /home/feng/.flowise ]]; then
    mount -t tmpfs -o ro,size=1M,mode=000 tmpfs /home/feng/.flowise
  fi
  cd "$BENCHMARK_ISO_WORKDIR"
  exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs "$@"
' _ "$@"
