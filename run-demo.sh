#!/usr/bin/env bash
set -Eeuo pipefail

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FRONTEND_DIR="$ROOT_DIR/frontend"
BACKEND_DIR="$ROOT_DIR/backend"
BACKEND_PID=""
BACKEND_LOG=""

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'Required command not found: %s\n' "$1" >&2
    exit 1
  fi
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ -n "$BACKEND_PID" ]] && kill -0 "$BACKEND_PID" 2>/dev/null; then
    kill "$BACKEND_PID" 2>/dev/null || true
    wait "$BACKEND_PID" 2>/dev/null || true
  fi
  if [[ -n "$BACKEND_LOG" ]]; then
    rm -f "$BACKEND_LOG"
  fi
  exit "$status"
}

report_backend_exit() {
  local backend_status
  if wait "$BACKEND_PID"; then
    backend_status=0
  else
    backend_status=$?
  fi
  cat "$BACKEND_LOG" >&2
  printf 'Backend process exited before becoming ready (exit code %s)\n' "$backend_status" >&2
  exit 1
}

require_command npm
require_command curl

if command -v uv >/dev/null 2>&1; then
  BACKEND_CMD=(uv run --python 3.12 uvicorn app.main:app --host 127.0.0.1 --port 8000)
elif [[ -x "$BACKEND_DIR/.venv/bin/python" ]]; then
  BACKEND_CMD=("$BACKEND_DIR/.venv/bin/python" -m uvicorn app.main:app --host 127.0.0.1 --port 8000)
else
  require_command uv
fi

if [[ ! -d "$FRONTEND_DIR/node_modules" ]]; then
  (cd "$FRONTEND_DIR" && npm ci)
fi

(cd "$FRONTEND_DIR" && npm run build)

BACKEND_LOG="$(mktemp "${TMPDIR:-/tmp}/petrykguard-backend.XXXXXX")"
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

(
  cd "$BACKEND_DIR"
  exec "${BACKEND_CMD[@]}"
) >"$BACKEND_LOG" 2>&1 &
BACKEND_PID=$!

backend_ready=false
for ((attempt = 1; attempt <= 30; attempt++)); do
  if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
    report_backend_exit
  fi
  if grep -Fq 'Application startup complete.' "$BACKEND_LOG" &&
    curl --silent --fail --max-time 1 http://127.0.0.1:8000/api/health >/dev/null; then
    if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
      report_backend_exit
    fi
    backend_ready=true
    break
  fi
  sleep 1
done

if [[ "$backend_ready" != true ]]; then
  cat "$BACKEND_LOG" >&2
  printf 'Backend did not become ready at http://127.0.0.1:8000/api/health\n' >&2
  exit 1
fi

printf 'Demo ready: http://127.0.0.1:4173\nPress Ctrl+C to stop.\n'
(cd "$FRONTEND_DIR" && npm run preview -- --host 127.0.0.1 --port 4173 --strictPort)
