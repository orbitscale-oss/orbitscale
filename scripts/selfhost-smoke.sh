#!/usr/bin/env bash
# Lightweight smoke test for a running self-hosted Orbitscale stack.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="${ENV_FILE:-$ROOT_DIR/.env}"
PORT="${ORBITSCALE_PORT:-}"

if [ -z "$PORT" ] && [ -f "$ENV_FILE" ]; then
  line="$(grep -E '^[[:space:]]*ORBITSCALE_PORT=' "$ENV_FILE" | tail -n 1 || true)"
  PORT="${line#*=}"
  PORT="${PORT%\"}"; PORT="${PORT#\"}"
fi
PORT="${PORT:-8080}"
BASE="${ORBITSCALE_SERVER:-http://127.0.0.1:${PORT}}"

if ! command -v curl >/dev/null 2>&1; then
  echo "selfhost-smoke: curl is required" >&2
  exit 1
fi

echo "checking ${BASE}/healthz"
curl -fsS "${BASE}/healthz" >/dev/null
echo "checking ${BASE}/readyz"
curl -fsS "${BASE}/readyz" >/dev/null
echo "checking ${BASE}/ui/"
curl -fsS "${BASE}/ui/" >/dev/null

KEY="${ORBITSCALE_API_KEY:-}"
if [ -z "$KEY" ] && [ -f "$ENV_FILE" ]; then
  line="$(grep -E '^[[:space:]]*ORBITSCALE_BOOTSTRAP_KEY=' "$ENV_FILE" | tail -n 1 || true)"
  KEY="${line#*=}"
  KEY="${KEY%\"}"; KEY="${KEY#\"}"
fi

if [ -n "${KEY:-}" ]; then
  echo "checking authenticated session with API key"
  curl -fsS -H "Authorization: Bearer ${KEY}" "${BASE}/v1/auth/session" >/dev/null
else
  echo "selfhost-smoke: no API key available; skipped authenticated check"
fi

echo "selfhost smoke test passed"
