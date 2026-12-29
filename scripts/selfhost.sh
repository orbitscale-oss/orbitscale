#!/usr/bin/env bash
# Prepare a self-hosted Orbitscale checkout: create .env from .env.example,
# generate strong database/bootstrap secrets, restrict file permissions, and
# optionally start the core docker compose stack.
#
# Safe and idempotent: existing .env values are preserved. Only empty or
# placeholder POSTGRES_PASSWORD / ORBITSCALE_BOOTSTRAP_KEY values are filled.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ENV_FILE="${ENV_FILE:-$ROOT_DIR/.env}"
EXAMPLE_FILE="$ROOT_DIR/.env.example"
START_STACK=0
BUILD_LOCAL=0

usage() {
  cat <<'EOF'
Usage: scripts/selfhost.sh [--up] [--build]

Creates .env from .env.example if missing, generates a strong
POSTGRES_PASSWORD and ORBITSCALE_BOOTSTRAP_KEY, and chmods .env to 600.
Existing values are kept.

Options:
  --up        Start the stack with `docker compose up -d` (pulls prebuilt GHCR images)
  --build     With --up, build images locally from source (`docker compose up -d --build`)
  -h, --help  Show this help

Environment:
  ENV_FILE    Path to the env file (default: <repo>/.env)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --up) START_STACK=1 ;;
    --build) BUILD_LOCAL=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "selfhost: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if [ ! -f "$EXAMPLE_FILE" ]; then
  echo "selfhost: missing $EXAMPLE_FILE" >&2
  exit 1
fi

if [ ! -f "$ENV_FILE" ]; then
  umask 077
  cp "$EXAMPLE_FILE" "$ENV_FILE"
  echo "selfhost: created $ENV_FILE from .env.example"
else
  echo "selfhost: using existing $ENV_FILE"
fi
chmod 600 "$ENV_FILE"

rand_hex() {
  local bytes="${1:-24}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  else
    od -An -tx1 -N "$bytes" /dev/urandom | tr -d ' \n'
  fi
}

get_value() {
  local key="$1" line
  line="$(grep -E "^[[:space:]]*${key}=" "$ENV_FILE" | tail -n 1 || true)"
  printf '%s' "${line#*=}"
}

strip_quotes() {
  local v="$1"
  v="${v%\"}"; v="${v#\"}"
  v="${v%\'}"; v="${v#\'}"
  printf '%s' "$v"
}

is_missing() {
  local v
  v="$(strip_quotes "$1")"
  if [ -z "$v" ]; then
    return 0
  fi
  case "$v" in
    replace-with*|CHANGE_ME*|change-me*|change_me*|'<'*'>') return 0 ;;
  esac
  return 1
}

set_value() {
  local key="$1" val="$2" tmp
  tmp="$(mktemp "${ENV_FILE}.XXXXXX")"
  if grep -qE "^[[:space:]]*${key}=" "$ENV_FILE"; then
    awk -v k="$key" -v v="$val" '
      BEGIN { done = 0 }
      $0 ~ "^[[:space:]]*" k "=" {
        if (!done) { print k "=" v; done = 1 }
        next
      }
      { print }
    ' "$ENV_FILE" > "$tmp"
  else
    cat "$ENV_FILE" > "$tmp"
    printf '%s=%s\n' "$key" "$val" >> "$tmp"
  fi
  cat "$tmp" > "$ENV_FILE"
  rm -f "$tmp"
}

changed=0

pg_value="$(get_value POSTGRES_PASSWORD)"
if is_missing "$pg_value"; then
  set_value POSTGRES_PASSWORD "$(rand_hex 24)"
  changed=1
  echo "selfhost: generated POSTGRES_PASSWORD"
elif [ "${#pg_value}" -lt 16 ]; then
  echo "selfhost: warning: existing POSTGRES_PASSWORD is short; consider rotating it" >&2
fi

bootstrap_value="$(get_value ORBITSCALE_BOOTSTRAP_KEY)"
if is_missing "$bootstrap_value"; then
  set_value ORBITSCALE_BOOTSTRAP_KEY "orbitscale_bootstrap_$(rand_hex 24)"
  changed=1
  echo "selfhost: generated ORBITSCALE_BOOTSTRAP_KEY"
fi

chmod 600 "$ENV_FILE"
if [ "$changed" -eq 0 ]; then
  echo "selfhost: existing secrets preserved"
fi

read_env_port() {
  local port
  port="$(get_value ORBITSCALE_PORT)"
  port="$(strip_quotes "$port")"
  printf '%s' "${port:-8080}"
}

PORT="$(read_env_port)"
ORBITSCALE_BOOTSTRAP_KEY="$(get_value ORBITSCALE_BOOTSTRAP_KEY)"
ORBITSCALE_BOOTSTRAP_KEY="$(strip_quotes "$ORBITSCALE_BOOTSTRAP_KEY")"

if [ "$START_STACK" -eq 1 ]; then
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    echo "selfhost: docker compose is required for --up" >&2
    exit 1
  fi
  echo "selfhost: starting core stack with docker compose"
  compose_args=(up -d)
  if [ "$BUILD_LOCAL" -eq 1 ]; then
    compose_args+=(--build)
  fi
  (cd "$ROOT_DIR" && docker compose --env-file "$ENV_FILE" "${compose_args[@]}")
  cat <<EOF

Orbitscale is starting.
  app:       http://127.0.0.1:${PORT}/ui/login
  readiness: http://127.0.0.1:${PORT}/readyz
  logs:      docker compose logs -f orbitscale
  API key:   $ORBITSCALE_BOOTSTRAP_KEY
             (stored as ORBITSCALE_BOOTSTRAP_KEY in $ENV_FILE; keep it secret)
EOF
else
  cat <<EOF

Orbitscale self-hosting files are ready.
  env file: $ENV_FILE (mode 600)
  API key:  $ORBITSCALE_BOOTSTRAP_KEY
            (stored as ORBITSCALE_BOOTSTRAP_KEY in $ENV_FILE; keep it secret)

Next steps:
  docker compose up -d            # pulls prebuilt GHCR images (add --build for local build)
  curl -fsS http://127.0.0.1:${PORT}/readyz
  docker compose logs -f orbitscale
  Open http://127.0.0.1:${PORT}/ui/login and paste the API key above.

Optional profiles:
  docker compose --profile agent up -d agent   # needs an agent-scoped key in ORBITSCALE_AGENT_KEY
  docker compose --profile strix up -d strix   # mounts docker.sock; see deploy/README.md
EOF
fi
