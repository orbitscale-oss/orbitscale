#!/usr/bin/env bash
# End-to-end smoke test against a running Orbitscale server.
set -euo pipefail

SERVER="${ORBITSCALE_SERVER:-http://127.0.0.1:8080}"
KEY="${ORBITSCALE_API_KEY:?set ORBITSCALE_API_KEY}"
BIN="${ORBITSCALE_BIN:-./bin/orbitscale}"
export ORBITSCALE_SMOKE_PORT="${ORBITSCALE_SMOKE_PORT:-$((20000 + RANDOM % 20000))}"
PORT="$ORBITSCALE_SMOKE_PORT"
TMP="$(mktemp -d)"
PID=""

cleanup() {
  if [ -n "$PID" ]; then
    kill "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

cat > "$TMP/index.html" <<'HTML'
<!doctype html><html><head><title>Orbitscale Smoke Test</title></head>
<body><h1>agent readable</h1></body></html>
HTML
python3 -m http.server "$PORT" --directory "$TMP" >/dev/null 2>&1 &
PID=$!
sleep 1

echo "probing 127.0.0.1:$PORT"
HOSTS="$("$BIN" probe --target 127.0.0.1 --ports "$PORT" --modules tcp,banner,http)"
echo "$HOSTS" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d and d[0]["services"], d'

echo "ingesting probe result"
curl -fsS -X POST "$SERVER/v1/ingest/hosts" \
  -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  --data-binary "$HOSTS" >/dev/null

echo "searching"
RESULT="$(curl -fsS -H "Authorization: Bearer $KEY" \
  "$SERVER/v1/search?q=port:$PORT%20http.title:smoke")"
echo "$RESULT" | python3 -c '
import json,sys
d=json.load(sys.stdin)
assert d["page"]["total"] >= 1, d
h=d["data"][0]
s=next((x for x in h["services"] if x["port"] == int(__import__("os").environ["ORBITSCALE_SMOKE_PORT"])), None)
assert s is not None and s["protocol"] == "http", h["services"]
print("ok:", h["ip"], s["port"], s.get("product"), s.get("http",{}).get("title"))
'

echo "checking schema and stats"
curl -fsS "$SERVER/v1/schema" >/dev/null
curl -fsS -H "Authorization: Bearer $KEY" "$SERVER/v1/stats" >/dev/null
echo "smoke test passed"
