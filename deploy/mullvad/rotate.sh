#!/bin/bash
set -eu
IFACE="${MULLVAD_IFACE:-wg-mullvad}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
DATA_DIR="${MULLVAD_DATA_DIR:-$REPO_ROOT/data/mullvad}"
RELAYS="$DATA_DIR/relays.json"
RESERVED="$DATA_DIR/reserved-endpoints"
mkdir -p "$DATA_DIR"
if [ ! -s "$RELAYS" ]; then
  curl -fsSL https://api.mullvad.net/www/relays/all/ -o "$RELAYS"
fi
python3 - "$IFACE" "$RELAYS" "$RESERVED" <<'PY'
import json, os, subprocess, sys
iface, path, reserved_path = sys.argv[1], sys.argv[2], sys.argv[3]
relays = [r for r in json.load(open(path)) if r.get('active') and r.get('type') == 'wireguard' and r.get('ipv4_addr_in')]
reserved = set(open(reserved_path).read().split()) if os.path.exists(reserved_path) else set()
relays = [r for r in relays if r['ipv4_addr_in'] not in reserved]
if not relays:
    raise SystemExit('no active Mullvad WireGuard relays')
try:
    endpoints = subprocess.check_output(['wg', 'show', iface, 'endpoints'], text=True)
except subprocess.CalledProcessError:
    raise SystemExit('wg-mullvad is not up')
current = endpoints.split()[-1].rsplit(':', 1)[0] if endpoints.strip() else ''
chosen = next((r for r in relays if r['ipv4_addr_in'] != current), relays[0])
try:
    peers = subprocess.check_output(['wg', 'show', iface, 'peers'], text=True).split()
    for peer in peers:
        subprocess.run(['wg', 'set', iface, 'peer', peer, 'remove'], check=True)
    subprocess.run(['wg', 'set', iface, 'peer', chosen['pubkey'], 'allowed-ips', '0.0.0.0/0,::/0',
                    'endpoint', f"{chosen['ipv4_addr_in']}:51820", 'persistent-keepalive', '25'], check=True)
    print(f"mullvad rotated to {chosen['hostname']} {chosen['ipv4_addr_in']}")
except Exception as exc:
    raise SystemExit(f"mullvad rotation failed: {exc}")
PY
