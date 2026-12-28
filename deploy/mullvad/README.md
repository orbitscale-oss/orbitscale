# Mullvad WireGuard egress pool (optional)

This directory is an optional egress example for operators who want rotating
WireGuard exits. It is not required for the core self-host stack and is not
started by the root `docker-compose.yml`. Review the provider terms and your
authorization boundaries before routing scan traffic through it.

Mullvad allows at most 5 registered devices per account. The host tunnel uses
one key and the four gluetun containers use four distinct keys, giving five
independent Mullvad exits. Each gluetun container exposes a local HTTP CONNECT
proxy:

```text
127.0.0.1:8891..8894  4 distinct Mullvad exit IPs
```

Runtime env files live in `data/mullvad/` by default (`MULLVAD_DATA_DIR`
overrides the path) and are not committed. Keys are kept in
`data/mullvad/keys.json` (never reuse one key across concurrent tunnels).
Metadata for the current relay assignments is in `data/mullvad/pool.json`.
The gluetun image is pinned to `qmcgaw/gluetun:v3.40.0`; override
`GLUETUN_IMAGE` with another reviewed tag/digest after testing.

Start:

```bash
cd deploy/mullvad
docker compose up -d
```

Verify each exit:

```bash
for p in $(seq 8891 8894); do
  curl -x http://127.0.0.1:$p https://api.ipify.org; echo
done
```

Orbitscale uses the proxies through:

```text
ORBITSCALE_AGENT_EGRESS=http://127.0.0.1:8891|http://127.0.0.1:8892|http://127.0.0.1:8893|http://127.0.0.1:8894
ORBITSCALE_AGENT_EGRESS_ID=mullvad-pool
```

`egress` rotates per dial and falls through to the next proxy if a
tunnel is dead.

## Host-level framework egress

To make every framework and child sandbox use Mullvad without modifying each
stack, the host has a policy-routed WireGuard interface:

```text
/etc/wireguard/wg-mullvad.conf
deploy/mullvad/host-policy.sh
deploy/mullvad/rotate.sh
```

- `wg-mullvad` has `Table = off`; it does not touch the host default route.
- Docker source ranges `172.16.0.0/12` and `192.168.0.0/16` route to table 100.
- Private destinations (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`) stay on
  the main table so containers can still reach each other and Orbitscale.
- Postrouting MASQUERADE rewrites container source addresses to the tunnel
  address.
- `mullvad-rotate.timer` changes the host relay every 1 hour.
- Gluetun pool endpoints are reserved and excluded from host rotation.
- `MULLVAD_DATA_DIR` overrides the data directory used by `rotate.sh` (default
  `<repo>/data/mullvad`). The systemd unit invokes
  `/usr/local/bin/mullvad-rotate.sh`; install a copy there or adjust the unit
  to your checkout path.

Enable:

```bash
systemctl enable --now wg-quick@wg-mullvad.service mullvad-rotate.timer
```

Verify a framework:

```bash
docker exec artex-artex-1 curl -sS https://api.ipify.org
```
