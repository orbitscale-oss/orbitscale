# VPN and egress

All probes use one egress dialer. Supported: direct, a VPN network namespace, or a SOCKS5/HTTP CONNECT tunnel.

## Proxy pool

Pipe-separated proxies rotate per dial; an HTTP CONNECT proxy can carry raw TCP and TLS:

```text
ORBITSCALE_AGENT_EGRESS=http://127.0.0.1:8891|http://127.0.0.1:8892
ORBITSCALE_AGENT_EGRESS_ID=mullvad-pool
```

Mullvad/gluetun setup: [deploy/mullvad/README.md](../deploy/mullvad/README.md).

## SOCKS5 per agent

Run one `wireproxy` (or any SOCKS5 endpoint) per exit and one agent per tunnel:

```yaml
vpn-de-1:
  image: ghcr.io/pufferffish/wireproxy:latest
  volumes: ["./wireproxy-de-1.conf:/etc/wireproxy.conf:ro"]
agent-de-1:
  image: orbitscale:0.1.0
  depends_on: [vpn-de-1]
  environment:
    ORBITSCALE_AGENT_SERVER: http://orbitscale:8080
    ORBITSCALE_AGENT_KEY: ${ORBITSCALE_AGENT_KEY}
    ORBITSCALE_AGENT_EGRESS: socks5://vpn-de-1:1080
    ORBITSCALE_AGENT_EGRESS_ID: vpn-de-1
    ORBITSCALE_AGENT_ALLOW_PUBLIC: "true"
  command: ["agent"]
```

`wireproxy` config needs `[Interface]`/`[Peer]` plus `[Socks5] BindAddress = 0.0.0.0:1080`.
Scans pin an exit with `egress_id`; only matching agents lease those tasks.

## Shared network namespace

```yaml
agent-de-1:
  image: orbitscale:0.1.0
  network_mode: "service:vpn-de-1"
  environment:
    ORBITSCALE_AGENT_SERVER: http://orbitscale:8080
    ORBITSCALE_AGENT_KEY: ${ORBITSCALE_AGENT_KEY}
    ORBITSCALE_AGENT_EGRESS: vpn
    ORBITSCALE_AGENT_EGRESS_ID: vpn-de-1
  command: ["agent"]
```

`AllowedIPs = 0.0.0.0/0` also sends Orbitscale API traffic through the tunnel; route the Compose
subnet outside the tunnel or use the SOCKS5 pattern.

## Verify

```bash
orbitscale probe --target 1.1.1.1 --ports 80 --egress socks5://vpn-de-1:1080
```

Use HTTP `CONNECT`, not forward-proxy requests. `ORBITSCALE_AGENT_EGRESS_ID` is a label for pinning.
Run one agent per tunnel for deterministic exit selection.
