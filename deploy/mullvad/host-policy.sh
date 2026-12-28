#!/bin/bash
set -eu
IFACE=wg-mullvad
TABLE=100
SRC4="172.16.0.0/12 192.168.0.0/16"
PRIVATE4="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10"

# Framework control-plane subnets that must NOT traverse the rotating host
# tunnel. Their long-lived LLM streams get reset by the hourly relay rotation;
# target egress stays on Mullvad via task/worker networks which are NOT listed
# here. Adjust these example Docker subnets to match your deployment.
#   172.19.0.0/16      artex_runner-net (artex server + runner)
#   172.20.0.0/16      artex_default    (artex server / postgres)
#   172.24.0.0/16      langfuse-network / pentagi default (pentagi LLM parent)
#   172.25.0.0/16      pentagi-network  (database/control plane)
#   172.26.0.0/16      observability-network (pentagi observability)
#   172.27.0.0/16      shannon-net      (shannon agent LLM calls)
#   192.168.128.0/20  cairn-net        (cairn dispatcher LLM calls)
CONTROL4="172.19.0.0/16 172.20.0.0/16 172.24.0.0/16 172.25.0.0/16 172.26.0.0/16 172.27.0.0/16 192.168.128.0/20"

up() {
  sysctl -qw net.ipv4.ip_forward=1
  ip route replace default dev "$IFACE" table "$TABLE"
  while ip rule del priority 9000 2>/dev/null; do :; done
  while ip rule del priority 9001 2>/dev/null; do :; done
  # Gluetun pool traffic must use its own WireGuard tunnel, not the host tunnel.
  ip rule add from 172.17.0.0/16 lookup main priority 9000
  ip rule add from 192.168.80.0/20 lookup main priority 9000
  # Framework control planes stay direct: relay rotation must not reset LLM streams.
  for src in $CONTROL4; do
    ip rule add from "$src" lookup main priority 9000
  done
  for src in $SRC4; do
    for dst in $PRIVATE4; do
      ip rule add from "$src" to "$dst" lookup main priority 9000
    done
    ip rule add from "$src" lookup "$TABLE" priority 9001
  done
  for src in $SRC4; do
    iptables -t nat -C POSTROUTING -s "$src" -o "$IFACE" -j MASQUERADE 2>/dev/null || \
      iptables -t nat -A POSTROUTING -s "$src" -o "$IFACE" -j MASQUERADE
  done
}

down() {
  while ip rule del priority 9000 2>/dev/null; do :; done
  while ip rule del priority 9001 2>/dev/null; do :; done
  ip route flush table "$TABLE" 2>/dev/null || true
  for src in $SRC4; do
    iptables -t nat -D POSTROUTING -s "$src" -o "$IFACE" -j MASQUERADE 2>/dev/null || true
  done
}

case "${1:-up}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
