# Framework detection hygiene and traffic capture

Orbitscale keeps API access to ARTEX, PentAGI, Strix, Shannon, and Cairn and adds task guidance plus
an egress sanitizer proxy that records target traffic as PCAP files.

## Task directive

With `ORBITSCALE_FRAMEWORK_EVASION=true` (default), Orbitscale appends detection-hygiene guidance to
the ARTEX goal, PentAGI input, Strix instruction, Shannon `rules_of_engagement` (1000-character
upstream cap), and Cairn hint. It covers framework User-Agents and headers, fixed probe paths,
UA/TLS mismatches, fixed-interval bursts, and worker markers without reducing scope or coverage.

## Egress sanitizer proxy

`orbitscale framework-proxy` is an HTTP/HTTPS forward proxy that removes framework-identifying
headers and User-Agents, strips hop-by-hop headers, adds `Accept` when missing, rewrites published
fixed probe paths, and uses a non-default TLS curve list for upstream HTTPS. HTTPS interception uses
a generated local CA. Captured traffic is written to centralized libpcap files for Wireshark.

```bash
docker compose --profile framework-proxy up -d framework-proxy
# or: ORBITSCALE_FRAMEWORK_TRAFFIC_DIR=/var/lib/orbitscale/framework-traffic orbitscale framework-proxy
```

| Variable | Default |
| --- | --- |
| `ORBITSCALE_FRAMEWORK_PROXY_LISTEN` | `127.0.0.1:8890` |
| `ORBITSCALE_FRAMEWORK_PROXY_CA_DIR` | `/var/lib/orbitscale/framework-proxy` |
| `ORBITSCALE_FRAMEWORK_PROXY_USER_AGENT` | empty (strips framework labels; leaves Go default) |
| `ORBITSCALE_FRAMEWORK_PROXY_INSECURE_UPSTREAM` | `false` |
| `ORBITSCALE_FRAMEWORK_PROXY_RECORD` | `true` |
| `ORBITSCALE_FRAMEWORK_TRAFFIC_DIR` | `/var/lib/orbitscale/framework-traffic` |
| `ORBITSCALE_FRAMEWORK_PROXY_MAX_BODY_BYTES` | `4194304` (0 uses the default) |
| `ORBITSCALE_FRAMEWORK_PROXY_TAG` | empty (fallback framework label) |
| `ORBITSCALE_FRAMEWORK_PROXY_URL` | empty (proxy URL passed to framework wrappers) |
| `ORBITSCALE_FRAMEWORK_PROXY_CA` | empty (CA path inside framework containers) |

The proxy generates a fresh in-memory CA on each start and writes only the public certificate to
`<CA_DIR>/ca-cert.pem`; no CA private key is stored on disk. Restart framework containers after a
proxy restart so they trust the new certificate via `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
`CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, and `GIT_SSL_CAINFO`. Strix and Shannon wrappers pass
`ORBITSCALE_FRAMEWORK_PROXY_URL` and `ORBITSCALE_FRAMEWORK_PROXY_CA` to their processes/containers;
configure the same variables for ARTEX, PentAGI, and Cairn. Keep consoles private, `ARTEX_TARGET_USER_AGENT`
empty, `ARTEX_UPDATE_CHECK` off, and the ARTEX recording proxy disabled.

## PCAP capture and download

Captured traffic is stored in one directory as per-framework, per-UTC-day files:

```text
<ORBITSCALE_FRAMEWORK_TRAFFIC_DIR>/traffic-<framework>-<YYYY-MM-DD>.pcap
```

The framework label comes from the original UA marker, proxy-auth username, or
`ORBITSCALE_FRAMEWORK_PROXY_TAG`. Files contain synthetic TCP flows with the original HTTP/1.1 request
and target response after TLS termination for Wireshark review. Headers, query strings, and bodies
are stored raw, so captured files contain target credentials and secrets. Bodies are capped by
`ORBITSCALE_FRAMEWORK_PROXY_MAX_BODY_BYTES`; truncated messages are marked in the PCAP. Access
requires an admin API key.

```http
GET /v1/frameworks/traffic?framework=artex&date=2026-12-24
GET /v1/frameworks/traffic/traffic-artex-2026-12-24.pcap
```

Downloads use `application/vnd.tcpdump.pcap` with an attachment filename. Because access stays
API-based, upstream binaries, schemas, ports, and internal markers that never cross the network are
unchanged. Coverage for Strix, PentAGI, Shannon, and Cairn is generic marker hygiene.
