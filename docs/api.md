# HTTP API

JSON under `/v1/`; authenticate with `Authorization: Bearer <api-key>`.
Workspace routes accept `X-Orbitscale-Org`. Schema metadata: `GET /v1/schema`.

| Group | Routes |
| --- | --- |
| Health | `/healthz`, `/readyz`, `/v1/health`, `/v1/ready`, `/v1/version`, `/v1/capabilities`, `/metrics` |
| Identity | `/v1/auth/session`, `/v1/orgs*`, `/v1/scopes*`, `/v1/keys*`, `/v1/audit*` |
| Search/ingest | `/v1/search`, `/v1/hosts/{ip}`, `/v1/facets`, `/v1/stats`, `/v1/changes`, `/v1/enrich`, `/v1/ingest/*`, `/v1/scans*`, `/v1/targets*`, `/v1/exclusions*` |
| CVEs/intel | `/v1/cves*`, `/v1/vulns/stats`, `/v1/intel*`, `/v1/vuln-alerts*` |
| Findings | `/v1/exposure-findings*` |
| Agents/admin | `/v1/agents*`, `/v1/agent*`, `/v1/agent-traces*`, `/v1/webhooks*`, `/v1/admin/*` |
| Validation | `/v1/validations*`, `/v1/orchestrator/*` |
| Frameworks | `/v1/frameworks/<name>/*` and `/v1/artex/*` |

Each framework exposes status/options, tasks/detail, events/stream, controls, findings/assets, and
supported reports/artifacts. Raw console/proxy endpoints are not exposed. Framework names:
`artex`, `pentagi`, `strix`, `shannon`, `cairn`, `deepsec`, `deepaudit`, `metis`, `orbverify`.

MCP: `POST /mcp` (Streamable HTTP) or `orbitscale mcp`.

## Framework traffic PCAPs

Admin API keys can list and download captured framework target traffic PCAPs:

- `GET /v1/frameworks/traffic` with optional `framework` and `date` filters
- `GET /v1/frameworks/traffic/{filename}` downloads one `traffic-<framework>-<date>.pcap` file
