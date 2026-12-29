# Orbitscale

A modern, self-hosted security framework for blue teams to run offensive attacks before attackers do.

Run authorized agentic red-team and code-review frameworks from one place, track their
tasks, collect findings, alerts, and intelligence in one feed, and verify each finding
against evidence before acting on it. It also gives you the underlying recon and
inventory search to see what those agents can reach.

**Documentation:** [docs.orbitscale.net](https://docs.orbitscale.net)

## Frameworks

External tools stay separate; Orbitscale connects to them.

- **Web pentesting:** [ARTEX](docs/artex.md), [PentAGI](docs/pentagi.md), [Strix](docs/strix.md), [Shannon](docs/shannon.md), [Cairn](docs/cairn.md)
- **Code scanning:** [DeepSec](docs/deepsec.md), [Metis](docs/metis.md), [DeepAudit](docs/deepaudit.md)
- **Validation:** [Orbitscale Verify](docs/orbverify.md) reads stored traces and checks findings against evidence.
- **Detection hygiene:** [framework evasion and PCAP capture](docs/evasion.md) applies shared guidance and records framework target traffic for review.

## Screenshots

| System overview | Search |
| --- | --- |
| ![System overview](docs/screenshots/overview.png) | ![Search](docs/screenshots/search.png) |

| Intel feed | Orchestrator |
| --- | --- |
| ![Intel feed](docs/screenshots/intel.png) | ![Orchestrator](docs/screenshots/orchestrator.png) |

| Frameworks |
| --- |
| ![Frameworks](docs/screenshots/frameworks.png) |

## Console

- **Findings**: canonical findings across framework and scan sources
- **Alerts**: asset-specific CVE and KEV alerts
- **Intel feed**: advisories, exploits, and CVE intelligence
- **Feed**: host and service change events
- **Orchestrator**: chain evaluation, framework scans, and validation
- **Frameworks**: launch and monitor web-pentest and code-scanning tools

## Self-host

Requirements: Docker Engine with Compose v2 (2.24+).

```bash
./scripts/selfhost.sh --up
```

The script creates `.env` with random secrets, prints the API key, pulls the prebuilt GHCR image (`ghcr.io/orbitscale-oss/orbitscale:latest`), and starts Orbitscale. Pass `--build` to build locally from source.
Open `http://127.0.0.1:8080/ui/login` and paste the key. For local source builds, TLS, backups,
hardening, and optional integrations see the [self-hosting guide](https://docs.orbitscale.net/self-hosting/docker-compose/) or [docs/self-hosting.md](docs/self-hosting.md).

LLM provider settings live in `.env`; any OpenAI-compatible or Anthropic-compatible endpoint works.
See [.env.example](.env.example) and each framework doc.

**Kubernetes:** Helm chart and Kubernetes manifests are coming soon.

## Cloud

A managed cloud option is coming soon. Join the wait list on [orbitscale.net](https://orbitscale.net).

## Development

```bash
make test
make vet
make test-integration   # requires scratch Postgres, truncates it

cd web && npm ci && npm test && npm run build
```

API routes: [HTTP API docs](https://docs.orbitscale.net/reference/api/) ([docs/api.md](docs/api.md)); schema: `GET /v1/schema`; MCP: [MCP server docs](https://docs.orbitscale.net/reference/mcp/) (`/mcp`).

## Disclaimer

Unauthorized testing is prohibited. Use Orbitscale only on systems you own or have written
permission to test. The author is not responsible for misuse or damage.

## License

Apache-2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
