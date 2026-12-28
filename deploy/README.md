# Orbitscale deployments and framework integrations

Core self-hosting is the root `docker-compose.yml` (Postgres + Orbitscale) and
is documented in [docs/self-hosting.md](../docs/self-hosting.md). Everything
else in this directory is an optional bridge or a bring-your-own (BYO)
framework stack: no offensive or code-audit framework binaries are bundled in
the core image.

## Integration matrix

| Component | Where it lives | Bundled in core? | What it needs | Pinned baseline / override |
| --- | --- | --- | --- | --- |
| Orbitscale server + UI | root `docker-compose.yml`, root `Dockerfile` | Yes | Postgres 16; `.env` secrets; loopback port `8080` | `ORBITSCALE_VERSION` / build args `VERSION`, `COMMIT`, `DATE` |
| Scanning agent | root compose `agent` profile | Optional profile | Agent-scoped API key; outbound scan access; raw socket capability if using masscan | Same Orbitscale image as server |
| Framework egress proxy | root compose `framework-proxy` profile | Optional profile | Framework proxy env/CA; loopback port `8890`; central PCAP volume | Same Orbitscale image as server |
| Strix bridge | root compose `strix` profile, `deploy/strix/Dockerfile` | Optional profile | `ORBITSCALE_STRIX_*`; `LLM_API_BASE` / `LLM_API_KEY`; Docker socket; `STRIX_IMAGE` sandbox | Sandbox image pinned by digest default (`STRIX_IMAGE`); override deliberately |
| ARTEX | External / BYO compose | No | Running ARTEX REST API; `ORBITSCALE_ARTEX_URL` + username/password or token; egress/runner network | Operator-pinned ARTEX image (not included here) |
| PentAGI | External / BYO compose | No | Running PentAGI API; `ORBITSCALE_PENTAGI_URL` + credentials/token; provider/model settings | Operator-pinned PentAGI image; no image bundled here |
| Shannon | `deploy/shannon/docker-compose.yml` (Temporal only) | No | Docker daemon on Orbitscale host; `ORBITSCALE_SHANNON_WORKSPACE_ROOT` / `REPO_ROOT`; `ORBITSCALE_SHANNON_NETWORK`; OpenAI-compatible model + key | Temporal and worker images pinned by digest in `.env.example` (`ORBITSCALE_SHANNON_*_IMAGE`); override deliberately |
| Cairn | `deploy/cairn/` | No | Cairn source checkout (`CAIRN_SOURCE`); dispatcher Docker socket; `dispatch.yaml` model/endpoint/key; worker container | Tested upstream commit `8e7e0ea`; worker container pinned by digest in `dispatch.example.yaml` |
| DeepAudit | `deploy/deepaudit/` | No | Compose stack with Postgres/Redis; Docker socket for sandboxes; `SECRET_KEY`/DB/Redis secrets; OpenAI-compatible LLM key | Upstream `v4.0.5` images (`DEEPAUDIT_*_IMAGE`, `SANDBOX_IMAGE`) |
| DeepSec | `deploy/deepsec/` | No | Node 22, Python 3, ripgrep; pinned `deepsec@2.3.16` + `patch-cli.py`; workspace/repo roots; OpenAI-compatible model + key | Pinned `deepsec@2.3.16`; optional reproducible `deploy/deepsec/Dockerfile` |
| Metis | `deploy/metis/` | No | Python CLI or container; repos/workspaces/chroma volumes; OpenAI-compatible model + embeddings key; Docker socket only for container mode | Upstream tag `metis-v2.2.0` (`METIS_REF`); image tag `2.2.0` |

Provider-neutral defaults use `https://api.openai.com/v1` and `gpt-4o-mini`.
Any OpenAI-compatible endpoint works; the
optional Surplus example is commented in `.env.example` files and is not
required. Some connectors may validate model/provider names or expect a
provider prefix; check the framework's document under `docs/` and set the
matching `ORBITSCALE_*` variable.

## Security and authorization

- Unauthorized testing is prohibited. Only scan or test systems you own or are
  explicitly authorized to test. The author is not responsible for misuse or damage.
- **Docker socket warning:** Strix, Cairn's dispatcher, DeepAudit's backend,
  and Shannon/Metis container modes require `/var/run/docker.sock` or
  equivalent Docker daemon access. Access to that socket is root-equivalent on
  the host: any container able to use it can control or escape to the host.
  Keep those services on a dedicated host/network, bind their HTTP ports to
  loopback, and never expose them publicly. The core Orbitscale stack does not
  mount the Docker socket.
- Framework control-plane credentials, LLM keys, and database secrets are
  server-side only. Never commit `.env` files or `deploy/cairn/dispatch.yaml`
  (they are gitignored).
- Keep deployment host ports loopback-only and terminate TLS at a reverse proxy
  with trusted proxy settings; see
  docs/self-hosting.md.
- Framework containers may run with broad privileges or execute untrusted code
  by design. Review each upstream project's security posture and pin image
  tags/digests before production use.

## Quick links

- [docs/self-hosting.md](../docs/self-hosting.md) - core quick start, secrets,
  TLS, backup/restore, hardening, troubleshooting.
- [deploy/deepaudit/README.md](deepaudit/README.md)
- [deploy/deepsec/README.md](deepsec/README.md)
- [deploy/metis/README.md](metis/README.md)
- [deploy/cairn/README.md](cairn/README.md)
- [deploy/shannon/README.md](shannon/README.md)
- [deploy/mullvad/README.md](mullvad/README.md) - optional egress example.
