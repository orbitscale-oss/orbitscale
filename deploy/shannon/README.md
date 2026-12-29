# Shannon Temporal sidecar

This optional stack starts only the private Temporal service used by the
Shannon integration. Orbitscale starts each Shannon worker container itself
from `ORBITSCALE_SHANNON_IMAGE` on the `shannon-net` network and reads the
workspace report files; see [docs/shannon.md](../../docs/shannon.md) and
[deploy/README.md](../README.md).

## Start

```bash
docker compose -f deploy/shannon/docker-compose.yml up -d
```

Temporal is bound to loopback only (`127.0.0.1:7233`, `127.0.0.1:8233`) and
stores its development database in the `shannon-temporal-data` volume.

The Temporal image and the Shannon worker image defaults are pinned by digest
in the root `.env.example` and this compose file. Override
`ORBITSCALE_SHANNON_TEMPORAL_IMAGE` / `ORBITSCALE_SHANNON_IMAGE` only with a
reviewed upstream tag or digest.

## Orbitscale server requirements

The Orbitscale host needs Docker daemon access to launch the Shannon worker,
read/write access to the workspace root, and a dedicated repository root:

```env
ORBITSCALE_SHANNON_WORKSPACE_ROOT=/var/lib/orbitscale/shannon/workspaces
ORBITSCALE_SHANNON_REPO_ROOT=/var/lib/orbitscale/shannon/repos
ORBITSCALE_SHANNON_COMPOSE_FILE=/opt/orbitscale/deploy/shannon/docker-compose.yml
ORBITSCALE_SHANNON_NETWORK=shannon-net
ORBITSCALE_SHANNON_AI_BASE_URL=https://api.openai.com/v1
ORBITSCALE_SHANNON_MODEL=gpt-4o-mini
ORBITSCALE_SHANNON_AI_API_KEY=
```

Prefer native Docker socket access only on a dedicated host; mounting or
exposing the Docker socket is root-equivalent. Never expose Temporal's ports
publicly.
