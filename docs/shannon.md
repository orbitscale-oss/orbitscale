# Shannon

Autonomous web/API pentester (https://github.com/KeygraphHQ/shannon). Orbitscale runs the worker
container with Temporal in a private workspace and imports `report.json`/SARIF.

| Variable | Default |
| --- | --- |
| `ORBITSCALE_SHANNON_WORKSPACE_ROOT` | empty (disabled) |
| `ORBITSCALE_SHANNON_REPO_ROOT` | empty |
| `ORBITSCALE_SHANNON_COMPOSE_FILE` | empty |
| `ORBITSCALE_SHANNON_IMAGE` | pinned digest in `.env.example` |
| `ORBITSCALE_SHANNON_TEMPORAL_IMAGE` | pinned digest in `.env.example` |
| `ORBITSCALE_SHANNON_AI_BASE_URL` | `https://api.openai.com/v1` |
| `ORBITSCALE_SHANNON_MODEL` / `_FALLBACK_MODEL` | `openai:gpt-4o-mini` |
| `ORBITSCALE_SHANNON_AI_API_KEY` | empty |
| `ORBITSCALE_SHANNON_SYNC_INTERVAL` | `30s` |
| `ORBITSCALE_SHANNON_HOST_OVERRIDES` | empty (`host=ip,host=ip`) |

Needs Docker access and a repository snapshot; URL-only black-box runs are rejected. Temporal stack:
`deploy/shannon/docker-compose.yml`. Worker image must have label
`shannon.worker-protocol=workflow-id-v1`. Controls: cancel/stop, retry, resume, fallback, validate,
config update, sync. Routes: `/v1/frameworks/shannon/*`; UI: `/ui/ops/frameworks/shannon`.
