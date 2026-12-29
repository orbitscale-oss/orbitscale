# DeepAudit

Connects to [DeepAudit](https://github.com/lintsinghua/DeepAudit), a separate FastAPI/Postgres/Redis
service with Docker sandboxes. See [deploy/deepaudit/README.md](../deploy/deepaudit/README.md).

| Variable | Default |
| --- | --- |
| `ORBITSCALE_DEEPAUDIT_URL` | empty (disabled; `/api/v1` accepted) |
| `ORBITSCALE_DEEPAUDIT_EMAIL` | empty |
| `ORBITSCALE_DEEPAUDIT_PASSWORD` | empty |
| `ORBITSCALE_DEEPAUDIT_TOKEN` | empty (optional bearer token) |
| `ORBITSCALE_DEEPAUDIT_REPO_ROOT` | `/var/lib/orbitscale/deepaudit/repos` |
| `ORBITSCALE_DEEPAUDIT_WORKSPACE_ROOT` | `/var/lib/orbitscale/deepaudit/workspaces` |
| `ORBITSCALE_DEEPAUDIT_ZIP_STAGING_ROOT` | `/var/lib/orbitscale/deepaudit/workspaces/zips` |
| `ORBITSCALE_DEEPAUDIT_MODEL` | `gpt-4o-mini` |
| `ORBITSCALE_DEEPAUDIT_LLM_BASE_URL` | `https://api.openai.com/v1` |
| `ORBITSCALE_DEEPAUDIT_SYNC_INTERVAL` | `30s` |
| `ORBITSCALE_DEEPAUDIT_TIMEOUT` | `60s` |

Configure the model provider in DeepAudit itself (`LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_MODEL`,
`LLM_API_KEY`). Add Git or local repos (`local:<name>`) and launch tasks against a verified scope.
Controls: start, cancel/stop, resume, retry, sync, delete. Routes: `/v1/frameworks/deepaudit/*`
(repositories, tasks, events/stream, findings/assets/usage, controls); UI:
`/ui/ops/frameworks/deepaudit`.
