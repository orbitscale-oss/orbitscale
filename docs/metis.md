# Metis

Arm's AI security code-review CLI. Runs in one preserved workspace per task with a generated
`metis.yaml`. Optional container setup: [deploy/metis/README.md](../deploy/metis/README.md).

| Variable | Default |
| --- | --- |
| `ORBITSCALE_METIS_BINARY` | `metis` |
| `ORBITSCALE_METIS_VENV` | empty |
| `ORBITSCALE_METIS_CONTAINER` / `_CONTAINER_BINARY` | empty / `metis` |
| `ORBITSCALE_METIS_REPO_ROOT` | `/var/lib/orbitscale/metis/repos` |
| `ORBITSCALE_METIS_WORKSPACE_ROOT` | `/var/lib/orbitscale/metis/workspaces` |
| `ORBITSCALE_METIS_BASE_URL` | `https://api.openai.com/v1` |
| `ORBITSCALE_METIS_MODEL` | `gpt-4o-mini` |
| `ORBITSCALE_METIS_API_KEY` | empty (falls back to Shannon/DeepSec keys) |
| `ORBITSCALE_METIS_EMBEDDING_MODEL` | `text-embedding-3-large` |
| `ORBITSCALE_METIS_EMBEDDING_BASE_URL` | `https://api.openai.com/v1` |
| `ORBITSCALE_METIS_BACKEND` | `chroma` |
| `ORBITSCALE_METIS_CHROMA_DIR` | empty |
| `ORBITSCALE_METIS_CHECKPOINTS` | `true` |
| `ORBITSCALE_METIS_TIMEOUT` / `_CONCURRENCY` | `0` / `0` (unlimited/default) |
| `ORBITSCALE_METIS_MAX_WORKERS` / `_MAX_TOKEN_LENGTH` | `0` / `0` |
| `ORBITSCALE_METIS_MAX_ACTIVE_NODES` / `_MAX_CONCURRENT_EXECUTIONS` | `0` / `0` |
| `ORBITSCALE_METIS_REVIEW_INCLUDE_PATHS` / `_EXCLUDE_PATHS` | empty |
| `ORBITSCALE_METIS_FORMATS` | `json,sarif,html,csv` |
| `ORBITSCALE_METIS_LOG_LEVEL` | `ERROR` |

Commands: `init`, `index`, `review_code`, `review_dir`, `review_file`, `review_patch`, `update`,
`ask`, `triage`, `help`, `version`, `graph`. Review/triage do not need embeddings;
`index`/`update`/`ask` use the embedding endpoint. Controls: stop/cancel, resume, retry, sync.
Routes: `/v1/frameworks/metis/*`; UI: `/ui/ops/frameworks/metis`. Output is redacted for keys and
server paths.
