# DeepSec

Vercel's AI vulnerability scanner for source repositories. Orbitscale runs the pinned DeepSec CLI
(`2.3.16`) in one workspace per task and preserves it across stop/resume/retry. Re-run
`python3 deploy/deepsec/patch-cli.py` after installing the CLI, or use `deploy/deepsec/Dockerfile`.

| Variable | Default |
| --- | --- |
| `ORBITSCALE_DEEPSEC_BINARY` | `/opt/orbitscale/deepsec/node_modules/.bin/deepsec` |
| `ORBITSCALE_DEEPSEC_REPO_ROOT` | `/var/lib/orbitscale/deepsec/repos` |
| `ORBITSCALE_DEEPSEC_WORKSPACE_ROOT` | `/var/lib/orbitscale/deepsec/workspaces` |
| `ORBITSCALE_DEEPSEC_PI_AGENT_DIR` | `/opt/orbitscale/deepsec/pi-agent` |
| `ORBITSCALE_DEEPSEC_NODE_MODULES` | empty (auto-detected from binary) |
| `ORBITSCALE_DEEPSEC_AI_BASE_URL` | `https://api.openai.com/v1` |
| `ORBITSCALE_DEEPSEC_MODEL` | `openai/gpt-4o-mini` |
| `ORBITSCALE_DEEPSEC_AI_API_KEY` | empty (falls back to `ORBITSCALE_SHANNON_AI_API_KEY`) |
| `ORBITSCALE_DEEPSEC_THINKING_LEVEL` | `high` |
| `ORBITSCALE_DEEPSEC_CONCURRENCY` | `2` |
| `ORBITSCALE_DEEPSEC_TASK_TIMEOUT` | `2h` (task `timeout_seconds` overrides; `0` = unlimited) |
| `ORBITSCALE_DEEPSEC_MODEL_CONTEXT_WINDOW` | `128000` |
| `ORBITSCALE_DEEPSEC_MODEL_MAX_TOKENS` | `32768` |

Commands: `init`, `setup`, `init-project`, `scan`, `process`, `report`, `revalidate`, `enrich`,
`triage`, `status`, `export`, `metrics`, `sandbox`, `sandbox-all`. Launch accepts repository, goal,
name, command/mode, subcommand, timeout, and command options; controls are stop, resume, retry,
follow-up commands, export, artifacts, and report. Logs/metadata are redacted and artifacts are
confined to the task workspace. Routes: `/v1/frameworks/deepsec/*`; UI:
`/ui/ops/frameworks/deepsec`.
