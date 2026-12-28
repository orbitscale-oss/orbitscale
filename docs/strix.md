# Strix

Headless multi-agent pentest CLI. Orbitscale runs a private bridge (`cmd/strix-wrapper`,
`deploy/strix/Dockerfile`) that starts sandboxed CLI tasks and keeps model keys server-side.

| Variable | Default |
| --- | --- |
| `ORBITSCALE_STRIX_URL` | empty (disabled) |
| `ORBITSCALE_STRIX_USERNAME` | `strix` |
| `ORBITSCALE_STRIX_PASSWORD` | empty (ephemeral token if unset) |
| `ORBITSCALE_STRIX_TOKEN` | empty |
| `ORBITSCALE_STRIX_SYNC_INTERVAL` | `30s` |
| `LLM_API_BASE` | `https://api.openai.com/v1` |
| `LLM_API_KEY` | empty |
| `STRIX_LLM` / `STRIX_FALLBACK_LLM` | `openai/gpt-4o-mini` |
| `STRIX_API_TYPE` | `chat_completions` |
| `STRIX_MAX_CONCURRENT` | `0` (unlimited) |
| `STRIX_IMAGE` | pinned digest in `.env.example` |

Run with `docker compose --profile strix up -d strix`. The bridge needs `docker.sock`
(root-equivalent); keep port 8790 private. Tasks need a verified scope and clear kill switch; controls
are pause/resume/cancel/extend/instruction/steer/approvals/retry/sync. Routes:
`/v1/frameworks/strix/*`; UI: `/ui/ops/frameworks/strix`.
