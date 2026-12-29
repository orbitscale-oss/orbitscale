# PentAGI

External multi-agent pentest framework. Orbitscale creates/tracks flows, controls them, and imports
findings/assets; execution and sandboxing stay in PentAGI.

| Variable | Default |
| --- | --- |
| `ORBITSCALE_PENTAGI_URL` | empty (disabled) |
| `ORBITSCALE_PENTAGI_USERNAME` | `admin@pentagi.com` |
| `ORBITSCALE_PENTAGI_PASSWORD` | empty |
| `ORBITSCALE_PENTAGI_TOKEN` | empty (replaces password login) |
| `ORBITSCALE_PENTAGI_PROVIDER` | `custom` |
| `ORBITSCALE_PENTAGI_TASK_MODEL` | `gpt-4o-mini` |
| `ORBITSCALE_PENTAGI_TASK_FALLBACK_MODEL` | `gpt-4o-mini` |
| `ORBITSCALE_PENTAGI_SYNC_INTERVAL` | `30s` |
| `ORBITSCALE_PENTAGI_TIMEOUT` | `30s` |
| `ORBITSCALE_PENTAGI_TLS_INSECURE` | `false` |

Configure the provider in PentAGI (`LLM_SERVER_*`). Tasks require a verified scope and clear kill
switch; controls include stop, finish, input, report, rename, extend, retry, delete, sync, and
assistant management. Routes: `/v1/frameworks/pentagi/*`; UI: `/ui/ops/frameworks/pentagi`.
