# ARTEX

External offensive agent framework with its own REST API. Orbitscale creates/controls tasks and
imports assets, findings, and usage; ARTEX handles execution and sandboxing.

| Variable | Default |
| --- | --- |
| `ORBITSCALE_ARTEX_URL` | empty (disabled) |
| `ORBITSCALE_ARTEX_USERNAME` | `ARTEX` |
| `ORBITSCALE_ARTEX_PASSWORD` | empty |
| `ORBITSCALE_ARTEX_TOKEN` | empty (JWT alternative) |
| `ORBITSCALE_ARTEX_SYNC_INTERVAL` | `30s` |

Configure model profiles in ARTEX. Tasks need a verified scope and clear kill switch; controls are
pause/resume/resume_planning, extend, goals, patch/delete, and sync. Routes: `/v1/artex/*`; UI:
`/ui/ops/artex`. No upstream URL, token, or credentials are returned to the browser.
